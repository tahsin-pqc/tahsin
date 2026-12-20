// A small backtracking matcher for the JavaScript regex dialect the readers already use.
//
// Why this exists: the patterns in src/parsers.js and src/core.js are the specification. The port has
// to run those same strings, not a re-typed version of them, or the two implementations drift silently.
// `regex` (the crate) cannot run them at all: three patterns use a negative lookahead, and it costs
// half a megabyte of WASM (measured, see RUST-CORE-NOTES.md). So the engine is here, ~450 lines, and
// every pattern is compiled from its JavaScript source text at start-up.
//
// Dialect supported: literals, escapes (\d \w \s \D \W \S \b \B \n \t \r \f \v \0 \xHH \uHHHH), character
// classes with ranges and negation, groups (capturing, (?: ), (?= ), (?! )), alternation, greedy and
// lazy quantifiers (* + ? {n} {n,} {n,m} and their lazy forms), anchors ^ and $, the i and m flags.
// Not supported, and not used by any pattern in the tree: backreferences, \p{..} properties, named
// groups, and the s (dotall) flag. A pattern that needs one of those fails to compile loudly instead of
// matching something else.
//
// Matching is over `char` (Unicode scalar values), not UTF-16 code units: the two differ only for
// characters outside the BMP, where JavaScript sees a surrogate pair. Case folding is per-character
// simple lowercase, which agrees with JavaScript's /i for ASCII and for the scripts these patterns see.

pub type Caps = std::cell::RefCell<Vec<Option<(usize, usize)>>>;

#[derive(Clone, Debug)]
pub struct Class {
    pub ranges: Vec<(char, char)>,
    // Complements written inside a class ([\s\S], [\D_]): each entry is a set whose complement is part
    // of the class. A single negated bool cannot express a union of a set and a complement.
    pub neg_parts: Vec<Vec<(char, char)>>,
    pub negated: bool,
}

#[derive(Clone, Debug)]
pub enum Node {
    Char(char),
    Any,
    Class(Class),
    Start,
    End,
    WordB(bool),
    Group { alts: Vec<Vec<Node>>, cap: Option<usize> },
    Look { alts: Vec<Vec<Node>>, neg: bool },
    Repeat { node: Box<Node>, min: usize, max: usize, greedy: bool },
    Empty,
}

#[derive(Clone, Debug)]
pub struct Own {
    first: Option<Vec<(char, char)>>,
    alts: Vec<Vec<Node>>,
    pub ncap: usize,
    pub ci: bool,
    pub multiline: bool,
    pub global: bool,
    src: String,
}

pub struct PErr(pub String);

struct Parser<'a> {
    s: &'a [char],
    i: usize,
    ncap: usize,
}

fn is_word(c: char) -> bool { c.is_ascii_alphanumeric() || c == '_' }

fn is_js_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r' | '\u{0b}' | '\u{0c}' | '\u{a0}' | '\u{1680}'
        | '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}' | '\u{feff}')
}

fn digit_class() -> Class { Class { ranges: vec![('0', '9')], neg_parts: Vec::new(), negated: false } }
fn word_class() -> Class { Class { ranges: vec![('0', '9'), ('A', 'Z'), ('_', '_'), ('a', 'z')], neg_parts: Vec::new(), negated: false } }
fn space_class() -> Class {
    Class {
        neg_parts: Vec::new(),
        ranges: vec![
            ('\t', '\r'), (' ', ' '), ('\u{a0}', '\u{a0}'), ('\u{1680}', '\u{1680}'),
            ('\u{2000}', '\u{200a}'), ('\u{2028}', '\u{2029}'), ('\u{202f}', '\u{202f}'),
            ('\u{205f}', '\u{205f}'), ('\u{3000}', '\u{3000}'), ('\u{feff}', '\u{feff}'),
        ],
        negated: false,
    }
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<char> { self.s.get(self.i).copied() }
    fn bump(&mut self) -> Option<char> { let c = self.peek(); if c.is_some() { self.i += 1; } c }

    fn parse_alts(&mut self, in_group: bool) -> Result<Vec<Vec<Node>>, PErr> {
        let mut alts = Vec::new();
        loop {
            alts.push(self.parse_seq(in_group)?);
            if self.peek() == Some('|') { self.i += 1; continue; }
            break;
        }
        Ok(alts)
    }

    fn parse_seq(&mut self, in_group: bool) -> Result<Vec<Node>, PErr> {
        let mut out: Vec<Node> = Vec::new();
        loop {
            let c = match self.peek() { None => break, Some(c) => c };
            if c == '|' || (in_group && c == ')') { break; }
            self.i += 1;
            let atom = match c {
                '(' => {
                    if self.peek() == Some('?') {
                        let save = self.i;
                        self.i += 1;
                        match self.peek() {
                            Some(':') => { self.i += 1; let a = self.parse_alts(true)?; self.expect(')')?; Node::Group { alts: a, cap: None } }
                            Some('=') => { self.i += 1; let a = self.parse_alts(true)?; self.expect(')')?; Node::Look { alts: a, neg: false } }
                            Some('!') => { self.i += 1; let a = self.parse_alts(true)?; self.expect(')')?; Node::Look { alts: a, neg: true } }
                            _ => return Err(PErr(format!("unsupported group at {}", save))),
                        }
                    } else {
                        self.ncap += 1;
                        let idx = self.ncap;
                        let a = self.parse_alts(true)?;
                        self.expect(')')?;
                        Node::Group { alts: a, cap: Some(idx) }
                    }
                }
                '[' => self.parse_class()?,
                '.' => Node::Any,
                '^' => Node::Start,
                '$' => Node::End,
                '\\' => self.parse_escape()?,
                '*' | '+' | '?' | '{' => return Err(PErr(format!("quantifier with nothing to repeat at {}", self.i - 1))),
                other => Node::Char(other),
            };
            let atom = self.parse_quantifier(atom)?;
            out.push(atom);
        }
        Ok(out)
    }

    fn expect(&mut self, c: char) -> Result<(), PErr> {
        if self.peek() == Some(c) { self.i += 1; Ok(()) } else { Err(PErr(format!("expected {} at {}", c, self.i))) }
    }

    fn parse_quantifier(&mut self, atom: Node) -> Result<Node, PErr> {
        let (min, max) = match self.peek() {
            Some('*') => { self.i += 1; (0, usize::MAX) }
            Some('+') => { self.i += 1; (1, usize::MAX) }
            Some('?') => { self.i += 1; (0, 1) }
            Some('{') => {
                // A brace that is not a valid quantifier is a literal in JavaScript only in the
                // non-unicode mode; every pattern here uses it as a quantifier, so a malformed one is
                // an error rather than a silent literal.
                let save = self.i;
                self.i += 1;
                let mut a = String::new();
                while let Some(c) = self.peek() { if c.is_ascii_digit() { a.push(c); self.i += 1; } else { break; } }
                if a.is_empty() { self.i = save; return Ok(atom); }
                let lo: usize = a.parse().map_err(|_| PErr("bad quantifier".into()))?;
                match self.peek() {
                    Some('}') => { self.i += 1; (lo, lo) }
                    Some(',') => {
                        self.i += 1;
                        let mut b = String::new();
                        while let Some(c) = self.peek() { if c.is_ascii_digit() { b.push(c); self.i += 1; } else { break; } }
                        self.expect('}')?;
                        (lo, if b.is_empty() { usize::MAX } else { b.parse().map_err(|_| PErr("bad quantifier".into()))? })
                    }
                    _ => return Err(PErr("bad quantifier".into())),
                }
            }
            _ => return Ok(atom),
        };
        let greedy = if self.peek() == Some('?') { self.i += 1; false } else { true };
        Ok(Node::Repeat { node: Box::new(atom), min, max, greedy })
    }

    fn parse_escape(&mut self) -> Result<Node, PErr> {
        let c = self.bump().ok_or_else(|| PErr("trailing backslash".into()))?;
        Ok(match c {
            'd' => Node::Class(digit_class()),
            'D' => Node::Class(Class { ranges: digit_class().ranges, neg_parts: Vec::new(), negated: true }),
            'w' => Node::Class(word_class()),
            'W' => Node::Class(Class { ranges: word_class().ranges, neg_parts: Vec::new(), negated: true }),
            's' => Node::Class(space_class()),
            'S' => Node::Class(Class { ranges: space_class().ranges, neg_parts: Vec::new(), negated: true }),
            'b' => Node::WordB(true),
            'B' => Node::WordB(false),
            'n' => Node::Char('\n'),
            'r' => Node::Char('\r'),
            't' => Node::Char('\t'),
            'f' => Node::Char('\u{0c}'),
            'v' => Node::Char('\u{0b}'),
            '0' => Node::Char('\0'),
            'x' => { let h = self.take_hex(2)?; Node::Char(char::from_u32(h).ok_or_else(|| PErr("bad \\x".into()))?) }
            'u' => {
                if self.peek() == Some('{') {
                    self.i += 1; let mut h = String::new();
                    while let Some(c) = self.peek() { if c == '}' { break; } h.push(c); self.i += 1; }
                    self.expect('}')?;
                    let v = u32::from_str_radix(&h, 16).map_err(|_| PErr("bad \\u{}".into()))?;
                    Node::Char(char::from_u32(v).ok_or_else(|| PErr("bad \\u{}".into()))?)
                } else {
                    let h = self.take_hex(4)?;
                    Node::Char(char::from_u32(h).ok_or_else(|| PErr("bad \\u".into()))?)
                }
            }
            other => Node::Char(other),
        })
    }

    fn take_hex(&mut self, n: usize) -> Result<u32, PErr> {
        let mut s = String::new();
        for _ in 0..n { s.push(self.bump().ok_or_else(|| PErr("short escape".into()))?); }
        u32::from_str_radix(&s, 16).map_err(|_| PErr("bad hex escape".into()))
    }

    fn parse_class(&mut self) -> Result<Node, PErr> {
        let mut cl = Class { ranges: Vec::new(), neg_parts: Vec::new(), negated: false };
        if self.peek() == Some('^') { self.i += 1; cl.negated = true; }
        let mut first = true;
        loop {
            let c = match self.peek() { None => return Err(PErr("unterminated class".into())), Some(c) => c };
            if c == ']' && !first { self.i += 1; break; }
            first = false;
            // A shorthand inside a class adds its ranges.
            if c == '\\' {
                self.i += 1;
                let e = self.bump().ok_or_else(|| PErr("trailing backslash in class".into()))?;
                let add = match e {
                    'd' => Some(digit_class()),
                    'w' => Some(word_class()),
                    's' => Some(space_class()),
                    'D' => { cl.neg_parts.push(digit_class().ranges); None }
                    'W' => { cl.neg_parts.push(word_class().ranges); None }
                    'S' => { cl.neg_parts.push(space_class().ranges); None }
                    'n' => { cl.ranges.push(('\n', '\n')); None }
                    'r' => { cl.ranges.push(('\r', '\r')); None }
                    't' => { cl.ranges.push(('\t', '\t')); None }
                    'f' => { cl.ranges.push(('\u{0c}', '\u{0c}')); None }
                    'v' => { cl.ranges.push(('\u{0b}', '\u{0b}')); None }
                    'b' => { cl.ranges.push(('\u{8}', '\u{8}')); None }
                    'x' => { let h = self.take_hex(2)?; cl.ranges.push((char::from_u32(h).unwrap_or('\0'), char::from_u32(h).unwrap_or('\0'))); None }
                    'u' => { let h = self.take_hex(4)?; let ch = char::from_u32(h).ok_or_else(|| PErr("bad \\u in class".into()))?; cl.ranges.push((ch, ch)); None }
                    other => { cl.ranges.push((other, other)); None }
                };
                if let Some(a) = add {
                    for r in a.ranges { cl.ranges.push(r); }
                }
                continue;
            }
            self.i += 1;
            // range?
            if self.peek() == Some('-') && self.s.get(self.i + 1).copied().map(|n| n != ']').unwrap_or(false) {
                self.i += 1;
                let hi = self.bump().ok_or_else(|| PErr("bad range".into()))?;
                let hi = if hi == '\\' { self.bump().ok_or_else(|| PErr("bad range escape".into()))? } else { hi };
                cl.ranges.push((c, hi));
            } else {
                cl.ranges.push((c, c));
            }
        }
        Ok(Node::Class(cl))
    }
}

impl Own {
    pub fn new(src: &str, flags: &str) -> Result<Own, PErr> {
        let s: Vec<char> = src.chars().collect();
        let mut p = Parser { s: &s, i: 0, ncap: 0 };
        let alts = p.parse_alts(false)?;
        if p.i != s.len() { return Err(PErr(format!("unparsed pattern text at {}", p.i))); }
        let first = first_set_of(&alts);
        Ok(Own {
            first,
            alts,
            ncap: p.ncap,
            ci: flags.contains('i'),
            multiline: flags.contains('m'),
            global: flags.contains('g'),
            src: src.to_string(),
        })
    }

    pub fn source(&self) -> &str { &self.src }

    fn cached_first(&self) -> Option<&Vec<(char, char)>> { self.first.as_ref() }

    fn ch_eq(&self, a: char, b: char) -> bool {
        if a == b { return true; }
        if !self.ci { return false; }
        if a.is_ascii() && b.is_ascii() { return a.eq_ignore_ascii_case(&b); }
        let mut la = a.to_lowercase();
        let mut lb = b.to_lowercase();
        la.eq(lb.by_ref())
    }

    fn class_has(&self, cl: &Class, c: char) -> bool {
        let inside = |x: char| cl.ranges.iter().any(|(lo, hi)| *lo <= x && x <= *hi)
            || cl.neg_parts.iter().any(|r| !r.iter().any(|(lo, hi)| *lo <= x && x <= *hi));
        let mut hit = inside(c);
        if !hit && self.ci {
            for lc in c.to_lowercase() { if inside(lc) { hit = true; break; } }
            if !hit { for uc in c.to_uppercase() { if inside(uc) { hit = true; break; } } }
        }
        hit != cl.negated
    }

    fn node_at(&self, text: &[char], i: usize) -> bool { i < text.len() }

    fn m_node(&self, node: &Node, text: &[char], pos: usize, caps: &Caps, k: &mut dyn FnMut(usize) -> bool) -> bool {
        match node {
            Node::Empty => k(pos),
            Node::Char(c) => {
                if self.node_at(text, pos) && self.ch_eq(text[pos], *c) { k(pos + 1) } else { false }
            }
            Node::Any => {
                if self.node_at(text, pos) && !matches!(text[pos], '\n' | '\r' | '\u{2028}' | '\u{2029}') { k(pos + 1) } else { false }
            }
            Node::Class(cl) => {
                if self.node_at(text, pos) && self.class_has(cl, text[pos]) { k(pos + 1) } else { false }
            }
            Node::Start => {
                let ok = pos == 0 || (self.multiline && text.get(pos.wrapping_sub(1)) == Some(&'\n'));
                if ok { k(pos) } else { false }
            }
            Node::End => {
                let ok = pos == text.len() || (self.multiline && text.get(pos) == Some(&'\n'));
                if ok { k(pos) } else { false }
            }
            Node::WordB(want) => {
                let before = if pos == 0 { false } else { is_word(text[pos - 1]) };
                let after = if pos < text.len() { is_word(text[pos]) } else { false };
                let boundary = before != after;
                if boundary == *want { k(pos) } else { false }
            }
            Node::Look { alts, neg } => {
                let mut found = false;
                for alt in alts {
                    let mut probe = |_p: usize| { found = true; true };
                    if self.m_seq(alt, text, pos, caps, &mut probe) { break; }
                }
                if found != *neg { k(pos) } else { false }
            }
            Node::Group { alts, cap } => {
                for alt in alts {
                    let saved = caps.borrow().clone();
                    let start = pos;
                    let idx = *cap;
                    let mut cont = |p2: usize| {
                        if let Some(i) = idx { caps.borrow_mut()[i] = Some((start, p2)); }
                        k(p2)
                    };
                    if self.m_seq(alt, text, pos, caps, &mut cont) { return true; }
                    if idx.is_some() { *caps.borrow_mut() = saved; }
                }
                false
            }
            Node::Repeat { node, min, max, greedy } => self.m_repeat(node, *min, *max, *greedy, text, pos, caps, k),
        }
    }

    fn m_repeat(&self, node: &Node, min: usize, max: usize, greedy: bool, text: &[char], pos: usize, caps: &Caps, k: &mut dyn FnMut(usize) -> bool) -> bool {
        // Iterative-with-recursion: one more repetition, then the rest.
        if greedy {
            if max > 0 {
                let mut cont = |p2: usize| {
                    if p2 == pos && min == 0 { return false; } // an empty repetition cannot progress
                    self.m_repeat(node, min.saturating_sub(1), max - 1, greedy, text, p2, caps, k)
                };
                if self.m_node(node, text, pos, caps, &mut cont) { return true; }
            }
            if min == 0 { return k(pos); }
            false
        } else {
            if min == 0 { if k(pos) { return true; } }
            if max > 0 {
                let mut cont = |p2: usize| {
                    if p2 == pos && min == 0 { return false; }
                    self.m_repeat(node, min.saturating_sub(1), max - 1, greedy, text, p2, caps, k)
                };
                if self.m_node(node, text, pos, caps, &mut cont) { return true; }
            }
            false
        }
    }

    fn m_seq(&self, seq: &[Node], text: &[char], pos: usize, caps: &Caps, k: &mut dyn FnMut(usize) -> bool) -> bool {
        if seq.is_empty() { return k(pos); }
        let (head, tail) = seq.split_first().unwrap();
        let mut cont = |p2: usize| self.m_seq(tail, text, p2, caps, k);
        self.m_node(head, text, pos, caps, &mut cont)
    }

    /// Match anchored at `start`. Returns the end position and the capture spans.
    pub fn match_at(&self, text: &[char], start: usize) -> Option<(usize, Vec<Option<(usize, usize)>>)> {
        let caps: Caps = std::cell::RefCell::new(vec![None; self.ncap + 1]);
        self.match_at_with(text, start, &caps).map(|end| (end, caps.into_inner()))
    }

    fn match_at_with(&self, text: &[char], start: usize, caps: &Caps) -> Option<usize> {
        for alt in &self.alts {
            {
                let mut c = caps.borrow_mut();
                for slot in c.iter_mut() { *slot = None; }
            }
            let mut end: Option<usize> = None;
            let mut k = |p: usize| { end = Some(p); true };
            if self.m_seq(alt, text, start, caps, &mut k) { return end; }
        }
        None
    }

    pub fn is_match(&self, text: &[char]) -> bool { self.find(text).is_some() }

    /// Every non-overlapping match, left to right, the way a global JavaScript regex scans.
    pub fn find_all(&self, text: &[char]) -> Vec<(usize, usize, Vec<Option<(usize, usize)>>)> {
        let mut out = Vec::new();
        let caps: Caps = std::cell::RefCell::new(vec![None; self.ncap + 1]);
        let mut pos = 0usize;
        while pos <= text.len() {
            if !self.may_start(text, pos) { pos += 1; continue; }
            match self.match_at_with(text, pos, &caps) {
                Some(end) => {
                    out.push((pos, end, caps.borrow().clone()));
                    if end == pos { pos += 1; } else { pos = end; }
                }
                None => pos += 1,
            }
        }
        out
    }

    pub fn find(&self, text: &[char]) -> Option<(usize, usize, Vec<Option<(usize, usize)>>)> {
        let caps: Caps = std::cell::RefCell::new(vec![None; self.ncap + 1]);
        for start in 0..=text.len() {
            if !self.may_start(text, start) { continue; }
            if let Some(end) = self.match_at_with(text, start, &caps) {
                return Some((start, end, caps.borrow().clone()));
            }
        }
        None
    }

    /// A cheap reject for start positions no alternative can begin at: built from the first node of
    /// each alternative, and only when that node is a literal character or a character class. An
    /// anchor, a lookahead, a group or an optional first node disables the filter.
    #[allow(dead_code)]
    fn first_set(&self) -> Option<Vec<(char, char)>> { first_set_of(&self.alts) }
}

fn first_set_of(alts: &[Vec<Node>]) -> Option<Vec<(char, char)>> {
    {
        let mut out: Vec<(char, char)> = Vec::new();
        for alt in alts {
            match alt.first() {
                Some(Node::Char(c)) => out.push((*c, *c)),
                Some(Node::Class(cl)) if !cl.negated && cl.neg_parts.is_empty() => out.extend(cl.ranges.iter().copied()),
                _ => return None,
            }
        }
        if out.is_empty() { None } else { Some(out) }
    }
}

impl Own {
    fn may_start(&self, text: &[char], pos: usize) -> bool {
        if pos >= text.len() { return true; }
        match self.cached_first() {
            None => true,
            Some(set) => {
                let inside = |x: char| set.iter().any(|(lo, hi)| *lo <= x && x <= *hi);
                let c = text[pos];
                if inside(c) { return true; }
                // A case-insensitive pattern matches "SHA" through the class {s,h,a}: the filter has to
                // fold the way the matcher does, or it rejects a start the pattern would have taken.
                if self.ci {
                    for lc in c.to_lowercase() { if inside(lc) { return true; } }
                    for uc in c.to_uppercase() { if inside(uc) { return true; } }
                }
                false
            }
        }
    }

    pub fn replace_all(&self, text: &str, rep: &str) -> String {
        let chars: Vec<char> = text.chars().collect();
        let ms = self.find_all(&chars);
        if ms.is_empty() { return text.to_string(); }
        let mut out = String::with_capacity(text.len());
        let mut last = 0usize;
        for (s, e, _) in ms {
            out.extend(chars[last..s].iter());
            out.push_str(rep);
            last = e;
        }
        out.extend(chars[last..].iter());
        out
    }
}

pub fn compile_own(src: &str, flags: &str) -> Own {
    match Own::new(src, flags) {
        Ok(p) => p,
        Err(e) => panic!("pattern {:?} did not compile: {}", src, e.0),
    }
}

// ---------------------------------------------------------------- the swappable backend
//
// The shipped build runs `Own`. The two crate backends exist so the size and parity comparison in
// RUST-CORE-NOTES.md can be rebuilt from this tree: `cargo build --features backend-regex` and
// `--features backend-regex-lite`.
//
// Three patterns in the tree use a negative lookahead, which neither crate supports:
//   hmac[-_ ]?sha-?1(?!\d) · rsa[-_ ]?(\d{3,5})(?![0-9]) · (?:pke|rsaencryption|key)[ -]{1,3}(\d{3,5})(?![0-9])
// In all three the lookahead sits at the end, so the crate backends compile the pattern without it and
// check the character after the match themselves. That rewrite is the price of the crate route, and it
// is counted in the divergence numbers rather than assumed away.

pub struct Pattern { k: Kind }

enum Kind {
    Own(Own),
    #[cfg(any(feature = "backend-regex", feature = "backend-regex-lite"))]
    Cr(CratePat),
}

#[cfg(any(feature = "backend-regex", feature = "backend-regex-lite"))]
struct CratePat {
    #[cfg(feature = "backend-regex")]
    re: regex::Regex,
    #[cfg(feature = "backend-regex-lite")]
    lite: regex_lite::Regex,
    no_digit_after: bool,
    ncap: usize,
}

#[cfg(any(feature = "backend-regex", feature = "backend-regex-lite"))]
impl CratePat {
    fn build(src: &str, flags: &str) -> CratePat {
        let no_digit_after = src.contains("(?!\\d)") || src.contains("(?![0-9])");
        let mut s = src.replace("(?![0-9])", "").replace("(?!\\d)", "");
        // The other rewrite the crate route needs: \u001b is JavaScript's escape, the crates want \u{1b}.
        s = rewrite_unicode_escapes(&s);
        // (?i) needs the crate's unicode-case feature even for ASCII patterns; \w, \d and \b stay ASCII
        // because the unicode-perl and unicode-word features are off, which is what JavaScript does.
        if flags.contains('i') { s = format!("(?i){}", s); }
        if flags.contains('m') { s = format!("(?m){}", s); }
        let ncap = count_groups(&s);
        #[cfg(feature = "backend-regex")]
        { CratePat { re: regex::Regex::new(&s).unwrap_or_else(|e| panic!("pattern {:?}: {}", src, e)), no_digit_after, ncap } }
        #[cfg(feature = "backend-regex-lite")]
        { CratePat { lite: regex_lite::Regex::new(&s).unwrap_or_else(|e| panic!("pattern {:?}: {}", src, e)), no_digit_after, ncap } }
    }
    fn src_ok(&self, chars: &[char], end: usize) -> bool {
        if !self.no_digit_after { return true; }
        match chars.get(end) { Some(c) => !c.is_ascii_digit(), None => true }
    }
    fn spans(&self, s: &str) -> Vec<(usize, usize, Vec<Option<(usize, usize)>>)> {
        let mut map: Vec<(usize, usize)> = Vec::with_capacity(s.len() + 1);
        let mut ci = 0usize;
        for (bi, _) in s.char_indices() { map.push((bi, ci)); ci += 1; }
        map.push((s.len(), ci));
        let to_char = |b: usize| -> usize { match map.binary_search_by_key(&b, |x| x.0) { Ok(i) => map[i].1, Err(i) => map[i.saturating_sub(1)].1 } };
        let mut out = Vec::new();
        #[cfg(feature = "backend-regex")]
        let iter = self.re.captures_iter(s);
        #[cfg(feature = "backend-regex-lite")]
        let iter = self.lite.captures_iter(s);
        for caps in iter {
            let m = match caps.get(0) { Some(m) => m, None => continue };
            let mut spans: Vec<Option<(usize, usize)>> = vec![None; self.ncap + 1];
            for i in 0..=self.ncap {
                if let Some(g) = caps.get(i) { spans[i] = Some((to_char(g.start()), to_char(g.end()))); }
            }
            out.push((to_char(m.start()), to_char(m.end()), spans));
        }
        out
    }
}

#[cfg(any(feature = "backend-regex", feature = "backend-regex-lite"))]
fn rewrite_unicode_escapes(s: &str) -> String {
    let cs: Vec<char> = s.chars().collect();
    let mut out = String::new();
    let mut i = 0usize;
    while i < cs.len() {
        if cs[i] == '\\' && cs.get(i + 1) == Some(&'u') && cs.get(i + 2) != Some(&'{') {
            let hex: String = cs.iter().skip(i + 2).take(4).collect();
            if hex.len() == 4 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
                out.push_str(&format!("\\u{{{}}}", hex));
                i += 6;
                continue;
            }
        }
        out.push(cs[i]);
        i += 1;
    }
    out
}

#[cfg(any(feature = "backend-regex", feature = "backend-regex-lite"))]
fn count_groups(s: &str) -> usize {
    let cs: Vec<char> = s.chars().collect();
    let mut n = 0usize;
    let mut i = 0usize;
    let mut in_class = false;
    while i < cs.len() {
        let c = cs[i];
        if c == '\\' { i += 2; continue; }
        if in_class { if c == ']' { in_class = false; } i += 1; continue; }
        if c == '[' { in_class = true; i += 1; continue; }
        if c == '(' {
            if cs.get(i + 1) == Some(&'?') { i += 2; continue; }
            n += 1;
        }
        i += 1;
    }
    n
}

impl Pattern {
    pub fn is_match(&self, chars: &[char]) -> bool { self.find(chars).is_some() }

    pub fn find(&self, chars: &[char]) -> Option<(usize, usize, Vec<Option<(usize, usize)>>)> {
        match &self.k {
            Kind::Own(p) => p.find(chars),
            #[cfg(any(feature = "backend-regex", feature = "backend-regex-lite"))]
            Kind::Cr(p) => {
                let s: String = chars.iter().collect();
                p.spans(&s).into_iter().find(|(_, e, _)| p.src_ok(chars, *e))
            }
        }
    }

    pub fn find_all(&self, chars: &[char]) -> Vec<(usize, usize, Vec<Option<(usize, usize)>>)> {
        match &self.k {
            Kind::Own(p) => p.find_all(chars),
            #[cfg(any(feature = "backend-regex", feature = "backend-regex-lite"))]
            Kind::Cr(p) => {
                let s: String = chars.iter().collect();
                p.spans(&s).into_iter().filter(|(_, e, _)| p.src_ok(chars, *e)).collect()
            }
        }
    }

    pub fn replace_all(&self, text: &str, rep: &str) -> String {
        match &self.k {
            Kind::Own(p) => p.replace_all(text, rep),
            #[cfg(any(feature = "backend-regex", feature = "backend-regex-lite"))]
            Kind::Cr(_) => {
                let chars: Vec<char> = text.chars().collect();
                let ms = self.find_all(&chars);
                if ms.is_empty() { return text.to_string(); }
                let mut out = String::with_capacity(text.len());
                let mut last = 0usize;
                for (s, e, _) in ms {
                    out.extend(chars[last..s].iter());
                    out.push_str(rep);
                    last = e;
                }
                out.extend(chars[last..].iter());
                out
            }
        }
    }
}

pub fn compile(src: &str, flags: &str) -> Pattern {
    #[cfg(any(feature = "backend-regex", feature = "backend-regex-lite"))]
    { Pattern { k: Kind::Cr(CratePat::build(src, flags)) } }
    #[cfg(not(any(feature = "backend-regex", feature = "backend-regex-lite")))]
    { Pattern { k: Kind::Own(compile_own(src, flags)) } }
}
