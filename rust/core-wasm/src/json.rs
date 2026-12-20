// A JSON reader and writer for the reader boundary.
//
// The JS side calls JSON.parse on a customer-supplied document; this is the same grammar. Differences,
// all of them noted in RUST-CORE-NOTES.md: a document nested deeper than 1000 levels is refused here
// (JSON.parse throws a RangeError around that depth too, but the exact point differs), and a lone
// surrogate escape (\uD800 with no low half) becomes U+FFFD because a Rust String cannot hold it.

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<Value>),
    Obj(Vec<(String, Value)>),
}

impl Value {
    pub fn get(&self, k: &str) -> Option<&Value> {
        match self {
            Value::Obj(m) => m.iter().rev().find(|(kk, _)| kk == k).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn as_str(&self) -> Option<&str> { match self { Value::Str(s) => Some(s), _ => None } }
    pub fn as_arr(&self) -> Option<&Vec<Value>> { match self { Value::Arr(a) => Some(a), _ => None } }
    pub fn as_obj(&self) -> Option<&Vec<(String, Value)>> { match self { Value::Obj(o) => Some(o), _ => None } }
    pub fn is_obj(&self) -> bool { matches!(self, Value::Obj(_)) }
    pub fn is_arr(&self) -> bool { matches!(self, Value::Arr(_)) }
    pub fn truthy_key(&self) -> bool { !matches!(self, Value::Null) }
    /// JavaScript truthiness, which is what `c['bom-ref'] || ''` and `x && x.y` rely on.
    pub fn js_truthy(&self) -> bool {
        match self {
            Value::Null => false,
            Value::Bool(b) => *b,
            Value::Num(n) => *n != 0.0 && !n.is_nan(),
            Value::Str(s) => !s.is_empty(),
            Value::Arr(_) | Value::Obj(_) => true,
        }
    }
    /// `typeof x === 'object' && x !== null && !Array.isArray(x)`
    pub fn is_plain_obj(&self) -> bool { matches!(self, Value::Obj(_)) }
    pub fn str_or_empty(&self) -> &str {
        match self { Value::Str(s) => s, _ => "" }
    }
}

pub struct JErr;

pub fn parse(src: &str) -> Result<Value, JErr> {
    let b: Vec<char> = src.chars().collect();
    let mut p = P { s: b, i: 0, depth: 0 };
    p.ws();
    let v = p.value()?;
    p.ws();
    if p.i != p.s.len() { return Err(JErr); }
    Ok(v)
}

struct P { s: Vec<char>, i: usize, depth: usize }

const MAX_DEPTH: usize = 1000;

impl P {
    fn peek(&self) -> Option<char> { self.s.get(self.i).copied() }
    fn ws(&mut self) {
        while let Some(c) = self.peek() {
            if c == ' ' || c == '\t' || c == '\n' || c == '\r' { self.i += 1; } else { break; }
        }
    }
    fn lit(&mut self, word: &str, v: Value) -> Result<Value, JErr> {
        for c in word.chars() {
            if self.peek() != Some(c) { return Err(JErr); }
            self.i += 1;
        }
        Ok(v)
    }
    fn value(&mut self) -> Result<Value, JErr> {
        match self.peek() {
            None => Err(JErr),
            Some('n') => self.lit("null", Value::Null),
            Some('t') => self.lit("true", Value::Bool(true)),
            Some('f') => self.lit("false", Value::Bool(false)),
            Some('"') => Ok(Value::Str(self.string()?)),
            Some('[') => {
                self.depth += 1;
                if self.depth > MAX_DEPTH { return Err(JErr); }
                self.i += 1;
                let mut a = Vec::new();
                self.ws();
                if self.peek() == Some(']') { self.i += 1; self.depth -= 1; return Ok(Value::Arr(a)); }
                loop {
                    self.ws();
                    a.push(self.value()?);
                    self.ws();
                    match self.peek() {
                        Some(',') => { self.i += 1; }
                        Some(']') => { self.i += 1; break; }
                        _ => return Err(JErr),
                    }
                }
                self.depth -= 1;
                Ok(Value::Arr(a))
            }
            Some('{') => {
                self.depth += 1;
                if self.depth > MAX_DEPTH { return Err(JErr); }
                self.i += 1;
                let mut o: Vec<(String, Value)> = Vec::new();
                self.ws();
                if self.peek() == Some('}') { self.i += 1; self.depth -= 1; return Ok(Value::Obj(o)); }
                loop {
                    self.ws();
                    if self.peek() != Some('"') { return Err(JErr); }
                    let k = self.string()?;
                    self.ws();
                    if self.peek() != Some(':') { return Err(JErr); }
                    self.i += 1;
                    self.ws();
                    let v = self.value()?;
                    // JSON.parse keeps the first insertion position and the last value for a repeated
                    // key; a plain push would iterate the key twice.
                    if let Some(slot) = o.iter_mut().find(|(kk, _)| *kk == k) { slot.1 = v; } else { o.push((k, v)); }
                    self.ws();
                    match self.peek() {
                        Some(',') => { self.i += 1; }
                        Some('}') => { self.i += 1; break; }
                        _ => return Err(JErr),
                    }
                }
                self.depth -= 1;
                Ok(Value::Obj(o))
            }
            Some(c) if c == '-' || c.is_ascii_digit() => self.number(),
            _ => Err(JErr),
        }
    }
    fn number(&mut self) -> Result<Value, JErr> {
        let start = self.i;
        if self.peek() == Some('-') { self.i += 1; }
        match self.peek() {
            Some('0') => { self.i += 1; }
            Some(c) if c.is_ascii_digit() => { while matches!(self.peek(), Some(d) if d.is_ascii_digit()) { self.i += 1; } }
            _ => return Err(JErr),
        }
        if self.peek() == Some('.') {
            self.i += 1;
            if !matches!(self.peek(), Some(d) if d.is_ascii_digit()) { return Err(JErr); }
            while matches!(self.peek(), Some(d) if d.is_ascii_digit()) { self.i += 1; }
        }
        if matches!(self.peek(), Some('e') | Some('E')) {
            self.i += 1;
            if matches!(self.peek(), Some('+') | Some('-')) { self.i += 1; }
            if !matches!(self.peek(), Some(d) if d.is_ascii_digit()) { return Err(JErr); }
            while matches!(self.peek(), Some(d) if d.is_ascii_digit()) { self.i += 1; }
        }
        let txt: String = self.s[start..self.i].iter().collect();
        txt.parse::<f64>().map(Value::Num).map_err(|_| JErr)
    }
    fn string(&mut self) -> Result<String, JErr> {
        if self.peek() != Some('"') { return Err(JErr); }
        self.i += 1;
        let mut out = String::new();
        loop {
            let c = self.peek().ok_or(JErr)?;
            self.i += 1;
            match c {
                '"' => return Ok(out),
                '\\' => {
                    let e = self.peek().ok_or(JErr)?;
                    self.i += 1;
                    match e {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'b' => out.push('\u{8}'),
                        'f' => out.push('\u{c}'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            let h = self.hex4()?;
                            // A high surrogate followed by a low one is one code point; a lone half is
                            // not representable in Rust, so it becomes U+FFFD.
                            if (0xD800..0xDC00).contains(&h) {
                                let save = self.i;
                                if self.peek() == Some('\\') && self.s.get(self.i + 1) == Some(&'u') {
                                    self.i += 2;
                                    let lo = self.hex4()?;
                                    if (0xDC00..0xE000).contains(&lo) {
                                        let cp = 0x10000 + ((h - 0xD800) << 10) + (lo - 0xDC00);
                                        out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
                                        continue;
                                    }
                                }
                                self.i = save;
                                out.push('\u{fffd}');
                            } else {
                                out.push(char::from_u32(h).unwrap_or('\u{fffd}'));
                            }
                        }
                        _ => return Err(JErr),
                    }
                }
                c if (c as u32) < 0x20 => return Err(JErr),
                c => out.push(c),
            }
        }
    }
    fn hex4(&mut self) -> Result<u32, JErr> {
        let mut v = 0u32;
        for _ in 0..4 {
            let c = self.peek().ok_or(JErr)?;
            let d = c.to_digit(16).ok_or(JErr)?;
            v = v * 16 + d;
            self.i += 1;
        }
        Ok(v)
    }
}

pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

pub fn num(n: f64) -> String {
    if n.is_finite() && n.fract() == 0.0 && n.abs() < 1e15 { format!("{}", n as i64) } else { format!("{}", n) }
}
