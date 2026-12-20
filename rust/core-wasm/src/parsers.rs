// Port of src/parsers.js: everything that reads a document supplied by the organization being assessed.
//
// Three input modes are not here, and they are the honest gap in this pass: X.509 PEM (src/x509.js),
// TLS config and SSH config (src/confscan.js). parse_source() returns mode "delegate" with the module
// name for those inputs and the JS side keeps handling them. Every other mode - CycloneDX CBOM in both
// dialects, nmap XML, testssl JSON and text, openssl/testssl/sslscan text, JWKS, plain lists - is read
// here.

use crate::core::{self, Item, Pats};
use crate::engine::{self, Pattern};
use crate::json::{self, esc, Value};

pub const MAX_BYTES: usize = 2 * 1024 * 1024;
pub const LINE_CHARS: usize = 4096;
pub const MAX_ITEMS: usize = 20000;
pub const JWT_WINDOW: usize = 16 * 1024;
pub const IBM_CBOM_VERSION: &str = "1.4-cbom-1.0";

pub struct Res {
    pub mode: String,
    pub items: Vec<Item>,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
    pub dialect: Option<String>,
    pub skipped_lines: Option<usize>,
    pub longest_line: Option<usize>,
    pub delegate: Option<String>,
}

impl Res {
    fn new(mode: &str) -> Res {
        Res { mode: mode.into(), items: Vec::new(), warnings: Vec::new(), errors: Vec::new(), dialect: None, skipped_lines: None, longest_line: None, delegate: None }
    }
    pub fn to_json(&self) -> String {
        let mut s = String::from("{\"mode\":");
        s.push_str(&esc(&self.mode));
        s.push_str(",\"items\":[");
        for (i, it) in self.items.iter().enumerate() {
            if i > 0 { s.push(','); }
            s.push_str(&it.to_json());
        }
        s.push_str("],\"warnings\":[");
        for (i, w) in self.warnings.iter().enumerate() {
            if i > 0 { s.push(','); }
            s.push_str(&esc(w));
        }
        s.push_str("],\"errors\":[");
        for (i, e) in self.errors.iter().enumerate() {
            if i > 0 { s.push(','); }
            s.push_str(&esc(e));
        }
        s.push(']');
        if let Some(d) = &self.dialect { s.push_str(",\"dialect\":"); s.push_str(&esc(d)); }
        if let Some(n) = self.skipped_lines { s.push_str(",\"skippedLines\":"); s.push_str(&n.to_string()); }
        if let Some(n) = self.longest_line { s.push_str(",\"longestLine\":"); s.push_str(&n.to_string()); }
        if let Some(d) = &self.delegate { s.push_str(",\"delegate\":"); s.push_str(&esc(d)); }
        s.push('}');
        s
    }
}

// ---- JavaScript string-length helpers: .length counts UTF-16 code units, not characters ----
fn u16len(s: &str) -> usize { s.chars().map(|c| c.len_utf16()).sum() }

fn slice_u16(s: &str, n: usize) -> String {
    let mut out = String::new();
    let mut used = 0usize;
    for c in s.chars() {
        let w = c.len_utf16();
        if used + w > n { break; }
        out.push(c);
        used += w;
    }
    out
}

pub struct P {
    tok: Pattern,
    neg: Pattern,
    secret: Pattern,
    jwtpat: Pattern,
    ansi: Pattern,
    ctrl: Pattern,
    jsonlit: Pattern,
    proto_heading: Pattern,
    heading: Pattern,
    scan_hint: Pattern,
    tls_heading: Pattern,
    neg_heading: Pattern,
    pk_pat: Pattern,
    pk_alt1: Pattern,
    pk_alt2: Pattern,
    proto_offered: Pattern,
    make_sure: Pattern,
    with_re: Pattern,
    tls_or_dash: Pattern,
    suite_hint: Pattern,
    proto_start: Pattern,
    cert_or_key: Pattern,
    alg_name: Pattern,
    ws_split: Pattern,
    secret_type: Pattern,
    doctype_nmap: Pattern,
    doctype_any: Pattern,
    x509_head: Pattern,
    pem_begin: Pattern,
    nonprint: Pattern,
}

impl P {
    pub fn new() -> P {
        P {
            tok: engine::compile(r"TLS_[A-Z0-9_]+|(?:ECDHE|DHE|ECDH|DH)-[A-Z0-9-]+|DES-CBC3-SHA|[A-Za-z0-9]{1,64}WithRSA\w{0,32}|ecdsa-with-SHA\d+|rsaEncryption|id-ecPublicKey|TLSv?1\.\d|SSLv\d|X25519\w*|secp\d+r1|prime256v1|ML-?KEM-?\d*|Kyber\d*|ML-?DSA-?\d*|Dilithium\d*|SLH-?DSA\S*|AES-?(?:128|192|256)-?[A-Z0-9-]*|CHACHA20-POLY1305|SHA-?(?:1|224|256|384|512)\b|MD5", "gi"),
            neg: engine::compile(r"(not offered|\bno [a-z ]{0,20}offered|\bdisabled\b|not vulnerable|not supported|not present|\bno support|\bno (?:ssl|tls)v?\d)", "i"),
            secret: engine::compile(r#"-----BEGIN [A-Z ]*PRIVATE KEY-----|-----BEGIN PGP PRIVATE KEY BLOCK-----|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\bgh[pousr]_[A-Za-z0-9]{30,}|\bgithub_pat_[A-Za-z0-9_]{30,}|\bxox[abprs]-[A-Za-z0-9-]{10,}|\bAIza[0-9A-Za-z_-]{30,}|\bsk_(?:live|test)_[0-9A-Za-z]{16,}|\bsk-[A-Za-z0-9]{32,}|"(?:private[_-]?key|password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)"\s*:\s*"[^"]{4,}"|(?:^|[\s;,])(?:password|passwd|secret|api[_-]?key|access[_-]?token|client[_-]?secret)\s*[=:]\s*[^\s"']{6,}"#, "im"),
            jwtpat: engine::compile(r"\beyJ[A-Za-z0-9_-]{2,4000}\.[A-Za-z0-9_-]{0,4000}\.[A-Za-z0-9_-]{0,4000}", "g"),
            ansi: engine::compile("\\u001b\\[[0-9;?]*[ -\\/]*[@-~]", "g"),
            ctrl: engine::compile("[\\u0000-\\u0008\\u000b\\u000c\\u000e-\\u001f\\u007f\\ufffd]", "g"),
            jsonlit: engine::compile(r"^(null|true|false|undefined|nan|none|n/a|nil)$", "i"),
            proto_heading: engine::compile(r"^\s*(?:Protocols? offered|Protocols|Supported protocols)\s*:\s*(.+)$", "i"),
            heading: engine::compile(r"^\s*(?:Ciphers?|Preferred|Accepted|Public Key Algorithm|Signature Algorithm|Key exchange group|Key exchange|Certificate)\s*:\s*(\S.*)$", "i"),
            scan_hint: engine::compile(r"(Signature Algorithm|Public Key Algorithm|Public-Key|Accepted|Preferred|Cipher|TLSv|SSLv|Protocol|testssl|sslscan|Certificate|Server key size)", "i"),
            tls_heading: engine::compile(r"^\s*(SSLv\d|TLSv?1(\.\d)?)\b[^:]*$", "i"),
            neg_heading: engine::compile(r"make sure you don't use|enabled services", "i"),
            pk_pat: engine::compile(r"Public-Key:\s*\((\d+)\s*bit\)", "i"),
            pk_alt1: engine::compile(r"RSA Key Strength:\s*(\d+)", "i"),
            pk_alt2: engine::compile(r"Server key size\s+RSA\s+(\d+)\s*bits", "i"),
            proto_offered: engine::compile(r"^\s*(SSLv2|SSLv3|TLS 1(?:\.[123])?)\s+offered", "i"),
            make_sure: engine::compile(r"make sure you don't use|enabled services", "i"),
            with_re: engine::compile("with", "i"),
            tls_or_dash: engine::compile(r"^tls_|-", "i"),
            suite_hint: engine::compile(r"cbc|gcm|sha|chacha", "i"),
            proto_start: engine::compile(r"^(tls|ssl)v?\d", "i"),
            cert_or_key: engine::compile(r"with|encryption|publickey", "i"),
            alg_name: engine::compile(r"^[A-Za-z0-9_-]{1,24}$", ""),
            ws_split: engine::compile(r"[,\s]+", ""),
            secret_type: engine::compile("secret", ""),
            doctype_nmap: engine::compile(r"<!DOCTYPE\s+nmaprun\s*>", ""),
            doctype_any: engine::compile(r"<!\s*(DOCTYPE|ENTITY)|<!\[CDATA\[", "i"),
            x509_head: engine::compile("-----BEGIN CERTIFICATE-----", ""),
            pem_begin: engine::compile(r"-----BEGIN CERTIFICATE-----", ""),
            nonprint: engine::compile(r"^[\[{]", ""),
        }
    }
}

fn m(p: &Pattern, s: &str) -> bool { p.is_match(&s.chars().collect::<Vec<char>>()) }

fn first_group(p: &Pattern, s: &str) -> Option<String> {
    let chars: Vec<char> = s.chars().collect();
    if let Some((_, _, caps)) = p.find(&chars) {
        if let Some(Some((a, b))) = caps.get(1) {
            return Some(chars[*a..*b].iter().collect());
        }
    }
    None
}

// ---------------------------------------------------------------- JWT audit

fn b64url_decode(s: &str) -> Option<String> {
    let mut t: Vec<char> = s.chars().map(|c| match c { '-' => '+', '_' => '/', other => other }).collect();
    let p = t.len() % 4;
    if p == 2 { t.push('='); t.push('='); } else if p == 3 { t.push('='); }
    if t.len() % 4 != 0 { return None; }
    // strict alphabet, as atob: everything outside it (including a leftover '=') is refused
    let mut vals: Vec<u8> = Vec::new();
    let mut pad = 0usize;
    for c in &t {
        match c {
            'A'..='Z' => vals.push(*c as u8 - b'A'),
            'a'..='z' => vals.push(*c as u8 - b'a' + 26),
            '0'..='9' => vals.push(*c as u8 - b'0' + 52),
            '+' => vals.push(62),
            '/' => vals.push(63),
            '=' => { pad += 1; vals.push(0); }
            _ => return None,
        }
    }
    if pad > 2 { return None; }
    let mut bytes: Vec<u8> = Vec::new();
    for chunk in vals.chunks(4) {
        if chunk.len() < 4 { return None; }
        let n = ((chunk[0] as u32) << 18) | ((chunk[1] as u32) << 12) | ((chunk[2] as u32) << 6) | (chunk[3] as u32);
        bytes.push((n >> 16) as u8);
        bytes.push(((n >> 8) & 0xff) as u8);
        bytes.push((n & 0xff) as u8);
    }
    if pad > 0 { bytes.truncate(bytes.len() - pad); }
    // atob yields a binary string, one char per byte; JSON headers are ASCII in practice.
    Some(bytes.iter().map(|b| *b as char).collect())
}

fn jwt_alg_of(tok: &str, alg_pat: &Pattern) -> Option<String> {
    let h = tok.split('.').next().unwrap_or("");
    if h.is_empty() || h.len() > 4000 { return None; }
    let raw = b64url_decode(h)?;
    let v = json::parse(&raw).ok()?;
    let a = v.get("alg").and_then(|x| x.as_str())?;
    if m(alg_pat, a) { Some(a.to_string()) } else { None }
}

fn jws_text(alg: &str) -> String {
    if alg == "none" { return "JWT none (unsigned JWT, alg \"none\")".to_string(); }
    let known = match alg {
        "RS256" => Some("RSA-SHA256 signature"),
        "RS384" => Some("RSA-SHA384 signature"),
        "RS512" => Some("RSA-SHA512 signature"),
        "PS256" => Some("RSA-PSS-SHA256 signature"),
        "PS384" => Some("RSA-PSS-SHA384 signature"),
        "PS512" => Some("RSA-PSS-SHA512 signature"),
        "ES256" => Some("ECDSA P-256 signature"),
        "ES384" => Some("ECDSA P-384 signature"),
        "ES512" => Some("ECDSA P-521 signature"),
        "EdDSA" => Some("Ed25519 signature"),
        "HS256" => Some("HMAC-SHA-256 symmetric"),
        "HS384" => Some("HMAC-SHA-384 symmetric"),
        "HS512" => Some("HMAC-SHA-512 symmetric"),
        _ => None,
    };
    match known {
        Some(t) => format!("JWT {} ({})", alg, t),
        None => {
            let clean: String = alg.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').take(24).collect();
            format!("JWT {}", clean)
        }
    }
}

#[derive(Default)]
pub struct JwtState {
    pub alg: Vec<(String, u32)>,
    pub bad: u32,
    pub cut: bool,
}

impl JwtState {
    fn add(&mut self, alg: &str) {
        if let Some(slot) = self.alg.iter_mut().find(|(a, _)| a == alg) { slot.1 += 1; } else { self.alg.push((alg.to_string(), 1)); }
    }
}

pub fn jwt_items(st: &JwtState) -> Vec<Item> {
    let mut out = Vec::new();
    for (alg, n) in &st.alg {
        out.push(Item {
            text: jws_text(alg),
            type_: "key".into(),
            where_: format!("JWT header alg · {} token(s); tokens discarded after reading the header, never stored", n),
            ..Default::default()
        });
    }
    if st.bad > 0 {
        out.push(Item {
            text: "JWT (unreadable header)".into(),
            type_: "key".into(),
            where_: format!("{} token(s) with an undecodable header; discarded", st.bad),
            ..Default::default()
        });
    }
    out
}

fn collect_jwt(pp: &P, st: &mut JwtState, warnings: &mut Vec<String>, line: &str) -> String {
    if !line.contains("eyJ") { return line.to_string(); }
    let chars: Vec<char> = line.chars().collect();
    let scan = |slice: &str, st: &mut JwtState| -> String {
        let cs: Vec<char> = slice.chars().collect();
        let ms = pp.jwtpat.find_all(&cs);
        let mut out = String::with_capacity(slice.len());
        let mut last = 0usize;
        for (s, e, _) in ms {
            out.extend(cs[last..s].iter());
            let tok: String = cs[s..e].iter().collect();
            match jwt_alg_of(&tok, &pp.alg_name) {
                Some(a) => st.add(&a),
                None => st.bad += 1,
            }
            out.push(' ');
            last = e;
        }
        out.extend(cs[last..].iter());
        out
    };
    if chars.len() <= JWT_WINDOW {
        return scan(line, st);
    }
    if line.chars().count() > JWT_WINDOW {
        // the JS test is indexOf('eyJ', 16384) on UTF-16 units; chars are close enough for the ASCII
        // scanner output this runs on, and a divergence here only changes a notice, never an asset.
        let tail: String = chars[JWT_WINDOW..].iter().collect();
        if tail.contains("eyJ") && !st.cut {
            st.cut = true;
            warnings.push("jwt-scan-truncated".to_string());
        }
    }
    let head = slice_u16(line, JWT_WINDOW);
    let rest: String = line.chars().skip(head.chars().count()).collect();
    scan(&head, st) + &rest
}

// ---------------------------------------------------------------- JWK

fn clean_tok(v: &str, n: usize) -> String {
    v.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.' || *c == '-').take(n).collect()
}

fn jwk_name(k: &Value) -> String {
    let kty = k.get("kty").and_then(|v| v.as_str()).unwrap_or("");
    match kty {
        "RSA" => {
            let n = k.get("n").and_then(|v| v.as_str()).unwrap_or("");
            if n.len() >= 100 {
                let bits = (n.len() * 3 / 4) * 8;
                format!("JWK RSA {}", bits)
            } else { "JWK RSA".to_string() }
        }
        "EC" => { let c = clean_tok(k.get("crv").and_then(|v| v.as_str()).unwrap_or(""), 24); if c.is_empty() { "JWK EC".to_string() } else { format!("JWK EC {}", c) } }
        "OKP" => { let c = clean_tok(k.get("crv").and_then(|v| v.as_str()).unwrap_or(""), 24); if c.is_empty() { "JWK OKP".to_string() } else { format!("JWK {}", c) } }
        "oct" => "JWK symmetric key (oct)".to_string(),
        other => {
            let c = clean_tok(other, 16);
            format!("JWK kty {}", if c.is_empty() { "unknown".to_string() } else { c })
        }
    }
}

fn jwks_items(data: &Value) -> Option<Vec<Item>> {
    let keys: Vec<&Value> = match data.get("keys") {
        Some(Value::Arr(a)) => a.iter().collect(),
        _ => {
            if data.get("kty").and_then(|v| v.as_str()).is_some() { vec![data] } else { return None; }
        }
    };
    if !keys.iter().any(|k| k.get("kty").and_then(|v| v.as_str()).is_some()) { return None; }
    let mut seen: Vec<(String, u32)> = Vec::new();
    for k in keys.iter().take(5000) {
        if k.get("kty").and_then(|v| v.as_str()).is_none() { continue; }
        let nm = jwk_name(k);
        if let Some(slot) = seen.iter_mut().find(|(a, _)| *a == nm) { slot.1 += 1; } else { seen.push((nm, 1)); }
    }
    Some(seen.into_iter().map(|(nm, n)| Item {
        text: nm,
        type_: "key".into(),
        where_: format!("JWKS public metadata{}{}; key material never read", if n > 1 { " · " } else { "" }, if n > 1 { format!("{} keys", n) } else { String::new() }),
        ..Default::default()
    }).collect())
}

// ---------------------------------------------------------------- text scanner

#[derive(Default)]
pub struct ScanState {
    pub out: Vec<Item>,
    pub last_rsa: Option<usize>,
    pub jwt: JwtState,
    pub warnings: Vec<String>,
    pub long_lines: usize,
    pub longest_line: usize,
}

fn text_scan_line(pp: &P, st: &mut ScanState, line_in: &str, next_line: &str) {
    let line = collect_jwt(pp, &mut st.jwt, &mut st.warnings, line_in);
    let line = if u16len(&line) > LINE_CHARS { slice_u16(&line, LINE_CHARS) } else { line };
    if m(&pp.tls_heading, &line) && next_line.trim() == "-" { return; }
    if m(&pp.make_sure, &line) { return; }
    let pk = first_group(&pp.pk_pat, &line).or_else(|| first_group(&pp.pk_alt1, &line)).or_else(|| first_group(&pp.pk_alt2, &line));
    if m(&pp.neg, &line) { return; }
    if let Some(pm) = first_group(&pp.proto_offered, &line) {
        let n = if pm.eq_ignore_ascii_case("TLS 1") {
            "TLSv1.0".to_string()
        } else if let Some(rest) = pm.strip_prefix("TLS ") {
            format!("TLSv{}", rest)
        } else {
            pm.clone()
        };
        st.out.push(Item { text: n, type_: "protocol".into(), where_: String::new(), ..Default::default() });
        return;
    }
    if let (Some(bits), Some(idx)) = (pk.as_ref(), st.last_rsa) {
        st.out[idx].text.push(' ');
        st.out[idx].text.push_str(bits);
        st.last_rsa = None;
        return;
    }
    if let Some(bits) = pk.as_ref() {
        let alt = m(&pp.pk_alt1, &line) || m(&pp.pk_alt2, &line);
        if alt && st.last_rsa.is_none() {
            st.out.push(Item { text: format!("rsaEncryption {}", bits), type_: "certificate".into(), where_: String::new(), ..Default::default() });
            return;
        }
    }
    let chars: Vec<char> = line.chars().collect();
    let ms = pp.tok.find_all(&chars);
    let mut last_rsa: Option<usize> = None;
    let had_tokens = !ms.is_empty();
    for (s, e, _) in ms {
        let tok: String = chars[s..e].iter().collect();
        let ty = if m(&pp.with_re, &tok) { "certificate" }
            else if m(&pp.tls_or_dash, &tok) && m(&pp.suite_hint, &tok) { "cipher suite" }
            else if m(&pp.proto_start, &tok) { "protocol" }
            else if m(&pp.cert_or_key, &tok) { "certificate" }
            else { "algorithm" };
        st.out.push(Item { text: tok.clone(), type_: ty.into(), where_: String::new(), ..Default::default() });
        last_rsa = if tok.eq_ignore_ascii_case("rsaencryption") { Some(st.out.len() - 1) } else { None };
    }
    if had_tokens { st.last_rsa = last_rsa; }
}

pub fn text_scan(pp: &P, input: &str) -> (Vec<Item>, usize, usize) {
    let mut st = ScanState::default();
    let mut prev: Option<String> = None;
    for line in input.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line).to_string();
        if u16len(&line) > LINE_CHARS {
            st.long_lines += 1;
            if u16len(&line) > st.longest_line { st.longest_line = u16len(&line); }
        }
        if let Some(p) = prev.take() { text_scan_line(pp, &mut st, &p, &line); }
        prev = Some(line);
    }
    if let Some(p) = prev.take() { text_scan_line(pp, &mut st, &p, ""); }
    let extra = jwt_items(&st.jwt);
    st.out.extend(extra);
    (st.out, st.long_lines, st.longest_line)
}

// ---------------------------------------------------------------- nmap XML

#[derive(Clone)]
struct XNode {
    tag: String,
    attrs: Vec<(String, String)>,
    kids: Vec<usize>,
    text: String,
}

struct XTree { n: Vec<XNode> }

impl XTree {
    fn attr(&self, i: usize, k: &str) -> Option<&str> { self.n[i].attrs.iter().find(|(a, _)| a == k).map(|(_, v)| v.as_str()) }
    fn kids(&self, i: usize, tag: &str) -> Vec<usize> { self.n[i].kids.iter().copied().filter(|k| self.n[*k].tag == tag).collect() }
    fn text(&self, i: usize) -> &str { &self.n[i].text }
}

fn decode_entities(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.char_indices().peekable();
    while let Some((i, c)) = it.next() {
        if c == '&' {
            let rest = &s[i..];
            let mut done = false;
            for (pat, rep) in [("&lt;", "<"), ("&gt;", ">"), ("&quot;", "\""), ("&apos;", "'"), ("&amp;", "&")] {
                if rest.starts_with(pat) {
                    out.push_str(rep);
                    for _ in 0..pat.len() - 1 { it.next(); }
                    done = true;
                    break;
                }
            }
            if !done { out.push('&'); }
        } else {
            out.push(c);
        }
    }
    out
}

fn xml_tree(text: &str) -> Result<(XTree, usize), String> {
    let pi = engine::compile(r"<\?[\s\S]*?\?>", "g");
    let comments = engine::compile(r"<!--[\s\S]*?-->", "g");
    let src = comments.replace_all(&pi.replace_all(text, ""), "");
    let tag_re = engine::compile(r#"<(\/?)([A-Za-z_][\w:.-]*)((?:\s+[\w:.-]+\s*=\s*(?:"[^"]*"|'[^']*'))*)\s*(\/?)>|([^<]+)"#, "g");
    let attr_re = engine::compile(r#"([\w:.-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')"#, "g");
    let chars: Vec<char> = src.chars().collect();
    let mut tree = XTree { n: vec![XNode { tag: "#root".into(), attrs: Vec::new(), kids: Vec::new(), text: String::new() }] };
    let mut stack: Vec<usize> = vec![0];
    let mut pos = 0usize;
    let mut count = 0usize;
    for (s, e, caps) in tag_re.find_all(&chars) {
        if s != pos { return Err("junk".into()); }
        pos = e;
        count += 1;
        if count > 400000 { return Err("too-many-nodes".into()); }
        let grp = |i: usize| -> Option<String> {
            match caps.get(i) { Some(Some((a, b))) => Some(chars[*a..*b].iter().collect()), _ => None }
        };
        if let Some(txt) = grp(5) {
            let top = *stack.last().unwrap();
            let d = decode_entities(&txt);
            tree.n[top].text.push_str(&d);
            continue;
        }
        let closing = grp(1).map(|s| !s.is_empty()).unwrap_or(false);
        let tag = grp(2).unwrap_or_default();
        if closing {
            let top = *stack.last().unwrap();
            if stack.len() > 1 && tree.n[top].tag == tag { stack.pop(); } else { return Err("mismatch".into()); }
            continue;
        }
        let attrs_txt = grp(3).unwrap_or_default();
        let mut attrs: Vec<(String, String)> = Vec::new();
        if !attrs_txt.is_empty() {
            let ac: Vec<char> = attrs_txt.chars().collect();
            for (_, _, acaps) in attr_re.find_all(&ac) {
                let key = match acaps.get(1) { Some(Some((a, b))) => ac[*a..*b].iter().collect::<String>(), _ => continue };
                let v = match acaps.get(2) {
                    Some(Some((a, b))) => ac[*a..*b].iter().collect::<String>(),
                    _ => match acaps.get(3) { Some(Some((a, b))) => ac[*a..*b].iter().collect::<String>(), _ => String::new() },
                };
                attrs.push((key, decode_entities(&v)));
            }
        }
        let selfclose = grp(4).map(|s| !s.is_empty()).unwrap_or(false);
        tree.n.push(XNode { tag, attrs, kids: Vec::new(), text: String::new() });
        let idx = tree.n.len() - 1;
        let parent = *stack.last().unwrap();
        tree.n[parent].kids.push(idx);
        if !selfclose {
            stack.push(idx);
            if stack.len() > 60 { return Err("too-deep".into()); }
        }
    }
    if stack.len() != 1 { return Err("unclosed".into()); }
    if pos != chars.len() { return Err("trailing".into()); }
    if tree.n[0].kids.is_empty() { return Err("unclosed".into()); }
    let root = tree.n[0].kids[0];
    Ok((tree, root))
}

fn nmap_scan(pp: &P, text: &str) -> Res {
    let mut res = Res::new("nmap-xml");
    let text = pp.doctype_nmap.replace_all(text, "");
    if m(&pp.doctype_any, &text) {
        res.mode = "error".into();
        res.errors.push("xml-doctype".into());
        return res;
    }
    let (tree, root) = match xml_tree(&text) {
        Ok(r) => r,
        Err(_) => { res.mode = "error".into(); res.errors.push("bad-xml".into()); return res; }
    };
    if tree.n[root].tag != "nmaprun" { res.mode = "error".into(); res.errors.push("not-nmap".into()); return res; }
    let mut tls_no_script = 0usize;
    for h in tree.kids(root, "host") {
        let addr = tree.kids(h, "address").first().and_then(|a| tree.attr(*a, "addr")).unwrap_or("?").to_string();
        let ports: Vec<usize> = tree.kids(h, "ports").first().map(|p| tree.kids(*p, "port")).unwrap_or_default();
        for pt in ports {
            let state = tree.kids(pt, "state").first().copied();
            if state.and_then(|s| tree.attr(s, "state")) != Some("open") { continue; }
            let where_ = format!("{}:{}", addr, tree.attr(pt, "portid").unwrap_or("?"));
            let sv = tree.kids(pt, "service").first().copied();
            let scripts = tree.kids(pt, "script");
            let enums: Vec<usize> = scripts.iter().copied().filter(|x| tree.attr(*x, "id") == Some("ssl-enum-ciphers")).collect();
            let certs: Vec<usize> = scripts.iter().copied().filter(|x| tree.attr(*x, "id") == Some("ssl-cert")).collect();
            let is_tls = sv.map(|s| tree.attr(s, "tunnel") == Some("ssl") || tree.attr(s, "name").map(|n| n.starts_with("https") || n.starts_with("ssl")).unwrap_or(false)).unwrap_or(false)
                || !enums.is_empty() || !certs.is_empty();
            if is_tls && enums.is_empty() && certs.is_empty() { tls_no_script += 1; }
            for sc in enums {
                for vt in tree.kids(sc, "table") {
                    let v = match tree.attr(vt, "key") {
                        Some("SSLv3") => "SSLv3",
                        Some("TLSv1.0") => "TLSv1.0",
                        Some("TLSv1.1") => "TLSv1.1",
                        Some("TLSv1.2") => "TLSv1.2",
                        Some("TLSv1.3") => "TLSv1.3",
                        _ => continue,
                    };
                    res.items.push(Item { text: v.into(), type_: "protocol".into(), where_: where_.clone(), ..Default::default() });
                    for ct in tree.kids(vt, "table").into_iter().filter(|t| tree.attr(*t, "key") == Some("ciphers")) {
                        for c in tree.kids(ct, "table") {
                            let name = tree.kids(c, "elem").into_iter().find(|e| tree.attr(*e, "key") == Some("name")).map(|e| tree.text(e).trim().to_string());
                            if let Some(nm) = name {
                                if nm.len() >= 3 && nm.len() <= 80 && nm.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '.' || ch == '-') {
                                    res.items.push(Item { text: nm, type_: "cipher suite".into(), where_: where_.clone(), ..Default::default() });
                                }
                            }
                        }
                    }
                }
            }
            for sc in certs {
                let tables = tree.kids(sc, "table");
                let pk = tables.iter().copied().find(|t| tree.attr(*t, "key") == Some("pubkey"));
                let el = |n: Option<usize>, k: &str| -> String {
                    match n {
                        Some(n) => tree.kids(n, "elem").into_iter().find(|x| tree.attr(*x, "key") == Some(k)).map(|x| tree.text(x).trim().to_string()).unwrap_or_default(),
                        None => String::new(),
                    }
                };
                let sig_tbl = tables.iter().copied().find(|t| tree.attr(*t, "key") == Some("sig_algo"));
                let sig = { let a = el(Some(sc), "sig_algo"); if a.is_empty() { el(sig_tbl, "name") } else { a } };
                let bits = el(pk, "bits");
                let ty = el(pk, "type");
                let issuer_tbl = tables.iter().copied().find(|t| tree.attr(*t, "key") == Some("issuer"));
                let isu: String = el(issuer_tbl, "commonName").chars()
                    .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '*' | ' ' | '-'))
                    .collect::<String>().trim().chars().take(80).collect();
                let cert_key = format!("{}#cert", where_);
                let sig_ok = { let cs: Vec<char> = sig.chars().collect(); !cs.is_empty() && cs.len() >= 3 && cs.len() <= 60 && cs.iter().all(|c| c.is_ascii_alphanumeric() || *c == '-') };
                if sig_ok {
                    res.items.push(Item { text: sig.clone(), type_: "certificate".into(), where_: where_.clone(), role_hint: Some("sig".into()), cert_key: Some(cert_key.clone()), issuer: Some(isu.clone()), ..Default::default() });
                }
                let ty_ok = matches!(ty.to_lowercase().as_str(), "rsa" | "ec" | "dsa");
                let bits_ok = bits.len() >= 2 && bits.len() <= 5 && bits.chars().all(|c| c.is_ascii_digit());
                if ty_ok && bits_ok {
                    let prefix = match ty.to_lowercase().as_str() { "rsa" => "rsaEncryption ", "ec" => "id-ecPublicKey ", _ => "DSA " };
                    res.items.push(Item { text: format!("{}{}", prefix, bits), type_: "certificate".into(), where_: where_.clone(), cert_key: Some(cert_key), issuer: Some(isu), ..Default::default() });
                }
            }
        }
    }
    if tls_no_script > 0 { res.warnings.push("nmap-no-tls-script".into()); }
    if res.items.is_empty() { res.warnings.push("no-assets".into()); }
    res
}

// ---------------------------------------------------------------- CBOM validation

fn shown(v: &str) -> String {
    v.chars().filter(|c| ('\u{20}'..='\u{7e}').contains(c)).collect::<String>().trim().chars().take(40).collect()
}

fn validate_ibm(d: &Value) -> (Vec<String>, Vec<String>) {
    let mut w = Vec::new();
    let mut e = Vec::new();
    let v = shown(&str_or_empty(d.get("specVersion")));
    if v != IBM_CBOM_VERSION {
        e.push(format!("cbom-1.0-version:{}", if v.is_empty() { "missing".to_string() } else { v }));
        return (w, e);
    }
    if d.get("version").map(|x| matches!(x, Value::Null)).unwrap_or(true) { w.push("no-doc-version".into()); }
    fn walk(list: &[Value], depth: usize) -> String {
        if depth > 50 { return String::new(); }
        for c in list {
            if !c.is_plain_obj() { return "component".into(); }
            let name = c.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let ty = c.get("type").and_then(|v| v.as_str()).unwrap_or("");
            if name.trim().is_empty() || ty.trim().is_empty() { return "component".into(); }
            let cp = c.get("cryptoProperties");
            match cp {
                None | Some(Value::Null) => { if ty == "crypto-asset" { return "crypto-properties".into(); } }
                Some(cp) => {
                    if !cp.is_plain_obj() { return "crypto-properties".into(); }
                    let at = str_or_empty(cp.get("assetType"));
                    if !["algorithm", "certificate", "protocol", "relatedCryptoMaterial"].contains(&at.as_str()) {
                        let s = shown(&at);
                        return format!("asset-type:{}", if s.is_empty() { "missing".to_string() } else { s });
                    }
                }
            }
            match c.get("components") {
                Some(Value::Arr(a)) => { let r = walk(a, depth + 1); if !r.is_empty() { return r; } }
                None => {}
                _ => return "components".into(),
            }
        }
        String::new()
    }
    match d.get("components") {
        None => {}
        Some(Value::Arr(a)) => {
            let r = walk(a, 0);
            if !r.is_empty() {
                e.push(format!("cbom-1.0-malformed:{}", r));
                return (w, e);
            }
        }
        _ => {
            e.push("cbom-1.0-malformed:components".to_string());
            return (w, e);
        }
    }
    (w, e)
}

fn str_or_empty(v: Option<&Value>) -> String { v.and_then(|x| x.as_str()).map(|s| s.to_string()).unwrap_or_default() }

fn validate_cbom(d: &Value) -> (Vec<String>, Vec<String>) {
    let is_ibm = d.get("bomFormat").and_then(|v| v.as_str()).map(|s| s.eq_ignore_ascii_case("cbom")).unwrap_or(false);
    if is_ibm { return validate_ibm(d); }
    let mut w = Vec::new();
    let mut e = Vec::new();
    if d.get("bomFormat").and_then(|v| v.as_str()) != Some("CycloneDX") {
        e.push("not-cyclonedx".into());
    } else {
        let v = str_or_empty(d.get("specVersion"));
        if v.is_empty() { w.push("no-spec-version".into()); }
        else if v != "1.6" && v != "1.7" { w.push(format!("spec-version:{}", v)); }
        if !d.get("components").map(|x| x.is_arr()).unwrap_or(false) && !d.get("services").map(|x| x.is_arr()).unwrap_or(false) {
            w.push("no-components".into());
        }
    }
    (w, e)
}

fn count_assets(d: &Value) -> usize {
    fn walk(c: &Value, k: usize, n: &mut usize) {
        if !c.is_plain_obj() || k > 50 { return; }
        if c.get("cryptoProperties").map(|v| v.js_truthy()).unwrap_or(false) { *n += 1; }
        for x in c.get("components").and_then(|v| v.as_arr()).map(|a| a.as_slice()).unwrap_or(&[]) { walk(x, k + 1, n); }
    }
    let mut n = 0;
    for x in d.get("components").and_then(|v| v.as_arr()).map(|a| a.as_slice()).unwrap_or(&[]) { walk(x, 0, &mut n); }
    for x in d.get("services").and_then(|v| v.as_arr()).map(|a| a.as_slice()).unwrap_or(&[]) { walk(x, 0, &mut n); }
    n
}

// ---------------------------------------------------------------- input hygiene

fn strip_heading(pp: &P, line: &str) -> Vec<String> {
    if let Some(rest) = first_group(&pp.proto_heading, line) {
        return rest.split(|c: char| c == ',' || c.is_whitespace()).filter(|s| !s.is_empty()).map(|s| s.to_string()).collect();
    }
    if let Some(grp) = first_group(&pp.heading, line) {
        if !grp.starts_with('(') { return vec![grp.trim().to_string()]; }
    }
    vec![line.to_string()]
}

fn nonprint_units(s: &str) -> usize {
    let mut n = 0;
    for u in s.encode_utf16() {
        let c = u as u32;
        if (0x00..=0x08).contains(&c) || c == 0x0b || c == 0x0c || (0x0e..=0x1f).contains(&c) || c == 0x7f || c == 0xfffd { n += 1; }
    }
    n
}

pub struct All {
    pub parsers: P,
    pub core: core::Engine,
    pub pats: Pats,
}

pub fn looks_like_name(all: &All, s: &str) -> bool {
    let v = s.trim();
    let n = u16len(v);
    if n < 2 || n > 200 { return false; }
    if m(&all.parsers.jsonlit, v) { return false; }
    if !v.chars().any(|c| c.is_ascii_alphabetic() || ('\u{0600}'..='\u{06ff}').contains(&c)) { return false; }
    all.core.classify(v).status != "review"
}

fn name_items(all: &All, list: Vec<Item>) -> (Vec<Item>, usize) {
    let mut keep = Vec::new();
    let mut dropped = 0;
    for i in list {
        if looks_like_name(all, &i.text) { keep.push(i); } else { dropped += 1; }
    }
    (keep, dropped)
}

fn finish(mut res: Res, extra: Vec<Item>) -> Res {
    if !extra.is_empty() { res.items.extend(extra); }
    if !res.items.is_empty() { res.warnings.retain(|w| w != "no-assets"); }
    if res.items.len() > MAX_ITEMS {
        res.items.truncate(MAX_ITEMS);
        res.warnings.push("truncated".into());
    }
    res
}

pub fn parse_source(all: &All, input: &str) -> Res {
    let pp = &all.parsers;
    let mut res = Res::new("list");
    if input.trim().is_empty() { res.errors.push("empty".into()); return res; }
    if u16len(input) > MAX_BYTES { res.errors.push("too-large".into()); return res; }
    if m(&pp.secret, input) { res.errors.push("secret".into()); return res; }
    let clean = pp.ansi.replace_all(input, "");
    if u16len(&clean) >= 256 && (nonprint_units(&clean) as f64) / (u16len(&clean) as f64) > 0.02 {
        res.mode = "error".into();
        res.errors.push("binary-input".into());
        return res;
    }
    let t = clean.trim().to_string();
    let mut jwt_st = JwtState::default();
    let mut jwt_warn: Vec<String> = Vec::new();
    let stripped = collect_jwt(pp, &mut jwt_st, &mut jwt_warn, &clean);
    res.warnings.extend(jwt_warn);
    let jwt_extra = jwt_items(&jwt_st);

    // XML: the JS test is /^(<\?xml|<!--|<!|<nmaprun|<)/i, which is simply "starts with <"
    if t.starts_with('<') {
        return finish(nmap_scan(pp, &stripped), jwt_extra);
    }

    let mut data: Option<Value> = None;
    if t.starts_with('[') || t.starts_with('{') {
        match json::parse(&t) {
            Ok(v) => data = Some(v),
            Err(_) => { res.mode = "error".into(); res.errors.push("invalid-json".into()); return res; }
        }
    }
    if let Some(d) = &data {
        if d.is_obj() {
            if let Some(jwks) = jwks_items(d) {
                res.mode = "jwks".into();
                res.items = jwks;
                if res.items.is_empty() { res.warnings.push("no-assets".into()); }
                return finish(res, jwt_extra);
            }
        }
    }
    if let Some(d) = &data {
        if let Some(a) = d.as_arr() {
            if !a.is_empty() && a.iter().all(|x| x.is_plain_obj()) {
                let is_testssl = a.iter().any(|x| x.get("finding").is_some() && x.get("id").is_some());
                if is_testssl {
                    res.mode = "testssl-json".into();
                    let mut lines: Vec<String> = Vec::new();
                    for x in a {
                        let id = str_or_empty(x.get("id"));
                        let f = str_or_empty(x.get("finding"));
                        let proto = match id.as_str() {
                            "SSLv2" => Some("SSLv2"), "SSLv3" => Some("SSLv3"), "TLS1" => Some("TLSv1.0"),
                            "TLS1_1" => Some("TLSv1.1"), "TLS1_2" => Some("TLSv1.2"), "TLS1_3" => Some("TLSv1.3"),
                            _ => None,
                        };
                        if let Some(p) = proto {
                            if f.to_lowercase().starts_with("offered") { lines.push(format!("{} offered", p)); }
                            continue;
                        }
                        let skip = {
                            let idl = id.to_lowercase();
                            const A: [&str; 10] = ["drown_hint", "tls_extensions", "tls_session_ticket", "tls_timestamp", "tls_misses", "tls_fallback", "scantime", "engine_problem", "banner", "hsts"];
                            A.iter().any(|p| idl.starts_with(p))
                                || idl.starts_with("hpkp") || idl.starts_with("cookie")
                                || idl.starts_with("sim_") || idl.starts_with("rating") || idl.starts_with("dns") || idl.starts_with("security_headers")
                        };
                        if skip { continue; }
                        lines.push(f);
                    }
                    res.items = text_scan(pp, &lines.join("\n")).0;
                    if res.items.is_empty() { res.warnings.push("no-assets".into()); }
                    return finish(res, jwt_extra);
                }
            }
        }
    }
    if let Some(d) = &data {
        if let Some(a) = d.as_arr() {
            if !a.is_empty() && a.iter().all(|x| matches!(x, Value::Str(_) | Value::Num(_))) {
                let list: Vec<Item> = a.iter().take(MAX_ITEMS).map(|x| Item {
                    text: match x { Value::Str(s) => s.trim().to_string(), Value::Num(n) => json::num(*n), _ => String::new() },
                    type_: "asset".into(),
                    where_: String::new(),
                    ..Default::default()
                }).collect();
                let (keep, dropped) = name_items(all, list);
                res.mode = "list".into();
                res.items = keep;
                if dropped > 0 && !res.items.is_empty() { res.warnings.push("unrecognised-lines-ignored".into()); }
                if res.items.is_empty() { res.warnings.push(if dropped > 0 { "no-recognised-algorithm".into() } else { "no-assets".into() }); }
                return finish(res, jwt_extra);
            }
        }
    }
    if let Some(d) = &data {
        if d.is_obj() {
            let (w, e) = validate_cbom(d);
            res.warnings.extend(w);
            if !e.is_empty() {
                res.mode = "error".into();
                res.errors.extend(e);
                return res;
            }
            let ibm = d.get("bomFormat").and_then(|v| v.as_str()).map(|s| s.eq_ignore_ascii_case("cbom")).unwrap_or(false);
            if ibm { res.dialect = Some(IBM_CBOM_VERSION.to_string()); res.warnings.push(format!("dialect:{}", IBM_CBOM_VERSION)); }
            res.mode = "cbom".into();
            match core::parse_cbom(&stripped, ibm, &all.pats) {
                Some(out) => {
                    res.items = out.items;
                    if out.skipped > 0 { res.warnings.push("key-material-skipped".into()); }
                    if out.too_deep { res.warnings.push("too-deep".into()); }
                }
                None => { res.items = Vec::new(); }
            }
            if res.items.is_empty() {
                res.warnings.push(if count_assets(d) > 0 { "no-assets".into() } else { "cbom-without-crypto".into() });
            }
            return finish(res, jwt_extra);
        }
    }
    // The three modes that stay in JavaScript for now.
    if m(&pp.pem_begin, &stripped) {
        res.mode = "delegate".into();
        res.delegate = Some("x509".into());
        return res;
    }
    // confscan decides for itself; the JS side owns that test, so a text input that is not a scanner
    // report and not a list is handed back rather than guessed at here.
    if m(&pp.scan_hint, &stripped) {
        res.mode = "scan".into();
        let (items, long_lines, longest) = text_scan(pp, &stripped);
        res.items = items;
        if long_lines > 0 {
            res.warnings.push("lines-too-long".into());
            res.skipped_lines = Some(long_lines);
            res.longest_line = Some(longest);
        }
        // keep the union with the plain-list reading: lines like "RSA-1024" must not be lost just
        // because another line made the input look like scanner output. `have` is built once, as in
        // src/parsers.js, so a name that occurs twice on the page still arrives twice.
        let have: Vec<String> = res.items.iter().map(|i| norm_key(&i.text)).collect();
        let ls: Vec<String> = stripped.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l).to_string()).collect();
        let mut keep_lines: Vec<String> = Vec::new();
        for (i, l) in ls.iter().enumerate() {
            if m(&pp.neg, l) || m(&pp.make_sure, l) { continue; }
            let next = ls.get(i + 1).map(|s| s.trim().to_string()).unwrap_or_default();
            if m(&pp.tls_heading, l) && next == "-" { continue; }
            keep_lines.extend(strip_heading(pp, l));
        }
        let extra_lines = keep_lines.join("\n");
        let candidates: Vec<Item> = match core::parse_cbom(&extra_lines, false, &all.pats) {
            Some(out) => out.items,
            None => core::parse_plain_lines(&extra_lines),
        };
        let mut added = 0usize;
        for i in candidates {
            if !have.contains(&norm_key(&i.text)) && looks_like_name(all, &i.text) {
                res.items.push(i);
                added += 1;
            }
        }
        if added > 0 { res.warnings.push("plain-lines-merged".into()); }
        if res.items.is_empty() { res.warnings.push("no-assets".into()); }
        return finish(res, jwt_extra);
    }
    // Plain list: one name per line.
    let list = core::parse_plain_lines(&stripped);
    let (keep, dropped) = name_items(all, list);
    res.mode = "list".into();
    res.items = keep;
    if dropped > 0 && !res.items.is_empty() { res.warnings.push("unrecognised-lines-ignored".into()); }
    if res.items.is_empty() { res.warnings.push(if dropped > 0 { "no-recognised-algorithm".into() } else { "no-assets".into() }); }
    finish(res, jwt_extra)
}

fn norm_key(s: &str) -> String {
    // x => String(x).toLowerCase().replace(/\s+\d{3,5}$/, '')
    let l = s.to_lowercase();
    let cs: Vec<char> = l.chars().collect();
    let mut end = cs.len();
    let mut digits = 0;
    while end > 0 && cs[end - 1].is_ascii_digit() { end -= 1; digits += 1; }
    if (3..=5).contains(&digits) {
        let mut sp = end;
        while sp > 0 && cs[sp - 1].is_whitespace() { sp -= 1; }
        if sp < end { return cs[..sp].iter().collect(); }
    }
    l
}

/// The plain-list reading, used by the JS side when a delegated input turns out to be a list.
pub fn plain_list(all: &All, input: &str) -> (Vec<Item>, usize) {
    name_items(all, core::parse_plain_lines(input))
}
