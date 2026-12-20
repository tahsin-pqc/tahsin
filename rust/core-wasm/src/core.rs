// Port of the decision half of src/core.js: the rule table, classify(), and the CBOM walk in parse().
//
// The bilingual explanation strings stay in JavaScript. This module decides (status, severity, which
// rules fired, class, family, PQC naming status) and names the rules by id; src/report.js and the rest
// of the JS layer turn those ids into words. That keeps ~9 KB of Arabic out of the WASM and leaves the
// strings in one place, where they already are.

use crate::engine::{self, Pattern};
use crate::json::{esc, Value};

pub struct Rule {
    pub id: &'static str,
    pub src: &'static str,
    pub kind: &'static str,
    pub sev: u8,
}

pub const RULES: &[Rule] = &[
    Rule { id: "rsa", src: r"((^|[^a-z])rsa|withrsa)", kind: "vuln", sev: 3 },
    Rule { id: "ecc", src: r"(ecdsa|ecdh|ecdhe|eddsa|ed25519|ed448|x25519|x448|curve25519|curve448|sm2|secp\d|prime256|nist-?p|(^|[^a-z])p-?(256|384|521)|brainpool|ecpublickey|(^|[^a-z])ec(-|$| ))", kind: "vuln", sev: 3 },
    Rule { id: "dh", src: r"(^|[^a-z])(dhe?|ffdhe\d*|diffie)([^a-z]|$)", kind: "vuln", sev: 3 },
    Rule { id: "elgamal", src: r"(elgamal|ecies)", kind: "vuln", sev: 3 },
    Rule { id: "dsa", src: r"(^|[^a-z-])dsa([^a-z]|$)", kind: "vuln", sev: 3 },
    Rule { id: "hmacmd5", src: r"hmac[-_ ]?md-?5", kind: "weak", sev: 4 },
    Rule { id: "md5", src: r"(^|[^a-z])md-?[245]([^0-9]|$)", kind: "weak", sev: 4 },
    Rule { id: "hmacsha1", src: r"hmac[-_ ]?sha-?1(?!\d)", kind: "weak", sev: 4 },
    Rule { id: "sha1", src: r"(^|[^a-z])sha-?1([^0-9]|$)", kind: "weak", sev: 4 },
    Rule { id: "sshrsa", src: r"(^|[^a-z])ssh-rsa([^a-z]|$)", kind: "weak", sev: 4 },
    Rule { id: "sshdss", src: r"(^|[^a-z])ssh-dss([^a-z]|$)", kind: "weak", sev: 4 },
    Rule { id: "jwtnone", src: r"jwt[^a-z]none|(^|[^a-z])none[^a-z]jwt", kind: "weak", sev: 4 },
    Rule { id: "des3", src: r"(3des|tdea|triple-?des|des-?ede|cbc3)", kind: "weak", sev: 4 },
    Rule { id: "des", src: r"(^|[^a-z])(des|rc4|rc2|arcfour|blowfish)([^a-z]|$)", kind: "weak", sev: 4 },
    Rule { id: "tlsold", src: r"(ssl[- ]?v?[23]([^0-9]|$)|tls[- ]?v?1(\.[01])?([^0-9.]|$))", kind: "weak", sev: 4 },
    Rule { id: "hmacsha2", src: r"hmac[-_ ]?sha-?(?:2[-_ ]?)?(256|384|512)", kind: "ok", sev: 0 },
    Rule { id: "aes128", src: r"aes[- ]?128", kind: "ok", sev: 1 },
    Rule { id: "aes", src: r"(aes[- ]?(192|256)|chacha20|mgf1|[a-z0-9]kdf|kdf[0-9-]|sha-?(256|384|512)|sha-?3|sha3|hmac|hkdf|argon2|pbkdf2|shake)", kind: "ok", sev: 0 },
    Rule { id: "tls", src: r"tls[- ]?v?1\.[23]", kind: "ok", sev: 0 },
    Rule { id: "pqcpre", src: r"(kyber|dilithium|sphincs)", kind: "pre", sev: 2 },
    Rule { id: "pqc", src: r"(ml-?kem|ml-?dsa|slh-?dsa|xmss|hss[\/_ -]?lms|lms[\/_ -]?(sha|m32)|hss[\/_ -]?(sha|lms)|falcon|fn-?dsa|hqc|sntrup)", kind: "pqc", sev: 0 },
];

// META[id][0] from src/core.js: the class a weak result reports. The long `standard` prose is META[id][2]
// and stays in JavaScript; only the one-word class crosses the boundary.
fn meta_class(id: &str) -> Option<&'static str> {
    Some(match id {
        "rsa" | "ecc" | "dh" | "dsa" => "quantum-vulnerable",
        "md5" | "des" => "broken",
        "hmacsha1" | "sha1" | "des3" | "hmacmd5" | "tlsold" => "deprecated",
        "hmacsha2" | "pqcpre" | "aes128" | "aes" | "tls" => "classical",
        "pqc" => "pqc",
        _ => return None,
    })
}

pub struct Engine {
    rules: Vec<Pattern>,
    hybrid: Pattern,
    soft3: Pattern,
    hmac_md5: Pattern,
    hmac_sha1: Pattern,
    rsa_size: Vec<Pattern>,
    static_rsa: Pattern,
    family_pats: Vec<Pattern>,
    stateful: Pattern,
    fin: Pattern,
    draft: Pattern,
    not_final: Pattern,
}

impl Engine {
    pub fn new() -> Engine {
        Engine {
            rules: RULES.iter().map(|r| engine::compile(r.src, "")).collect(),
            hybrid: engine::compile(r"(x25519|x448|secp\d+r1|p-?256|p-?384|p-?521|curve25519|sntrup\d*|ed25519|ecdsa|rsa)[-_ ]?(ml-?kem|mlkem|kyber|ml-?dsa|mldsa|dilithium)|(ml-?kem|mlkem|kyber)\d*[-_ ]?(x25519|x448|secp\d+r1|p-?256|p-?384|ecdh)|mlkem\d+x25519|sntrup\d+x25519", ""),
            soft3: engine::compile(r"2-?key-?3des|3des|tdea|triple[-_ ]?des|des[-_ ]?ede3?|des[-_ ]?cbc3", "g"),
            hmac_md5: engine::compile(r"hmac[-_ ]?md-?5", "g"),
            hmac_sha1: engine::compile(r"hmac[-_ ]?sha-?1(?!\d)", "g"),
            rsa_size: vec![
                engine::compile(r"rsa[-_ ]?(\d{3,5})(?![0-9])", ""),
                engine::compile(r"(\d{3,5})[- ]?bit", ""),
                engine::compile(r"(?:pke|rsaencryption|key)[ -]{1,3}(\d{3,5})(?![0-9])", ""),
            ],
            static_rsa: engine::compile(r"^[ \t\r\n\f\v]*(aes|camellia|aria|seed)[0-9]*(-gcm)?-sha[0-9]*[ \t\r\n\f\v]*$", "i"),
            family_pats: vec![
                engine::compile(r"(^|[^a-z])(tls|ssl)", ""),
                engine::compile(r"(ml-?kem|kyber|ml-?dsa|dilithium|slh-?dsa|sphincs|falcon|hqc|sntrup|rsa|ecdsa|ecdh|ed25519|ed448|(^|[^a-z])ec([^a-z]|$)|(^|[^a-z])dh|dsa|x25519|x448|secp|prime256|p-?(256|384|521)|brainpool)", ""),
                engine::compile(r"(^|[^a-z0-9])(des|3des)-cbc3", ""),
                engine::compile(r"(^|[^a-z0-9])(3des|des)([^a-z]|$)|des-cbc3|(^|[^a-z])(aes|chacha|rc[24]|camellia|blowfish)", ""),
                engine::compile(r"(hmac|hkdf)", ""),
                engine::compile(r"(sha|md[245]|hmac|hkdf|shake|blake|pbkdf|argon)", ""),
                engine::compile(r"(aes|chacha|des|rc[24]|blowfish|camellia)", ""),
            ],
            stateful: engine::compile(r"xmss|hss[\/_ -]?lms|lms[\/_ -]?(sha|m32)|hss[\/_ -]?(sha|lms)", ""),
            fin: engine::compile(r"(ml-?kem|mlkem|ml-?dsa|mldsa|slh-?dsa)", ""),
            draft: engine::compile(r"draft|kyber|dilithium|sphincs", ""),
            not_final: engine::compile(r"falcon|fn-?dsa|hqc|sntrup", ""),
        }
    }

    fn is_match(&self, p: &Pattern, s: &str) -> bool {
        let chars: Vec<char> = s.chars().collect();
        p.is_match(&chars)
    }

    pub fn norm(s: &str) -> String {
        s.to_lowercase().replace('_', "-")
    }

    fn mask_longer(&self, t: &str) -> String {
        let a = self.hmac_md5.replace_all(t, "hmacmd5");
        let b = self.hmac_sha1.replace_all(&a, "hmacsha1");
        self.soft3.replace_all(&b, "tripledes")
    }

    /// First alternative that matches, in the same order as the JS `||` chain. Returns the captured
    /// digits of group 1, or 0.
    fn rsa_size(&self, t: &str) -> u32 {
        let chars: Vec<char> = t.chars().collect();
        for p in &self.rsa_size {
            if let Some((_, _, caps)) = p.find(&chars) {
                if let Some(Some((a, b))) = caps.get(1) {
                    let digits: String = chars[*a..*b].iter().collect();
                    if let Ok(n) = digits.parse::<u32>() {
                        return if (384..=16384).contains(&n) { n } else { 0 };
                    }
                }
            }
        }
        0
    }

    pub fn family(&self, t: &str) -> &'static str {
        let m = |i: usize| self.is_match(&self.family_pats[i], t);
        if m(0) { return "protocol"; }
        if m(1) && !m(2) { return "public-key"; }
        if m(3) && !m(4) { return "symmetric"; }
        if m(5) { return "hash"; }
        if m(6) { return "symmetric"; }
        "unknown"
    }

    pub fn classify0(&self, text: &str) -> Decision {
        let mk = |status: &'static str, sev: u8, rules: Vec<usize>, mixed: bool, weak_rsa: Option<u32>, pre_standard: bool| Decision {
            status, sev, rules, mixed, weak_rsa, pre_standard, name: text.to_string(), ..Default::default()
        };
        let t = Engine::norm(text);
        let masked = self.mask_longer(&t);
        let mchars: Vec<char> = masked.chars().collect();
        let hits: Vec<usize> = (0..RULES.len()).filter(|i| self.rules[*i].is_match(&mchars)).collect();
        if hits.is_empty() {
            return mk("review", 2, vec![], false, None, false);
        }
        let kind = |i: usize| RULES[i].kind;
        let has_pqc = hits.iter().any(|i| kind(*i) == "pqc");
        let vuln: Vec<usize> = hits.iter().copied().filter(|i| kind(*i) == "vuln").collect();
        let weak: Vec<usize> = hits.iter().copied().filter(|i| kind(*i) == "weak").collect();
        let pre: Vec<usize> = hits.iter().copied().filter(|i| kind(*i) == "pre").collect();
        if (has_pqc || !pre.is_empty()) && !vuln.is_empty() {
            if self.is_match(&self.hybrid, &t) {
                return mk("hybrid", 1, hits, false, None, false);
            }
            return mk("review", 2, vec![], true, None, false);
        }
        if !weak.is_empty() {
            let mut r = weak.clone();
            r.extend(vuln.iter().copied());
            return mk("weak", 4, r, false, None, false);
        }
        let ws = self.rsa_size(&t);
        if !vuln.is_empty() {
            let weak_rsa = ws != 0 && ws < 2048;
            return mk(
                if weak_rsa { "weak" } else { "vulnerable" },
                if weak_rsa { 4 } else { 3 },
                vuln,
                false,
                Some(if weak_rsa { ws } else { 0 }),
                false,
            );
        }
        if !pre.is_empty() && !has_pqc {
            return mk("review", 2, pre, false, None, true);
        }
        if has_pqc {
            let r: Vec<usize> = hits.iter().copied().filter(|i| kind(*i) == "pqc").collect();
            return mk("pqc", 0, r, false, None, false);
        }
        if let Some(i) = hits.iter().copied().find(|i| RULES[*i].sev == 1) {
            return mk("ok", 1, vec![i], false, None, false);
        }
        mk("ok", 0, hits, false, None, false)
    }

    pub fn classify(&self, text: &str) -> Decision {
        // OpenSSL names without ECDHE/DHE are static-RSA key exchange suites.
        let mut text = text.to_string();
        {
            let chars: Vec<char> = text.chars().collect();
            if self.static_rsa.is_match(&chars) { text = format!("RSA key exchange {}", text); }
        }
        let mut c = self.classify0(&text);
        let t = Engine::norm(&text);
        let r0 = c.rules.first().copied();
        let mclass = r0.and_then(|i| meta_class(RULES[i].id));
        let mut cls = match c.status {
            "vulnerable" => "quantum-vulnerable",
            "pqc" => "pqc",
            "hybrid" => "hybrid",
            "review" => "unknown",
            "ok" => "classical",
            "weak" => "broken",
            _ => "unknown",
        };
        if c.status == "weak" && c.weak_rsa.unwrap_or(0) != 0 { cls = "deprecated"; }
        if c.status == "weak" && c.weak_rsa.unwrap_or(0) == 0 {
            if let Some(mc) = mclass { cls = mc; }
        }
        let mut pq: Option<&'static str> = None;
        if c.status == "pqc" || c.status == "hybrid" {
            if self.is_match(&self.stateful, &t) { pq = Some("stateful"); }
            else if self.is_match(&self.draft, &t) && !self.is_match(&self.fin, &t) { pq = Some("pre-standard"); }
            else if self.is_match(&self.not_final, &t) && !self.is_match(&self.fin, &t) { pq = Some("not-final"); }
            else if self.is_match(&self.fin, &t) { pq = Some("final"); }
        }
        if c.pre_standard {
            cls = "classical";
            pq = Some("pre-standard");
        }
        c.cls = cls.to_string();
        c.family = self.family(&t).to_string();
        c.pq_status = pq.map(|s| s.to_string());
        c
    }
}

#[derive(Default)]
pub struct Decision {
    pub status: &'static str,
    pub sev: u8,
    pub rules: Vec<usize>,
    pub mixed: bool,
    pub weak_rsa: Option<u32>,
    pub pre_standard: bool,
    pub name: String,
    pub cls: String,
    pub family: String,
    pub pq_status: Option<String>,
}

impl Decision {
    pub fn to_json(&self) -> String {
        let mut s = String::from("{\"status\":");
        s.push_str(&esc(self.status));
        s.push_str(",\"sev\":");
        s.push_str(&self.sev.to_string());
        s.push_str(",\"ruleIds\":[");
        for (i, r) in self.rules.iter().enumerate() {
            if i > 0 { s.push(','); }
            s.push_str(&esc(RULES[*r].id));
        }
        s.push(']');
        if self.mixed { s.push_str(",\"mixed\":true"); }
        if let Some(w) = self.weak_rsa { s.push_str(",\"weakRsa\":"); s.push_str(&w.to_string()); }
        if self.pre_standard { s.push_str(",\"preStandard\":true"); }
        s.push_str(",\"name\":");
        s.push_str(&esc(&self.name));
        s.push_str(",\"cls\":");
        s.push_str(&esc(&self.cls));
        s.push_str(",\"family\":");
        s.push_str(&esc(&self.family));
        s.push_str(",\"pqStatus\":");
        match &self.pq_status {
            Some(p) => s.push_str(&esc(p)),
            None => s.push_str("null"),
        }
        s.push('}');
        s
    }
}

// ---------------------------------------------------------------- the CBOM walk (core.js parse)

pub struct WalkOut {
    pub items: Vec<Item>,
    pub skipped: usize,
    pub unparsed: Vec<(String, String)>,
    pub non_crypto: usize,
    pub too_deep: bool,
    /// The document parsed as JSON but carried no crypto: src/core.js falls through to the one-name-per-line
    /// reading while the counters stay on the array it returns.
    pub use_lines: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Item {
    pub text: String,
    pub type_: String,
    pub where_: String,
    pub role_hint: Option<String>,
    pub cert_key: Option<String>,
    pub issuer: Option<String>,
    pub cname: Option<String>,
    pub size_known: Option<bool>,
}

impl Item {
    pub fn to_json(&self) -> String {
        let mut s = String::from("{\"text\":");
        s.push_str(&esc(&self.text));
        if let Some(c) = &self.cname { s.push_str(",\"cname\":"); s.push_str(&esc(c)); }
        s.push_str(",\"type\":");
        s.push_str(&esc(&self.type_));
        s.push_str(",\"where\":");
        s.push_str(&esc(&self.where_));
        if let Some(r) = &self.role_hint { s.push_str(",\"roleHint\":"); s.push_str(&esc(r)); }
        if let Some(c) = &self.cert_key { s.push_str(",\"certKey\":"); s.push_str(&esc(c)); }
        if let Some(i) = &self.issuer { s.push_str(",\"issuer\":"); s.push_str(&esc(i)); }
        if let Some(b) = self.size_known { s.push_str(",\"sizeKnown\":"); s.push_str(if b { "true" } else { "false" }); }
        s.push('}');
        s
    }
}

fn arr<'a>(v: Option<&'a Value>) -> &'a [Value] {
    match v { Some(Value::Arr(a)) => a, _ => &[] }
}

fn str_of(v: Option<&Value>) -> String {
    match v {
        Some(Value::Str(s)) => s.clone(),
        Some(Value::Num(n)) => crate::json::num(*n),
        Some(Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

/// `x == null` in JavaScript: undefined and null both give ''.
fn str_or_empty(v: Option<&Value>) -> String { str_of(v) }

fn truthy(v: Option<&Value>) -> bool { v.map(|x| x.js_truthy()).unwrap_or(false) }

pub fn ibm_asset_type(t: &str) -> String {
    if t == "relatedCryptoMaterial" { "related-crypto-material".to_string() } else { t.to_string() }
}

pub fn ibm_key_type(t: &str) -> String {
    // camelCase -> kebab-case, as the IBM schema spells the same concept
    let cs: Vec<char> = t.chars().collect();
    let mut o = String::new();
    for i in 0..cs.len() {
        let c = cs[i];
        if c.is_ascii_uppercase() && i > 0 {
            let prev = cs[i - 1];
            if prev.is_ascii_lowercase() || prev.is_ascii_digit() { o.push('-'); }
        }
        o.push(c.to_ascii_lowercase());
    }
    o
}

fn ibm_location(cp: &Value) -> String {
    let d = arr(cp.get("detectionContext")).first();
    match d {
        Some(v) if v.is_plain_obj() => str_or_empty(v.get("filePath")),
        _ => String::new(),
    }
}

fn ibm_algorithm_name(name: &str, variant: &str) -> String {
    let n = name.trim();
    let v = variant.trim();
    if v.is_empty() { return n.to_string(); }
    if n.is_empty() || v.to_lowercase().contains(&n.to_lowercase()) { return v.to_string(); }
    format!("{} {}", n, v)
}

fn ibm_protocol_name(name: &str, pats: &Pats) -> String {
    let chars: Vec<char> = name.chars().collect();
    let re = &pats.ibmproto;
    if let Some((_, _, caps)) = re.find(&chars) {
        let txt = |i: usize| -> String {
            match caps.get(i) {
                Some(Some((a, b))) => chars[*a..*b].iter().collect(),
                _ => String::new(),
            }
        };
        let fam = txt(1).to_uppercase();
        let maj_s = txt(2);
        let min_s = txt(3);
        let mut maj: u32 = maj_s.parse().unwrap_or(0);
        let mut min: u32 = if min_s.is_empty() { 0 } else { min_s.parse().unwrap_or(0) };
        if min_s.is_empty() && maj_s.len() == 2 {
            let d: Vec<u32> = maj_s.chars().filter_map(|c| c.to_digit(10)).collect();
            if d.len() == 2 { maj = d[0]; min = d[1]; }
        }
        return if fam == "SSL" { format!("{} {}", fam, maj) } else { format!("{} {}.{}", fam, maj, min) };
    }
    String::new()
}

// Patterns used only by the CBOM walk. Built once per instance.
pub struct Pats {
    secret: Pattern,
    uuid: Pattern,
    ibmproto: Pattern,
    sign: Pattern,
    enc: Pattern,
    kem: Pattern,
}

impl Pats {
    pub fn new() -> Pats {
        Pats {
            secret: engine::compile("secret", ""),
            uuid: engine::compile(r"@|[0-9a-f]{8}-[0-9a-f]{4}-", "i"),
            ibmproto: engine::compile(r"^\s*(tls|ssl)[-_ ]?v?(\d{1,2})(?:[._](\d{1,2}))?\s*$", "i"),
            sign: engine::compile(r"sign|verify", ""),
            enc: engine::compile(r"encapsulate|decapsulate|encrypt|decrypt|keyagree", ""),
            kem: engine::compile(r"^(kem|key-?agree|key-?exchange|pke)$", ""),
        }
    }
}

fn label(base: &str, parts: &[String]) -> String {
    let mut out = base.trim().to_string();
    for raw in parts {
        let v = raw.trim();
        if v.is_empty() { continue; }
        if !out.is_empty() && out.to_lowercase().contains(&v.to_lowercase()) { continue; }
        out = if out.is_empty() { v.to_string() } else { format!("{} {}", out, v) };
    }
    out
}

const MAXD: usize = 50;

struct Ctx<'a> {
    pats: &'a Pats,
    refs: Vec<(String, &'a Value)>,
    too_deep: bool,
    skipped: usize,
    unparsed: Vec<(String, String)>,
    non_crypto: usize,
    ibm: bool,
}

fn index<'a>(ctx: &mut Ctx<'a>, c: &'a Value, d: usize) {
    if !c.is_plain_obj() { return; }
    if d > MAXD { ctx.too_deep = true; return; }
    if let Some(r) = c.get("bom-ref") {
        if r.js_truthy() {
            let key = match r { Value::Str(s) => s.clone(), other => str_of(Some(other)) };
            ctx.refs.push((key, c));
        }
    }
    for x in arr(c.get("components")) { index(ctx, x, d + 1); }
}

fn key_type_of(ctx: &Ctx, kp: Option<&Value>) -> String {
    let k = match kp { Some(k) => k, None => return String::new() };
    if ctx.ibm { ibm_key_type(&str_or_empty(k.get("relatedCryptoMaterialType"))) } else { str_or_empty(k.get("type")) }
}

fn is_named_key(ctx: &Ctx, t: &Value) -> bool {
    let cp = t.get("cryptoProperties");
    let kp = cp.and_then(|c| c.get("relatedCryptoMaterialProperties"));
    let ty = key_type_of(ctx, kp);
    let name = str_or_empty(t.get("name"));
    let secret = ctx.pats.secret.is_match(&ty.chars().collect::<Vec<char>>());
    let anon = ctx.pats.uuid.is_match(&name.chars().collect::<Vec<char>>());
    !secret && !anon
}

fn ref_name(ctx: &Ctx, r: Option<&str>, depth: usize) -> String {
    let key = match r { Some(k) => k, None => return String::new() };
    let t = match ctx.refs.iter().rev().find(|(k, _)| k == key) { Some((_, v)) => *v, None => return String::new() };
    let cp = t.get("cryptoProperties");
    let ap = cp.and_then(|c| c.get("algorithmProperties"));
    let kp = cp.and_then(|c| c.get("relatedCryptoMaterialProperties"));
    let asset_type = cp.and_then(|c| c.get("assetType")).and_then(|v| v.as_str()).unwrap_or("");
    if asset_type == "related-crypto-material" {
        let size = kp.and_then(|k| k.get("size")).map(|v| str_of(Some(v))).unwrap_or_default();
        let inner = if depth < 2 {
            ref_name(ctx, kp.and_then(|k| k.get("algorithmRef")).and_then(|v| v.as_str()), depth + 1)
        } else { String::new() };
        if !inner.is_empty() { return label(&inner, &[size]); }
        return if is_named_key(ctx, t) { label(&str_or_empty(t.get("name")), &[size]) } else { String::new() };
    }
    label(
        &str_or_empty(t.get("name")),
        &[
            ap.and_then(|a| a.get("parameterSetIdentifier")).map(|v| str_of(Some(v))).unwrap_or_default(),
            ap.and_then(|a| a.get("curve")).map(|v| str_of(Some(v))).unwrap_or_default(),
        ],
    )
}

pub fn walk_cbom(data: &Value, ibm: bool, pats: &Pats) -> WalkOut {
    let mut ctx = Ctx { pats, refs: Vec::new(), too_deep: false, skipped: 0, unparsed: Vec::new(), non_crypto: 0, ibm };
    let mut items: Vec<Item> = Vec::new();
    let mut comps: Vec<&Value> = Vec::new();
    comps.extend(arr(data.get("components")).iter());
    comps.extend(arr(data.get("services")).iter());
    for x in &comps { index(&mut ctx, x, 0); }
    for x in &comps { walk_one(&mut ctx, x, 0, &mut items); }
    WalkOut { items, skipped: ctx.skipped, unparsed: ctx.unparsed, non_crypto: ctx.non_crypto, too_deep: ctx.too_deep, use_lines: false }
}

fn walk_one(ctx: &mut Ctx, c: &Value, d: usize, items: &mut Vec<Item>) {
    if !c.is_plain_obj() { return; }
    if d > MAXD { ctx.too_deep = true; return; }
    let cp = c.get("cryptoProperties").filter(|x| x.is_plain_obj());
    match cp {
        Some(cp) => {
            let ap = cp.get("algorithmProperties").filter(|x| x.is_plain_obj());
            let pp = cp.get("protocolProperties").filter(|x| x.is_plain_obj());
            let cert = cp.get("certificateProperties").filter(|x| x.is_plain_obj());
            let kp = cp.get("relatedCryptoMaterialProperties").filter(|x| x.is_plain_obj());
            let loc = {
                let from_ibm = if ctx.ibm { ibm_location(cp) } else { String::new() };
                let from_ev = if ctx.ibm { String::new() } else {
                    c.get("evidence").and_then(|e| e.get("occurrences")).and_then(|o| o.as_arr()).and_then(|a| a.first())
                        .map(|o| str_or_empty(o.get("location"))).unwrap_or_default()
                };
                let l = if ctx.ibm { from_ibm } else { from_ev };
                if !l.is_empty() { l } else { str_or_empty(c.get("bom-ref")) }
            };
            let at_raw = cp.get("assetType");
            let at = if ctx.ibm { ibm_asset_type(&str_or_empty(at_raw)) } else { str_or_empty(at_raw) };
            let name = str_or_empty(c.get("name"));
            if at == "protocol" {
                let suites: Vec<String> = if ctx.ibm {
                    arr(pp.and_then(|p| p.get("tlsCipherSuites"))).iter()
                        .filter_map(|s| s.as_str().map(|x| x.trim().to_string())).filter(|s| !s.is_empty()).collect()
                } else {
                    arr(pp.and_then(|p| p.get("cipherSuites"))).iter()
                        .filter_map(|s| s.get("name").and_then(|n| n.as_str()).map(|x| x.to_string())).collect()
                };
                let pname = if ctx.ibm {
                    let n = ibm_protocol_name(&name, ctx.pats);
                    if n.is_empty() { name.trim().to_string() } else { n }
                } else {
                    let ty = pp.and_then(|p| p.get("type")).map(|v| str_of(Some(v)).to_uppercase()).unwrap_or_default();
                    let ver = pp.and_then(|p| p.get("version")).map(|v| str_of(Some(v))).unwrap_or_default();
                    label(&name, &[ty, ver])
                };
                items.push(Item { text: pname, type_: "protocol".into(), where_: loc.clone(), ..Default::default() });
                for s in suites {
                    items.push(Item { text: s, type_: "cipher suite".into(), where_: loc.clone(), ..Default::default() });
                }
            } else if at == "certificate" {
                let rel: Vec<String> = if ctx.ibm { Vec::new() } else {
                    arr(cert.and_then(|c| c.get("relatedCryptographicAssets"))).iter()
                        .map(|x| ref_name(ctx, x.get("ref").and_then(|r| r.as_str()), 0))
                        .filter(|s| !s.is_empty()).collect()
                };
                let mut parts: Vec<String> = if ctx.ibm {
                    vec![
                        str_or_empty(cert.and_then(|c| c.get("certificateSignatureAlgorithm"))).trim().to_string(),
                        str_or_empty(cert.and_then(|c| c.get("certificateAlgorithm"))).trim().to_string(),
                    ]
                } else {
                    vec![
                        ref_name(ctx, cert.and_then(|c| c.get("signatureAlgorithmRef")).and_then(|r| r.as_str()), 0),
                        ref_name(ctx, cert.and_then(|c| c.get("subjectPublicKeyRef")).and_then(|r| r.as_str()), 0),
                    ]
                };
                parts.extend(rel);
                let mut seen: Vec<String> = Vec::new();
                for p in parts.into_iter().filter(|s| !s.is_empty()) {
                    if !seen.contains(&p) { seen.push(p); }
                }
                let cname = seen.join(" ");
                if !cname.is_empty() {
                    let text = [name.clone(), cname.clone()].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" ");
                    items.push(Item { text, cname: Some(cname), type_: "certificate".into(), where_: loc, role_hint: Some("sig".into()), ..Default::default() });
                } else {
                    items.push(Item {
                        text: if name.is_empty() { "certificate".to_string() } else { name.clone() },
                        type_: "certificate".into(), where_: loc, role_hint: Some("sig".into()), ..Default::default()
                    });
                }
            } else if at == "related-crypto-material" {
                let ktype = key_type_of(ctx, kp).trim().to_string();
                let size = kp.and_then(|k| k.get("size")).map(|v| str_of(Some(v))).unwrap_or_default();
                let rn = if ctx.ibm { String::new() } else { ref_name(ctx, kp.and_then(|k| k.get("algorithmRef")).and_then(|v| v.as_str()), 0) };
                let rns = if !rn.is_empty() { label(&rn, &[size.clone()]) } else { String::new() };
                let size_known = kp.and_then(|k| k.get("size")).map(|v| v.js_truthy()).unwrap_or(false);
                if !rn.is_empty() {
                    let text = format!("{} ({})", [name.clone(), ktype.clone()].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" "), rns);
                    items.push(Item { text, cname: Some(rns), type_: "key".into(), where_: loc, size_known: Some(size_known), ..Default::default() });
                } else if is_named_key(ctx, c) {
                    let text = [name.clone(), ktype.clone()].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" ");
                    let cn = [name.clone(), size.clone()].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" ");
                    items.push(Item { text, cname: Some(cn), type_: "key".into(), where_: loc, size_known: Some(size_known), ..Default::default() });
                } else {
                    ctx.skipped += 1;
                    if ctx.unparsed.len() < 200 {
                        let nm = {
                            let a = str_or_empty(c.get("name"));
                            if a.is_empty() { str_or_empty(c.get("bom-ref")) } else { a }
                        };
                        let clipped: String = nm.chars().take(80).collect();
                        ctx.unparsed.push((clipped, "no-algorithm".to_string()));
                    }
                }
            } else {
                let prim = ap.and_then(|a| a.get("primitive")).map(|v| str_of(Some(v)).to_lowercase()).unwrap_or_default();
                let fns: Vec<String> = match ap.and_then(|a| a.get("cryptoFunctions")) {
                    Some(Value::Arr(a)) => a.iter().map(|x| str_of(Some(x)).to_lowercase()).collect(),
                    Some(v) => vec![str_of(Some(v)).to_lowercase()],
                    None => Vec::new(),
                };
                let mut role = "";
                if prim == "mac" { role = ""; }
                else if prim == "signature" || fns.iter().any(|f| ctx.pats.sign.is_match(&f.chars().collect::<Vec<char>>())) { role = "sig"; }
                else if ctx.pats.kem.is_match(&prim.chars().collect::<Vec<char>>()) || fns.iter().any(|f| ctx.pats.enc.is_match(&f.chars().collect::<Vec<char>>())) { role = "conf"; }
                let cname = if ctx.ibm {
                    ibm_algorithm_name(&name, &str_or_empty(ap.and_then(|a| a.get("variant"))))
                } else {
                    label(&name, &[
                        ap.and_then(|a| a.get("parameterSetIdentifier")).map(|v| str_of(Some(v))).unwrap_or_default(),
                        ap.and_then(|a| a.get("curve")).map(|v| str_of(Some(v))).unwrap_or_default(),
                    ])
                };
                let size_known = ["parameterSetIdentifier", "curve", "parameterSet"].iter()
                    .any(|k| ap.and_then(|a| a.get(k)).map(|v| v.js_truthy()).unwrap_or(false));
                let ty = if at.is_empty() { "algorithm".to_string() } else { at.clone() };
                items.push(Item { text: cname.clone(), cname: Some(cname), type_: ty, where_: loc, role_hint: Some(role.into()), size_known: Some(size_known), ..Default::default() });
            }
        }
        None => ctx.non_crypto += 1,
    }
    for x in arr(c.get("components")) { walk_one(ctx, x, d + 1, items); }
}

pub fn parse_cbom(input: &str, ibm: bool, pats: &Pats) -> Option<WalkOut> {
    let data = match crate::json::parse(input) { Ok(v) => v, Err(_) => return None };
    if !data.is_obj() && !data.is_arr() { return None; }
    let mut out = walk_cbom(&data, ibm, pats);
    let has_bomformat = data.get("bomFormat").map(|v| v.js_truthy()).unwrap_or(false);
    if out.items.is_empty() && !has_bomformat { out.use_lines = true; }
    Some(out)
}

pub fn parse_plain_lines(input: &str) -> Vec<Item> {
    let mut items = Vec::new();
    for line in input.split('\n') {
        let l = line.strip_suffix('\r').unwrap_or(line);
        let l = l.trim();
        if l.is_empty() || l.starts_with('#') { continue; }
        let parts = split_any(l, &[',', ';', '\t']);
        let first = parts[0].trim().to_string();
        let rest = parts[1..].join(" ").trim().to_string();
        items.push(Item { text: first, type_: "asset".into(), where_: rest, ..Default::default() });
    }
    items
}

pub fn split_any(s: &str, seps: &[char]) -> Vec<String> {
    s.split(|c| seps.contains(&c)).map(|x| x.to_string()).collect()
}
