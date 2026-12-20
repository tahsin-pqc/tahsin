// The priority decision (P0–P3) as a second implementation, for the cross-check page.
//
// src/analyze.js decides, per asset, whether it is P0 (broken today), P1 (urgent), P2 (planned),
// P3 (later), R (review) or M (migrated). That decision is the tool's main output, and it is the part
// worth checking twice: an asset that ranks P0 in one implementation and P3 in the other changes what a
// bank fixes first.
//
// This module computes the same decision from the same inputs and returns a code, not a sentence. The
// explanation strings stay in src/analyze.js. It is not on any page's path; rust/rank-crosscheck.cjs
// runs it against the JavaScript one and writes the counts the cross-check page prints.
//
// Shared input, not shared logic: a cipher suite's component list comes from src/suites.js as data. The
// ranking rules themselves are written twice.

use crate::core::Engine;
use crate::engine::{self, Pattern};

pub struct Ranker {
    pub core: Engine,
    role_conf: Pattern,
    role_sig: Pattern,
    role_enc: Pattern,
    soft3: Pattern,
    sha1_mac: Pattern,
    sha1_not_mac: Pattern,
    strong: Pattern,
    crit: Pattern,
    ty_protocol_cipher: Pattern,
    ty_cert_key: Pattern,
    ty_algorithm: Pattern,
    ty_certificate: Pattern,
    with_i: Pattern,
}

pub struct Asset<'a> {
    pub text: &'a str,
    pub cname: &'a str,
    pub type_: &'a str,
    pub role_hint: Option<&'a str>,
    pub long_sig: bool,
    pub sens: &'a str,
    pub impact: &'a str,
    pub life: f64,
    /// Per-asset context the user set in the results table.
    pub cl: Option<f64>,
    pub tl: Option<f64>,
    pub ce: Option<&'a str>,
    /// Component list of a cipher suite or a composite signature name, from src/suites.js.
    pub parts: &'a [String],
}

pub struct Ranked {
    pub pr: &'static str,
    pub role: String,
    pub role_src: String,
    pub status: &'static str,
    pub cls: String,
    pub weak_from_part: bool,
    pub days: f64,
}

pub struct Settings {
    pub z: f64,
    pub y: f64,
    pub units_tls: f64,
    pub units_cert: f64,
    pub units_code: f64,
    pub units_other: f64,
    pub units_weak: f64,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings { z: 15.0, y: 5.0, units_tls: 3.0, units_cert: 4.0, units_code: 6.0, units_other: 5.0, units_weak: 2.0 }
    }
}

impl Ranker {
    pub fn new() -> Ranker {
        Ranker {
            core: Engine::new(),
            role_conf: engine::compile(r"(ecdh|ffdh|(^|[^a-z])dhe?([^a-z]|$)|kem|kex|exchange|ecies|oaep)", ""),
            role_sig: engine::compile(r"(with-?(rsa|ecdsa)|(^|[^a-z])sig|dsa|eddsa|ed25519|ed448|pss|cert)", ""),
            role_enc: engine::compile(r"(encrypt|pke|rsaes)", ""),
            soft3: engine::compile(r"(3des|tdea|triple|des-?ede|cbc3|blowfish)", ""),
            sha1_mac: engine::compile(r"(hmac|hkdf|pbkdf|prf)", ""),
            sha1_not_mac: engine::compile(r"(with-?(rsa|ecdsa|dsa)|signature|tls-)", ""),
            strong: engine::compile(r"(tls-|ssl|cipher|suite|with-?(rsa|ecdsa|dsa)|signature|cert|-sha1?$|-sha-)", ""),
            crit: engine::compile(r"(^|[^a-z])(root|intermediate|ca)([^a-z]|$)|code-?sign|authenticode|firmware|secure-?boot", ""),
            ty_protocol_cipher: engine::compile(r"protocol|cipher", ""),
            ty_cert_key: engine::compile(r"certificate|key", ""),
            ty_algorithm: engine::compile(r"algorithm", ""),
            ty_certificate: engine::compile(r"certificate", ""),
            with_i: engine::compile("with", "i"),
        }
    }

    fn m(&self, p: &Pattern, s: &str) -> bool { p.is_match(&s.chars().collect::<Vec<char>>()) }

    fn norm(s: &str) -> String { s.to_lowercase().replace('_', "-") }

    fn role_from_name(&self, text: &str) -> &'static str {
        let t = Ranker::norm(text);
        if self.m(&self.role_conf, &t) { return "conf"; }
        if self.m(&self.role_sig, &t) { return "sig"; }
        if self.m(&self.role_enc, &t) { return "conf"; }
        "unknown"
    }

    fn weak_context(&self, ids: &[String], t: &str, role: &str, type_: &str) -> Option<&'static str> {
        let has = |k: &str| ids.iter().any(|i| i == k);
        if has("hmacmd5") { return Some("P3"); }
        if has("hmacsha1") { return Some("P3"); }
        // A weak RSA size, MD5 or an old TLS version is P0 on the rule itself.
        if has("md5") || has("tlsold") { return None; }
        let soft3 = self.m(&self.soft3, t);
        let hard = has("des") && !soft3;
        if hard { return None; }
        let only_soft = ids.iter().all(|i| i == "sha1" || i == "des3" || (i == "des" && soft3));
        if !ids.is_empty() && !only_soft { return None; }
        if has("sha1") && self.m(&self.sha1_mac, t) && !self.m(&self.sha1_not_mac, t) { return Some("P3"); }
        let strong = role == "sig"
            || self.m(&self.ty_protocol_cipher, type_)
            || self.m(&self.ty_certificate, type_)
            || self.m(&self.strong, t);
        if strong { Some("P0") } else { Some("P1") }
    }

    fn bump(pr: &'static str) -> &'static str {
        match pr { "P2" => "P1", "P3" => "P2", other => other }
    }
    fn lower(pr: &'static str) -> &'static str {
        match pr { "P1" => "P2", "P2" => "P3", other => other }
    }

    fn unit_key(&self, status: &str, type_: &str) -> &'static str {
        if status == "weak" { return "weak"; }
        if self.m(&self.ty_protocol_cipher, type_) { return "tls"; }
        if self.m(&self.ty_cert_key, type_) { return "cert"; }
        if self.m(&self.ty_algorithm, type_) { return "code"; }
        "other"
    }

    pub fn rank(&self, a: &Asset, st: &Settings) -> Ranked {
        // The classification is the same one the report shows; this port decides from it.
        let c = self.core.classify(if a.cname.is_empty() { a.text } else { a.cname });
        let mut status: &'static str = match c.status { "vulnerable" => "vulnerable", "weak" => "weak", "review" => "review", "pqc" => "pqc", "hybrid" => "hybrid", _ => "ok" };
        let mut cls = c.cls.clone();
        let mut rule_ids: Vec<String> = c.rules.iter().map(|i| crate::core::RULES[*i].id.to_string()).collect();
        let mut weak_from_part = false;

        // A cipher suite is one asset, and its status comes from its weakest component.
        let composite = a.type_ == "cipher suite" || a.type_ == "asset"
            || (a.type_ == "certificate" && self.m(&self.with_i, a.text));
        if composite && a.parts.len() > 1 {
            let sv = |s: &str| -> i32 { match s { "weak" => 4, "vulnerable" => 3, "review" => 2, "hybrid" => 1, _ => 0 } };
            let mut worst: Option<(i32, &'static str, String, Vec<String>)> = None;
            for p in a.parts {
                let pc = self.core.classify(p);
                if pc.cls == "broken" && sv(pc.status) > sv(status) && worst.as_ref().map(|w| sv(pc.status) > w.0).unwrap_or(true) {
                    let ids: Vec<String> = pc.rules.iter().map(|i| crate::core::RULES[*i].id.to_string()).collect();
                    worst = Some((sv(pc.status), match pc.status { "weak" => "weak", "vulnerable" => "vulnerable", "review" => "review", "pqc" => "pqc", "hybrid" => "hybrid", _ => "ok" }, pc.cls.clone(), ids));
                }
            }
            if let Some((_, wstatus, wcls, wids)) = worst {
                if wstatus == "weak" && wcls == "broken" {
                    status = "weak";
                    cls = wcls;
                    rule_ids = wids;
                    weak_from_part = true;
                }
            }
        }

        // Role: the document's own hint, else the name, else what the asset type allows.
        let mut role = match a.role_hint { Some(h) if !h.is_empty() => h, _ => self.role_from_name(a.text) };
        let mut role_src = if a.role_hint.map(|h| !h.is_empty()).unwrap_or(false) { "cbom" } else if role == "unknown" { "unknown" } else { "name" };
        if role == "unknown" {
            let fam = self.core.classify(a.text).family;
            if a.type_ == "protocol" || fam == "hash" || fam == "symmetric" { role = "n/a"; role_src = "none"; }
            else if a.type_ == "cipher suite" { role = "conf"; role_src = "suite"; }
        }

        let cl = a.cl.unwrap_or(a.life);
        let tl = a.tl.unwrap_or(a.life);
        let at_risk = cl + st.y > st.z;

        let mut pr: &'static str = "none";
        if status == "weak" {
            pr = "P0";
            if let Some(w) = self.weak_context(&rule_ids, &Ranker::norm(a.text), role, a.type_) { pr = w; }
        } else if status == "vulnerable" {
            let crit_infra = self.m(&self.crit, &a.text.to_lowercase())
                || (a.type_.contains("certificate") && self.m(&self.crit, &a.cname.to_lowercase()));
            if role == "sig" {
                pr = if a.long_sig || crit_infra { "P2" } else { "P3" };
            } else {
                pr = if at_risk { "P1" } else { "P2" };
            }
            if a.sens == "low" { pr = Ranker::lower(pr); }
            if a.impact == "high" && role != "sig" { pr = Ranker::bump(pr); }
            if role == "sig" && a.tl.is_some() { pr = if tl > st.z { "P2" } else { "P3" }; }
            if role != "sig" && a.cl.is_some() { pr = if cl + st.y > st.z { "P1" } else { "P2" }; }
            match a.ce {
                Some("hardware") | Some("vendor") => pr = Ranker::bump(pr),
                Some("config") => pr = Ranker::lower(pr),
                _ => {}
            }
        } else if status == "review" { pr = "R"; }
        else if status == "pqc" || status == "hybrid" { pr = "M"; }

        let days = if status == "weak" || status == "vulnerable" {
            match self.unit_key(status, a.type_) {
                "weak" => st.units_weak, "tls" => st.units_tls, "cert" => st.units_cert, "code" => st.units_code, _ => st.units_other,
            }
        } else { 0.0 };

        Ranked { pr, role: role.to_string(), role_src: role_src.to_string(), status, cls, weak_from_part, days }
    }
}
