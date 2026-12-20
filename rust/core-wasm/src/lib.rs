// The WASM boundary. Three calls, each taking a UTF-8 buffer and returning a JSON document:
//
//   parse_source(text)          -> { mode, items, warnings, errors, ... }   (src/parsers.js parseSource)
//   classify(text)              -> { status, sev, ruleIds, cls, family, pqStatus, ... }
//   core_parse(text, ibm)       -> { items, skipped, unparsed, nonCrypto, tooDeep }  (src/core.js parse)
//
// The JSON on the way out is a decision record, not a report: explanation strings stay in JavaScript.

mod core;
mod rank;
mod engine;
mod json;
mod parsers;

use std::sync::OnceLock;

static ALL: OnceLock<parsers::All> = OnceLock::new();
static RANKER: OnceLock<rank::Ranker> = OnceLock::new();

fn all() -> &'static parsers::All {
    ALL.get_or_init(|| parsers::All {
        parsers: parsers::P::new(),
        core: core::Engine::new(),
        pats: core::Pats::new(),
    })
}

static mut RESULT: Option<Vec<u8>> = None;

#[no_mangle]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    let mut v: Vec<u8> = Vec::with_capacity(len.max(1));
    let p = v.as_mut_ptr();
    std::mem::forget(v);
    p
}

#[no_mangle]
pub extern "C" fn dealloc(ptr: *mut u8, len: usize) {
    unsafe { let _ = Vec::from_raw_parts(ptr, 0, len.max(1)); }
}

fn put(s: String) -> usize {
    let bytes = s.into_bytes();
    let n = bytes.len();
    unsafe {
        let slot = &mut *std::ptr::addr_of_mut!(RESULT);
        *slot = Some(bytes);
    }
    n
}

#[no_mangle]
pub extern "C" fn result_ptr() -> *const u8 {
    unsafe {
        let slot = &*std::ptr::addr_of!(RESULT);
        match slot {
            Some(v) => v.as_ptr(),
            None => std::ptr::null(),
        }
    }
}

unsafe fn text(ptr: *const u8, len: usize) -> &'static str {
    let bytes = std::slice::from_raw_parts(ptr, len);
    std::str::from_utf8_unchecked(bytes)
}

/// src/parsers.js parseSource
#[no_mangle]
pub extern "C" fn parse_source(ptr: *const u8, len: usize) -> usize {
    let input = unsafe { text(ptr, len) };
    let res = parsers::parse_source(all(), input);
    put(res.to_json())
}

/// src/core.js classify
#[no_mangle]
pub extern "C" fn classify(ptr: *const u8, len: usize) -> usize {
    let input = unsafe { text(ptr, len) };
    let d = all().core.classify(input);
    put(d.to_json())
}

/// src/core.js parse: the CBOM walk, and the one-name-per-line reading when the document is not a CBOM
#[no_mangle]
pub extern "C" fn core_parse(ptr: *const u8, len: usize, ibm: u32) -> usize {
    let input = unsafe { text(ptr, len) };
    let out = core::parse_cbom(input, ibm != 0, &all().pats);
    let s = match out {
        None => {
            // parse() falls through to the line reading when the document is not a CBOM: one name per
            // line, "name[, location]", comments dropped.
            let items = core::parse_plain_lines(input);
            let mut s = String::from("{\"items\":[");
            for (i, it) in items.iter().enumerate() {
                if i > 0 { s.push(','); }
                s.push_str(&it.to_json());
            }
            s.push_str("],\"lineMode\":true}");
            s
        }
        Some(w) => {
            let shown = if w.use_lines { core::parse_plain_lines(input) } else { w.items.clone() };
            let mut s = String::from("{\"items\":[");
            for (i, it) in shown.iter().enumerate() {
                if i > 0 { s.push(','); }
                s.push_str(&it.to_json());
            }
            s.push_str("],\"skipped\":");
            s.push_str(&w.skipped.to_string());
            s.push_str(",\"unparsed\":[");
            for (i, (n, r)) in w.unparsed.iter().enumerate() {
                if i > 0 { s.push(','); }
                s.push_str("{\"name\":");
                s.push_str(&json::esc(n));
                s.push_str(",\"type\":\"key material\",\"reason\":");
                s.push_str(&json::esc(r));
                s.push('}');
            }
            s.push_str("],\"nonCrypto\":");
            s.push_str(&w.non_crypto.to_string());
            s.push_str(",\"tooDeep\":");
            s.push_str(if w.too_deep { "true" } else { "false" });
            s.push('}');
            s
        }
    };
    put(s)
}

/// One priority decision: {"asset": {...}, "settings": {...}} -> {"pr", "role", "roleSrc", "status", "cls", "weakFromPart", "days"}
#[no_mangle]
pub extern "C" fn rank(ptr: *const u8, len: usize) -> usize {
    let input = unsafe { text(ptr, len) };
    let v = match json::parse(input) { Ok(v) => v, Err(_) => { return put("{\"error\":\"invalid-json\"}".to_string()); } };
    let a = v.get("asset");
    let s = v.get("settings");
    let sstr = |o: Option<&json::Value>, k: &str| -> String { o.and_then(|x| x.get(k)).and_then(|x| x.as_str()).map(|x| x.to_string()).unwrap_or_default() };
    let num = |o: Option<&json::Value>, k: &str, d: f64| -> f64 { match o.and_then(|x| x.get(k)) { Some(json::Value::Num(n)) => *n, _ => d } };
    let opt_num = |o: Option<&json::Value>, k: &str| -> Option<f64> { match o.and_then(|x| x.get(k)) { Some(json::Value::Num(n)) => Some(*n), _ => None } };
    let parts: Vec<String> = match a.and_then(|x| x.get("parts")).and_then(|x| x.as_arr()) {
        Some(arr) => arr.iter().filter_map(|p| p.as_str().map(|s| s.to_string())).collect(),
        None => Vec::new(),
    };
    let asset = rank::Asset {
        text: &sstr(a, "text"),
        cname: &sstr(a, "cname"),
        type_: &sstr(a, "type"),
        role_hint: None,
        long_sig: a.and_then(|x| x.get("longSig")).map(|x| x.js_truthy()).unwrap_or(false),
        sens: &{ let v = sstr(a, "sens"); if v.is_empty() { "high".to_string() } else { v } },
        impact: &{ let v = sstr(a, "impact"); if v.is_empty() { "medium".to_string() } else { v } },
        life: num(a, "life", 10.0),
        cl: opt_num(a, "cl"),
        tl: opt_num(a, "tl"),
        ce: { let v = sstr(a, "ce"); if v.is_empty() { None } else { Some(Box::leak(v.into_boxed_str()) as &str) } },
        parts: &parts,
    };
    let mut asset = asset;
    let hint = sstr(a, "roleHint");
    if !hint.is_empty() { asset.role_hint = Some(Box::leak(hint.into_boxed_str()) as &str); }
    let st = rank::Settings {
        z: num(s, "Z", 15.0),
        y: num(s, "Y", 5.0),
        ..Default::default()
    };
    let r = RANKER.get_or_init(rank::Ranker::new).rank(&asset, &st);
    let mut out = String::from("{\"pr\":");
    out.push_str(&json::esc(r.pr));
    out.push_str(",\"role\":");
    out.push_str(&json::esc(&r.role));
    out.push_str(",\"roleSrc\":");
    out.push_str(&json::esc(&r.role_src));
    out.push_str(",\"status\":");
    out.push_str(&json::esc(r.status));
    out.push_str(",\"cls\":");
    out.push_str(&json::esc(&r.cls));
    out.push_str(",\"weakFromPart\":");
    out.push_str(if r.weak_from_part { "true" } else { "false" });
    out.push_str(",\"days\":");
    out.push_str(&json::num(r.days));
    out.push('}');
    put(out)
}

/// The plain-list reading on its own, for the JS side to use on a delegated input.
#[no_mangle]
pub extern "C" fn plain_list(ptr: *const u8, len: usize) -> usize {
    let input = unsafe { text(ptr, len) };
    let (keep, dropped) = parsers::plain_list(all(), input);
    let mut s = String::from("{\"items\":[");
    for (i, it) in keep.iter().enumerate() {
        if i > 0 { s.push(','); }
        s.push_str(&it.to_json());
    }
    s.push_str("],\"dropped\":");
    s.push_str(&dropped.to_string());
    s.push('}');
    put(s)
}

/// A version string the JS side can print, so a stale cached .wasm is visible rather than silent.
#[no_mangle]
pub extern "C" fn version() -> usize {
    put("tahsin-core-wasm/0.1.0".to_string())
}
