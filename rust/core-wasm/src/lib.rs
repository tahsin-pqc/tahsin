// The WASM boundary. Three calls, each taking a UTF-8 buffer and returning a JSON document:
//
//   parse_source(text)          -> { mode, items, warnings, errors, ... }   (src/parsers.js parseSource)
//   classify(text)              -> { status, sev, ruleIds, cls, family, pqStatus, ... }
//   core_parse(text, ibm)       -> { items, skipped, unparsed, nonCrypto, tooDeep }  (src/core.js parse)
//
// The JSON on the way out is a decision record, not a report: explanation strings stay in JavaScript.

mod core;
mod engine;
mod json;
mod parsers;

use std::sync::OnceLock;

static ALL: OnceLock<parsers::All> = OnceLock::new();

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
