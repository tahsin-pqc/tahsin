// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Optional WASM reader: src/parsers.js and src/core.js implemented in Rust (rust/core-wasm), behind a flag.
//
// The JavaScript readers stay in the tree and stay authoritative: they are the oracle the parity tests
// compare against, and every page keeps working when the WASM module is absent, refused by the browser,
// or older than this file. Nothing here is wired into build.js yet; a page opts in with
// PQCM.wasmCore.install({ url }) and PQCM.wasmCore.enabled = true.
//
//   await PQCM.wasmCore.install({ url: 'tahsin-core.wasm' });   // or { bytes: Uint8Array }
//   PQCM.wasmCore.enabled = true;                                // off by default
//
// What it replaces: parseSource (the reader for files supplied by the organisation being assessed) and
// classify (the rule table). What it does not: X.509 PEM and the TLS/SSH config readers stay in
// src/x509.js and src/confscan.js, and those three inputs are handed back to the JavaScript path here.
(function (root) {
  const M = root.PQCM = root.PQCM || {};
  const CORE_VERSION = 'tahsin-core-wasm/0.1.0';

  const state = { enabled: false, ready: false, exports: null, memory: null, version: '', reason: 'not installed' };

  function decode(bytes) { return new TextDecoder('utf-8').decode(bytes); }

  async function instantiate(source) {
    let result;
    if (source.bytes) result = await WebAssembly.instantiate(source.bytes, {});
    else {
      const res = await fetch(source.url, { cache: 'no-cache' });
      if (!res.ok) throw new Error('wasm fetch ' + res.status);
      // streaming instantiation needs application/wasm; fall back to bytes when a host serves another type
      if (WebAssembly.instantiateStreaming && /application\/wasm/.test(res.headers.get('content-type') || '')) {
        result = await WebAssembly.instantiateStreaming(res, {});
      } else {
        result = await WebAssembly.instantiate(await res.arrayBuffer(), {});
      }
    }
    const ex = result.instance ? result.instance.exports : result.exports;
    if (!ex.memory || !ex.parse_source || !ex.classify) throw new Error('not a tahsin core module');
    return ex;
  }

  // Every view is built from a freshly read memory.buffer: a call that grows the linear memory detaches
  // the old ArrayBuffer, and a view on the detached one throws.
  function readResult(n) {
    const ex = state.exports;
    const ptr = ex.result_ptr();
    return decode(new Uint8Array(ex.memory.buffer, ptr, n));
  }

  function call(fn, str, extra) {
    const ex = state.exports;
    const bytes = new TextEncoder().encode(str);
    const ptr = ex.alloc(bytes.length);
    new Uint8Array(ex.memory.buffer, ptr, bytes.length).set(bytes);
    const n = extra === undefined ? ex[fn](ptr, bytes.length) : ex[fn](ptr, bytes.length, extra);
    const out = JSON.parse(readResult(n));
    ex.dealloc(ptr, bytes.length);
    return out;
  }

  async function install(source) {
    try {
      state.exports = await instantiate(source || {});
      state.memory = state.exports.memory;
      state.version = readResult(state.exports.version());
      if (state.version !== CORE_VERSION) throw new Error('version ' + state.version + ' is not ' + CORE_VERSION);
      state.ready = true; state.reason = 'installed';
    } catch (e) {
      state.ready = false; state.reason = String(e && e.message || e);
    }
    return state.ready;
  }

  function active() {
    return state.enabled && state.ready && M.parsers && M.core;
  }

  // ---- classify: the WASM decides, the JavaScript rule table supplies the words ----
  const BY_ID = Object.create(null);
  function ruleTable() {
    if (!Object.keys(BY_ID).length && M.core && M.core.RULES) for (const r of M.core.RULES) BY_ID[r.id] = r;
    return BY_ID;
  }
  function classify(text) {
    if (!active()) return M.core.classify(text);
    const d = call('classify', String(text == null ? '' : text));
    const rules = (d.ruleIds || []).map(id => ruleTable()[id]).filter(Boolean);
    const out = { status: d.status, sev: d.sev, rules, name: d.name };
    if (d.mixed) out.mixed = true;
    if (d.weakRsa !== undefined) out.weakRsa = d.weakRsa;
    if (d.preStandard) out.preStandard = true;
    out.cls = d.cls;
    out.family = d.family;
    // `standard` is META[id][2] in src/core.js, or one of three PQC status sentences; both stay in JS.
    const meta = rules[0] && M.core.META ? M.core.META[rules[0].id] : null;
    out.standard = meta ? meta[2] : '';
    if (d.pqStatus === 'stateful') out.standard = 'NIST SP 800-208 stateful hash-based signatures (XMSS/LMS/HSS). Approved for narrow uses where the private key state can be managed; not FIPS 203/204/205 and not a stateless signature. https://csrc.nist.gov/pubs/sp/800/208/final';
    else if (d.pqStatus === 'pre-standard') out.standard = 'Pre-standard name (Kyber/Dilithium/SPHINCS+ or a draft hybrid). The final NIST standards are ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205); plan a migration to those. https://csrc.nist.gov/pubs/fips/203/final';
    else if (d.pqStatus === 'not-final') out.standard = 'Not one of the final FIPS 203-205 algorithms. FN-DSA (Falcon, planned FIPS 206, no draft published yet) and HQC (planned FIPS 207, no draft published yet) were not published as final standards when last checked; sntrup is not a NIST standard. Check https://csrc.nist.gov/projects/post-quantum-cryptography before relying on it.';
    if (out.preStandard) out.standard = 'Pre-standard name (Kyber/Dilithium/SPHINCS+): not a FIPS 203-205 parameter set. The final standards are ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205). https://csrc.nist.gov/pubs/fips/203/final';
    out.pqStatus = d.pqStatus;
    out.lastReviewed = '2026-11-30';
    return out;
  }

  function itemsOf(list) {
    const out = list.map(i => {
      const o = { text: i.text };
      if (i.cname !== undefined) o.cname = i.cname;
      o.type = i.type;
      o.where = i.where;
      if (i.roleHint !== undefined) o.roleHint = i.roleHint;
      if (i.certKey !== undefined) o.certKey = i.certKey;
      if (i.issuer !== undefined) o.issuer = i.issuer;
      if (i.sizeKnown !== undefined) o.sizeKnown = i.sizeKnown;
      return o;
    });
    return out;
  }

  function parse(input) {
    if (!active()) return M.core.parse(input);
    const r = call('core_parse', String(input == null ? '' : input), 0);
    const items = itemsOf(r.items);
    if (!r.lineMode) {
      items.skipped = r.skipped;
      items.unparsed = r.unparsed;
      items.nonCrypto = r.nonCrypto;
      if (r.tooDeep) items.tooDeep = true;
    }
    return items;
  }

  function parseSource(input, opts) {
    if (!active()) return M.parsers.parseSource(input, opts);
    const s = String(input == null ? '' : input);
    // Three input modes stay in JavaScript: X.509 PEM, TLS config, SSH config. The two config tests are
    // cheap and run first so the order matches src/parsers.js; a PEM blob never satisfies either.
    if (M.confscan && M.confscan.isTlsConfig && M.confscan.isTlsConfig(s)) return M.parsers.parseSource(input, opts);
    if (M.confscan && M.confscan.isSshConfig && M.confscan.isSshConfig(s)) return M.parsers.parseSource(input, opts);
    const r = call('parse_source', s);
    if (r.delegate === 'x509') return M.parsers.parseSource(input, opts);
    const res = { mode: r.mode, items: itemsOf(r.items), warnings: r.warnings || [], errors: r.errors || [] };
    if (r.dialect !== undefined) res.dialect = r.dialect;
    if (r.skippedLines !== undefined) { res.skippedLines = r.skippedLines; res.longestLine = r.longestLine; }
    // src/parsers.js hangs the scan notices on the items array in the text path; keep that shape.
    if (res.mode === 'scan') {
      res.items.warnings = res.warnings.filter(w => w === 'jwt-scan-truncated');
      if (res.skippedLines) { res.items.skippedLines = res.skippedLines; res.items.longestLine = res.longestLine; }
    }
    if (res.mode === 'cbom') res.items.unparsed = [];
    return res;
  }

  /// One priority decision: {asset, settings} in, {pr, role, roleSrc, status, cls, weakFromPart, days} out.
  /// Used by the cross-check harness and by the page that reports it; not on any reader's path.
  function rank(input) {
    if (!state.enabled || !state.ready) return null;
    return call('rank', JSON.stringify(input));
  }

  M.wasmCore = {
    install, parseSource, parse, classify, rank,
    get enabled() { return state.enabled; },
    set enabled(v) { state.enabled = !!v; },
    get status() { return { ready: state.ready, enabled: state.enabled, version: state.version, reason: state.reason }; },
    CORE_VERSION,
  };
})(typeof window !== 'undefined' ? window : globalThis);
