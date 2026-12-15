// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Presenter dashboard core: reads pqcheck signed reports (tahsin-signed-report/1, body tahsin-report/1),
// verifies the ML-DSA-65 signature with the site's own pqsign.js, summarises a report for display, orders
// a chain, diffs two reports, and seals / opens a set of reports with a passphrase (PBKDF2 + AES-GCM).
// Browser: window.TahsinPresent. Node: module.exports (tests/present.test.js).
// Nothing here touches the network or storage. A report is data: its text is never used as markup.
(function (root) {
  'use strict';
  var WRAP = 'tahsin-signed-report/1', BODY = 'tahsin-report/2', SEAL = 'tahsin-sealed/1';
  // Report versions this page reads. v2 adds confidence, limits and rationale_source to every finding;
  // a v1 report is still read and verified, because a signed report must stay verifiable, and the page
  // says which version it read. An unknown version is refused by name, never guessed at.
  var BODIES = { 'tahsin-report/1': 'older: findings carry no confidence, limits or rationale_source',
    'tahsin-report/2': 'current: every finding carries confidence, limits and rationale_source' };
  var ITER = 600000, MIN_PASS = 12, MAX_BYTES = 8 * 1024 * 1024, MAX_REPORTS = 24;
  var te = new TextEncoder(), td = new TextDecoder();
  function subtle() { var c = root.crypto || (typeof require === 'function' ? require('node:crypto').webcrypto : null); return c && c.subtle ? c : null; }
  function pq() { return root.TahsinPQ || (typeof require === 'function' ? require('./pqsign.js') : null); }
  function b64d(s) { var bin = typeof atob === 'function' ? atob(s) : Buffer.from(s, 'base64').toString('binary'), o = new Uint8Array(bin.length), i; for (i = 0; i < bin.length; i++) o[i] = bin.charCodeAt(i); return o; }
  function b64e(u8) { var s = '', i; for (i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]); return typeof btoa === 'function' ? btoa(s) : Buffer.from(s, 'binary').toString('base64'); }
  function hex(u8) { var s = '', i; for (i = 0; i < u8.length; i++) s += (u8[i] < 16 ? '0' : '') + u8[i].toString(16); return s; }
  // canon: the exact rule pqcheck signs over (cli/lib/util.js canon).
  function canon(v) {
    if (v === null || typeof v === 'number' || typeof v === 'string' || typeof v === 'boolean') return JSON.stringify(v);
    if (v === undefined) return 'null';
    if (Array.isArray(v)) return '[' + v.map(function (x) { return canon(x); }).join(',') + ']';
    return '{' + Object.keys(v).filter(function (k) { return v[k] !== undefined; }).sort().map(function (k) { return JSON.stringify(k) + ':' + canon(v[k]); }).join(',') + '}';
  }
  async function sha256hex(u8) { return hex(new Uint8Array(await subtle().subtle.digest('SHA-256', u8))); }
  async function fingerprint(report) { return sha256hex(te.encode(canon(report))); }
  // parse: text -> { ok, error, doc }. Unknown format versions are refused, not guessed at.
  function parse(text) {
    if (typeof text !== 'string' || text.length > MAX_BYTES) return { ok: false, error: 'too-large' };
    var d; try { d = JSON.parse(text); } catch (e) { return { ok: false, error: 'not-json' }; }
    if (!d || typeof d !== 'object' || Array.isArray(d)) return { ok: false, error: 'not-a-report' };
    if (d.format !== WRAP) return { ok: false, error: 'unknown-format', found: typeof d.format === 'string' ? d.format.slice(0, 40) : null };
    if (!d.report || typeof d.report !== 'object') return { ok: false, error: 'no-report' };
    var rv = d.report.format;
    if (!Object.prototype.hasOwnProperty.call(BODIES, rv)) return { ok: false, error: 'unknown-version', found: typeof rv === 'string' ? rv.slice(0, 40) : null, known: Object.keys(BODIES) };
    return { ok: true, doc: d, version: rv, version_note: BODIES[rv] };
  }
  // verify: 'verified' | 'invalid' | 'unsigned' | 'unsupported', plus the key id the file declares and the one it really has.
  async function verify(doc) {
    var s = doc.signature;
    if (!s || typeof s !== 'object') return { state: 'unsigned' };
    if (s.alg !== 'ML-DSA-65') return { state: 'unsupported', alg: String(s.alg).slice(0, 30) };
    var P = pq(); if (!P || !P.available()) return { state: 'unsupported', alg: 'ML-DSA-65 code not loaded' };
    var pk, sig; try { pk = b64d(s.public_key_b64); sig = b64d(s.signature_b64); } catch (e) { return { state: 'invalid', why: 'bad-base64' }; }
    // The signed message carries the report's own version, not this file's current constant: bumping
    // the constant must not invalidate a signature that was made over an older version.
    var ok = P.verify(sig, te.encode(((doc.report && doc.report.format) || BODY) + '\n' + canon(doc.report)), pk), real = null;
    try { real = await P.keyId(pk); } catch (e) { real = null; }
    if (ok && real && s.key_id && real !== s.key_id) return { state: 'invalid', why: 'key-id-mismatch', key_id: real, declared: s.key_id };
    return { state: ok ? 'verified' : 'invalid', key_id: real, why: ok ? null : 'signature-does-not-match' };
  }
  function tier(r) { return r && r.assessment === 'public-view' && r.authorised === false ? 'public-view' : 'declared'; }
  var SEV = ['high', 'medium', 'low', 'info'], PRI = ['P0', 'P1', 'P2', 'P3'];
  function arr(x) { return Array.isArray(x) ? x : []; }
  function num(x) { return typeof x === 'number' && isFinite(x) ? x : null; }
  function str(x, n) { return typeof x === 'string' ? x.slice(0, n || 400) : ''; }
  // summarize: the numbers the page draws, all read from the report, none computed from anything else.
  function summarize(r) {
    var f = arr(r.findings), byPri = { P0: 0, P1: 0, P2: 0, P3: 0, other: 0 }, byStatus = {}, web = r.web || {}, i;
    for (i = 0; i < f.length; i++) { var p = PRI.indexOf(f[i].priority) >= 0 ? f[i].priority : 'other'; byPri[p] += num(f[i].count) || 1; byStatus[f[i].status] = (byStatus[f[i].status] || 0) + (num(f[i].count) || 1); }
    var wf = arr(web.findings), bySev = { high: 0, medium: 0, low: 0, info: 0 };
    for (i = 0; i < wf.length; i++) if (bySev[wf[i].severity] != null) bySev[wf[i].severity] += 1;
    var rc = arr(r.risk_checks), rcc = { ok: 0, finding: 0, 'not-assessed': 0 };
    for (i = 0; i < rc.length; i++) if (rcc[rc[i].status] != null) rcc[rc[i].status] += 1;
    var sc = r.scope || {}, c = ((r.summary || {}).counts) || {};
    return {
      tier: tier(r), generated_at: str(r.generated_at, 40), operator: str(r.operator, 120), command: str(r.command, 200),
      entries: arr(sc.entries).map(function (e) { return str(e && e.value, 200); }), statement: str(sc.statement, 600),
      consent: arr(sc.consent).map(function (x) { return { entry: str(x && x.entry, 200), person: str(x && x.person, 120), email: str(x && x.email, 160), recorded_at: str(x && x.recorded_at, 40), note: str(x && x.note, 300) }; }),
      tool: r.tool ? str(r.tool.name, 40) + ' ' + str(r.tool.version, 20) : '',
      counts: c, byPri: byPri, byStatus: byStatus, bySev: bySev, rc: rcc,
      findings: f.slice(0, 500).map(function (x) { return { asset: str(x.asset, 160), type: str(x.type, 60), status: str(x.status, 20), cls: str(x.class, 60), family: str(x.family, 40), priority: str(x.priority, 4), count: num(x.count) || 1, where: arr(x.where).slice(0, 12).map(function (w) { return str(w, 200); }) }; }),
      webFindings: wf.slice(0, 200).map(function (x) { return { id: str(x.id, 60), severity: str(x.severity, 10), title: str(x.title, 200), reference: str(x.reference, 300), count: num(x.count) || 0, instances: arr(x.instances).slice(0, 5).map(function (i2) { return { url: str(i2 && i2.url, 300), evidence: str(i2 && i2.evidence, 400) }; }) }; }),
      risks: rc.slice(0, 100).map(function (x) { return { id: str(x.id, 60), status: str(x.status, 20), line: str(x.line, 400), evidence: str(x.evidence, 600), where: str(x.where, 200) }; }),
      pq: arr(r.pq_handshake).slice(0, 20).map(function (x) { return { host: str(x.host, 200), port: num(x.port), performed: !!x.performed, accepted: x.accepted === true, verdict: str(x.verdict, 500) }; }),
      exposure: arr((r.exposure || {}).hosts).slice(0, 20).map(function (h) { return { host: str(h.host, 200), X: num(h.X_years), Xsrc: str(h.X_source, 120), Y: num(h.Y_years), Ysrc: str(h.Y_source, 120), statement: str(h.statement, 600), scenarios: arr(h.scenarios).slice(0, 6).map(function (s) { return { id: str(s.id, 30), Z: num(s.Z), arithmetic: str(s.arithmetic, 120), exposed: s.exposed === true }; }) }; }),
      notCovered: arr(web.not_covered).concat(arr(r.limits)).slice(0, 40).map(function (x) { return str(typeof x === 'string' ? x : (x && (x.text || x.line)) || '', 400); }).filter(Boolean),
      missing: arr(r.evidence_missing).slice(0, 20).map(function (x) { return { tool: str(x && x.tool, 40), would_add: str(x && x.would_add, 300) }; }),
      requests: num(web.requests), supersedes: r.supersedes ? str(r.supersedes, 80) : null
    };
  }
  // chain: oldest first; a link is intact when a report's `supersedes` is the fingerprint of the one before it.
  async function chain(items) {
    var out = [], i; for (i = 0; i < items.length; i++) out.push({ i: i, at: items[i].doc.report.generated_at || '', fp: await fingerprint(items[i].doc.report), sup: items[i].doc.report.supersedes || null, item: items[i] });
    out.sort(function (a, b) { return a.at < b.at ? -1 : a.at > b.at ? 1 : 0; });
    for (i = 0; i < out.length; i++) out[i].link = i === 0 ? (out[i].sup ? 'refers-to-missing' : 'first') : (out[i].sup === out[i - 1].fp ? 'intact' : (out[i].sup ? 'broken' : 'unlinked'));
    return out;
  }
  function key(f) { return f.asset + '|' + f.where.join(',') + '|' + f.type; }
  function diff(a, b) {
    var A = {}, B = {}, added = [], removed = [], changed = [], k;
    a.findings.forEach(function (f) { A[key(f)] = f; }); b.findings.forEach(function (f) { B[key(f)] = f; });
    for (k in B) if (!A[k]) added.push(B[k]); else if (A[k].priority !== B[k].priority || A[k].status !== B[k].status) changed.push({ from: A[k], to: B[k] });
    for (k in A) if (!B[k]) removed.push(A[k]);
    return { added: added, removed: removed, changed: changed };
  }
  function normPass(p) { return typeof p === 'string' ? p.normalize('NFKC') : ''; }
  async function kdf(pass, salt, iter) {
    var c = subtle().subtle, base = await c.importKey('raw', te.encode(normPass(pass)), 'PBKDF2', false, ['deriveKey']);
    return c.deriveKey({ name: 'PBKDF2', salt: salt, iterations: iter, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }
  function aad(iter) { return te.encode(SEAL + '|PBKDF2-SHA-256|' + iter); }
  // seal: the signed reports (as loaded) and the presenter's consent record, encrypted. A weak passphrase is refused.
  async function seal(payload, pass, iter) {
    if (normPass(pass).length < MIN_PASS) throw new Error('passphrase-too-short');
    iter = iter || ITER; var g = subtle(), salt = g.getRandomValues(new Uint8Array(16)), iv = g.getRandomValues(new Uint8Array(12)), key2 = await kdf(pass, salt, iter);
    var ct = new Uint8Array(await g.subtle.encrypt({ name: 'AES-GCM', iv: iv, additionalData: aad(iter) }, key2, te.encode(JSON.stringify(payload))));
    return { format: SEAL, kdf: 'PBKDF2-SHA-256', iterations: iter, salt: b64e(salt), iv: b64e(iv), ct: b64e(ct) };
  }
  async function open(blob, pass) {
    if (!blob || blob.format !== SEAL || blob.kdf !== 'PBKDF2-SHA-256') throw new Error('unknown-seal-format');
    var iter = blob.iterations; if (!(iter >= 100000 && iter <= 5000000)) throw new Error('bad-iterations');
    var key2 = await kdf(pass, b64d(blob.salt), iter), pt;
    try { pt = await subtle().subtle.decrypt({ name: 'AES-GCM', iv: b64d(blob.iv), additionalData: aad(iter) }, key2, b64d(blob.ct)); } catch (e) { throw new Error('wrong-passphrase-or-edited'); }
    return JSON.parse(td.decode(pt));
  }
  function validEmail(s) { return typeof s === 'string' && s.length <= 160 && /^[^\s@<>"]+@[^\s@<>"]+\.[^\s@<>"]+$/.test(s); }
  var api = { WRAP: WRAP, BODY: BODY, BODIES: BODIES, SEAL: SEAL, ITER: ITER, MIN_PASS: MIN_PASS, MAX_REPORTS: MAX_REPORTS, canon: canon, fingerprint: fingerprint, parse: parse, verify: verify, tier: tier, summarize: summarize, chain: chain, diff: diff, seal: seal, open: open, validEmail: validEmail };
  if (typeof module !== 'undefined' && module.exports) module.exports = api; else root.TahsinPresent = api;
})(typeof self !== 'undefined' ? self : this);
