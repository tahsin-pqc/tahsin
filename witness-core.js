// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Shahed (witness) document: a dated, hash-sealed record of what public records said about a domain,
// from this browser, at this moment. It claims nothing else.
// The canonical form, the entry hash and the verify rules are the ones in shahed/SPEC.md (sections 2 to 4),
// so the same file also verifies with shahed/verify.py and shahed/verify.mjs. One record is a chain of one entry.
// Pure functions: no network, no storage. The page passes in the result of PQCM.domain.check.
(function (root) {
  const M = root.PQCM = root.PQCM || {};
  const ZERO = '0'.repeat(64), HEX64 = /^[0-9a-f]{64}$/;

  // SPEC section 2: keys sorted by code point, no whitespace, no floats, non-ASCII kept as is.
  function canon(x) {
    if (x === null || typeof x === 'string' || typeof x === 'boolean') return JSON.stringify(x);
    if (typeof x === 'number') { if (!Number.isInteger(x)) throw new Error('float not allowed'); return JSON.stringify(x); }
    if (Array.isArray(x)) return '[' + x.map(canon).join(',') + ']';
    if (typeof x !== 'object') throw new Error('type not allowed');
    return '{' + Object.keys(x).sort().map(k => JSON.stringify(k) + ':' + canon(x[k])).join(',') + '}';
  }
  async function sha256hex(text) {
    const subtle = root.crypto && root.crypto.subtle;
    if (!subtle) throw new Error('no-subtle');
    const d = await subtle.digest('SHA-256', new TextEncoder().encode(text));
    return Array.from(new Uint8Array(d)).map(b => b.toString(16).padStart(2, '0')).join('');
  }
  async function entryHash(rec) { const r = Object.assign({}, rec); delete r.entry_hash; return sha256hex(canon(r)); }

  // SPEC section 3, same messages as the two reference verifiers.
  async function verifyLines(lines) {
    let prev = ZERO, lastT = '', domain = null, n = 0;
    for (n = 0; n < lines.length; n++) {
      let r;
      try {
        r = JSON.parse(lines[n]);
        if (r.v !== 1) return [false, 'BROKEN at seq ' + n + ': unsupported version'];
        if (r.seq !== n) return [false, 'BROKEN at seq ' + n + ': seq is ' + r.seq];
        if (domain === null) domain = r.domain;
        if (r.domain !== domain) return [false, 'BROKEN at seq ' + n + ': domain changed'];
        if (!HEX64.test(String(r.prev_hash == null ? '' : r.prev_hash)) || r.prev_hash !== prev) return [false, 'BROKEN at seq ' + n + ': prev_hash does not match previous entry'];
        if ((await entryHash(r)) !== r.entry_hash) return [false, 'BROKEN at seq ' + n + ': entry_hash does not match content'];
        const t = r.observed_at == null ? '' : r.observed_at;
        if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(t) || t < lastT) return [false, 'BROKEN at seq ' + n + ': observed_at missing, malformed or earlier than previous entry'];
        lastT = t;
      } catch (e) { return [false, 'BROKEN at seq ' + n + ': unreadable entry']; }
      prev = r.entry_hash;
    }
    if (domain === null) return [false, 'BROKEN: empty log'];
    return [true, 'OK ' + n + ' entries, head ' + prev];
  }

  function stamp(ms) { return new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z'); }

  // What the page can honestly say. Everything a handshake would show is listed as not measured, with the reason.
  const NOT_MEASURED = [
    { field: 'tls_versions', reason: 'needs a TLS handshake with the domain; a web page cannot open one and this page contacts only public record services' },
    { field: 'tls13_key_exchange', reason: 'needs a TLS handshake with the domain' },
    { field: 'certificate_as_served', reason: 'needs a TLS handshake; the certificates in this document are the ones published in Certificate Transparency, not necessarily the one served now' },
    { field: 'http_headers', reason: 'needs a request to the domain itself, which this page never makes' },
    { field: 'dkim', reason: 'selector names are not public' }
  ];

  function ints(o) { const r = {}; Object.keys(o).forEach(k => { const v = o[k]; r[k] = Number.isInteger(v) ? v : null; }); return r; }
  const strs = a => (Array.isArray(a) ? a : []).map(x => String(x)).slice(0, 40);

  // Build the record from a PQCM.domain.check result. Only fields that came back from a source are filled;
  // a source that did not answer is null and named in `failed`, never an empty "none".
  function recordFromCheck(res, nowMs, ua) {
    const c = res.certs || {}, d = res.dns || {}, ds = d.dnssec || {};
    const failed = strs(res.failed);
    const ctRead = !!c.read;
    const certs = ctRead && c.from === 'spotter' ? Object.assign(ints({ total: c.total, sha1: c.sha1, md5: c.md5, weak_rsa: c.weakRsa, expired: c.expired, expiring_30d: c.expiring30, expiring_90d: c.expiring90, wildcards: c.wildcards, classical: c.classical, post_quantum: c.postQuantum, min_days: c.minDays, max_days: c.maxDays, median_days: c.medianDays }), {
      truncated: !!c.truncated, issuers: strs(c.issuers), key_algorithms: strs(c.keys), signature_algorithms: strs(c.sigs)
    }) : null;
    const dnsRead = k => failed.indexOf(k) < 0;
    const measured = {
      certificates_in_ct: certs,
      ct_source: c.from ? String(c.from) : null,
      ct_fallback: c.fallback && c.fallback.ok ? { source: 'crt.sh', entries: Number.isInteger(c.fallback.entries) ? c.fallback.entries : null, issuers: strs(c.fallback.issuers), earliest_not_before: c.fallback.earliest != null ? stamp(c.fallback.earliest) : null, latest_not_after: c.fallback.latest != null ? stamp(c.fallback.latest) : null, key_type: 'not_available' } : null,
      caa: dnsRead('caa') ? strs(d.caa) : null,
      mx: dnsRead('mx') ? strs(d.mx) : null,
      spf: dnsRead('spf') && d.spf ? { state: String(d.spf.state || ''), all: String(d.spf.all || '') } : null,
      dmarc: dnsRead('dmarc') && d.dmarc ? { state: String(d.dmarc.state || ''), p: String(d.dmarc.policy || ''), sp: String(d.dmarc.subdomainPolicy || '') } : null,
      dnssec: ds.answered ? { signed: !!ds.signed, ds: Number.isInteger(ds.ds) ? ds.ds : null, dnskey: Number.isInteger(ds.dnskey) ? ds.dnskey : null, resolver_validated: !!ds.ad } : null
    };
    const rec = {
      v: 1, seq: 0, domain: String(res.domain), observed_at: stamp(nowMs),
      vantage: { kind: 'browser', runner: String(ua || 'unknown'), network_region: 'unknown (the visitor\'s own network)' },
      scanner: { name: 'tahsin-witness-page', version: '1' },
      target_ip: null, reach: 'records_only',
      measured: measured,
      not_measured: NOT_MEASURED.slice().concat(failed.map(f => ({ field: f, reason: 'the public source did not answer' }))),
      pqc: { key_exchange: 'not_measured', basis: 'no handshake was made', authentication: 'not assessed' },
      reason: 'first', prev_hash: ZERO
    };
    return rec;
  }

  async function seal(rec) {
    const r = Object.assign({}, rec);
    delete r.entry_hash; r.posture_hash = await sha256hex(canon({ reach: r.reach, measured: r.measured, not_measured: r.not_measured, pqc: r.pqc }));
    r.entry_hash = await entryHash(r);
    return r;
  }
  // The file: one canonical line. node shahed/verify.mjs FILE and python3 shahed/verify.py FILE accept it unchanged.
  const toLine = rec => canon(rec);


  // Compare two single-line documents. Both must verify, share a domain, and the result lists the measured
  // fields whose value differs, earlier first. Returns {ok:false, code} when it refuses.
  function flat(o, p, out) {
    if (o !== null && typeof o === 'object' && !Array.isArray(o)) Object.keys(o).sort().forEach(k => flat(o[k], p ? p + '.' + k : k, out));
    else out[p] = JSON.stringify(o);
    return out;
  }
  async function compareLines(ta, tb) {
    const one = t => String(t).split('\n').filter(x => x.trim());
    const la = one(ta), lb = one(tb);
    if (la.length !== 1 || lb.length !== 1) return { ok: false, code: 'not-single' };
    const va = await verifyLines(la), vb = await verifyLines(lb);
    if (!va[0] || !vb[0]) return { ok: false, code: 'broken', firstBroken: !va[0], secondBroken: !vb[0] };
    let A = JSON.parse(la[0]), B = JSON.parse(lb[0]);
    if (A.domain !== B.domain) return { ok: false, code: 'domain', a: A.domain, b: B.domain };
    if (A.observed_at > B.observed_at) { const t = A; A = B; B = t; }
    const fa = flat(A.measured, '', {}), fb = flat(B.measured, '', {});
    const rows = Object.keys(Object.assign({}, fa, fb)).sort().filter(k => fa[k] !== fb[k]).map(k => ({ field: k, earlier: fa[k] === undefined ? null : fa[k], later: fb[k] === undefined ? null : fb[k] }));
    return { ok: true, domain: A.domain, earlier_at: A.observed_at, later_at: B.observed_at, rows: rows };
  }

  M.witness = { canon, sha256hex, entryHash, verifyLines, compareLines, recordFromCheck, seal, toLine, stamp, NOT_MEASURED, ZERO };
})(typeof window !== 'undefined' ? window : globalThis);
