// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Real-key Shor cost estimate: read a public key or certificate the user supplies, and price it with
// the published cost model the site already carries (src/equations.js).
//
// What this module is: a bounded DER/PEM reader (no dependency, no network) and an estimator that
// reports logical qubits and Toffoli gates from Roetteler et al. 2017 Table 2, plus the published
// physical estimates where one exists for the exact key size. What it is not: a measurement, a
// prediction, or a claim that any machine of that size exists.
//
// Nothing here keeps key material: only the public modulus or curve size, the algorithm and a
// fingerprint are retained, and the caller decides whether to display them.
(function (root) {
  const M = root.PQCM = root.PQCM || {};
  const MAX_BYTES = 65536;              // a public key or certificate is small; refuse anything larger
  const TOOL = 'tahsin-shor-estimate/1';

  // ---- SHA-256 (sync, for the key fingerprint only) ----
  const K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]);
  function sha256(bytes) {
    const h = new Uint32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
    const len = bytes.length, bitLen = len * 8;
    const blocks = Math.ceil((len + 9) / 64), buf = new Uint8Array(blocks * 64);
    buf.set(bytes); buf[len] = 0x80;
    const hi = Math.floor(bitLen / 4294967296), lo = bitLen >>> 0;
    const end = blocks * 64;
    buf[end - 8] = hi >>> 24; buf[end - 7] = (hi >>> 16) & 255; buf[end - 6] = (hi >>> 8) & 255; buf[end - 5] = hi & 255;
    buf[end - 4] = lo >>> 24; buf[end - 3] = (lo >>> 16) & 255; buf[end - 2] = (lo >>> 8) & 255; buf[end - 1] = lo & 255;
    const w = new Uint32Array(64);
    for (let b = 0; b < blocks; b++) {
      for (let i = 0; i < 16; i++) { const o = b * 64 + i * 4; w[i] = (buf[o] << 24 | buf[o + 1] << 16 | buf[o + 2] << 8 | buf[o + 3]) >>> 0; }
      for (let i = 16; i < 64; i++) {
        const s0 = (w[i - 15] >>> 7 | w[i - 15] << 25) ^ (w[i - 15] >>> 18 | w[i - 15] << 14) ^ (w[i - 15] >>> 3);
        const s1 = (w[i - 2] >>> 17 | w[i - 2] << 15) ^ (w[i - 2] >>> 19 | w[i - 2] << 13) ^ (w[i - 2] >>> 10);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
      }
      let [a, bb, c, d, e, f, g, hh] = h;
      for (let i = 0; i < 64; i++) {
        const S1 = (e >>> 6 | e << 26) ^ (e >>> 11 | e << 21) ^ (e >>> 25 | e << 7);
        const ch = (e & f) ^ (~e & g), t1 = (hh + S1 + ch + K[i] + w[i]) >>> 0;
        const S0 = (a >>> 2 | a << 30) ^ (a >>> 13 | a << 19) ^ (a >>> 22 | a << 10);
        const mj = (a & bb) ^ (a & c) ^ (bb & c), t2 = (S0 + mj) >>> 0;
        hh = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = bb; bb = a; a = (t1 + t2) >>> 0;
      }
      h[0] = (h[0] + a) >>> 0; h[1] = (h[1] + bb) >>> 0; h[2] = (h[2] + c) >>> 0; h[3] = (h[3] + d) >>> 0;
      h[4] = (h[4] + e) >>> 0; h[5] = (h[5] + f) >>> 0; h[6] = (h[6] + g) >>> 0; h[7] = (h[7] + hh) >>> 0;
    }
    const out = new Uint8Array(32);
    for (let i = 0; i < 8; i++) { out[i * 4] = h[i] >>> 24; out[i * 4 + 1] = (h[i] >>> 16) & 255; out[i * 4 + 2] = (h[i] >>> 8) & 255; out[i * 4 + 3] = h[i] & 255; }
    return out;
  }
  const hex = b => Array.from(b).map(x => (x < 16 ? '0' : '') + x.toString(16)).join('');

  // ---- bounded DER reader ----
  function reader(b) {
    let nodes = 0;
    function tlv(pos, depth) {
      if (++nodes > 4000) throw new Error('too-many-nodes');
      if (depth > 16) throw new Error('too-deep');
      if (pos + 2 > b.length) throw new Error('truncated');
      const tag = b[pos]; let len = b[pos + 1], hdr = 2;
      if (len & 0x80) {
        const n = len & 0x7f;
        if (n < 1 || n > 4 || pos + 2 + n > b.length) throw new Error('bad-length');
        len = 0; for (let i = 0; i < n; i++) len = len * 256 + b[pos + 2 + i]; hdr = 2 + n;
      }
      const start = pos + hdr, end = start + len;
      if (len < 0 || end > b.length) throw new Error('bad-length');
      return { tag, start, end, hdr, pos };
    }
    function kids(t, depth) { const out = []; let p = t.start; while (p < t.end) { const c = tlv(p, depth + 1); out.push(c); p = c.end; } if (p !== t.end) throw new Error('misaligned'); return out; }
    // slice() is the element's content, raw() is the element with its tag and length (real DER)
    return { tlv, kids, slice: t => b.subarray(t.start, t.end), raw: t => b.subarray(t.pos, t.end), all: b };
  }
  function oidOf(bytes) {
    if (!bytes.length) throw new Error('empty-oid');
    const parts = [Math.floor(bytes[0] / 40), bytes[0] % 40]; let v = 0;
    for (let i = 1; i < bytes.length; i++) { v = v * 128 + (bytes[i] & 0x7f); if (!(bytes[i] & 0x80)) { parts.push(v); v = 0; } }
    return parts.join('.');
  }
  const OID = {
    '1.2.840.113549.1.1.1': { alg: 'RSA', name: 'RSA' },
    '1.2.840.113549.1.1.10': { alg: 'RSA', name: 'RSA (RSASSA-PSS key)' },
    '1.2.840.10045.2.1': { alg: 'EC' },
    '1.3.101.112': { alg: 'EdDSA', name: 'Ed25519', bits: 255 },
    '1.3.101.113': { alg: 'EdDSA', name: 'Ed448', bits: 448 },
    '1.3.101.110': { alg: 'XDH', name: 'X25519', bits: 255 },
    '1.3.101.111': { alg: 'XDH', name: 'X448', bits: 448 },
    '1.2.840.10040.4.1': { alg: 'DSA', name: 'DSA' },
    '2.16.840.1.101.3.4.3.17': { alg: 'PQC', name: 'ML-DSA-44' },
    '2.16.840.1.101.3.4.3.18': { alg: 'PQC', name: 'ML-DSA-65' },
    '2.16.840.1.101.3.4.3.19': { alg: 'PQC', name: 'ML-DSA-87' },
    '2.16.840.1.101.3.4.4.1': { alg: 'PQC', name: 'ML-KEM-512' },
    '2.16.840.1.101.3.4.4.2': { alg: 'PQC', name: 'ML-KEM-768' },
    '2.16.840.1.101.3.4.4.3': { alg: 'PQC', name: 'ML-KEM-1024' },
    '2.5.4.3': { name: 'CN' }
  };
  // named curves: bits are the field size, which is what the cost model takes
  const CURVES = {
    '1.2.840.10045.3.1.7': { name: 'P-256', bits: 256 },
    '1.3.132.0.34': { name: 'P-384', bits: 384 },
    '1.3.132.0.35': { name: 'P-521', bits: 521 },
    '1.3.132.0.10': { name: 'secp256k1', bits: 256 },
    '1.3.132.0.33': { name: 'P-224', bits: 224 },
    '1.3.36.3.3.2.8.1.1.7': { name: 'brainpoolP256r1', bits: 256 },
    '1.3.36.3.3.2.8.1.1.11': { name: 'brainpoolP384r1', bits: 384 },
    '1.3.36.3.3.2.8.1.1.13': { name: 'brainpoolP512r1', bits: 512 }
  };

  function intBits(bytes) {
    let i = 0; while (i < bytes.length && bytes[i] === 0) i++;
    if (i >= bytes.length) return 0;
    return (bytes.length - i - 1) * 8 + (32 - Math.clz32(bytes[i]));
  }
  function intValue(bytes) {
    let i = 0; while (i < bytes.length - 1 && bytes[i] === 0) i++;
    const b = bytes.subarray(i);
    if (b.length > 6) return null;                    // an exponent that large is not a real key
    let v = 0; for (const x of b) v = v * 256 + x;
    return v;
  }
  const clean = (s, n) => String(s == null ? '' : s)
    .normalize('NFC')
    .replace(/[\u061C\u200B\u200E\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g, '')
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]/g, '')
    .slice(0, n || 80).trim();

  // ---- the three key shapes a user can bring ----
  function spkiOf(r, t) {                            // SubjectPublicKeyInfo SEQUENCE
    const k = r.kids(t, 2);
    if (k.length < 2 || k[0].tag !== 0x30 || k[1].tag !== 0x03) throw new Error('not-a-public-key');
    const alg = r.kids(k[0], 3);
    if (!alg.length || alg[0].tag !== 0x06) throw new Error('not-a-public-key');
    const bits = r.slice(k[1]);
    if (!bits.length) throw new Error('not-a-public-key');
    return {
      oid: oidOf(r.slice(alg[0])),
      params: alg[1] ? { tag: alg[1].tag, bytes: r.slice(alg[1]) } : null,
      keyBytes: bits.subarray(1),
      der: r.raw(t)
    };
  }
  // the CN of a subject RDNSequence, printable only, capped
  function cnOf(r, subject) {
    let cn = '';
    try {
      for (const set of r.kids(subject, 3)) for (const atv of r.kids(set, 4)) {
        const pair = r.kids(atv, 5);
        if (pair.length >= 2 && pair[0].tag === 0x06 && oidOf(r.slice(pair[0])) === '2.5.4.3') {
          cn = clean(Array.from(r.slice(pair[1])).map(c => (c >= 32 && c < 127) ? String.fromCharCode(c) : ' ').join(''));
          break;
        }
      }
    } catch (e) { cn = ''; }
    return cn;
  }
  function certSpki(bytes) {
    const r = reader(bytes), top = r.tlv(0, 0);
    if (top.tag !== 0x30 || top.end !== bytes.length) throw new Error('not-a-certificate');
    const topK = r.kids(top, 0);
    if (topK.length < 3 || topK[0].tag !== 0x30) throw new Error('not-a-certificate');
    const tbs = r.kids(topK[0], 1);
    let i = 0; if (tbs[i] && tbs[i].tag === 0xa0) i++;   // optional [0] version
    if (tbs.length < i + 6) throw new Error('not-a-certificate');
    const subject = tbs[i + 4], spkiT = tbs[i + 5];
    if (spkiT.tag !== 0x30) throw new Error('not-a-certificate');
    const spki = spkiOf(r, spkiT);
    return { spki, cn: cnOf(r, subject), subject };
  }
  function csrSpki(bytes) {                          // CertificationRequest
    const r = reader(bytes), top = r.tlv(0, 0);
    if (top.tag !== 0x30) throw new Error('not-a-request');
    const k = r.kids(top, 0);
    if (!k.length || k[0].tag !== 0x30) throw new Error('not-a-request');
    const info = r.kids(k[0], 1);
    if (info.length < 3 || info[2].tag !== 0x30) throw new Error('not-a-request');
    return { spki: spkiOf(r, info[2]), cn: info[1] && info[1].tag === 0x30 ? cnOf(r, info[1]) : '' };
  }
  function pkcs1(bytes) {                            // RSAPublicKey ::= SEQUENCE { modulus, exponent }
    const r = reader(bytes), top = r.tlv(0, 0);
    if (top.tag !== 0x30) throw new Error('not-a-public-key');
    const k = r.kids(top, 0);
    if (k.length < 2 || k[0].tag !== 0x02 || k[1].tag !== 0x02) throw new Error('not-a-public-key');
    return { modulus: r.slice(k[0]), exponent: intValue(r.slice(k[1])), der: bytes };
  }
  // The same RSA key can arrive as an SPKI or as PKCS#1; fingerprint the key material itself so both
  // give one identity, and an EC key fingerprints its point encoding.
  const fpOf = bytes => 'SHA-256:' + hex(sha256(bytes)).match(/.{2}/g).join(':').toUpperCase();

  // Turns an SPKI (algorithm + key bits) into a described key, or a refusal with a code.
  function describe(spki, source, extra) {
    const a = OID[spki.oid];
    if (!a) return { ok: false, error: 'unknown-alg', detail: 'OID ' + spki.oid };
    if (a.alg === 'PQC') return { ok: false, error: 'pqc', detail: a.name };
    if (a.alg === 'DSA') return { ok: false, error: 'dsa', detail: 'DSA' };
    const fp = fpOf(spki.fpBytes || spki.keyBytes || spki.der);
    const base = { ok: true, source, fingerprint: fp, spkiBytes: spki.der.length, warnings: [] };
    if (a.alg === 'RSA') {
      const k = pkcs1(spki.keyBytes);
      const bits = intBits(k.modulus);
      if (bits < 512) return { ok: false, error: 'range', detail: 'RSA-' + bits };
      if (bits > 16384) return { ok: false, error: 'range', detail: 'RSA-' + bits };
      const odd = (k.modulus[k.modulus.length - 1] & 1) === 1;
      if (!odd) return { ok: false, error: 'bad-modulus', detail: 'even modulus' };
      if (k.exponent == null) return { ok: false, error: 'bad-modulus', detail: 'exponent too large' };
      if (!(k.exponent >= 3) || k.exponent % 2 === 0) return { ok: false, error: 'bad-modulus', detail: 'e=' + k.exponent };
      if (k.exponent === 3) base.warnings.push('exponent-3');
      else if (k.exponent !== 65537) base.warnings.push('exponent-other');
      return Object.assign(base, { kind: 'rsa', alg: 'RSA', bits, exponent: k.exponent, curve: '', cn: (extra && extra.cn) || '' });
    }
    if (a.alg === 'EC') {
      if (!spki.params || spki.params.tag !== 0x06) return { ok: false, error: 'unknown-curve', detail: 'unnamed curve' };
      const oid = oidOf(spki.params.bytes);
      const c = CURVES[oid];
      if (!c) return { ok: false, error: 'unknown-curve', detail: 'OID ' + oid };
      return Object.assign(base, { kind: 'ec', alg: 'ECDSA', bits: c.bits, curve: c.name, exponent: null, cn: (extra && extra.cn) || '' });
    }
    // EdDSA / XDH: the field size is fixed by the algorithm
    return Object.assign(base, { kind: 'ec', alg: a.name, bits: a.bits, curve: a.name, exponent: null, cn: (extra && extra.cn) || '' });
  }

  // ---- input: text (PEM or bare base64) and raw bytes (DER) ----
  const PEM_LABELS = [
    { re: /-----BEGIN (?:X509 |TRUSTED )?CERTIFICATE-----/, kind: 'certificate' },
    { re: /-----BEGIN (?:NEW )?CERTIFICATE REQUEST-----/, kind: 'request' },
    { re: /-----BEGIN RSA PUBLIC KEY-----/, kind: 'pkcs1' },
    { re: /-----BEGIN PUBLIC KEY-----/, kind: 'public-key' }
  ];
  const PRIVATE_RE = /-----BEGIN (?:ENCRYPTED |OPENSSH |RSA |EC |DSA |PGP )?PRIVATE KEY-----/;

  function b64ToBytes(b64) {
    const s = String(b64).replace(/[^A-Za-z0-9+/=]/g, '');
    if (!s.length) throw new Error('bad-base64');
    if (typeof atob === 'function') {
      const bin = atob(s); const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      return out;
    }
    return new Uint8Array(Buffer.from(s, 'base64'));
  }

  function fromBytes(bytes, source) {
    if (!bytes || !bytes.length) return { ok: false, error: 'empty' };
    if (bytes.length > MAX_BYTES) return { ok: false, error: 'too-large', detail: bytes.length + ' bytes' };
    const tries = [];
    // a certificate, a CSR, an SPKI and a PKCS#1 RSA key are all SEQUENCEs; try each shape
    try { const c = certSpki(bytes); tries.push(describe(c.spki, source || 'certificate', { cn: c.cn })); } catch (e) {}
    try { const c = csrSpki(bytes); tries.push(describe(c.spki, 'request', { cn: c.cn })); } catch (e) {}
    try { const r = reader(bytes), t = r.tlv(0, 0); if (t.tag === 0x30) tries.push(describe(spkiOf(r, t), source || 'public-key', {})); } catch (e) {}
    try {
      const k = pkcs1(bytes);
      const fake = { oid: '1.2.840.113549.1.1.1', params: null, keyBytes: bytes, fpBytes: bytes, der: bytes };
      tries.push(describe(fake, 'pkcs1', {}));
    } catch (e) {}
    const good = tries.find(t => t && t.ok);
    if (good) return good;
    const real = tries.find(t => t && t.error && t.error !== 'unknown-alg');
    if (real) return real;
    return { ok: false, error: 'not-a-key' };
  }

  function fromText(text) {
    const s = String(text == null ? '' : text);
    if (!s.trim()) return { ok: false, error: 'empty' };
    if (s.length > MAX_BYTES * 2) return { ok: false, error: 'too-large', detail: s.length + ' characters' };
    if (PRIVATE_RE.test(s)) return { ok: false, error: 'private-key' };
    for (const l of PEM_LABELS) {
      const m = l.re.exec(s);
      if (!m) continue;
      const begin = m[0], endTag = begin.replace('BEGIN', 'END');
      const endAt = s.indexOf(endTag, m.index);
      if (endAt < 0) return { ok: false, error: 'bad-pem' };
      let bytes;
      try { bytes = b64ToBytes(s.slice(m.index + begin.length, endAt)); } catch (e) { return { ok: false, error: 'bad-pem' }; }
      const r = fromBytes(bytes, l.kind);
      if (r.ok && l.kind === 'request') r.source = 'request';
      return r;
    }
    // no PEM header: accept bare base64 or a DER byte string typed/pasted as text
    const t = s.trim();
    if (/^[A-Za-z0-9+/=\s]+$/.test(t) && t.replace(/\s/g, '').length > 40) {
      try { const r = fromBytes(b64ToBytes(t), 'public-key'); if (r.ok) return r; } catch (e) {}
    }
    return { ok: false, error: 'no-pem' };
  }

  // ---- the cost model ----
  function model() {
    const E = M.equations;
    if (!E || !E.SHOR_LOGICAL || !E.SHOR_PHYSICAL) return null;
    return E;
  }
  const MODEL_INFO = {
    id: 'roetteler-2017',
    name: { ar: 'رويتلر وآخرون 2017 (تقديرات الموارد لخوارزمية شور)', en: 'Roetteler et al. 2017 (Shor resource estimates)' },
    cite: 'Roetteler, Naehrig, Svore, Lauter, "Quantum Resource Estimates for Computing Elliptic Curve Discrete Logarithms", ASIACRYPT 2017, Table 2',
    url: 'https://arxiv.org/abs/1706.06752',
    year: 2017
  };
  const PHYS_CITE = {
    'gidney-ekera-2019': { cite: 'Gidney & Ekerå, Quantum 5, 433 (2021); arXiv:1905.09749 (2019)', url: 'https://arxiv.org/abs/1905.09749', year: 2019 },
    'gidney-2025': { cite: 'Gidney, arXiv:2505.15917 (2025)', url: 'https://arxiv.org/abs/2505.15917', year: 2025 }
  };
  // every size the paper tabulates, so a size it does print is never labelled as derived
  const RSA_SIZES = [512, 1024, 2048, 3072, 7680, 15360], EC_SIZES = [110, 160, 192, 224, 256, 384, 521];
  const rowFor = (kind, n) => (kind === 'rsa' ? 'RSA-' : 'P-') + n;

  // nearest tabulated size in log space, so 4096 anchors at 3072 and 255 at 256
  function nearest(kind, n) {
    const list = kind === 'rsa' ? RSA_SIZES : EC_SIZES;
    let best = list[0];
    for (const s of list) if (Math.abs(Math.log2(n) - Math.log2(s)) < Math.abs(Math.log2(n) - Math.log2(best))) best = s;
    return best;
  }
  // The paper tabulates a handful of sizes. Two closed forms reproduce every one of its rows exactly,
  // so they are used for sizes the paper does not list; the gate count is then scaled cubically from
  // the nearest tabulated row and labelled as scaled, never presented as the paper's number.
  const qubitsClosed = (kind, n) => kind === 'rsa' ? 2 * n + 2 : 9 * n + 2 * Math.ceil(Math.log2(n)) + 10;

  function fmtInt(v) { return Math.round(v).toString().replace(/\B(?=(\d{3})+(?!\d))/g, ','); }
  function fmtSci(v) {
    if (v === 0) return '0';
    const e = Math.floor(Math.log10(v)), m = v / Math.pow(10, e);
    return m.toFixed(2) + ' x 10^' + e;
  }

  // one phrasing for the ratio, used by every export: "x1.5" above the reference, "1/41 (x0.024)" below it
  function ratioText(ratio) {
    if (!isFinite(ratio) || ratio <= 0) return '';
    if (ratio >= 1) return 'x' + ratio.toPrecision(3);
    return '1/' + Math.round(1 / ratio) + ' (x' + ratio.toPrecision(3) + ')';
  }

  function estimate(key) {
    const E = model();
    if (!E) return { ok: false, error: 'model-missing' };
    const kind = key.kind, n = key.bits;
    const list = kind === 'rsa' ? RSA_SIZES : EC_SIZES;
    const exact = list.indexOf(n) >= 0;
    const table = E.SHOR_LOGICAL.rows;
    const anchor = exact ? n : nearest(kind, n);
    const aRow = table[rowFor(kind, anchor)];
    if (!aRow) return { ok: false, error: 'model-missing' };

    let qubits, qubitsBasis;
    if (exact && aRow.qubits) { qubits = aRow.qubits; qubitsBasis = 'table'; }
    else { qubits = qubitsClosed(kind, n); qubitsBasis = 'closed-form'; }
    let toffoli, toffoliBasis;
    if (exact && aRow.toffoli) { toffoli = aRow.toffoli; toffoliBasis = 'table'; }
    else { toffoli = aRow.toffoli * Math.pow(n / anchor, 3); toffoliBasis = 'scaled'; }

    const rsa2048 = table['RSA-2048'].toffoli;
    // A named curve the paper does not list can still share a tabulated field size; say so plainly
    // rather than letting the reader think the paper tabulated that curve.
    let sizeNote = null;
    if (kind === 'ec' && exact) {
      const tabulated = { 256: 'P-256', 384: 'P-384', 521: 'P-521' }[n];
      if (tabulated && key.curve && key.curve !== tabulated) {
        sizeNote = {
          ar: 'الورقة تجدول ' + tabulated + ' عند ' + n + ' بت. مفتاحك ' + key.curve + ' بالحجم نفسه، وينطبق عليه الصف نفسه لأن الكلفة تعتمد على حجم الحقل.',
          en: 'The paper tabulates ' + tabulated + ' at ' + n + ' bits. Your key is ' + key.curve + ', the same field size, so the same row applies: the cost depends on the field size.'
        };
      }
    }
    const phys = (kind === 'rsa' && n === 2048) ? E.SHOR_PHYSICAL.map(p => Object.assign({}, p, PHYS_CITE[p.id] || {})) : [];
    const strengthAlg = kind === 'rsa' ? 'RSA' : (/^(Ed25519|Ed448)$/.test(key.alg) ? key.alg : 'ECC');
    // SP 800-57 Table 2 has no row for every size; the strength function says whether it read a row,
    // interpolated between rows or extrapolated outside them, and the table says which
    const detail = kind === 'rsa' && E.rsaStrength ? E.rsaStrength(n) : null;
    const classical = detail ? detail.bits : (E.classicalStrength ? E.classicalStrength(strengthAlg, n) : 0);
    const classicalBasis = detail ? detail.basis : 'standard';
    // A size SP 800-57 Table 2 does not tabulate is shown as the bracket the table supports, never as a
    // single figure: the standard covers five RSA sizes and nothing between them.
    const classicalDisplay = !detail ? String(classical)
      : detail.basis === 'between-rows' ? classical + '\u2013' + detail.high
      : detail.basis === 'at-most' ? '\u2264 ' + detail.high
      : detail.basis === 'at-least' ? '\u2265 ' + classical
      : String(classical);
    const quantum = E.quantumStrength ? E.quantumStrength(strengthAlg, n) : 0;

    const rows = [
      { id: 'qubits', label: { ar: 'كيوبتات منطقية', en: 'Logical qubits' }, value: qubits, display: fmtInt(qubits), unit: { ar: 'كيوبت', en: 'qubits' }, basis: qubitsBasis, source: 'roetteler-2017' },
      { id: 'toffoli', label: { ar: 'بوابات Toffoli', en: 'Toffoli gates' }, value: toffoli, display: fmtSci(toffoli) + ' (' + fmtInt(toffoli) + ')', unit: { ar: 'بوابة', en: 'gates' }, basis: toffoliBasis, source: 'roetteler-2017' },
      { id: 'classical', label: { ar: 'القوة الكلاسيكية اليوم', en: 'Classical security today' }, value: classical, display: classicalDisplay, unit: { ar: 'بت', en: 'bits' }, basis: classicalBasis, source: 'sp800-57' },
      { id: 'quantum', label: { ar: 'القوة الفعلية كمّيًا', en: 'Quantum-effective strength' }, value: quantum, display: String(quantum), unit: { ar: 'بت', en: 'bits' }, basis: 'model', source: 'roetteler-2017' }
    ];
    phys.forEach((p, i) => {
      rows.push({ id: 'physical-qubits-' + i, label: { ar: 'كيوبتات فيزيائية (تقدير منشور)', en: 'Physical qubits (published estimate)' }, value: p.physicalQubits, display: Array.isArray(p.physicalQubits) ? p.physicalQubits[1] : p.physicalQubits, unit: { ar: 'كيوبت', en: 'qubits' }, basis: 'published', source: p.id });
      const tEn = Array.isArray(p.time) ? p.time[1] : p.time, tAr = Array.isArray(p.time) ? p.time[0] : p.time;
      rows.push({ id: 'physical-time-' + i, label: { ar: 'الزمن (تقدير منشور)', en: 'Time (published estimate)' }, value: tEn, display: tEn, displayAr: tAr, unit: { ar: 'زمن', en: 'time' }, basis: 'published', source: p.id });
    });

    const assumptions = [
      { ar: 'هذه تقديرات موارد لخوارزمية شور على حاسوب كمّي متسامح مع الأخطاء، وليست قياسًا ولا تنبؤًا بموعد.', en: 'These are resource estimates for Shor\'s algorithm on a fault-tolerant quantum computer: not a measurement and not a prediction of when one will exist.' },
      { ar: 'الكيوبتات المنطقية ليست كيوبتات فيزيائية. الكيوبت المنطقي مبني من آلاف الكيوبتات الفيزيائية بتصحيح الأخطاء، والبوابات هنا بوابات منطقية داخل الخوارزمية.', en: 'Logical qubits are not physical qubits. One logical qubit is built from thousands of physical ones through error correction, and the gate counts here are logical gates inside the algorithm.' },
      { ar: 'عدد البوابات ليس زمنًا. تحويله إلى ساعات يحتاج افتراضات عتاد (زمن دورة تصحيح الأخطاء، عدد مصانع الحالات السحرية) وهذه الصفحة لا تخترعها.', en: 'A gate count is not a runtime. Turning it into hours needs hardware assumptions (error-correction cycle time, number of magic-state factories) and this page does not invent them.' },
      { ar: 'النموذج المنشور يجدول أحجامًا محدودة فقط. لحجم غير مجدول تُحسب الكيوبتات من الصيغة المغلقة التي تعيد إنتاج كل صفوف الورقة، وتُقاس البوابات بتكعيب من أقرب صف مجدول؛ هذا الرقم مُعلَّم كـ«مُقاس» وليس رقم الورقة.', en: 'The published model tabulates only a few sizes. For a size it does not list, the qubit count comes from the closed form that reproduces every row of the paper, and the gate count is scaled cubically from the nearest tabulated row; that figure is marked "scaled" and is not the paper\'s number.' },
      { ar: 'التقديرات الفيزيائية (كيوبتات فيزيائية وزمن) منشورة لـ RSA-2048 فقط في هذا النموذج، ولكل منها افتراضات عتاد مذكورة. الصفحة لا تعمّمها على أحجام أخرى.', en: 'The physical estimates (physical qubits and time) are published for RSA-2048 only in this model, each with its own stated hardware assumptions. The page does not extrapolate them to other sizes.' },
      { ar: 'تقدير 2025 الفيزيائي دارة مختلفة عن دارة 2017: يستخدم نحو 1,537 كيوبتًا منطقيًا لا 4,098، ويدفع مقابل ذلك بوابات أكثر بثلاث مرات تقريبًا. لا تقسم الكيوبتات الفيزيائية على الكيوبتات المنطقية في هذا الجدول: الرقمان من دارتين مختلفتين، والناتج لا معنى له.', en: 'The 2025 physical estimate is a different circuit from the 2017 one: it uses about 1,537 logical qubits, not 4,098, and pays for that with roughly three times the Toffolis. Do not divide the physical qubits by the logical qubits in this table: the two numbers come from different circuits and the quotient means nothing.' },
      { ar: 'قوة RSA الكلاسيكية: SP 800-57 الجزء 1 الإصدار 5، الجدول 2 يجدول 1024 (≤80) و2048 (112) و3072 (128) و7680 (192) و15360 (256) بت فقط. الحجم بين صفين يُعرض كمدى بينهما (مثل 4096: من 128 إلى 192)، والحجم تحت الجدول أو فوقه كحد أعلى أو أدنى. لا يُطبع رقم واحد لحجم لا يغطيه المعيار: صيغة IG 7.5 التي يذكرها المعيار للحجوم غير المجدولة تُعطي 110 عند 2048 و263 عند 15360، فتخالف الجدول نفسه.', en: 'RSA classical strength: SP 800-57 Part 1 Rev. 5, Table 2 tabulates only 1024 (≤80), 2048 (112), 3072 (128), 7680 (192) and 15360 (256) bits. A size between two rows is shown as the range between them (4096: 128 to 192), and a size below or above the table as an upper or lower bound. No single figure is printed for a size the standard does not cover: the IG 7.5 formula the standard points to for unlisted sizes returns 110 at 2048 and 263 at 15360, disagreeing with the table it comes from.' },
      { ar: 'شور يكسر RSA وECDSA وEdDSA كليًا على حاسوب كهذا، فالقوة الفعلية كمّيًا صفر. لا يهاجم المفاتيح المتماثلة بالطريقة نفسها (جروفر ينصّفها) ولا يهاجم تشفير ما بعد الكمّي.', en: 'Shor breaks RSA, ECDSA and EdDSA completely on such a machine, so the quantum-effective strength is zero. It does not attack symmetric keys the same way (Grover halves them) and it does not attack post-quantum schemes.' },
      { ar: 'المفتاح يُقرأ داخل هذه الصفحة فقط: لا يُرفع ولا يُخزَّن ولا يُرسل. يُحفظ حجم المفتاح والخوارزمية وبصمة SHA-256 فقط للعرض.', en: 'The key is read inside this page only: not uploaded, stored or sent. Only the key size, the algorithm and a SHA-256 fingerprint are kept for display.' }
    ];

    // `short` is what the on-page table shows; the full citation is in `label`, in the sources list
    const SHORT = {
      'roetteler-2017': 'Roetteler et al., ASIACRYPT 2017, Table 2',
      'sp800-57': 'NIST SP 800-57 Rev. 5',
      'gidney-ekera-2019': 'Gidney & Eker\u00e5, Quantum 5 (2021)',
      'gidney-2025': 'Gidney, arXiv:2505.15917 (2025)'
    };
    const sources = [
      { id: 'roetteler-2017', label: MODEL_INFO.cite, short: SHORT['roetteler-2017'], url: MODEL_INFO.url, year: MODEL_INFO.year },
      { id: 'sp800-57', label: 'NIST SP 800-57 Part 1 Rev. 5, Table 2', short: SHORT['sp800-57'], url: 'https://doi.org/10.6028/NIST.SP.800-57pt1r5', year: 2020 }
    ];
    phys.forEach(p => sources.push({ id: p.id, label: p.cite, short: SHORT[p.id] || p.cite, url: p.url, year: p.year }));

    return {
      ok: true,
      tool: TOOL,
      key: { alg: key.alg, bits: key.bits, curve: key.curve || '', exponent: key.exponent, source: key.source, cn: key.cn || '', fingerprint: key.fingerprint, warnings: key.warnings || [] },
      estimate: {
        qubits, toffoli, qubitsBasis, toffoliBasis, anchor, anchorLabel: rowFor(kind, anchor),
        ratioToRsa2048: toffoli / rsa2048,
        physical: phys.map(p => ({
          id: p.id,
          qubits: Array.isArray(p.physicalQubits) ? p.physicalQubits[1] : p.physicalQubits,
          time: Array.isArray(p.time) ? p.time[1] : p.time,
          timeAr: Array.isArray(p.time) ? p.time[0] : p.time,
          // the model stores one assumption as [ar, en]; normalise to a pair so every list reads the same
          assumptions: [{ ar: p.assumptions[0], en: p.assumptions[1] }],
          cite: p.cite, url: p.url, year: p.year
        })),
        physicalNote: phys.length ? '' : 'no-published-physical',
        classical, classicalHigh: detail ? detail.high : classical, classicalBasis, quantum, rows, sizeNote,
        model: MODEL_INFO, assumptions, sources
      }
    };
  }

  // one call the UI uses: text or bytes in, a displayable result out
  function analyse(input) {
    let k;
    if (input && input.bytes) k = fromBytes(input.bytes, input.source || 'certificate');
    else k = fromText(input && input.text != null ? input.text : input);
    if (!k.ok) return k;
    return estimate(k);
  }

  // ---- exports: the same numbers, three ways, so the result can leave the page ----
  const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const pick = (o, lang) => (o && typeof o === 'object' ? (lang === 'ar' ? o.ar : o.en) : o);

  // the display strings stay as printed; these are the numbers a program can use
  function numericBound(v) {
    const s = String(v).replace(/,/g, '');
    const m = /^<\s*(\d+)$/.exec(s.trim());
    if (m) return { min: null, max: Number(m[1]), exclusiveMax: true };
    const n = Number(s);
    return isFinite(n) ? { min: n, max: n } : null;
  }
  function timeBound(v) {
    const s = String(v).trim(), m = /^<\s*(\d+)\s*(hour|day|week|month|year)s?$/i.exec(s);
    const unit = { hour: 3600, day: 86400, week: 604800, month: 2592000, year: 31536000 };
    if (m) return { maxSeconds: Number(m[1]) * unit[m[2].toLowerCase()], exclusiveMax: true };
    const h = /^(\d+)\s*hours?$/i.exec(s);
    return h ? { seconds: Number(h[1]) * 3600 } : null;
  }

  function toJSON(r) {
    return JSON.stringify({
      tool: r.tool, generated: new Date().toISOString(),
      key: r.key,
      estimate: {
        model: r.estimate.model, logicalQubits: r.estimate.qubits, qubitsBasis: r.estimate.qubitsBasis,
        toffoliGates: r.estimate.toffoli, toffoliBasis: r.estimate.toffoliBasis, scaledFrom: r.estimate.toffoliBasis === 'scaled' ? r.estimate.anchorLabel : null,
        ratioToRsa2048: Number(r.estimate.ratioToRsa2048.toPrecision(4)),
        classicalStrengthBits: r.estimate.classical, classicalStrengthHighBits: r.estimate.classicalHigh, classicalStrengthBasis: r.estimate.classicalBasis, quantumEffectiveStrengthBits: r.estimate.quantum,
        physical: r.estimate.physical.map(p => Object.assign({}, p, { bounds: numericBound(p.qubits), timeBounds: timeBound(p.time) })), physicalNote: r.estimate.physicalNote,
        rows: r.estimate.rows.map(x => ({ id: x.id, label: x.label.en, value: x.value, display: x.display, displayAr: x.displayAr, unit: x.unit.en, basis: x.basis, source: x.source })),
        assumptions: r.estimate.assumptions, sources: r.estimate.sources
      },
      disclaimer: 'Published resource estimates, not a measurement. Logical qubits are not physical qubits; a gate count is not a runtime.'
    }, null, 2);
  }
  function csvCell(v) {
    let s = String(v == null ? '' : v).replace(/\r?\n/g, ' ');
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    return /[",;]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
  }
  function toCSV(r, lang) {
    lang = lang === 'ar' ? 'ar' : 'en';
    const srcLabel = id => (r.estimate.sources.find(s => s.id === id) || {}).label || id;
    const basisText = b => ({
      table: lang === 'ar' ? 'مجدول في الورقة' : 'tabulated in the paper',
      interpolated: lang === 'ar' ? 'مستوفى بين الصفوف' : 'interpolated between the rows',
      'between-rows': lang === 'ar' ? 'بين صفّي الجدول 2 (مدى)' : 'between two Table 2 rows (range)',
      'at-most': lang === 'ar' ? 'حد أعلى: تحت أصغر صف في الجدول 2' : 'upper bound: below the smallest Table 2 row',
      'at-least': lang === 'ar' ? 'حد أدنى: فوق أكبر صف في الجدول 2' : 'lower bound: above the largest Table 2 row',
      standard: lang === 'ar' ? 'معيار NIST (مدى الجدول 2)' : 'NIST standard (Table 2 range)',
      nfs: lang === 'ar' ? 'نموذج NFS (ECRYPT)' : 'NFS cost model (ECRYPT)',
      'closed-form': lang === 'ar' ? 'صيغة مغلقة تعيد إنتاج صفوف الورقة' : 'closed form that reproduces the paper rows',
      scaled: lang === 'ar' ? 'مُقاس بتكعيب من ' + r.estimate.anchorLabel : 'scaled cubically from ' + r.estimate.anchorLabel,
      published: lang === 'ar' ? 'تقدير منشور' : 'published estimate',
      standard: lang === 'ar' ? 'معيار NIST' : 'NIST standard',
      model: lang === 'ar' ? 'نموذج شور' : 'Shor model'
    }[b] || b);
    const head = lang === 'ar'
      ? ['البند', 'القيمة', 'الوحدة', 'الأساس', 'المصدر']
      : ['Field', 'Value', 'Unit', 'Basis', 'Source'];
    const lines = [head.map(csvCell).join(',')];
    lines.push([lang === 'ar' ? 'الخوارزمية' : 'Algorithm', r.key.alg + (r.key.curve ? ' ' + r.key.curve : ''), '', '', ''].map(csvCell).join(','));
    lines.push([lang === 'ar' ? 'حجم المفتاح' : 'Key size', r.key.bits, 'bits', '', ''].map(csvCell).join(','));
    lines.push([lang === 'ar' ? 'بصمة المفتاح SHA-256' : 'Key fingerprint SHA-256', r.key.fingerprint, '', '', ''].map(csvCell).join(','));
    const disp = x => (lang === 'ar' && x.displayAr ? x.displayAr : x.display);
    r.estimate.rows.forEach(x => lines.push([pick(x.label, lang), disp(x), pick(x.unit, lang), basisText(x.basis), srcLabel(x.source)].map(csvCell).join(',')));
    if (Math.abs(Math.log10(r.estimate.ratioToRsa2048)) > 0.02) {
      lines.push([lang === 'ar' ? 'النسبة إلى RSA-2048' : 'Ratio to RSA-2048', ratioText(r.estimate.ratioToRsa2048), '', '', srcLabel('roetteler-2017')].map(csvCell).join(','));
    }
    lines.push('');
    r.estimate.assumptions.forEach((a, i) => lines.push(csvCell((lang === 'ar' ? 'افتراض ' : 'Assumption ') + (i + 1)) + ',' + csvCell(pick(a, lang))));
    lines.push('');
    lines.push(csvCell(lang === 'ar' ? 'هذه تقديرات منشورة وليست قياسًا.' : 'Published estimates, not a measurement.'));
    return '\ufeff' + lines.join('\r\n') + '\r\n';
  }
  function toHTML(r, lang) {
    lang = lang === 'ar' ? 'ar' : 'en';
    const t = (ar, en) => (lang === 'ar' ? ar : en);
    const srcLabel = id => (r.estimate.sources.find(s => s.id === id) || {}).label || id;
    const basisText = b => ({
      table: t('مجدول في الورقة', 'tabulated in the paper'),
      interpolated: t('مستوفى بين الصفوف', 'interpolated between the rows'),
      nfs: t('نموذج NFS (ECRYPT)', 'NFS cost model (ECRYPT)'),
      'closed-form': t('صيغة مغلقة تعيد إنتاج صفوف الورقة', 'closed form that reproduces the paper rows'),
      scaled: t('مُقاس بتكعيب من ' + r.estimate.anchorLabel, 'scaled cubically from ' + r.estimate.anchorLabel),
      published: t('تقدير منشور', 'published estimate'),
      standard: t('معيار NIST', 'NIST standard'),
      model: t('نموذج شور', 'Shor model')
    }[b] || b);
    const rows = r.estimate.rows.map(x => '<tr><td>' + esc(pick(x.label, lang)) + '</td><td dir="ltr" class="mono">' + esc(lang === 'ar' && x.displayAr ? x.displayAr : x.display) + '</td><td>' + esc(pick(x.unit, lang)) + '</td><td>' + esc(basisText(x.basis)) + '</td><td class="s">' + esc(srcLabel(x.source)) + '</td></tr>').join('');
    const assum = r.estimate.assumptions.map(a => '<li>' + esc(pick(a, lang)) + '</li>').join('');
    // the physical estimates carry hardware assumptions of their own; an export that drops them is not honest
    const physHtml = r.estimate.physical.length
      ? '<h2>' + esc(t('تقديرات فيزيائية منشورة', 'Published physical estimates')) + '</h2>' + r.estimate.physical.map(ph =>
        '<p><b>' + esc(ph.qubits) + ' ' + esc(t('كيوبتًا فيزيائيًا', 'physical qubits')) + ' · ' + esc(ph.time) + '</b><br><span class="s" dir="ltr">' + esc(ph.cite) + '</span></p>' +
        '<ul>' + ph.assumptions.map(a => '<li>' + esc(pick(a, lang)) + '</li>').join('') + '</ul>').join('')
      : '';
    const srcs = r.estimate.sources.map(s => '<li dir="ltr">' + esc(s.label) + ' — <span class="s">' + esc(s.url) + '</span></li>').join('');
    return '<!doctype html><html lang="' + lang + '" dir="' + (lang === 'ar' ? 'rtl' : 'ltr') + '"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'"><title>' +
      esc(t('تقدير كلفة كسر مفتاح — تحصين', 'Shor cost estimate for a key — Tahsin')) + '</title><style>' +
      'body{font-family:"Segoe UI",Tahoma,Arial,sans-serif;max-width:900px;margin:24px auto;padding:0 16px;color:#16202b;line-height:1.6}' +
      'h1{font-size:1.35rem;margin:0 0 4px}h2{font-size:1.05rem;margin:26px 0 8px}' +
      'table{border-collapse:collapse;width:100%;font-size:.9rem;margin:8px 0}th,td{border-bottom:1px solid #d8dee7;padding:7px 9px;text-align:start;vertical-align:top}' +
      'th{background:#f2f5f9;font-weight:600}.mono{font-family:ui-monospace,Menlo,Consolas,monospace}.s{font-size:.8rem;color:#5b6b80}' +
      '.k{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:8px 18px;font-size:.9rem;margin:10px 0}' +
      '.k b{display:block;font-size:.76rem;color:#5b6b80;font-weight:600}.warn{background:#fff4e5;border:1px solid #f0c58a;border-radius:8px;padding:10px 12px;font-size:.88rem;margin:12px 0}' +
      'ul{padding-inline-start:20px}li{margin:4px 0;font-size:.88rem}footer{margin-top:26px;border-top:1px solid #d8dee7;padding-top:10px;font-size:.78rem;color:#5b6b80}' +
      '</style></head><body><h1>' + esc(t('تقدير كلفة كسر هذا المفتاح بخوارزمية شور', 'What breaking this key with Shor\'s algorithm would cost')) + '</h1>' +
      '<p class="s">' + esc(t('تقديرات موارد منشورة، وليست قياسًا. أنشئت في المتصفح من مفتاح قدّمه المستخدم؛ لم يُرسل أي شيء.', 'Published resource estimates, not a measurement. Generated in the browser from a key the user supplied; nothing was sent.')) + '</p>' +
      '<div class="k"><div><b>' + esc(t('الخوارزمية', 'Algorithm')) + '</b>' + esc(r.key.alg + (r.key.curve ? ' ' + r.key.curve : '')) + '</div>' +
      '<div><b>' + esc(t('حجم المفتاح', 'Key size')) + '</b>' + esc(r.key.bits) + ' bits</div>' +
      '<div><b>' + esc(t('المصدر', 'Input')) + '</b>' + esc(r.key.source) + '</div>' +
      (r.key.cn ? '<div><b>CN</b>' + esc(r.key.cn) + '</div>' : '') +
      '<div><b>' + esc(t('بصمة SHA-256 للمفتاح', 'Key fingerprint SHA-256')) + '</b><span class="mono" dir="ltr">' + esc(r.key.fingerprint) + '</span></div></div>' +
      '<div class="warn">' + esc(t('هذه تقديرات كلفة على حاسوب كمّي متسامح مع الأخطاء. الكيوبتات المنطقية ليست فيزيائية، وعدد البوابات ليس زمنًا.', 'These are costs on a fault-tolerant quantum computer. Logical qubits are not physical qubits, and a gate count is not a runtime.')) + '</div>' +
      '<h2>' + esc(t('التقدير', 'The estimate')) + '</h2><table><thead><tr><th>' + esc(t('البند', 'Field')) + '</th><th>' + esc(t('القيمة', 'Value')) + '</th><th>' + esc(t('الوحدة', 'Unit')) + '</th><th>' + esc(t('الأساس', 'Basis')) + '</th><th>' + esc(t('المصدر', 'Source')) + '</th></tr></thead><tbody>' + rows + '</tbody></table>' +
      (Math.abs(Math.log10(r.estimate.ratioToRsa2048)) > 0.02 ? '<p class="s">' + esc(t('النسبة إلى تقدير RSA-2048: ', 'Ratio to the RSA-2048 estimate: ')) + esc(ratioText(r.estimate.ratioToRsa2048)) + '</p>' : '') +
      physHtml +
      '<h2>' + esc(t('الافتراضات', 'Assumptions')) + '</h2><ul>' + assum + '</ul>' +
      '<h2>' + esc(t('المصادر', 'Sources')) + '</h2><ul>' + srcs + '</ul>' +
      '<footer>' + esc(t('أُنشئ بواسطة تحصين، في المتصفح، ', 'Generated by Tahsin, in the browser, ')) + esc(new Date().toISOString()) + ' · tahsin-pqc.github.io/tahsin/quantum.html</footer></body></html>';
  }

  M.keycost = { analyse, fromText, fromBytes, estimate, toJSON, toCSV, toHTML, sha256, hex, MAX_BYTES, OID, CURVES, MODEL_INFO };
})(typeof window !== 'undefined' ? window : globalThis);
