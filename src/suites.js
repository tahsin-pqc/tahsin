// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Cipher-suite / signature-algorithm decomposition (ported from tahsin-pro algorithms.py expand(),
// reviewed and tested there). Splits composite names into [(component, role)]:
//   ECDHE-RSA-AES256-GCM-SHA384  -> ECDHE(kex), RSA(signature), AES-256(encryption), SHA-384(hash)
//   TLS_RSA_WITH_AES_128_CBC_SHA -> RSA(kex), AES-128(encryption), SHA-1(hash)   [static RSA key transport]
//   sha256WithRSAEncryption      -> RSA(signature), SHA-256(hash)
(function (root) {
  const M = root.PQCM = root.PQCM || {};

  const KEX = { ECDHE: 1, DHE: 1, EDH: 1, ECDH: 1, DH: 1, ADH: 1, AECDH: 1 };
  const AUTH = { RSA: 1, ECDSA: 1, DSS: 1, DSA: 1 };
  const BULK_RE = /(AES-?(?:128|192|256)|3DES|DES-CBC3|DES|RC4|CHACHA20|CAMELLIA-?\d*|NULL|SEED|IDEA|ARIA)/;
  const SUITE_START = /^(ECDHE|DHE|EDH|ECDH|DH|ADH|AECDH|AES\d{3}|DES-CBC3|RC4|CAMELLIA\d*|SEED|IDEA)-/;

  function hashTok(tok) {
    if (tok === 'SHA') return 'SHA-1';
    if (tok === 'AEAD' || tok === '') return null;
    if (tok === 'MD5') return 'MD5';
    const m = /^SHA(\d+)$/.exec(tok);
    return m ? 'SHA-' + m[1] : null;
  }

  // Returns [[component, role|null], ...]; [[name, null]] when not composite.
  function expand(name) {
    const n = String(name || '').trim().toUpperCase();
    const flat = n.replace(/[-_]/g, '');
    let m = /^(SHA\d{1,3}|MD5)WITH(RSA|ECDSA|DSA)(ENCRYPTION)?$/.exec(flat);
    if (m) return [[m[2], 'signature'], [hashTok(m[1]), 'hash']];
    m = /^ECDSAWITH(SHA\d{1,3})$/.exec(flat);
    if (m) return [['ECDSA', 'signature'], [hashTok(m[1]), 'hash']];
    const iana = n.startsWith('TLS_') || n.startsWith('SSL_');
    if (!iana && !SUITE_START.test(n)) return [[name, null]];
    const toks = (iana ? n.slice(4) : n).split(/[-_]/);
    let head, tail;
    if (iana && toks.includes('WITH')) {
      const i = toks.indexOf('WITH');
      head = toks.slice(0, i); tail = toks.slice(i + 1);
    } else if (iana) {
      head = []; tail = toks; // TLS 1.3 style: kex comes from the group
    } else {
      let i = toks.findIndex(t => /^(AES|3DES|DES|RC4|CHACHA20|CAMELLIA|SEED|IDEA|ARIA|NULL)/.test(t));
      if (i < 0) i = toks.length;
      head = toks.slice(0, i); tail = toks.slice(i);
    }
    const out = [];
    let kexFound = false;
    for (const t of head) if (KEX[t]) { out.push([t === 'EDH' ? 'DHE' : t, 'kex']); kexFound = true; }
    for (const t of head) if (AUTH[t]) out.push([t === 'DSS' ? 'DSA' : t, kexFound ? 'signature' : 'kex']);
    if (!iana && !out.some(r => r[1] === 'kex')) out.push(['RSA', 'kex']); // OpenSSL naming: no kex token = static RSA
    const joined = tail.join('-');
    const bm = BULK_RE.exec(joined);
    if (bm) out.push([bm[1].replace(/^AES-?(\d+)$/, 'AES-$1'), 'encryption']);
    if (tail.length) { const h = hashTok(tail[tail.length - 1]); if (h) out.push([h, 'hash']); }
    const res = out.filter(r => r[0]);
    return res.length ? res : [[name, null]];
  }

  M.suites = { expand };
})(typeof window !== 'undefined' ? window : globalThis);
