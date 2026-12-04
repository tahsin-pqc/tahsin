// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Cipher-suite / signature-algorithm decomposition. Ported from tahsin-pro algorithms.py expand();
// expectations below were cross-checked against the Python original name by name.
const { M } = require('./helpers');
const { expand } = M.suites;
const assert = require('assert');
let n = 0; const t = (name, fn) => { fn(); n++; console.log('ok', name); };
const flat = s => expand(s).map(p => p[0] + ':' + p[1]).join(' ');

t('classic OpenSSL suite splits into kex, auth, bulk, hash', () => {
  assert.strictEqual(flat('ECDHE-RSA-AES256-GCM-SHA384'), 'ECDHE:kex RSA:signature AES-256:encryption SHA-384:hash');
});

t('IANA suite with static RSA marks RSA as key transport, not signature', () => {
  assert.strictEqual(flat('TLS_RSA_WITH_AES_128_CBC_SHA'), 'RSA:kex AES-128:encryption SHA-1:hash');
});

t('X.509 signature algorithm names split into signature + hash', () => {
  assert.strictEqual(flat('sha256WithRSAEncryption'), 'RSA:signature SHA-256:hash');
  assert.strictEqual(flat('md5WithRSAEncryption'), 'RSA:signature MD5:hash');
  assert.strictEqual(flat('ecdsa-with-SHA256'), 'ECDSA:signature SHA-256:hash');
});

t('TLS 1.3 suites: no kex token, AEAD is not a hash', () => {
  assert.strictEqual(flat('TLS_AES_256_GCM_SHA384'), 'AES-256:encryption SHA-384:hash');
  assert.strictEqual(flat('TLS_CHACHA20_POLY1305_SHA256'), 'CHACHA20:encryption SHA-256:hash');
});

t('Poly1305 is not reported as a hash (the Python original emitted a bogus component here)', () => {
  assert.strictEqual(flat('ECDHE-RSA-CHACHA20-POLY1305'), 'ECDHE:kex RSA:signature CHACHA20:encryption');
});

t('ephemeral DH and anonymous suites keep their kex', () => {
  assert.strictEqual(flat('DHE-RSA-AES128-SHA'), 'DHE:kex RSA:signature AES-128:encryption SHA-1:hash');
  assert.strictEqual(flat('ADH-AES256-SHA'), 'ADH:kex AES-256:encryption SHA-1:hash');
  assert.strictEqual(flat('DHE-DSS-AES256-SHA256'), 'DHE:kex DSA:signature AES-256:encryption SHA-256:hash');
});

t('no-kex OpenSSL names are static RSA key transport', () => {
  assert.strictEqual(flat('AES128-SHA'), 'RSA:kex AES-128:encryption SHA-1:hash');
  assert.strictEqual(flat('AES256-SHA256'), 'RSA:kex AES-256:encryption SHA-256:hash');
});

t('broken bulk ciphers are named, not swallowed', () => {
  assert.strictEqual(flat('DES-CBC3-SHA'), 'RSA:kex DES-CBC3:encryption SHA-1:hash');
  assert.strictEqual(flat('RC4-SHA'), 'RSA:kex RC4:encryption SHA-1:hash');
});

t('non-composite names come back untouched with no role', () => {
  assert.strictEqual(flat('RSA'), 'RSA:null');
  assert.strictEqual(flat('banana'), 'banana:null');
  assert.strictEqual(expand('').length, 1);
});

t('every component name classifies, and the suite components agree with the site classifier', () => {
  const parts = expand('ECDHE-RSA-AES128-GCM-SHA256');
  const cls = Object.fromEntries(parts.map(p => [p[0], M.core.classify(p[0]).status]));
  assert.strictEqual(cls.ECDHE, 'vulnerable');
  assert.strictEqual(cls.RSA, 'vulnerable');
  assert.strictEqual(cls['AES-128'], 'ok');
  assert.strictEqual(cls['SHA-256'], 'ok');
});

t('no component is empty and roles are from the fixed set', () => {
  const names = ['ECDHE-RSA-AES256-GCM-SHA384', 'TLS_RSA_WITH_AES_128_CBC_SHA', 'sha256WithRSAEncryption', 'TLS_AES_256_GCM_SHA384'];
  const ROLES = new Set(['kex', 'signature', 'encryption', 'hash', null]);
  for (const nm of names) for (const [c, r] of expand(nm)) { assert.ok(c && c.length, nm); assert.ok(ROLES.has(r), nm + ' -> ' + r); }
});

console.log(n + ' suite tests passed');

t('analysis attaches components and the static-RSA flag to suites', () => {
  const a = M.analyze.analyze({ sources: [{ label: 's', text: 'TLS_RSA_WITH_AES_128_CBC_SHA\nECDHE-RSA-AES256-GCM-SHA384', life: 10 }] });
  const st = a.list.find(g => /TLS_RSA/.test(g.text));
  const ep = a.list.find(g => /ECDHE/.test(g.text));
  assert.deepStrictEqual(st.parts.map(p => p.join(':')), ['RSA:kex', 'AES-128:encryption', 'SHA-1:hash']);
  assert.strictEqual(st.staticRsa, true);
  assert.strictEqual(!!ep.staticRsa, false);
  assert.deepStrictEqual(ep.parts.map(p => p.join(':')), ['ECDHE:kex', 'RSA:signature', 'AES-256:encryption', 'SHA-384:hash']);
});

t('report shows the component breakdown and the no-forward-secrecy note, in both languages', () => {
  const a = M.analyze.analyze({ sources: [{ label: 's', text: 'TLS_RSA_WITH_AES_128_CBC_SHA', life: 10 }] });
  for (const lang of ['ar', 'en']) {
    const h = M.report.report(a, lang, '2026-12-01');
    assert.ok(h.includes('RSA (') && h.includes('AES-128 (') && h.includes('SHA-1 ('), lang + ' components');
    assert.ok(/forward secrecy|سرية تقدمية/.test(h), lang + ' static RSA note');
  }
});
n += 2; console.log('ok analysis/report decomposition wiring');
