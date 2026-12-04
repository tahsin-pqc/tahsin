// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
const test = require('node:test'), assert = require('node:assert');
const { M, read, run } = require('./helpers');
const P = M.parsers;
test('invalid JSON gives an error code', () => {
  const r = P.parseSource('{"bomFormat": "CycloneDX", '); assert.ok(r.errors.length || r.mode !== 'cbom');
});
test('empty input gives no items', () => { const r = P.parseSource(''); assert.equal(r.items.length, 0); });
test('private keys and passwords are refused', () => {
  const r = P.parseSource('-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----'); assert.ok(r.errors.length > 0); assert.equal(r.items.length, 0);
});
test('sample CBOM parses', () => { const r = P.parseSource(read('sample-cbom.json')); assert.equal(r.mode, 'cbom'); assert.ok(r.items.length > 0); });
test('sample scan parses', () => { assert.ok(P.parseSource(read('sample-scan.txt')).items.length > 0); });
test('unsupported CycloneDX version warns', () => {
  const r = P.parseSource(JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.2', components: [{ type: 'cryptographic-asset', name: 'RSA-2048' }] }));
  assert.ok(r.warnings.length > 0);
});
test('file limits', () => {
  assert.equal(P.checkFile({ name: 'a.json', size: 33 * 1024 * 1024 }), 'structured-too-large');
  assert.equal(P.checkFile({ name: 'a.json', size: 3 * 1024 * 1024 }), '');
  assert.equal(P.checkFile({ name: 'big.log', size: 5 * 1024 * 1024 * 1024 }), ''); // line-oriented files stream: no cap
  assert.equal(P.checkFile({ name: 'a.exe', size: 10 }), 'bad-type');
  assert.equal(P.checkFile({ name: 'a.json', size: 10, type: 'application/json' }), '');
});
test('item cap truncates', () => {
  const t = Array.from({ length: P.LIMITS.maxItems + 50 }, () => 'RSA-2048').join('\n');
  const r = P.parseSource(t); assert.ok(r.items.length <= P.LIMITS.maxItems);
});

test('plain list with a TLS line keeps every asset (no silent drop)', () => {
  const r = M.parsers.parseSource('RSA-1024\nAES-256\nECDSA P-256\nTLSv1.2');
  const names = r.items.map(i => i.text);
  for (const n of ['RSA-1024', 'AES-256', 'ECDSA P-256', 'TLSv1.2']) assert.ok(names.includes(n), n);
  assert.equal(run('RSA-1024\nAES-256\nECDSA P-256\nTLSv1.2').counts.P0, 1);
});

test('real TLS server config files are accepted, not refused as bad-type', () => {
  for (const n of ['nginx.conf','httpd.conf','openssl.cnf','server.cfg','app.yaml','settings.yml','php.ini','sshd_config','id_rsa.key']) assert.equal(P.checkFile({ name: n, size: 4096 }), '', n);
  const r = P.parseSource('ssl_protocols TLSv1.2 TLSv1.3;\nssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256;\nssl_ecdh_curve X25519:prime256v1;');
  assert.equal(r.mode, 'tls-config');
  const names = r.items.map(i => i.text);
  for (const n of ['TLSv1.2','TLSv1.3','ECDHE-ECDSA-AES128-GCM-SHA256','X25519']) assert.ok(names.includes(n), n);
});
test('a config file that contains a private key is still refused by the secret scan', () => {
  const r = P.parseSource('ssl_protocols TLSv1.3;\n-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----');
  assert.ok(r.errors.length > 0);
  assert.equal(r.items.length, 0);
});

test('plain prose is not turned into an asset (L4)', () => {
  const prose = 'The quick brown fox jumps over the lazy dog. This is ordinary English text about nothing in particular, repeated so it looks like a document body with no cryptography in it at all.';
  const r = P.parseSource(prose);
  assert.equal(r.items.length, 0);
  assert.ok(r.warnings.includes('no-recognised-algorithm'), JSON.stringify(r.warnings));
});
test('JSON leftovers and numbers are not assets (L4)', () => {
  for (const t of ['null', '[1,2,3]', 'true', '0.5', '{"a":1}']) {
    const r = P.parseSource(t);
    assert.equal(r.items.length, 0, t);
    assert.ok(r.warnings.length || r.errors.length, t);
  }
});
test('binary input is refused, not read as names (L4)', () => {
  const bin = Array.from({ length: 400 }, (_, i) => String.fromCharCode(i % 256)).join('');
  const r = P.parseSource(bin);
  assert.equal(r.items.length, 0);
  assert.ok(r.errors.includes('binary-input'), JSON.stringify(r.errors));
});
test('a list with some real names keeps them and says what it ignored (L4)', () => {
  const r = P.parseSource('RSA-2048\nnull\n[1,2,3]\nAES-128');
  assert.deepEqual(r.items.map(i => i.text), ['RSA-2048', 'AES-128']);
  assert.ok(r.warnings.includes('unrecognised-lines-ignored'));
});
test('a JSON array of names is read as names, not as raw JSON text (L4)', () => {
  const r = P.parseSource('["RSA-2048","ECDSA P-256"]');
  assert.deepEqual(r.items.map(i => i.text), ['RSA-2048', 'ECDSA P-256']);
});
test('ANSI colour codes are stripped before parsing (L4)', () => {
  const r = P.parseSource('\u001b[1;32m TLSv1.2 offered \u001b[0m\n\u001b[33mECDHE-RSA-AES256-GCM-SHA384\u001b[0m');
  const names = r.items.map(i => i.text);
  assert.ok(names.includes('TLSv1.2'), JSON.stringify(names));
  assert.ok(names.includes('ECDHE-RSA-AES256-GCM-SHA384'), JSON.stringify(names));
  assert.ok(!names.some(n => n.includes('\u001b')), JSON.stringify(names));
});
test('the new notice codes have both translations', () => {
  for (const c of ['binary-input', 'no-recognised-algorithm', 'unrecognised-lines-ignored']) {
    for (const l of ['ar', 'en']) assert.ok(M.report.issueText(c, l) && M.report.issueText(c, l) !== c, c + '/' + l);
  }
});

test('a JWT-only source reports its asset and no "no-assets" notice (L5)', () => {
  const tok = 'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlLXNpZ25hdHVyZS1zaWduYXR1cmUteHl6';
  const r = P.parseSource(tok);
  assert.equal(r.items.length, 1, JSON.stringify(r.items.map(i => i.text)));
  assert.ok(!r.warnings.includes('no-assets'), JSON.stringify(r.warnings));
  const a = M.analyze.analyze({ sources: [{ label: 'jwt', text: tok, life: 5 }] });
  assert.equal(a.issues.filter(i => i.code === 'no-assets').length, 0, JSON.stringify(a.issues));
  assert.ok(a.counts.total >= 1);
});
