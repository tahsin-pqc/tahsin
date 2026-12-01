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
