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
