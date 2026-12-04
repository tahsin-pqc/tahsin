// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
const test = require('node:test'), assert = require('node:assert');
const { M, run, read } = require('./helpers');
const pr = t => Object.fromEntries(run(t).list.map(g => [g.text, g.pr]));
test('SHA-1 and 3DES priority depends on usage context', () => {
  assert.equal(pr('sha1WithRSAEncryption')['sha1WithRSAEncryption'], 'P0');
  assert.equal(pr('TLS_RSA_WITH_3DES_EDE_CBC_SHA')['TLS_RSA_WITH_3DES_EDE_CBC_SHA'], 'P0');
  assert.equal(pr('SHA1')['SHA1'], 'P1'); assert.equal(pr('3DES')['3DES'], 'P1');
  assert.equal(pr('HMAC-SHA1')['HMAC-SHA1'], 'P3');
});
test('MD5, DES, RC4, SSLv3 and RSA-1024 stay P0 in any context', () => {
  const p = pr('MD5\nDES\nRC4\nSSLv3\nRSA-1024'); Object.values(p).forEach(v => assert.equal(v, 'P0'));
});
test('the P1 explanation says the usage context is unknown', () => {
  const g = run('SHA1').list[0]; assert.match(g.prWhy[1], /context is not stated/);
  assert.match(g.prWhy[0], /سياق الاستخدام غير محدد/, 'Arabic reason sits at index 0');
});
test('CBOM key material without an algorithm is listed as not interpreted', () => {
  const a = run(read('tests/fixtures/cbomkit-keycloak.json'));
  assert.ok(a.unparsed.length > 0); assert.ok(a.unparsed.every(u => u.src && u.reason));
  const md = M.report.report(a, 'en', '2026-12-01'); assert.match(md, /Not interpreted by the tool/);
});
test('report shows findings and unique rows separately, and a basis per result', () => {
  const html = M.report.report(run('RSA-2048\nRSA-2048\nMD5'), 'en', '2026-12-01');
  assert.match(html, /Unique assets \(from 3 raw findings, duplicates merged\)/); assert.match(html, /Basis:/);
  assert.match(M.report.report(run('RSA-2048'), 'ar', '2026-12-01'), /الأساس/);
});
test('a scan never writes file contents to localStorage (history keeps numbers only)', () => {
  const store = {}; const ls = { getItem: k => (k in store ? store[k] : null), setItem: (k, v) => { store[k] = String(v); }, removeItem: k => { delete store[k]; } };
  const marker = 'SECRET-MARKER-ASSET-NAME';
  const a = run('RSA-2048 ' + marker + '\nMD5'); const H = M.history;
  H.save(a, '2026-12-01', ls); assert.ok(H.KEY in store, 'history row was written');
  const all = JSON.stringify(store); assert.ok(!all.includes(marker)); assert.ok(!/RSA-2048|MD5/.test(all));
});
