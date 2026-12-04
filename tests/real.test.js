// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
const test = require('node:test'), assert = require('node:assert');
const { M, fs, path } = require('./helpers');
const fx = f => fs.readFileSync(path.join(__dirname, 'fixtures', f), 'utf8');
const an = f => M.analyze.analyze({ sources: [{ label: f, text: fx(f) }] });
const names = a => a.list.map(g => g.text);
test('every real fixture parses without crash or error', () => {
  for (const f of fs.readdirSync(path.join(__dirname, 'fixtures')).filter(x => !x.endsWith('.md') && fs.statSync(path.join(__dirname, 'fixtures', x)).isFile())) {
    const r = M.parsers.parseSource(fx(f)); if (/^apache-httpd-ssl/.test(f)) { assert.deepEqual(r.errors, ['secret'], f); continue; } /* refused on purpose, see confscan.test.js */ assert.deepEqual(r.errors, [], f); if (!/^(nmap-ullaakut|openssh-portable|nginx-default|haproxy-option|postfix-main)/.test(f)) assert.ok(r.items.length > 0, f); // those files hold no live crypto settings, so 0 items is correct (see nmap.test.js, confscan.test.js)
  }
});
test('testssl: protocols reported as "not offered" are not findings', () => {
  for (const f of ['testssl-example.com.json', 'testssl-example.com.txt']) {
    const n = names(an(f)); assert.ok(!n.includes('SSLv2'), f); assert.ok(!n.includes('SSLv3'), f);
    assert.ok(n.includes('TLSv1.0'), f); // offered (deprecated)
  }
});
test('testssl: hybrid X25519MLKEM768 is detected, non-crypto fields are not assets', () => {
  const a = an('testssl-example.com.json'); assert.ok(a.counts.hybrid > 0); assert.ok(!names(a).some(x => /TLS_extensions|session_ticket|timestamp/i.test(x)));
});
test('static RSA key exchange suites are quantum-vulnerable', () => {
  assert.equal(M.core.classify('AES128-SHA').status, 'vulnerable');
});
test('CBOMkit Keycloak: random key IDs are skipped, not classified', () => {
  const a = an('cbomkit-keycloak.json'); assert.ok(!names(a).some(x => /^(secret-)?key@/.test(x)));
  assert.ok(M.parsers.parseSource(fx('cbomkit-keycloak.json')).warnings.includes('key-material-skipped'));
  assert.ok(a.counts.weak >= 1); // SHA1
});
test('CycloneDX 1.7 certificate resolves relatedCryptographicAssets', () => {
  const a = an('cdx-valid-cryptography-certificate-1.7.json'); assert.equal(a.counts.review, 0); assert.ok(a.counts.vulnerable > 0);
});
test('CycloneDX 1.7 implementation: ML-KEM is pqc, ECDH is vulnerable', () => {
  const a = an('cdx-valid-cryptography-implementation-1.7.json'); assert.equal(a.counts.pqc, 1); assert.ok(a.counts.vulnerable >= 2);
});
test('openssl s_client: signature algorithm is not typed as a cipher suite', () => {
  const r = M.parsers.parseSource(fx('openssl-sclient-example.com.txt')); assert.ok(!r.items.some(i => /ecdsa-with/i.test(i.text) && i.type === 'cipher suite'));
});
