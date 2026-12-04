// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// JWT / JWK audit tests. Rule: read the header alg, discard the token, never store any token material.
const { M } = require('./helpers');
const assert = require('assert');
let n = 0; const t = (name, fn) => { fn(); n++; console.log('ok', name); };
const P = M.parsers;

// Hand-built unsigned-style tokens for testing only (no real credentials).
const mk = alg => 'eyJ' + Buffer.from(JSON.stringify({ alg, typ: 'JWT' })).toString('base64url').slice(3) + '.eyJzdWIiOiJ0ZXN0In0.c2ln';
const JWT_RS = mk('RS256'), JWT_HS = mk('HS256'), JWT_NONE = mk('none'), JWT_BAD = 'eyJ4eHh4eHg.eyJub3QianNvbg.c2ln'; // base64url-shaped but the header is not JSON

t('JWT alg is audited and the token material is nowhere in the result', () => {
  const r = P.parseSource('Cipher suites and tokens\nRSA-2048\n' + JWT_RS + '\n' + JWT_RS + '\n' + JWT_HS);
  assert.ok(!r.errors.includes('secret'), 'JWTs are audited, not refused');
  const items = r.items;
  const rs = items.find(i => /JWT RS256/.test(i.text));
  const hs = items.find(i => /JWT HS256/.test(i.text));
  assert.ok(rs && hs, JSON.stringify(items.map(i => i.text)));
  assert.ok(rs.text.includes('RSA-SHA256 signature'));
  assert.ok(hs.text.includes('HMAC-SHA-256'));
  assert.ok(/2 token/.test(rs.where), 'two RS256 tokens counted: ' + rs.where);
  assert.ok(/discarded/.test(rs.where));
  const blob = JSON.stringify(r);
  assert.ok(!blob.includes('eyJzdWIiOiJ0ZXN0In0'), 'payload segment must not survive');
  assert.ok(!blob.includes('c2ln'), 'signature segment must not survive');
});

t('alg none is classified weak with the jwtnone rule', () => {
  const r = P.parseSource('Tokens\n' + JWT_NONE);
  const it = r.items.find(i => /none/.test(i.text));
  assert.ok(it, 'none item emitted');
  const c = M.core.classify(it.text);
  assert.strictEqual(c.status, 'weak');
  assert.ok(c.rules.map(r => r.id).includes('jwtnone'));
});

t('ES256/EdDSA map to ECC names; unknown algs come out for review', () => {
  assert.ok(P.jwsText('ES256').includes('ECDSA P-256'));
  assert.ok(P.jwsText('EdDSA').includes('Ed25519'));
  assert.strictEqual(P.jwsText('FOO9'), 'JWT FOO9');
  assert.strictEqual(M.core.classify(P.jwsText('FOO9')).status, 'review');
});

t('undecodable headers are counted, not crashed on', () => {
  const r = P.parseSource('Tokens\n' + JWT_BAD);
  const it = r.items.find(i => /unreadable/.test(i.text));
  assert.ok(it, JSON.stringify(r.items));
  assert.strictEqual(M.core.classify(it.text).status, 'review');
});

t('streaming reader audits JWTs identically to the whole-text path', () => {
  const text = 'Cipher\n' + JWT_RS + '\n' + JWT_NONE + '\nAES256-SHA';
  const a = P.textScan(text).map(i => i.text).sort();
  const s = P.createTextScan(); text.split('\n').forEach(l => s.push(l));
  const b = s.end().map(i => i.text).sort();
  assert.deepStrictEqual(b, a);
  assert.ok(a.some(x => /JWT RS256/.test(x)));
  assert.ok(a.some(x => /none/.test(x)));
});

t('JWKS files parse as public metadata with RSA bit length, key material never copied', () => {
  const n2048 = 'A'.repeat(342), n4096 = 'B'.repeat(683);
  const jwks = { keys: [
    { kty: 'RSA', n: n2048, e: 'AQAB', kid: 'k1' },
    { kty: 'RSA', n: n4096, e: 'AQAB' },
    { kty: 'EC', crv: 'P-256', x: 'xx', y: 'yy' },
    { kty: 'OKP', crv: 'Ed25519', x: 'xx' },
    { kty: 'oct', k: 'secret-material' }
  ] };
  const r = P.parseSource(JSON.stringify(jwks));
  assert.strictEqual(r.mode, 'jwks');
  const texts = r.items.map(i => i.text).sort();
  assert.deepStrictEqual(texts, ['JWK EC P-256', 'JWK Ed25519', 'JWK RSA 2048', 'JWK RSA 4096', 'JWK symmetric key (oct)'].sort());
  const blob = JSON.stringify(r);
  assert.ok(!blob.includes(n2048) && !blob.includes('AQAB') && !blob.includes('secret-material') && !blob.includes('k1'), 'no key material or kid in the result');
  assert.strictEqual(M.core.classify('JWK RSA 2048').status, 'vulnerable');
  assert.strictEqual(M.core.classify('JWK EC P-256').status, 'vulnerable');
  assert.strictEqual(M.core.classify('JWK symmetric key (oct)').status, 'review');
});

t('a lone JWK object parses too, and non-JWK JSON still hits the CBOM path', () => {
  const r = P.parseSource(JSON.stringify({ kty: 'EC', crv: 'P-384', x: 'a', y: 'b' }));
  assert.strictEqual(r.mode, 'jwks');
  assert.deepStrictEqual(r.items.map(i => i.text), ['JWK EC P-384']);
  const r2 = P.parseSource('{"keys":[1,2,3]}');
  assert.ok(r2.errors.includes('not-cyclonedx'), 'keys without kty is not JWKS');
});

t('a header whose base64url length is 2 mod 4 is still decoded (padding bug)', () => {
  // '==='.slice(2) is a single '=', which atob() refuses, so every header of this length used to be
  // counted as unreadable. The payload and signature are irrelevant to this test.
  const b64 = o => Buffer.from(JSON.stringify(o)).toString('base64url');
  let seen = 0;
  for (let i = 0; i < 40 && seen < 3; i++) {
    const h = b64({ alg: 'none', typ: 'JWT', jti: 'z'.repeat(i) });
    if (h.length % 4 !== 2) continue;
    seen++;
    assert.strictEqual(P.jwtAlgOf(h + '.e30.sig'), 'none', 'length ' + h.length);
    const r = P.parseSource('Tokens\n' + h + '.e30.sig');
    assert.ok(r.items.some(x => /JWT none/.test(x.text)), JSON.stringify(r.items));
  }
  assert.ok(seen > 0, 'found a header of that length');
});

t('a hostile line of "eyJ-" does not freeze the scan and says what it skipped', () => {
  const line = 'eyJ-'.repeat(256 * 1024); // 1 MB on one line
  const t0 = Date.now();
  const r = P.parseSource(line);
  const ms = Date.now() - t0;
  assert.ok(ms < 500, 'scan took ' + ms + ' ms');
  assert.ok(r.warnings.includes('jwt-scan-truncated'), JSON.stringify(r.warnings));
  // The streaming reader reports the same notice through the items it returns.
  const s = P.createTextScan(); s.push(line); const items = s.end();
  assert.ok((items.warnings || []).includes('jwt-scan-truncated'));
});


console.log(n + ' jwt/jwk tests passed');
