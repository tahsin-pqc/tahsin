// Signed commitment and Selective disclosure: shared tree, proof and signature code.
const assert = require('assert');
const C = require('../commit-core.js');
const { test } = require('node:test');

const rec = n => Array.from({ length: n }, (_, i) => ({ asset: 'host-' + i + '.example', algorithm: i % 3 ? 'RSA-2048' : 'ECDHE-P256', priority: 'P' + (1 + i % 4) }));

test('known SHA-256 vector through the leaf and node encodings', async () => {
  const h = await C.sha256(new TextEncoder().encode('abc'));
  assert.strictEqual(C.hex(h), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  const salt = '00'.repeat(16);
  const l = await C.leafHash({ a: 1 }, salt);
  const manual = await C.sha256(Buffer.concat([Buffer.from([0]), Buffer.alloc(16), Buffer.from('{"a":1}')]));
  assert.strictEqual(C.hex(l), C.hex(manual));
});

test('every leaf proves for sizes 1..33, and verification rejects tampering', async () => {
  for (const n of [1, 2, 3, 4, 5, 7, 8, 9, 16, 17, 33]) {
    const t = await C.build(rec(n));
    assert.strictEqual(t.count, n);
    for (let i = 0; i < n; i++) {
      const p = await C.makeProof(t, i);
      assert.ok((await C.verifyProof(p, t.root)).ok, 'n=' + n + ' i=' + i);
    }
    const p = await C.makeProof(t, n - 1);
    const bad = JSON.parse(JSON.stringify(p)); bad.disclosed.record.priority = 'P9';
    assert.strictEqual((await C.verifyProof(bad, t.root)).ok, false);
    const wrongIdx = JSON.parse(JSON.stringify(p)); wrongIdx.index = (p.index + 1) % n;
    if (n > 1) assert.strictEqual((await C.verifyProof(wrongIdx, t.root)).ok, false);
    assert.strictEqual((await C.verifyProof(p, '0'.repeat(64))).ok, false);
  }
});

test('proof path length matches tree height and does not contain other records', async () => {
  const t = await C.build(rec(20));
  const p = await C.makeProof(t, 3);
  assert.ok(p.path.length <= C.height(20));
  const text = JSON.stringify(p);
  t.items.forEach((it, i) => { if (i !== 3) assert.ok(!text.includes(it.record.asset)); });
});

test('a truncated or extended path fails, and a different tree size fails', async () => {
  const t = await C.build(rec(10));
  const p = await C.makeProof(t, 4);
  const a = JSON.parse(JSON.stringify(p)); a.path.pop();
  const b = JSON.parse(JSON.stringify(p)); b.path.push('11'.repeat(32));
  const c = JSON.parse(JSON.stringify(p)); c.count = 11;
  for (const x of [a, b, c]) assert.strictEqual((await C.verifyProof(x, t.root)).ok, false);
});

test('root is independent of input order, but salts make two builds differ', async () => {
  const r = rec(6), salts = r.map((_, i) => i.toString(16).padStart(32, '0'));
  const a = await C.build(r, salts), b = await C.build(r.slice().reverse(), salts.slice().reverse());
  assert.strictEqual(a.root, b.root);
  const c = await C.build(r), d = await C.build(r);
  assert.notStrictEqual(c.root, d.root);
});

test('bundle round trip rebuilds the same root', async () => {
  const t = await C.build(rec(13));
  const b = JSON.parse(JSON.stringify(C.bundle(t, 'x')));
  const t2 = await C.treeFromBundle(b);
  assert.strictEqual(t2.root, t.root);
});

test('parseRecords: CSV with quotes, JSON, duplicates and empty rows', () => {
  const r = C.parseRecords('asset,note\r\n"a,b",hello\r\n"a,b",hello\r\n,\r\nc,"say ""hi"""\r\n');
  assert.strictEqual(r.records.length, 2);
  assert.deepStrictEqual(r.dropped, { empty: 1, duplicate: 1 });
  assert.strictEqual(r.records[1].note, 'say "hi"');
  assert.strictEqual(C.parseRecords('[{"a":1},{"a":2}]').records.length, 2);
  assert.strictEqual(C.parseRecords('not json {').error, 'csv-header');
  assert.strictEqual(C.parseRecords('[1,2]').error, 'json-shape');
  assert.strictEqual(C.parseRecords('').error, 'empty');
});

test('canonical form sorts keys and normalises unicode', () => {
  assert.strictEqual(C.canonical({ b: 1, a: { d: 1, c: 2 } }), '{"a":{"c":2,"d":1},"b":1}');
  assert.strictEqual(C.canonical({ k: 'e\u0301' }), C.canonical({ k: '\u00e9' }));
});

test('aggregates count and flag small buckets', () => {
  const g = C.aggregates(rec(9), ['priority']);
  assert.strictEqual(Object.values(g.counts.priority).reduce((a, b) => a + b, 0), 9);
  assert.strictEqual(g.small, true);
});

test('sign and verify a commitment; tampering with root, count or counts fails', async () => {
  const t = await C.build(rec(12));
  const ag = C.aggregates(rec(12), ['priority']);
  const st = C.statement({ root: t.root, count: t.count, fields: ['priority'], aggregates: ag.counts, label: 'sample', created: '2026-12-02T00:00:00Z' });
  const k = await C.generateKey();
  const doc = await C.sign(st, k);
  const v = await C.verifySigned(JSON.parse(JSON.stringify(doc)));
  assert.ok(v.ok && v.keyIdMatches);
  for (const f of [d => d.root = '0'.repeat(64), d => d.count = 13, d => d.aggregates.priority.P1 = 99, d => d.label = 'other']) {
    const d = JSON.parse(JSON.stringify(doc)); f(d);
    assert.strictEqual((await C.verifySigned(d)).ok, false);
  }
});

test('a key the user holds: PKCS#8 PEM and JWK import give the same key id', async () => {
  const k = await C.generateKey();
  const a = await C.importPrivate(k.pem), b = await C.importPrivate(JSON.stringify(k.jwk));
  assert.strictEqual(await C.keyId(a.jwk), await C.keyId(b.jwk));
  assert.strictEqual(await C.keyId(a.jwk), await C.keyId(k.jwk));
  await assert.rejects(() => C.importPrivate('nonsense'));
});

test('a key made with openssl signs and verifies', async () => {
  const { execSync } = require('child_process');
  let pem; try { pem = execSync('openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256', { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }); } catch (e) { return; }
  const k = await C.importPrivate(pem);
  const doc = await C.sign(C.statement({ root: '11'.repeat(32), count: 1 }), k);
  assert.ok((await C.verifySigned(doc)).ok);
});
