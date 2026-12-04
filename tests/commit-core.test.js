// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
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

// ---- what the signature covers, and checking a commitment without the page ----

async function signedDoc(records) {
  const t = await C.build(records);
  const g = C.aggregates(records, ['priority']);
  const k = await C.generateKey();
  return C.sign(C.statement({ root: t.root, count: t.count, fields: ['priority'], aggregates: g.counts, label: 'Review 2026', created: new Date().toISOString() }), k);
}

test('signedBytes covers every field except the signature, in canonical form', async () => {
  const doc = await signedDoc(rec(5));
  const bytes = C.signedBytes(doc);
  const stmt = Object.assign({}, doc); delete stmt.signature;
  assert.strictEqual(bytes, C.canonical(stmt));
  assert.ok(bytes.indexOf('"signature"') < 0);
  // field order in the object must not change the bytes
  const shuffled = {}; Object.keys(doc).reverse().forEach(k => { if (k !== 'signature') shuffled[k] = doc[k]; });
  assert.strictEqual(C.signedBytes(shuffled), bytes);
  // NFC: the same string in decomposed form hashes the same
  const a = { label: '\u00e9', count: 1 }, b = { label: 'e\u0301', count: 1 };
  assert.strictEqual(C.signedBytes(a), C.signedBytes(b));
});

test('verifyCommitment accepts a good document and reports every check', async () => {
  const doc = await signedDoc(rec(9));
  const r = await C.verifyCommitment(doc, { expectedKeyId: doc.signature.key_id });
  assert.ok(r.ok);
  assert.ok(r.checks.length >= 10);
  assert.ok(r.checks.every(c => c.ok));
  assert.strictEqual(r.keyId, doc.signature.key_id);
  assert.ok(r.bytes === C.signedBytes(doc));
});

test('verifyCommitment rejects tampering and names the check that failed', async () => {
  const doc = await signedDoc(rec(6));
  const bad = async (mutate) => { const d = JSON.parse(JSON.stringify(doc)); mutate(d); const r = await C.verifyCommitment(d); return { ok: r.ok, failed: r.checks.filter(c => !c.ok).map(c => c.id) }; };
  assert.deepStrictEqual(await bad(d => { d.root = '0'.repeat(64); }), { ok: false, failed: ['signature'] });
  assert.ok((await bad(d => { d.count = d.count + 1; })).failed.indexOf('aggregates-consistent') >= 0);
  assert.ok((await bad(d => { d.aggregates.priority.P1 = 999; })).failed.indexOf('aggregates-consistent') >= 0);
  assert.ok((await bad(d => { d.label = 'Something else'; })).failed.indexOf('signature') >= 0);
  assert.ok((await bad(d => { d.signature.sig = 'A'.repeat(86); })).failed.indexOf('signature') >= 0);
  assert.ok((await bad(d => { d.format = 'tahsin-commitment/2'; })).failed.indexOf('format') >= 0);
  assert.ok((await bad(d => { delete d.signature; })).failed.length >= 2);
});

test('a wrong expected key id fails the check even when the signature is valid', async () => {
  const doc = await signedDoc(rec(3));
  assert.ok((await C.verifyCommitment(doc, { expectedKeyId: doc.signature.key_id })).ok);
  const r = await C.verifyCommitment(doc, { expectedKeyId: 'ab'.repeat(32) });
  assert.strictEqual(r.ok, false);
  assert.deepStrictEqual(r.checks.filter(c => !c.ok).map(c => c.id), ['expected-key-id']);
});

test('groups smaller than 3 are reported, because they can point at one asset', async () => {
  const doc = await signedDoc([{ asset: 'a', priority: 'P1' }, { asset: 'b', priority: 'P1' }, { asset: 'c', priority: 'P1' }, { asset: 'd', priority: 'P1' }, { asset: 'e', priority: 'P2' }]);
  const r = await C.verifyCommitment(doc);
  assert.ok(r.ok);
  assert.ok(r.smallGroups.indexOf('priority = P2') >= 0);
  assert.ok(r.smallGroups.indexOf('priority = P1') < 0);
});

test('openssl checks the signature from the bytes, the DER signature and the PEM key alone', async () => {
  const { execFileSync } = require('child_process');
  const fs = require('fs'), os = require('os'), path = require('path');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tahsin-'));
  const doc = await signedDoc(rec(4));
  fs.writeFileSync(path.join(dir, 'bytes.txt'), C.signedBytes(doc));
  fs.writeFileSync(path.join(dir, 'sig.der'), C.sigToDer(doc.signature.sig));
  fs.writeFileSync(path.join(dir, 'pub.pem'), C.pubToPem(doc.signature.public_key));
  let out;
  try {
    out = execFileSync('openssl', ['dgst', '-sha256', '-verify', path.join(dir, 'pub.pem'), '-signature', path.join(dir, 'sig.der'), path.join(dir, 'bytes.txt')], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (e) { return; } // openssl not installed: the page-level check still covers the rest
  assert.ok(/Verified OK/.test(out));
  // one changed byte in the signed text must fail
  fs.writeFileSync(path.join(dir, 'bytes.txt'), C.signedBytes(doc).replace('"count":', '"count": '));
  assert.throws(() => execFileSync('openssl', ['dgst', '-sha256', '-verify', path.join(dir, 'pub.pem'), '-signature', path.join(dir, 'sig.der'), path.join(dir, 'bytes.txt')], { stdio: ['ignore', 'pipe', 'pipe'] }));
});

// ---- a post-quantum signature removed after signing ----
// The signed body keeps pq_signer_key_id while signature_pq is gone. The ECDSA signature still
// verifies (it never covered the missing signature), so without an explicit check the page said
// "Valid" and only the absence of a row hinted at it. That is the failure this tool exists to catch.
async function pqDeclaredDoc(records) {
  const t = await C.build(records);
  const k = await C.generateKey();
  const st = C.statement({ root: t.root, count: t.count, label: 'Review 2026', created: '2026-12-01T00:00:00.000Z' });
  st.pq_signer_key_id = 'cd'.repeat(32);
  return C.sign(st, k);
}

test('a commitment that names a PQ signer but carries no PQ signature fails, and says why', async () => {
  const doc = await pqDeclaredDoc(rec(4));
  assert.strictEqual(doc.signature_pq, undefined);
  const v = await C.verifySigned(doc);
  assert.strictEqual(v.ok, false);
  assert.strictEqual(v.reason, 'pq-stripped');
  const r = await C.verifyCommitment(doc);
  assert.strictEqual(r.ok, false);
  assert.deepStrictEqual(r.checks.filter(c => !c.ok).map(c => c.id), ['pq-present']);
  const row = r.checks.filter(c => c.id === 'pq-present')[0];
  assert.ok(row.detail.indexOf('cdcdcdcd') === 0, 'the row names the key ID the file declares');
});

test('the PQ-presence check does not fire on an ordinary ECDSA-only commitment', async () => {
  const doc = await signedDoc(rec(3));
  const r = await C.verifyCommitment(doc);
  assert.ok(r.ok);
  assert.ok(r.checks.every(c => c.id !== 'pq-present' || c.ok));
});

test('the expected key ID may be either the ECDSA key ID or the PQ signer key ID', async () => {
  const doc = await pqDeclaredDoc(rec(3));
  const r = await C.verifyCommitment(doc, { expectedKeyId: doc.signature.key_id });
  const row = r.checks.filter(c => c.id === 'expected-key-id')[0];
  assert.ok(row.ok, 'the ECDSA key ID still matches');
  // a recipient given the file's own pq_signer_key_id must not see a failed check
  const r2 = await C.verifyCommitment(doc, { expectedKeyId: 'CD'.repeat(32) });
  const row2 = r2.checks.filter(c => c.id === 'expected-key-id')[0];
  assert.ok(row2.ok, 'the PQ signer key ID matches, case-insensitively');
  assert.ok(/^PQ /.test(row2.detail), 'the row says which ID matched');
  const r3 = await C.verifyCommitment(doc, { expectedKeyId: 'ab'.repeat(32) });
  assert.strictEqual(r3.checks.filter(c => c.id === 'expected-key-id')[0].ok, false);
});
