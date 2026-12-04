// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The ML-DSA-65 path: the vendored bundle, the encoding a verifier outside the browser needs, the dual
// signature on a commitment, and the CSP hashes of the pages that carry it.
const test = require('node:test');
const assert = require('assert');
const fs = require('fs'), path = require('path'), vm = require('node:vm'), crypto = require('node:crypto');

const repo = path.join(__dirname, '..');
const bundlePath = path.join(repo, 'vendor', 'noble', 'tahsin-dsa.bundle.js');
const pqPath = path.join(repo, 'pqsign.js');
const hasBundle = fs.existsSync(bundlePath);

// Load the bundle and pqsign.js the way a page does: the bundle defines TAHSIN_DSA, pqsign reads it.
function load() {
  const ctx = vm.createContext({ TextEncoder, TextDecoder, Uint8Array, console, crypto: require('node:crypto').webcrypto,
    btoa: s => Buffer.from(s, 'binary').toString('base64'), atob: s => Buffer.from(s, 'base64').toString('binary') });
  vm.runInContext(fs.readFileSync(bundlePath, 'utf8'), ctx);
  ctx.module = { exports: {} };
  vm.runInContext(fs.readFileSync(pqPath, 'utf8'), ctx);
  const P = ctx.module.exports;
  // commit-core.js runs in this realm and looks for the same two globals a page provides.
  globalThis.TAHSIN_DSA = ctx.TAHSIN_DSA;
  globalThis.TahsinPQ = P;
  return P;
}

test('the vendored bundle defines the ML-DSA-65 primitives pqsign.js expects', { skip: !hasBundle && 'no bundle in this working copy; run node scripts/bundle-verify.mjs' }, () => {
  const P = load();
  assert.strictEqual(P.ALG, 'ML-DSA-65');
  assert.strictEqual(P.FIPS, 'FIPS 204');
  assert.ok(P.available(), 'TahsinPQ.available() is false with the bundle loaded');
});

test('key, signature and public key lengths are the FIPS 204 ML-DSA-65 sizes', { skip: !hasBundle && 'no bundle' }, () => {
  const P = load();
  const kp = P.keygen();
  assert.strictEqual(kp.publicKey.length, 1952);
  assert.strictEqual(kp.secretKey.length, 4032);
  const msg = new TextEncoder().encode('{"a":1}');
  assert.strictEqual(P.sign(msg, kp.secretKey).length, 3309);
});

test('a signature verifies over its own bytes and not over changed bytes', { skip: !hasBundle && 'no bundle' }, () => {
  const P = load();
  const kp = P.keygen();
  const msg = new TextEncoder().encode('{"root":"abc","count":3}');
  const sig = P.sign(msg, kp.secretKey);
  assert.strictEqual(P.verify(sig, msg, kp.publicKey), true);
  assert.strictEqual(P.verify(sig, new TextEncoder().encode('{"root":"abc","count":4}'), kp.publicKey), false);
  const bad = new Uint8Array(sig); bad[0] ^= 1;
  assert.strictEqual(P.verify(bad, msg, kp.publicKey), false);
  assert.strictEqual(P.verify(sig.subarray(0, 100), msg, kp.publicKey), false, 'a truncated signature must not verify');
});

test('the public key is a DER SubjectPublicKeyInfo for id-ml-dsa-65, and the PEM decodes to it', { skip: !hasBundle && 'no bundle' }, () => {
  const P = load();
  const kp = P.keygen();
  const der = P.spki(kp.publicKey);
  const hex = Buffer.from(der).toString('hex');
  assert.strictEqual(hex.slice(0, 8), '308207b2', 'SPKI header: SEQUENCE, 1974 bytes');
  assert.ok(hex.includes('0609608648016503040312'), 'OID 2.16.840.1.101.3.4.3.18 (id-ml-dsa-65)');
  assert.ok(hex.endsWith('038207a100' + Buffer.from(kp.publicKey).toString('hex')), 'BIT STRING wraps the key with a zero unused-bits byte');
  const pem = P.pem(kp.publicKey);
  assert.ok(/^-----BEGIN PUBLIC KEY-----\n/.test(pem));
  assert.ok(/-----END PUBLIC KEY-----\n$/.test(pem));
  assert.deepStrictEqual(new Uint8Array(Buffer.from(pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, ''), 'base64')), new Uint8Array(der));
  assert.throws(() => P.spki(new Uint8Array(10)), /not an ML-DSA-65 public key/);
});

test('the key ID is SHA-256 of the DER public key, so it names the bytes a verifier loads', { skip: !hasBundle && 'no bundle' }, async () => {
  const P = load();
  const kp = P.keygen();
  const want = crypto.createHash('sha256').update(Buffer.from(P.spki(kp.publicKey))).digest('hex');
  assert.strictEqual(await P.keyId(kp.publicKey), want);
});

test('a key file round-trips and is refused when it is not one', { skip: !hasBundle && 'no bundle' }, () => {
  const P = load();
  const kp = P.keygen();
  const back = P.readKeyFile(JSON.parse(JSON.stringify(P.keyFile(kp))));
  assert.deepStrictEqual(Buffer.from(back.secretKey), Buffer.from(kp.secretKey));
  assert.throws(() => P.readKeyFile({ format: 'nope' }), /not an ML-DSA key file/);
});

test('a commitment carries both signatures and needs both to pass', { skip: !hasBundle && 'no bundle' }, async () => {
  const P = load();
  const C = require(path.join(repo, 'commit-core.js'));
  const ecdsa = await C.generateKey();
  const pq = P.keygen();
  const stmt = C.statement({ root: 'a'.repeat(64), count: 3, fields: ['priority'], aggregates: { priority: { P1: 3 } }, label: 'test', created: '2026-12-03T00:00:00.000Z' });
  const doc = await C.sign(stmt, ecdsa, pq);
  assert.strictEqual(doc.signature.alg, 'ECDSA-P256-SHA256');
  assert.strictEqual(doc.signature_pq.alg, 'ML-DSA-65');
  assert.strictEqual(doc.signature_pq.key_id, await P.keyId(pq.publicKey));
  assert.strictEqual(doc.pq_signer_key_id, doc.signature_pq.key_id, 'the key ID is inside the signed statement');

  const ok = await C.verifySigned(JSON.parse(JSON.stringify(doc)));
  assert.strictEqual(ok.ok, true, 'both signatures verify');
  assert.strictEqual(ok.pq.ok, true);

  // the post-quantum signature is not decoration: changing it fails the document
  const tampered = JSON.parse(JSON.stringify(doc));
  const sig = Buffer.from(tampered.signature_pq.sig, 'base64'); sig[10] ^= 1;
  tampered.signature_pq.sig = sig.toString('base64');
  const bad = await C.verifySigned(tampered);
  assert.strictEqual(bad.ok, false);
  assert.strictEqual(bad.pq.ok, false);
  assert.strictEqual(bad.reason, 'pq');

  // and changing the statement fails both
  const changed = JSON.parse(JSON.stringify(doc));
  changed.count = 4;
  assert.strictEqual((await C.verifySigned(changed)).ok, false);
});

test('a commitment made before this feature, with one ECDSA signature, still verifies', { skip: !hasBundle && 'no bundle' }, async () => {
  const P = load();
  globalThis.TahsinPQ = P;
  const C = require(path.join(repo, 'commit-core.js'));
  const ecdsa = await C.generateKey();
  const stmt = C.statement({ root: 'b'.repeat(64), count: 1, fields: [], aggregates: {}, label: '', created: '2026-01-01T00:00:00.000Z' });
  const doc = await C.sign(stmt, ecdsa); // no PQ key: the old behaviour
  assert.strictEqual(doc.signature_pq, undefined);
  const v = await C.verifySigned(JSON.parse(JSON.stringify(doc)));
  assert.strictEqual(v.ok, true);
  assert.strictEqual(v.pq, null);
});

// A page whose CSP hash list is one script out of date does not fail loudly: the browser blocks the script
// and the page looks broken. This checks the two hand-written pages that carry the ML-DSA code.
test('every inline script in the pages that sign is allowed by that page\'s own CSP', () => {
  for (const f of ['evidence-pack.html', 'commitment.html', 'disclosure.html']) {
    const html = fs.readFileSync(path.join(repo, f), 'utf8');
    const csp = /<meta http-equiv="Content-Security-Policy" content="([^"]+)"/.exec(html);
    assert.ok(csp, f + ': no CSP meta');
    const list = /script-src ([^;"]*)/.exec(csp[1]);
    assert.ok(list, f + ': no script-src');
    const allowed = new Set(list[1].split(/\s+/).filter(h => h.startsWith("'sha256-")));
    const bodies = [...html.matchAll(/<script(?![^>]*\ssrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1]);
    assert.ok(bodies.length >= 3, f + ': expected the shared scripts plus the page logic');
    for (const b of bodies) {
      const h = "'sha256-" + crypto.createHash('sha256').update(b, 'utf8').digest('base64') + "'";
      assert.ok(allowed.has(h), f + ': an inline script is not in the CSP hash list (re-run the page build)');
    }
  }
});

test('the signing pages carry the ML-DSA code inline and no external script', () => {
  for (const f of ['evidence-pack.html', 'commitment.html', 'disclosure.html']) {
    const html = fs.readFileSync(path.join(repo, f), 'utf8');
    assert.ok(!/<script[^>]*\ssrc=/i.test(html), f + ': external script found');
    assert.ok(html.includes('globalThis.TAHSIN_DSA'), f + ': the ML-DSA bundle is not inlined');
    assert.ok(html.includes('TahsinPQ'), f + ': pqsign.js is not inlined');
  }
});

// ---- the evidence pack: a sealed pack carries both signatures, and a verifier needs both ----
function packPure(extra) {
  const html = fs.readFileSync(path.join(repo, 'evidence-pack.html'), 'utf8');
  const m = /\/\*PURE-BEGIN\*\/([\s\S]*?)\/\*PURE-END\*\//.exec(html);
  assert.ok(m, 'evidence-pack.html has no PURE block');
  const ctx = vm.createContext(Object.assign({ crypto: require('node:crypto').webcrypto, TextEncoder, atob, btoa,
    Uint8Array, JSON, Promise, Object, Array, String, Math, RegExp, console }, extra || {}));
  vm.runInContext(m[1], ctx);
  return ctx;
}
async function sealPack(ctx, P, withPq) {
  const STATE = { exposed: ['معرّض', 'Exposed'] };
  const core = ctx.buildCore({
    assets: [{ name: 'a-1', alg: 'RSA-2048', prio: 'P1', state: 'exposed', reg: 'none', sample: false, source: 'manual' }],
    regById: () => null, stateMap: STATE, stMap: { verified: ['قُرأ', 'Read'] }, checked: '2026-11-30',
    prevFp: null, nowIso: '2026-12-03T00:00:00.000Z', disclaimers: ['x'], sampleNotice: null
  });
  const canonical = JSON.stringify(core), data = new TextEncoder().encode(canonical);
  const subtle = crypto.webcrypto.subtle;
  const fp = Buffer.from(await subtle.digest('SHA-256', data)).toString('hex');
  const kp = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const jwk = await subtle.exportKey('jwk', kp.publicKey);
  const sig = Buffer.from(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, kp.privateKey, data)).toString('base64');
  const seal = { algorithm: 'SHA-256', fingerprint: fp, signature: { type: 'ECDSA P-256 / SHA-256', value: sig, public_key_jwk: jwk } };
  if (withPq) {
    const pq = P.keygen();
    seal.pq_signature = { type: 'ML-DSA-65 / FIPS 204', value: P.b64(P.sign(data, pq.secretKey)),
      public_key_b64: P.b64(pq.publicKey), public_key_pem: P.pem(pq.publicKey), key_id: await P.keyId(pq.publicKey) };
  }
  return { pack: core, canonical, seal };
}

test('a sealed pack with two signatures verifies only when both pass', { skip: !hasBundle && 'no bundle' }, async () => {
  const P = load();
  const ctx = packPure({ TahsinPQ: P });
  const good = await sealPack(ctx, P, true);
  const r = await ctx.verifyPackObject(JSON.parse(JSON.stringify(good)), crypto.webcrypto.subtle);
  assert.strictEqual(r.ok, true);
  assert.ok(r.pq && r.pq.ok, 'the ML-DSA signature was not checked');
  assert.strictEqual(r.pq.key_id, good.seal.pq_signature.key_id);

  // the post-quantum signature is not decoration: a changed one fails the pack
  const bad = JSON.parse(JSON.stringify(good));
  const raw = Buffer.from(bad.seal.pq_signature.value, 'base64'); raw[100] ^= 1;
  bad.seal.pq_signature.value = raw.toString('base64');
  const r2 = await ctx.verifyPackObject(bad, crypto.webcrypto.subtle);
  assert.strictEqual(r2.ok, false);
  assert.strictEqual(r2.reason, 'pq-signature');

  // a pack sealed before this feature, with one signature, still verifies and says so
  const one = await sealPack(ctx, P, false);
  const r3 = await ctx.verifyPackObject(JSON.parse(JSON.stringify(one)), crypto.webcrypto.subtle);
  assert.strictEqual(r3.ok, true);
  assert.strictEqual(r3.pq, null);
});

test('a pack whose ML-DSA code did not load is not reported as verified', { skip: !hasBundle && 'no bundle' }, async () => {
  const P = load();
  const sealed = await sealPack(packPure({ TahsinPQ: P }), P, true);
  const bare = packPure(); // no TahsinPQ in this page
  const r = await bare.verifyPackObject(JSON.parse(JSON.stringify(sealed)), crypto.webcrypto.subtle);
  assert.strictEqual(r.ok, false);
  assert.strictEqual(r.reason, 'pq-unavailable');
});

test('the pack says how to check its second signature, and the PEM it publishes names its key ID', { skip: !hasBundle && 'no bundle' }, async () => {
  const P = load();
  const ctx = packPure({ TahsinPQ: P });
  const sealed = await sealPack(ctx, P, true);
  const v = sealed.pack.verification;
  assert.ok(/ML-DSA-65/.test(v.signature_pq), 'the verification block does not describe the second signature');
  assert.ok(/openssl pkeyutl -verify/.test(v.offline_signature_pq), 'no command for an outside verifier');
  const pem = sealed.seal.pq_signature.public_key_pem;
  assert.ok(/^-----BEGIN PUBLIC KEY-----/.test(pem));
  const der = Buffer.from(pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, ''), 'base64');
  assert.strictEqual(crypto.createHash('sha256').update(der).digest('hex'), sealed.seal.pq_signature.key_id);
});

test('the recipient check on a dual-signed commitment has a row for each signature and the same signed bytes', { skip: !hasBundle && 'no bundle' }, async () => {
  const P = load();
  const C = require(path.join(repo, 'commit-core.js'));
  const ecdsa = await C.generateKey();
  const pq = P.keygen();
  const stmt = C.statement({ root: 'c'.repeat(64), count: 2, fields: [], aggregates: {}, label: 'x', created: '2026-12-03T00:00:00.000Z' });
  const doc = await C.sign(stmt, ecdsa, pq);
  const r = await C.verifyCommitment(JSON.parse(JSON.stringify(doc)));
  assert.strictEqual(r.ok, true);
  const ids = r.checks.map(c => c.id);
  assert.ok(ids.includes('signature'), 'no ECDSA row');
  assert.ok(ids.includes('signature-pq'), 'no ML-DSA row');
  assert.ok(r.checks.every(c => c.ok), 'a check failed: ' + JSON.stringify(r.checks.filter(c => !c.ok)));
  // the bytes a recipient is told to check outside the page are the statement as signed, without either signature
  const bytes = C.signedBytes(doc);
  const parsed = JSON.parse(bytes);
  assert.strictEqual(parsed.signature, undefined);
  assert.strictEqual(parsed.signature_pq, undefined);
  assert.strictEqual(parsed.pq_signer_key_id, doc.signature_pq.key_id);
});
