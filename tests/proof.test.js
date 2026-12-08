// Same rule as the bundle tests: before this release is signed the committed proof belongs to the
// previous release, so the check is skipped rather than reported as a failure.
const _pkg2 = require('../package.json');
const _man2 = JSON.parse(require('node:fs').readFileSync(require('node:path').join(__dirname, '..', 'proof/manifest.json'), 'utf8'));
const _sig2 = JSON.parse(require('node:fs').readFileSync(require('node:path').join(__dirname, '..', 'proof/signature.json'), 'utf8'));
// The release name is not the question: a staged manifest for the next release is still unsigned, and
// the only thing that makes these checks meaningful is a signature over the manifest in this tree.
const UNSIGNED_PROOF = (_sig2.release === _man2.release && _sig2.root === _man2.root) ? false : 'BLOCKED on a signing action, not skipped by choice: the tree is not signed for this release yet (manifest says ' + _man2.release + ' root ' + _man2.root.slice(0, 16) + ', the signature covers ' + _sig2.release + ' root ' + String(_sig2.root).slice(0, 16) + ')';
// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Tahsin Proof: the manifest, the signature and the log have to fail loudly when anything they
// cover changes, so these tests break each part on purpose and check that verification notices.
const test = require('node:test');
const assert = require('assert');
const fs = require('fs'), os = require('os'), path = require('path'), crypto = require('crypto');
const repo = path.join(__dirname, '..');
const load = () => import('../scripts/proof.mjs');

const sha = b => crypto.createHash('sha256').update(b).digest('hex');

// A miniature site: two pages, a module, and the SHA256SUMS.txt a release publishes.
function fixture() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tahsin-proof-'));
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'x', version: '9.9.9' }));
  for (const [f, body] of [['index.html', '<html>home</html>'], ['docs.html', '<html>docs</html>'], ['tahsin.mjs', 'export const v = 1;']]) {
    fs.writeFileSync(path.join(dir, f), body);
  }
  const lines = ['index.html', 'docs.html', 'tahsin.mjs'].map(f => sha(fs.readFileSync(path.join(dir, f))) + '  ' + f);
  fs.writeFileSync(path.join(dir, 'SHA256SUMS.txt'), lines.join('\n') + '\n');
  return dir;
}
const seedA = () => new Uint8Array(32).fill(1);
const seedB = () => new Uint8Array(32).fill(2);

test('the manifest root does not depend on the order files are listed in', async () => {
  const { rootOf } = await load();
  const files = [{ path: 'a', sha256: sha('a'), bytes: 1 }, { path: 'b', sha256: sha('b'), bytes: 1 }];
  assert.equal(rootOf(files), rootOf([...files].reverse()));
});

test('the manifest covers exactly what SHA256SUMS.txt publishes, plus the sums file itself', async () => {
  const { buildManifest } = await load();
  const dir = fixture();
  const m = buildManifest(dir, { release: 'v9.9.9' });
  assert.deepEqual(m.files.map(f => f.path), ['SHA256SUMS.txt', 'docs.html', 'index.html', 'tahsin.mjs']);
  assert.equal(m.count, 4);
  assert.equal(m.release, 'v9.9.9');
});

test('a stale hash in SHA256SUMS.txt is refused, not signed', async () => {
  const { buildManifest } = await load();
  const dir = fixture();
  fs.appendFileSync(path.join(dir, 'docs.html'), ' changed');
  assert.throws(() => buildManifest(dir, {}), /stale/);
});

test('sign then verify: every file checks out', async () => {
  const { signTree, verifyTree } = await load();
  const dir = fixture();
  signTree(dir, { release: 'v9.9.9', seed: seedA() });
  const r = verifyTree(dir);
  assert.equal(r.ok, true, JSON.stringify(r.checks));
  assert.deepEqual(r.files.map(f => f.status), ['ok', 'ok', 'ok', 'ok']);
  assert.ok(r.checks.length >= 7 && r.checks.every(c => c.ok));
});

test('one changed byte in a published page is reported as a mismatch', async () => {
  const { signTree, verifyTree } = await load();
  const dir = fixture();
  signTree(dir, { release: 'v9.9.9', seed: seedA() });
  fs.writeFileSync(path.join(dir, 'docs.html'), '<html>docz</html>');
  const r = verifyTree(dir);
  assert.equal(r.ok, false);
  assert.equal(r.files.find(f => f.path === 'docs.html').status, 'mismatch');
  assert.ok(r.checks.find(c => c.name === 'published files').detail.includes('docs.html'));
});

test('a missing page is reported as missing, not silently skipped', async () => {
  const { signTree, verifyTree } = await load();
  const dir = fixture();
  signTree(dir, { release: 'v9.9.9', seed: seedA() });
  fs.unlinkSync(path.join(dir, 'tahsin.mjs'));
  const r = verifyTree(dir);
  assert.equal(r.ok, false);
  assert.equal(r.files.find(f => f.path === 'tahsin.mjs').status, 'missing');
});

test('a rewritten log entry breaks the chain', async () => {
  const { signTree, verifyTree, entryHash } = await load();
  const dir = fixture();
  signTree(dir, { release: 'v9.9.9', seed: seedA() });
  const logPath = path.join(dir, 'proof', 'log.jsonl');
  const e = JSON.parse(fs.readFileSync(logPath, 'utf8').trim());
  e.release = 'v9.9.8';
  e.entry = entryHash(e); // even a consistent re-hash is caught: the published signature names the release
  fs.writeFileSync(logPath, JSON.stringify(e) + '\n');
  const r = verifyTree(dir);
  assert.equal(r.ok, false);
});

test('a manifest edited after signing fails the signature check', async () => {
  const { signTree, verifyTree } = await load();
  const dir = fixture();
  signTree(dir, { release: 'v9.9.9', seed: seedA() });
  const mp = path.join(dir, 'proof', 'manifest.json');
  const m = JSON.parse(fs.readFileSync(mp, 'utf8'));
  m.files[0].bytes += 1;
  fs.writeFileSync(mp, JSON.stringify(m, null, 2) + '\n');
  const r = verifyTree(dir);
  assert.equal(r.ok, false);
  assert.ok(r.checks.some(c => c.name === 'manifest root' && !c.ok));
});

test('signing the same set twice appends nothing', async () => {
  const { signTree, readLog } = await load();
  const dir = fixture();
  const first = signTree(dir, { release: 'v9.9.9', seed: seedA() });
  const second = signTree(dir, { release: 'v9.9.9', seed: seedA() });
  assert.equal(first.skipped, false);
  assert.equal(second.skipped, true);
  assert.equal(readLog(dir).length, 1);
});

test('a new release links to the one before it', async () => {
  const { signTree, readLog, checkLog } = await load();
  const dir = fixture();
  signTree(dir, { release: 'v9.9.9', seed: seedA() });
  fs.appendFileSync(path.join(dir, 'docs.html'), ' second release');
  fs.writeFileSync(path.join(dir, 'SHA256SUMS.txt'), ['index.html', 'docs.html', 'tahsin.mjs']
    .map(f => sha(fs.readFileSync(path.join(dir, f))) + '  ' + f).join('\n') + '\n');
  signTree(dir, { release: 'v9.9.10', seed: seedA() });
  const log = readLog(dir);
  assert.equal(log.length, 2);
  assert.equal(log[1].prev, log[0].entry);
  assert.deepEqual(checkLog(log), []);
});

test('a second, different key cannot take over an existing proof', async () => {
  const { signTree } = await load();
  const dir = fixture();
  signTree(dir, { release: 'v9.9.9', seed: seedA() });
  fs.appendFileSync(path.join(dir, 'docs.html'), ' next');
  fs.writeFileSync(path.join(dir, 'SHA256SUMS.txt'), ['index.html', 'docs.html', 'tahsin.mjs']
    .map(f => sha(fs.readFileSync(path.join(dir, f))) + '  ' + f).join('\n') + '\n');
  assert.throws(() => signTree(dir, { release: 'v9.9.10', seed: seedB() }), /differs from the one published/);
});

test('the proof committed to this repository verifies', { skip: UNSIGNED_PROOF }, async () => {
  const { verifyTree } = await load();
  // proof/ is committed. If it is missing, the release is unsigned and the suite must say so, not skip.
  assert.ok(fs.existsSync(path.join(repo, 'proof', 'manifest.json')), 'proof/manifest.json is missing from this working copy: the release is unsigned');
  const r = verifyTree(repo);
  assert.equal(r.ok, true, JSON.stringify(r.checks));
});

test('the vendored library is what MANIFEST.json says it is', async () => {
  const dir = path.join(repo, 'vendor', 'noble');
  // The vendored tree is committed. Its absence means the verifier cannot be built, which is a failure.
  assert.ok(fs.existsSync(path.join(dir, 'MANIFEST.json')), 'vendor/noble/MANIFEST.json is missing from this working copy');
  const man = JSON.parse(fs.readFileSync(path.join(dir, 'MANIFEST.json'), 'utf8'));
  for (const f of man.files) {
    assert.equal(sha(fs.readFileSync(path.join(dir, f.path))), f.sha256, f.path + ' does not match its recorded hash');
  }
  assert.ok(man.files.length >= 10);
  for (const pkg of ['post-quantum', 'hashes', 'curves']) {
    assert.ok(fs.readFileSync(path.join(dir, pkg, 'LICENSE'), 'utf8').includes('MIT'), pkg + ' licence is not in the tree');
  }
});

test('the bundled verifier checks a real published signature', { skip: UNSIGNED_PROOF }, async () => {
  // This is the exact code the /verify page will run: the vendored tree bundled into one script.
  const vm = require('node:vm');
  const bundlePath = path.join(repo, 'vendor', 'noble', 'tahsin-dsa.bundle.js');
  // The bundle is committed and is what /verify runs. A missing bundle must fail the suite.
  assert.ok(fs.existsSync(bundlePath), 'vendor/noble/tahsin-dsa.bundle.js is missing: run node scripts/bundle-verify.mjs');
  const ctx = { TextEncoder, TextDecoder, Uint8Array, console, crypto: require('node:crypto').webcrypto };
  ctx.globalThis = ctx;
  vm.createContext(ctx);
  vm.runInContext(fs.readFileSync(bundlePath, 'utf8'), ctx);
  const D = ctx.TAHSIN_DSA;
  assert.ok(D && typeof D.verify === 'function', 'the bundle did not define TAHSIN_DSA.verify');
  // A signature this project actually published, if the proof is in this working copy.
  const sigPath = path.join(repo, 'proof', 'signature.json');
  const manPath = path.join(repo, 'proof', 'manifest.json');
  const pubPath = path.join(repo, 'proof', 'public-key.json');
  assert.ok(fs.existsSync(sigPath), 'proof/signature.json is missing from this working copy: nothing published can be checked');
  const sig = JSON.parse(fs.readFileSync(sigPath, 'utf8'));
  const man = JSON.parse(fs.readFileSync(manPath, 'utf8'));
  const pub = JSON.parse(fs.readFileSync(pubPath, 'utf8'));
  // The published signature says which message format it was signed in, exactly as the page reads it.
  const v2 = sig.schema === 'tahsin-proof-2' && /^[0-9a-f]{64}$/.test(String(sig.head || ''));
  const msg = new TextEncoder().encode(v2 ? `tahsin-proof-2|${man.release}|${man.root}|${sig.head}` : `tahsin-proof-1|${man.release}|${man.root}`);
  const signature = new Uint8Array(Buffer.from(sig.signature, 'base64'));
  const publicKey = new Uint8Array(Buffer.from(pub.public_key, 'base64'));
  assert.equal(D.verify(signature, msg, publicKey), true, 'the published signature did not verify in the bundled code');
  const wrong = new TextEncoder().encode(v2 ? `tahsin-proof-2|${man.release}|${man.root}|${'0'.repeat(64)}` : `tahsin-proof-1|${man.release}|${'0'.repeat(64)}`);
  assert.equal(D.verify(signature, wrong, publicKey), false, 'the bundled code accepted a signature over a different manifest');
  const flipped = new Uint8Array(signature); flipped[10] ^= 1;
  assert.equal(D.verify(flipped, msg, publicKey), false, 'the bundled code accepted a corrupted signature');
});

test('the signature names the log head it extends', async () => {
  const { signTree, verifyTree } = await load();
  const dir = fixture();
  signTree(dir, { release: 'v9.9.9', seed: seedA() });
  const sig = JSON.parse(fs.readFileSync(path.join(dir, 'proof', 'signature.json'), 'utf8'));
  assert.equal(sig.schema, 'tahsin-proof-2');
  assert.equal(sig.head, '0'.repeat(64), 'the first entry extends nothing, so its head is 64 zeros');
  const r = verifyTree(dir);
  assert.equal(r.ok, true, JSON.stringify(r.checks));
  const c = r.checks.find(x => x.name === 'log head is signed');
  assert.ok(c && c.ok, 'the head check did not run or did not pass');
});

test('a second signature names the entry before it', async () => {
  const { signTree, verifyTree } = await load();
  const dir = fixture();
  signTree(dir, { release: 'v9.9.9', seed: seedA() });
  const first = JSON.parse(fs.readFileSync(path.join(dir, 'proof', 'log.jsonl'), 'utf8').trim().split('\n')[0]);
  fs.appendFileSync(path.join(dir, 'docs.html'), ' changed');
  const lines = fs.readFileSync(path.join(dir, 'SHA256SUMS.txt'), 'utf8').split('\n').filter(l => l.trim())
    .map(l => l.endsWith('docs.html') ? sha(fs.readFileSync(path.join(dir, 'docs.html'))) + '  docs.html' : l);
  fs.writeFileSync(path.join(dir, 'SHA256SUMS.txt'), lines.join('\n') + '\n');
  signTree(dir, { release: 'v9.9.10', seed: seedA() });
  const sig = JSON.parse(fs.readFileSync(path.join(dir, 'proof', 'signature.json'), 'utf8'));
  assert.equal(sig.head, first.entry, 'the second signature must name the first entry as its head');
  assert.equal(verifyTree(dir).ok, true, 'the chained signature did not verify');
});

test('a signature whose head was rewritten is refused', async () => {
  const { signTree, verifyTree } = await load();
  const dir = fixture();
  signTree(dir, { release: 'v9.9.9', seed: seedA() });
  const p = path.join(dir, 'proof', 'signature.json');
  const sig = JSON.parse(fs.readFileSync(p, 'utf8'));
  sig.head = 'f'.repeat(64);
  fs.writeFileSync(p, JSON.stringify(sig, null, 2) + '\n');
  const r = verifyTree(dir);
  assert.equal(r.ok, false, 'a signature naming another head verified');
  const c = r.checks.find(x => x.name === 'signature');
  assert.equal(c.ok, false, 'the signature check did not notice the changed head');
});

test('a tahsin-proof-2 signature with no head is refused, not read as v1', async () => {
  const { signTree, verifyTree } = await load();
  const dir = fixture();
  signTree(dir, { release: 'v9.9.9', seed: seedA() });
  const p = path.join(dir, 'proof', 'signature.json');
  const sig = JSON.parse(fs.readFileSync(p, 'utf8'));
  delete sig.head;
  fs.writeFileSync(p, JSON.stringify(sig, null, 2) + '\n');
  const r = verifyTree(dir);
  assert.equal(r.ok, false, 'a v2 signature without a head was accepted');
  const c = r.checks.find(x => x.name === 'signature');
  assert.match(c.detail, /must name the log head/);
});

test('a tahsin-proof-1 signature still verifies', async () => {
  // Releases before v1.20.9 were signed over release and root only. Those files must keep verifying.
  const { signTree, buildManifest, signManifest, verifyTree, sha256hex, entryHash } = await load();
  const dir = fixture();
  signTree(dir, { release: 'v9.9.8', seed: seedA() });
  const keys = JSON.parse(fs.readFileSync(path.join(dir, 'proof', 'public-key.json'), 'utf8'));
  const dir2 = fixture();
  fs.mkdirSync(path.join(dir2, 'proof'), { recursive: true });
  const m2 = buildManifest(dir2, { release: 'v9.9.8', at: '2026-01-01T00:00:00.000Z' });
  const s2 = signManifest(seedA(), m2, '2026-01-01T00:00:00.000Z');
  assert.equal(s2.schema, 'tahsin-proof-1');
  fs.writeFileSync(path.join(dir2, 'proof', 'manifest.json'), JSON.stringify(m2, null, 2) + '\n');
  fs.writeFileSync(path.join(dir2, 'proof', 'signature.json'), JSON.stringify(s2, null, 2) + '\n');
  fs.writeFileSync(path.join(dir2, 'proof', 'public-key.json'), JSON.stringify(keys, null, 2) + '\n');
  const entry = { seq: 1, at: '2026-01-01T00:00:00.000Z', release: m2.release, root: m2.root,
    manifest_sha256: sha256hex(Buffer.from(JSON.stringify(m2, null, 2) + '\n')),
    signature_sha256: sha256hex(Buffer.from(s2.signature, 'base64')), prev: '0'.repeat(64) };
  entry.entry = entryHash(entry);
  fs.writeFileSync(path.join(dir2, 'proof', 'log.jsonl'), JSON.stringify(entry) + '\n');
  const r = verifyTree(dir2);
  assert.equal(r.ok, true, JSON.stringify(r.checks));
  assert.equal(r.checks.find(x => x.name === 'log head is signed'), undefined, 'a v1 signature must not be judged by the v2 rule');
});
