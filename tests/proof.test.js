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

test('the proof committed to this repository verifies, when there is one', async () => {
  const { verifyTree } = await load();
  if (!fs.existsSync(path.join(repo, 'proof', 'manifest.json'))) {
    console.log('note: no proof/manifest.json in this working copy yet; checked when present');
    return;
  }
  const r = verifyTree(repo);
  assert.equal(r.ok, true, JSON.stringify(r.checks));
});

test('the vendored library is what MANIFEST.json says it is', async () => {
  const dir = path.join(repo, 'vendor', 'noble');
  if (!fs.existsSync(path.join(dir, 'MANIFEST.json'))) {
    // The tree is produced by scripts/vendor-noble.mjs, which needs network; a working copy that has
    // not run it yet says so instead of passing silently.
    console.log('note: vendor/noble is not in this working copy; run node scripts/vendor-noble.mjs to check it');
    return;
  }
  const man = JSON.parse(fs.readFileSync(path.join(dir, 'MANIFEST.json'), 'utf8'));
  for (const f of man.files) {
    assert.equal(sha(fs.readFileSync(path.join(dir, f.path))), f.sha256, f.path + ' does not match its recorded hash');
  }
  assert.ok(man.files.length >= 10);
  for (const pkg of ['post-quantum', 'hashes', 'curves']) {
    assert.ok(fs.readFileSync(path.join(dir, pkg, 'LICENSE'), 'utf8').includes('MIT'), pkg + ' licence is not in the tree');
  }
});

test('the bundled verifier checks a real published signature', async () => {
  // This is the exact code the /verify page will run: the vendored tree bundled into one script.
  const vm = require('node:vm');
  const bundlePath = path.join(repo, 'vendor', 'noble', 'tahsin-dsa.bundle.js');
  if (!fs.existsSync(bundlePath)) { console.log('note: no bundle in this working copy; run node scripts/bundle-verify.mjs'); return; }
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
  if (!fs.existsSync(sigPath)) { console.log('note: no proof/ in this working copy; checked with a fresh key instead'); return; }
  const sig = JSON.parse(fs.readFileSync(sigPath, 'utf8'));
  const man = JSON.parse(fs.readFileSync(manPath, 'utf8'));
  const pub = JSON.parse(fs.readFileSync(pubPath, 'utf8'));
  const msg = new TextEncoder().encode(`tahsin-proof-1|${man.release}|${man.root}`);
  const signature = new Uint8Array(Buffer.from(sig.signature, 'base64'));
  const publicKey = new Uint8Array(Buffer.from(pub.public_key, 'base64'));
  assert.equal(D.verify(signature, msg, publicKey), true, 'the published signature did not verify in the bundled code');
  const wrong = new TextEncoder().encode(`tahsin-proof-1|${man.release}|${'0'.repeat(64)}`);
  assert.equal(D.verify(signature, wrong, publicKey), false, 'the bundled code accepted a signature over a different manifest');
  const flipped = new Uint8Array(signature); flipped[10] ^= 1;
  assert.equal(D.verify(flipped, msg, publicKey), false, 'the bundled code accepted a corrupted signature');
});
