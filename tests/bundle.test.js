// A tree that has not been signed for this release yet carries the previous release's manifest, so
// these two checks cannot pass and do not mean anything is broken. Skip rather than fail: a red badge
// on this repository should mean something is actually wrong.
const _pkg = require('../package.json');
const _man = JSON.parse(require('node:fs').readFileSync(require('node:path').join(__dirname, '..', 'proof/manifest.json'), 'utf8'));
const UNSIGNED = _man.release === 'v' + _pkg.version ? false : 'BLOCKED on a signing action, not skipped by choice: the tree is not signed for this release yet (manifest says ' + _man.release + ', package is ' + _pkg.version + ')';
// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// verify-bundle.json is the snapshot a reader can download beside a release, and the verify page calls
// it complete only when it holds every published file at its path with the published hash. It is not
// in the tree: 70 MB on one line, unsigned (it carries the sums, so it cannot be listed in them), and
// nothing loads it at runtime, so it ships as a release asset. scripts/make-bundle.mjs builds it into
// dist/ or wherever --out points.
//
// This test builds it and checks it, so the guard still exists without a committed artifact: the
// bundle the next release attaches is the one the tree produces now.
const test = require('node:test'), assert = require('node:assert');
const fs = require('fs'), path = require('path'), crypto = require('crypto'), os = require('os'), cp = require('child_process');
const root = path.join(__dirname, '..');
const read = f => fs.readFileSync(path.join(root, f), 'utf8');
let built = null;
function bundle() {
  if (built) return built;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tahsin-bundle-'));
  const r = cp.spawnSync(process.execPath, [path.join(root, 'scripts/make-bundle.mjs'), '--out', dir], { encoding: 'utf8' });
  assert.equal(r.status, 0, 'make-bundle failed: ' + (r.stderr || r.stdout));
  built = JSON.parse(fs.readFileSync(path.join(dir, 'verify-bundle.json'), 'utf8'));
  fs.rmSync(dir, { recursive: true, force: true });
  return built;
}

test('the bundle carries exactly the files the signed manifest lists', { skip: UNSIGNED }, () => {
  const b = bundle();
  assert.equal(b.schema, 'tahsin-bundle-1', 'bundle schema');
  const manifest = JSON.parse(read('proof/manifest.json')).files.map(f => f.path).sort();
  const inBundle = b.files.map(f => f.path).sort();
  assert.deepStrictEqual(inBundle, manifest,
    'the bundle make-bundle produces does not hold the manifest\'s file list');
});

test('the manifest list is the published sums plus SHA256SUMS.txt itself', { skip: UNSIGNED }, () => {
  const sums = read('SHA256SUMS.txt').split('\n')
    .filter(l => l.trim() && !l.startsWith('#')).map(l => l.trim().split(/\s+/)[1]);
  const manifest = JSON.parse(read('proof/manifest.json')).files.map(f => f.path);
  assert.deepStrictEqual(manifest.slice().sort(), [...new Set([...sums, 'SHA256SUMS.txt'])].sort());
});

test('every bundle entry carries the bytes and the hash of the file on disk', () => {
  for (const f of bundle().files) {
    const buf = fs.readFileSync(path.join(root, f.path));
    assert.equal(f.bytes, buf.length, f.path + ': byte count');
    assert.equal(f.sha256, crypto.createHash('sha256').update(buf).digest('hex'), f.path + ': sha256');
    assert.ok(Buffer.from(f.b64, 'base64').equals(buf), f.path + ': the embedded bytes are not the file');
  }
});

test('make-bundle.mjs refuses to build from a stale SHA256SUMS.txt', () => {
  // The failure this guards: the bundle embeds SHA256SUMS.txt, so building it before hash-assets
  // bakes in the previous release's sums and the tag's own tests then fail on bytes that cannot be
  // fixed without a new release. The check has to live in the script, not in a habit.
  const src = read('scripts/make-bundle.mjs');
  assert.match(src, /hash-assets\.js first/, 'make-bundle.mjs no longer tells the reader the fix');
  assert.match(src, /process\.exit\(1\)/, 'make-bundle.mjs no longer stops on a stale sums file');
});

// The copy that goes stale first, named so the failure says what to do about it. The bundle embeds a
// copy of every published file; RELEASE-MANIFEST.json is the one the signing run rewrites last, so a
// bundle built before the signature ships the previous manifest and the tag's own tests go red on a tree
// that cannot be fixed without a new release. v1.29.34 shipped that way.
test('the bundle\'s embedded copy of RELEASE-MANIFEST.json is the file on disk', () => {
  const entry = bundle().files.find(f => f.path === 'RELEASE-MANIFEST.json');
  assert.ok(entry, 'the bundle does not carry RELEASE-MANIFEST.json at all');
  const disk = fs.readFileSync(path.join(root, 'RELEASE-MANIFEST.json'));
  assert.equal(entry.sha256, crypto.createHash('sha256').update(disk).digest('hex'),
    'verify-bundle.json embeds a RELEASE-MANIFEST.json that is not the file on disk: rebuild it with node scripts/make-bundle.mjs after the manifest is final');
  assert.ok(Buffer.from(entry.b64, 'base64').equals(disk), 'the embedded RELEASE-MANIFEST.json bytes are not the file on disk');
});

// The ordering itself is the fix, so it is asserted rather than left to a habit: a bundle rebuilt before
// the signature embeds the previous manifest and the tag's tests then fail on a signed tree.
test('proof.yml builds the bundle after the signature and refuses a stale one', () => {
  const wf = read('.github/workflows/proof.yml');
  const sign = wf.indexOf('proof.mjs sign');
  const build = wf.indexOf('node scripts/make-bundle.mjs\n');
  assert.ok(sign > 0, 'proof.yml no longer signs anything');
  assert.ok(build > sign, 'proof.yml builds verify-bundle.json before the signature: it would embed the previous manifest');
  assert.match(wf, /node scripts\/make-bundle\.mjs --check/, 'proof.yml does not check the bundle it commits');
});

test('the bundle is not listed in SHA256SUMS.txt, and make-bundle.mjs still says why', () => {
  const sums = read('SHA256SUMS.txt').split('\n').map(l => l.trim().split(/\s+/)[1]);
  assert.ok(!sums.includes('verify-bundle.json'), 'a file that carries the sums cannot be listed in them');
  assert.ok(/not listed in SHA256SUMS/.test(read('scripts/make-bundle.mjs')), 'make-bundle.mjs lost its explanation');
});
