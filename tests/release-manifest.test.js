// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// RELEASE-MANIFEST.json is the release's own statement of what it contains: every published file with
// its SHA-256 and size, and the published files that are outside the signed set, each with its reason.
// It is generated before signing and is listed in SHA256SUMS.txt, so the signature covers it. These
// tests hold it to the tree, because a manifest that describes files the tree no longer has is worse
// than no manifest: it would be signed evidence of something untrue.
const test = require('node:test'), assert = require('node:assert');
const fs = require('fs'), path = require('path'), crypto = require('crypto'), os = require('os'), cp = require('child_process');
const ROOT = path.join(__dirname, '..');
const RM = JSON.parse(fs.readFileSync(path.join(ROOT, 'RELEASE-MANIFEST.json'), 'utf8'));
const sha256 = f => crypto.createHash('sha256').update(fs.readFileSync(path.join(ROOT, f))).digest('hex');
const sums = () => fs.readFileSync(path.join(ROOT, 'SHA256SUMS.txt'), 'utf8').split('\n')
  .filter(l => l.trim() && !l.startsWith('#')).map(l => l.trim().split(/\s+/)[1]);

test('RELEASE-MANIFEST.json is what scripts/make-release-manifest.mjs writes for this tree', () => {
  const out = path.join(os.tmpdir(), 'release-manifest-' + process.pid + '.json');
  try {
    cp.execFileSync(process.execPath, ['scripts/make-release-manifest.mjs'], {
      cwd: ROOT, env: { ...process.env, RELEASE_MANIFEST_OUT: out }, stdio: ['ignore', 'ignore', 'pipe'],
    });
    assert.equal(fs.readFileSync(out, 'utf8'), fs.readFileSync(path.join(ROOT, 'RELEASE-MANIFEST.json'), 'utf8'),
      'RELEASE-MANIFEST.json is not what the generator writes: run node scripts/make-release-manifest.mjs');
  } finally {
    if (fs.existsSync(out)) fs.unlinkSync(out);
  }
});

test('every file the release manifest lists is the file the tree ships', () => {
  const bad = [];
  for (const f of RM.files) {
    if (!fs.existsSync(path.join(ROOT, f.path))) { bad.push(f.path + ' is listed and missing'); continue; }
    const buf = fs.readFileSync(path.join(ROOT, f.path));
    if (buf.length !== f.bytes) bad.push(f.path + ' is ' + buf.length + ' bytes, the manifest says ' + f.bytes);
    if (sha256(f.path) !== f.sha256) bad.push(f.path + ' does not match its hash');
  }
  assert.deepEqual(bad, [], bad.join(' | '));
});

test('the release manifest lists exactly the signed set, less itself and SHA256SUMS.txt', () => {
  const listed = new Set(RM.files.map(f => f.path));
  const expect = sums().filter(p => p !== 'RELEASE-MANIFEST.json' && p !== 'SHA256SUMS.txt').sort();
  assert.deepEqual([...listed].sort(), expect, 'the release manifest and SHA256SUMS.txt describe different sets');
});

test('the release manifest is inside the signed set', () => {
  // If it were not in the sums, the signature would not cover the file that declares the set.
  assert.ok(sums().includes('RELEASE-MANIFEST.json'), 'SHA256SUMS.txt does not list RELEASE-MANIFEST.json');
  assert.ok(!sums().includes('SHA256SUMS.txt'), 'a list cannot list itself');
});

test('nothing declared outside the signed set is inside it', () => {
  const signed = new Set(sums());
  const wrong = RM.not_signed.filter(e => signed.has(e.path)).map(e => e.path);
  assert.deepEqual(wrong, [], 'declared not signed and listed in SHA256SUMS.txt: ' + wrong.join(', '));
  const noReason = RM.not_signed.filter(e => !e.reason || !e.path).map(e => e.path);
  assert.deepEqual(noReason, [], 'an exclusion without a written reason: ' + noReason.join(', '));
  const names = RM.not_signed.map(e => e.path);
  for (const p of ['verify.html', 'verify-offline/tahsin-verify.mjs', 'verify-offline/tahsin-verify.py', 'proof/manifest.json']) {
    assert.ok(names.includes(p), 'the scope does not name ' + p);
  }
});

test('the release manifest names this version and the root of its own list', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  assert.equal(RM.release, 'v' + pkg.version);
  assert.equal(RM.count, RM.files.length);
  assert.equal(RM.schema, 'tahsin-release-manifest-1');
  const rows = RM.files.map(f => ({ path: f.path, sha256: f.sha256, bytes: f.bytes }))
    .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  assert.equal(RM.root, crypto.createHash('sha256').update(JSON.stringify(rows)).digest('hex'));
});

test('the two files it cannot list are named with the reason', () => {
  const named = RM.not_listed_here.map(e => e.path);
  assert.deepEqual(named.sort(), ['RELEASE-MANIFEST.json', 'SHA256SUMS.txt']);
  for (const e of RM.not_listed_here) assert.ok(e.reason && e.reason.length > 20, e.path + ' has no written reason');
});
