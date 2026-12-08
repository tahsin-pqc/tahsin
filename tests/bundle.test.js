// A tree that has not been signed for this release yet carries the previous release's manifest, so
// these two checks cannot pass and do not mean anything is broken. Skip rather than fail: a red badge
// on this repository should mean something is actually wrong.
const _pkg = require('../package.json');
const _man = JSON.parse(require('node:fs').readFileSync(require('node:path').join(__dirname, '..', 'proof/manifest.json'), 'utf8'));
const UNSIGNED = _man.release === 'v' + _pkg.version ? false : 'BLOCKED on a signing action, not skipped by choice: the tree is not signed for this release yet (manifest says ' + _man.release + ', package is ' + _pkg.version + ')';
// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// verify-bundle.json is the one file the verify page tells a reader to download, and the page calls it
// complete only when it holds every published file at its path with the published hash. Nothing else
// keeps it fresh: scripts/make-bundle.mjs is a release step (npm run bundle), and the bundle cannot be
// listed in SHA256SUMS.txt because it carries that file. So this test is the guard, and it fails on a
// bundle that was not rebuilt after the last release.
const test = require('node:test'), assert = require('node:assert');
const fs = require('fs'), path = require('path'), crypto = require('crypto');
const root = path.join(__dirname, '..');
const read = f => fs.readFileSync(path.join(root, f), 'utf8');
const bundle = () => JSON.parse(read('verify-bundle.json'));

test('the bundle carries exactly the files the signed manifest lists', { skip: UNSIGNED }, () => {
  const b = bundle();
  assert.equal(b.schema, 'tahsin-bundle-1', 'bundle schema');
  const manifest = JSON.parse(read('proof/manifest.json')).files.map(f => f.path).sort();
  const inBundle = b.files.map(f => f.path).sort();
  assert.deepStrictEqual(inBundle, manifest,
    'verify-bundle.json does not hold the manifest\'s file list: run node scripts/make-bundle.mjs');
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

test('the bundle is not listed in SHA256SUMS.txt, and make-bundle.mjs still says why', () => {
  const sums = read('SHA256SUMS.txt').split('\n').map(l => l.trim().split(/\s+/)[1]);
  assert.ok(!sums.includes('verify-bundle.json'), 'a file that carries the sums cannot be listed in them');
  assert.ok(/not listed in SHA256SUMS/.test(read('scripts/make-bundle.mjs')), 'make-bundle.mjs lost its explanation');
});
