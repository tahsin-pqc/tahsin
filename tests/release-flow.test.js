// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The site deploys main, so main is the deploy switch. These tests hold the release flow to the rule
// that closed v1.29.39's window: unsigned work waits on a release branch, the signature comes first,
// and main receives the signed tree in one merge. A workflow edited back to pushing main directly
// would reopen the window silently, so the shape is asserted here rather than described in a document.
const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const read = f => fs.readFileSync(path.join(ROOT, f), 'utf8');
const proof = read('.github/workflows/proof.yml');
const at = needle => {
  const i = proof.indexOf(needle);
  assert.ok(i >= 0, 'proof.yml no longer contains: ' + needle);
  return i;
};

test('proof.yml signs on a release branch, not on main', () => {
  assert.ok(/ref: \$\{\{ inputs\.branch \|\| format\('release\/\{0\}', inputs\.version\) \}\}/.test(proof),
    'the checkout does not name the release branch: a release prepared on main is served before it is signed');
  assert.ok(proof.includes('RELEASE_BRANCH:'), 'the workflow does not define the branch it signs on');
  assert.ok(proof.includes('git push origin "HEAD:${{ env.RELEASE_BRANCH }}"'),
    'the signing commit is not pushed to the release branch');
});

test('the checkout keeps the history the merge needs', () => {
  // A shallow clone made the signed commit and main look unrelated, and git refused the merge on
  // v1.29.40's first attempt ("refusing to merge unrelated histories").
  assert.ok(/fetch-depth:\s*0/.test(proof), 'the checkout is shallow, so the merge step cannot find the shared history');
});

test('the signing commit reaches main only by a merge, after the signature', () => {
  const signed = at('Sign the published pages with ML-DSA-65');
  const pushBranch = at('git push origin "HEAD:${{ env.RELEASE_BRANCH }}"');
  const merge = at('git merge --no-ff');
  const pushMain = at('git push origin main');
  assert.ok(pushBranch > signed, 'the branch push comes before the commit it should carry');
  assert.ok(merge > pushBranch, 'main is merged before the signed commit is pushed to the branch');
  assert.ok(pushMain > merge, 'main is pushed before the merge that builds it');
  // A fast-forward cannot work: main may hold readiness commits that the branch never saw, and a
  // rebase would rewrite the commit that was just signed.
  assert.ok(!/git merge --ff-only/.test(proof), 'the merge is a fast-forward, which fails when main moved');
});

test('check-served still runs, and now after the merge that deploys', () => {
  const merge = at('git merge --no-ff');
  const check = at('Check the served set against the signed manifest');
  assert.ok(check > merge, 'check-served runs before the merge, so it would check the previous release');
  // It must stay the real check: ask the live site, not the repository, and fail when they disagree.
  assert.ok(proof.includes('node scripts/check-served.mjs'), 'check-served no longer runs in the workflow');
  assert.ok(proof.includes('the served set never matched the manifest'), 'check-served no longer fails loudly');
});

test('a push to main is refused unless the tree it leaves is signed', () => {
  const guard = read('.github/workflows/main-is-signed.yml');
  assert.ok(/branches: \[main\]/.test(guard), 'the guard does not run on pushes to main');
  assert.ok(guard.includes('node scripts/proof.mjs verify'), 'the guard does not verify the signature');
  assert.ok(guard.includes('node check-repro.js'), 'the guard does not check that the pages are reproducible');
  assert.ok(guard.includes('node scripts/make-release-manifest.mjs --check'),
    'the guard does not check that the release manifest describes the tree');
});

// v1.29.40 shipped main red: the merge landed with no test run on the commit it left behind, because the
// push that moves main is made with the workflow's own token and a push made that way starts no
// workflows. These hold the two halves of the fix: the documents that go stale are rewritten before the
// signature, and the suite runs on the signed tree before main moves.
test('the install documents and the readiness file are written before the signature', () => {
  const docs = at('node scripts/sync-install-docs.mjs --release');
  const readiness = at('python3 scripts/release-readiness.py');
  const sign = at('Sign the published files, the last writer of the signed set');
  assert.ok(docs < sign, 'the install-document rewrite runs after the signature, so the signed tree carries the old names');
  assert.ok(readiness < sign, 'the readiness file is regenerated after the signature, so the signed tree names the previous release');
});

test('the suite runs on the signed tree before main moves', () => {
  const signed = at('Sign the published files, the last writer of the signed set');
  const tests = at('Run the tests on the signed tree, before it reaches main');
  const merge = at('git merge --no-ff');
  assert.ok(tests > signed, 'the tests run before the signature, when the proof cannot verify yet');
  assert.ok(merge > tests, 'main moves before the tests run: that is the hole v1.29.40 fell through');
  assert.ok(proof.includes('npm test'), 'the suite is not run in the flow at all');
  assert.ok(proof.includes('npm run test:py'), 'the Python suite is not run in the flow');
  assert.ok(proof.includes('tests-moved-the-tree'),
    'the flow does not refuse a suite that changed the tree it just tested');
});

test('test.yml installs no toolchain the suite does not use', () => {
  const test = read('.github/workflows/test.yml');
  assert.ok(!/ziglang/.test(test), 'test.yml still installs Zig for a build npm test no longer runs');
  // The step, not the word: the comment above the suite explains why the build left, and a test that
  // matched the explanation would forbid saying so.
  assert.ok(!/^\s*- run: npm run build:wasm/m.test(test),
    'test.yml still builds classify.wasm, whose parity tests live in tests/lab');
  assert.ok(test.includes('npm test'), 'test.yml no longer runs the suite');
});

test('a scheduled job runs the fuzz harness with a fixed seed', () => {
  const fuzz = read('.github/workflows/fuzz.yml');
  assert.ok(/schedule:/.test(fuzz), 'the fuzz workflow has no schedule');
  assert.ok(fuzz.includes('node scripts/fuzz-parsers.js --iterations 50000 --seed 1'),
    'the scheduled run is not the seeded, bounded harness command');
});

// v1.29.42 moved the verify bundle out of the tree and onto the release. The page tells a reader it is
// attached, so the attach is part of the release, not a step somebody remembers: the release job builds
// it from the tagged tree and then asks the release what it actually carries.
test('the release builds the verify bundle and fails when it is not attached', () => {
  const cli = read('.github/workflows/cli-build.yml');
  const build = cli.indexOf('node scripts/make-bundle.mjs');
  const attach = cli.indexOf('softprops/action-gh-release');
  const verify = cli.indexOf('The release carries the bundle the page promises');
  assert.ok(build > 0, 'the release job does not build the verify bundle');
  assert.ok(attach > build, 'the bundle is attached before it is built');
  assert.ok(verify > attach, 'nothing checks that the release carries the bundle the page promises');
  assert.ok(cli.includes('node scripts/make-bundle.mjs --check'),
    'the release does not check the bundle against the published files it was built from');
  assert.ok(cli.includes('bundle-not-attached'), 'the missing-bundle failure is not loud');
  assert.ok(cli.includes('verify-bundle.json'), 'the asset name the page promises is not in the workflow');
});

test('the bundle is build output, and the proof still refuses a tree that moved after the signature', () => {
  const gitignore = read('.gitignore');
  assert.ok(/^dist\/$/m.test(gitignore), 'dist/ is not ignored, so the 70 MB bundle would be committed');
  // The bundle is written to dist/ by the signing run, after the signature. The guard compares the tree
  // with itself around the signature, and an ignored file cannot move it: that is why the bundle can be
  // rebuilt there at all.
  assert.ok(proof.includes('node scripts/make-bundle.mjs'), 'the signing run no longer rebuilds the bundle');
  assert.ok(proof.includes('Fail if anything changed after the signature'),
    'the after-the-signature guard is gone, and the bundle is rebuilt in that window');
});
