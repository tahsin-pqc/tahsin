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
