// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The proof run records a release name. It must be the version in package.json, spelled the one way every
// release has spelled it. v1.24.35 was signed as "1.24.35" while its tag said v1.24.35, and the test that
// rewrites the release in proof/message.txt could no longer find it.
import test from 'node:test';
import assert from 'node:assert';
import { releaseName } from '../scripts/proof.mjs';

test('a bare version and a v-prefixed version both record the v-prefixed name', () => {
  assert.equal(releaseName('1.24.36', '1.24.36'), 'v1.24.36');
  assert.equal(releaseName('v1.24.36', '1.24.36'), 'v1.24.36');
  assert.equal(releaseName(' V1.24.36 ', '1.24.36'), 'v1.24.36');
});

test('an empty input takes the package version', () => {
  assert.equal(releaseName('', '1.24.36'), 'v1.24.36');
  assert.equal(releaseName(undefined, '1.24.36'), 'v1.24.36');
});

test('a version that is not the one in the tree is refused, not recorded', () => {
  assert.throws(() => releaseName('1.24.35', '1.24.36'), /package\.json says 1\.24\.36/);
});

test('a tree with no version is refused', () => {
  assert.throws(() => releaseName('1.24.36', ''), /no version/);
});
