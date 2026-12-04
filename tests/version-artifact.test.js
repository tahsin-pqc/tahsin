// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The signed manifest names tahsin-<version>.mjs, and the proof workflow fails when that file is not in the
// commit. It happened once: the version was bumped and the ES module was not rebuilt. This test makes that
// impossible to commit again.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const ROOT = path.join(__dirname, '..');

test('the version-pinned ES module exists for the version in package.json', () => {
  const version = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version;
  const pinned = path.join(ROOT, 'tahsin-' + version + '.mjs');
  assert.ok(fs.existsSync(pinned), 'tahsin-' + version + '.mjs is missing: run node build-esm.js after bumping the version');
});

test('cli/VERSION and package.json carry the same version', () => {
  const version = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version;
  const cli = fs.readFileSync(path.join(ROOT, 'cli', 'VERSION'), 'utf8').trim();
  assert.strictEqual(cli, version);
});

test('the pinned module and tahsin.mjs are the same build', () => {
  const version = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version;
  const a = fs.readFileSync(path.join(ROOT, 'tahsin-' + version + '.mjs'));
  const b = fs.readFileSync(path.join(ROOT, 'tahsin.mjs'));
  assert.ok(a.equals(b), 'tahsin.mjs and tahsin-' + version + '.mjs differ: rebuild with node build-esm.js');
});
