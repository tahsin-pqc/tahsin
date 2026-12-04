// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// One product version. The package version is the source; the CLI reads the same string, the pages print it,
// and the documents must not name a different one. Audit finding 7 was exactly this drift.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const ROOT = path.join(__dirname, '..');
const version = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version;

test('the home page footer prints the package version', () => {
  const html = fs.readFileSync(path.join(ROOT, 'index.html'), 'utf8');
  assert.ok(html.includes(version), 'index.html must print ' + version);
});

test('README does not name a version other than the package one', () => {
  const readme = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
  assert.ok(!/^Version 1\.0\b/m.test(readme), 'README still says "Version 1.0" while package.json says ' + version);
  assert.match(readme, /the one in package\.json/, 'README must point at package.json for the version');
});

test('the readiness document is not titled with a version of its own', () => {
  const doc = fs.readFileSync(path.join(ROOT, 'RELEASE_READINESS.md'), 'utf8');
  assert.ok(!/^# Tahsin v1\.0/m.test(doc), 'the title must not carry a second version');
  assert.match(doc, /the one in package\.json/, 'it must point at package.json for the version');
});

test('the CLI reports the same version as the package', () => {
  const cli = fs.readFileSync(path.join(ROOT, 'cli', 'VERSION'), 'utf8').trim();
  assert.strictEqual(cli, version);
});
