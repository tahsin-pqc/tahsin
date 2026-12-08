// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Both installers bake in the release they install. install.ps1 says why in its own header: between the
// signing push and the release publish, "latest" still names the previous release, and a one-liner that
// resolved latest would install that build with a passing checksum.
//
// v1.29.33 shipped both installers still defaulting to 1.29.32, with their header one-liners pointing at
// the v1.29.32 tag. A reader copying the documented command from the v1.29.33 release page got the
// previous CLI, and the checksum passed, because it was that release's own list being checked against
// that release's own file. Nothing failed: the version was simply never regenerated with the release.
//
// So every version literal in an installer is a claim about which release it installs, and every one of
// them has to be this tree's version.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const version = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version;
const read = f => fs.readFileSync(path.join(ROOT, f), 'utf8');

test('install.sh defaults to the release it ships with, everywhere it names a version', () => {
  const text = read('packaging/install.sh');
  const named = [...text.matchAll(/PQCHECK_VERSION[^0-9]{0,3}([0-9]+\.[0-9]+\.[0-9]+)/g)].map(m => m[1]);
  assert.ok(named.length >= 2, 'expected the documented default and the code default, found ' + named.length);
  for (const v of named) {
    assert.equal(v, version, 'install.sh names ' + v + ' but this tree is ' + version +
      ': an installer that defaults to another release installs that release, and that release\'s own ' +
      'checksum list makes the install pass');
  }
  assert.ok(text.includes('releases/download/v' + version + '/install.sh'),
    'the header one-liner must point at this tag (v' + version + '), not another release');
});

test('install.ps1 defaults to the release it ships with, everywhere it names a version', () => {
  const text = read('packaging/install.ps1');
  const fallback = /else\s*\{\s*'([0-9]+\.[0-9]+\.[0-9]+)'\s*\}/.exec(text);
  assert.ok(fallback, 'install.ps1 no longer has the baked-in fallback this check reads');
  assert.equal(fallback[1], version, 'install.ps1 defaults to ' + fallback[1] + ' but this tree is ' + version);
  const others = [...text.matchAll(/(?:download\/v|\bPQCHECK_VERSION\s*=\s*)([0-9]+\.[0-9]+\.[0-9]+)/g)].map(m => m[1]);
  for (const v of others) {
    assert.equal(v, version, 'install.ps1 names ' + v + ' in a URL or a default but this tree is ' + version);
  }
  assert.ok(text.includes('releases/download/v' + version + '/install.ps1'),
    'the header one-liner must point at this tag (v' + version + '), not another release');
});
