// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// Two numbers, and each must be the right one for the thing it names.
//
// TREE_VERSION (package.json, and cli/VERSION generated from it) is the build you are holding: it
// names the pinned developer module, the CLI build and the footer.
// RELEASE (proof/manifest.json, field release) is the last release the repository signed: it names
// the files a visitor can download, because those are the files that exist at that tag.
//
// The old version of this test required every page to print the package version as "the release".
// That is true only in the hour before a release and false for every build in between: it made a
// page advertise a download URL that does not exist yet. Now each page is held to the number that
// describes what it is talking about, and the two are cross-checked against each other.
const test = require('node:test'), assert = require('node:assert'), fs = require('node:fs'), path = require('node:path');
const root = path.join(__dirname, '..');
const read = f => fs.readFileSync(path.join(root, f), 'utf8');
const pkgVersion = JSON.parse(read('package.json')).version;
const cliVersion = read('cli/VERSION').trim();
const manifest = JSON.parse(read('proof/manifest.json'));
const release = String(manifest.release || '').replace(/^v/, '');

test('cli/VERSION and package.json carry the same release number', () => {
  assert.match(pkgVersion, /^\d+\.\d+\.\d+$/, 'package.json version must be x.y.z');
  assert.equal(cliVersion, pkgVersion,
    'cli/VERSION must equal the package.json version: the CLI version, the .deb file name and the tree version printed on every page are read from it');
});

test('the signed release comes from the manifest, not from a page', () => {
  assert.match(release, /^\d+\.\d+\.\d+$/, 'proof/manifest.json must name a release as vX.Y.Z');
  assert.equal(manifest.release, 'v' + release, 'the manifest spells its release with the v prefix');
});

test('the tree is never older than the release it descends from', () => {
  const n = v => v.split('.').map(Number);
  const [a, b, c] = n(pkgVersion), [x, y, z] = n(release);
  assert.ok(a > x || (a === x && (b > y || (b === y && c >= z))),
    'package.json says ' + pkgVersion + ' but the last signed release is ' + release +
    ': a tree cannot ship an older version than the release it was built after');
});

test('the pages that name a download print the signed release', () => {
  for (const page of ['deep.html', 'pqcheck.html']) {
    assert.ok(read(page).includes(release),
      page + ' must name the signed release ' + release + ' in its download commands: that is the release whose files exist at the tag it links to');
  }
});

test('the home page and the verify page print the tree version', () => {
  for (const page of ['index.html', 'verify.html']) {
    assert.ok(read(page).includes(pkgVersion), page + ' must print the tree version ' + pkgVersion);
  }
  assert.ok(read('verify.html').includes(release), 'verify.html must also name the signed release it checks');
});

test('no page prints a release number from an older series', () => {
  for (const page of ['deep.html', 'index.html', 'pqcheck.html']) {
    // A page may print two versions: the one this tree builds (release), and the one a visitor can
    // actually download today, which is the last signed release (signed). Any other older number is a
    // stale pointer, which is what this test exists to catch.
    const signed = (read("proof/message.txt").match(/1\.2\d\.\d+/) || [])[0];
    // The third number a page may print is the last macOS build, which the install document names and
    // which stays on its own release when a release ships without macOS. It is read from that document
    // rather than typed here, so the exception is the release's own statement of what it ships.
    const mac = (read("cli/INSTALL.md").match(/last macOS build is the v(\d+\.\d+\.\d+)/) || [])[1];
    // The fourth number a page may print is the release the recorded macOS run installed, which stays on
    // that release when a later release ships: it is a record of a past run, not a pointer to a download.
    // It is read from the record rather than typed here, the same way the last macOS build is.
    const runRelease = (read("data/macos-run.json").match(/"release":\s*"(\d+\.\d+\.\d+)"/) || [])[1];
    const older = [...new Set(read(page).match(/1\.2\d\.\d+/g) || [])]
      .filter(v => v !== pkgVersion && v !== release && v !== signed && v !== mac && v !== runRelease);
    assert.deepStrictEqual(older, [], page + ' still prints an older release number: ' + older.join(', '));
  }
});

test('the install documents name a .deb that exists, and the local build separately', () => {
  // The earlier version of this test required the install command to name the package this tree builds.
  // That passed on a document pointing at a file nobody can download: the release page carries the
  // signed release, not the tree. So the install command must name the release's own package, and the
  // tree's package must be named as a local build rather than as something to fetch.
  for (const f of ['cli/INSTALL.md', 'cli/README.md']) {
    const text = read(f);
    assert.ok(text.includes('pqcheck_' + release + '_all.deb'),
      f + ' must name pqcheck_' + release + '_all.deb, the package the signed release carries and a reader can download');
    assert.ok(text.includes('pqcheck_' + pkgVersion + '_all.deb'),
      f + ' must name pqcheck_' + pkgVersion + '_all.deb, the package this tree builds locally');
    const others = [...new Set(text.match(/pqcheck_1\.\d+\.\d+_all\.deb/g) || [])]
      .filter(x => x !== 'pqcheck_' + release + '_all.deb' && x !== 'pqcheck_' + pkgVersion + '_all.deb');
    assert.deepStrictEqual(others, [], f + ' names a .deb from another version: ' + others.join(', '));
  }
});
