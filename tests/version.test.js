// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// One release number, in one place that matters: cli/VERSION.
// The CLI prints it, the .deb is named from it, and gen-pages.js reads it for
// every version shown on the site. package.json has to agree, and the pages
// that name a version have to carry it, or a release ships a tag whose files
// say a different number. v1.24.7 did exactly that: package.json was bumped,
// cli/VERSION was not, so the release carried pqcheck_1.24.6_all.deb.
const test = require('node:test'), assert = require('node:assert'), fs = require('node:fs'), path = require('node:path');
const root = path.join(__dirname, '..');
const pkgVersion = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8')).version;
const cliVersion = fs.readFileSync(path.join(root, 'cli', 'VERSION'), 'utf8').trim();

test('cli/VERSION and package.json carry the same release number', () => {
  assert.match(pkgVersion, /^\d+\.\d+\.\d+$/, 'package.json version must be x.y.z');
  assert.equal(cliVersion, pkgVersion,
    'cli/VERSION must equal the package.json version: the CLI version, the .deb file name and every version printed on the site are read from cli/VERSION');
});

test('the pages that name a release print the number this tree is released as', () => {
  for (const page of ['deep.html', 'index.html']) {
    const html = fs.readFileSync(path.join(root, page), 'utf8');
    assert.ok(html.includes(pkgVersion), page + ' does not print ' + pkgVersion + ': regenerate the page after bumping cli/VERSION');
    const older = html.match(new RegExp('1\\.24\\.(\\d+)', 'g')) || [];
    const strays = [...new Set(older)].filter(v => v !== pkgVersion);
    assert.deepEqual(strays, [], page + ' still prints an older release number: ' + strays.join(', '));
  }
});
