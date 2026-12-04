// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// The trust page tells a reader how to check the release: the home page and the verify page print
// the version and the SHA-256 of the module they download, and that number is the tag on GitHub.
// That sentence used to name a release by hand, and it stayed at 1.24.4 while the site shipped
// 1.24.11, so the page contradicted its own footer. The sentence now names no release at all, and
// this test keeps it that way: a version written into prose goes stale silently, and the page is
// the one place a reader goes to check that nothing here goes stale.
const test = require('node:test'), assert = require('node:assert');
const fs = require('fs'), path = require('path');
const ROOT = path.join(__dirname, '..');
const read = f => fs.readFileSync(path.join(ROOT, f), 'utf8');

const VERSION = fs.readFileSync(path.join(ROOT, 'cli/VERSION'), 'utf8').trim();

test('trust page: the supply sentence names no release number, and the pages it points at print the current one', () => {
  const trust = read('trust.html');
  // The page ships Arabic as its no-JavaScript default; the English text lives in i18n/en.json and is
  // checked by the second test.
  const m = /إصدار الوحدة التي ينزّلها الزائر([\s\S]*?)<\/p>/.exec(trust);
  assert.ok(m, 'the supply sentence must be on the trust page');
  assert.doesNotMatch(m[1], /\b\d+\.\d+\.\d+\b/, 'the sentence must not name a release number: it goes stale while the site keeps shipping');

  // The claim the sentence makes, checked where it is made: both pages carry the version in cli/VERSION.
  for (const page of ['index.html', 'verify.html']) {
    assert.ok(read(page).includes(VERSION), page + ' must print the current version ' + VERSION);
  }
  assert.ok(read('index.html').includes('tahsin.mjs'), 'the home page must print the module hash it names');
});

test('the language file carries no stale release number in that sentence', () => {
  for (const lang of ['en', 'ar']) {
    const strings = JSON.parse(read('i18n/' + lang + '.json')).strings;
    for (const [k, v] of Object.entries(strings)) {
      if (!/module a visitor downloads|الوحدة التي ينزّلها الزائر/.test(v)) continue;
      assert.doesNotMatch(v, /\b\d+\.\d+\.\d+\b/, lang + '.json key ' + k + ' names a release number');
    }
  }
});
