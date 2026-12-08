// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// pqcheck.html and deep.html are written by gen-pages.js. A hand edit to either page is discarded the
// next time the generator runs, and nothing used to notice: the page went back to the old sentence in
// silence. This test asserts that the sentences the generator was told to emit are the ones in the
// generated output, so a lost edit fails here instead of shipping.
const test = require('node:test'), assert = require('node:assert');
const fs = require('fs'), path = require('path');
const ROOT = path.join(__dirname, '..');
const read = f => fs.readFileSync(path.join(ROOT, f), 'utf8');
const gen = read('gen-pages.js');
const en = JSON.parse(read('i18n/en.json')).strings || JSON.parse(read('i18n/en.json'));
const release = JSON.parse(read('proof/manifest.json')).release.replace(/^v/, '');

test('the sentence about the signed set is the one the generator emits, and it quotes no number', () => {
  // It used to print two counts, one read from SHA256SUMS.txt and one from proof/manifest.json. Signing
  // rewrites the manifest, so a page that quotes its count changes after it was signed: the signing job
  // found exactly that, twice. The sentence now states what is durably true of the set and quotes no
  // number a signature can move, and this test fails if a count comes back or a hand edit is reverted.
  const ar = '\u064a\u0633\u0631\u062f \u0645\u0644\u0641\u0627\u062a \u0627\u0644\u0645\u0648\u0642\u0639 \u0627\u0644\u0645\u0648\u0642\u0651\u0639\u0629\u060c \u0648\u0643\u0644 \u0645\u0644\u0641 \u0645\u0646\u0634\u0648\u0631 \u0645\u062f\u0631\u062c \u0641\u064a\u0647 \u0628\u0628\u0635\u0645\u062a\u0647';
  assert.ok(gen.includes(ar), 'gen-pages.js no longer emits the sentence about the signed set');
  assert.ok(!/SUMS_COUNT|MAN_COUNT/.test(gen), 'gen-pages.js reads a count back into a signed page');
  assert.ok(JSON.stringify(en).includes('every published file appears in it with its digest'),
    'the sentence is not in i18n/en.json, so the page lost it');
  assert.ok(read('pqcheck.html').includes(ar),
    'pqcheck.html lost the sentence about the signed set: a hand edit was reverted by a regeneration');
});

test('the release sentence names the signed release, and the pages are generated for it', () => {
  // This used to hold a second, hand-typed number: the pages said "the current release is vPUBLISHED"
  // and "version vRELEASE is published", which is a number a signed page can be wrong about and which had
  // to be moved by hand when a release shipped. The signing job now generates the pages for the release
  // it is about to sign, so the number a page prints and the tag its links name are the same one, and the
  // signature is the last word over both.
  assert.ok(gen.includes("'--release'"), 'gen-pages.js no longer takes the release it is generating for');
  assert.ok(!/const PUBLISHED/.test(gen), 'gen-pages.js has a second hand-typed release number again');
  assert.ok(gen.includes('الإصدار الحالي للأداة هو v' + "' + RELEASE"),
    'the pqcheck page no longer names the signed release as current');
  assert.ok(!read('pqcheck.html').includes('releases/tag/v' + release),
    'pqcheck.html links the v' + release + ' tag, which does not exist yet');
  assert.ok(!read('deep.html').includes('releases/latest/download/pqcheck_' + release),
    'deep.html builds a versioned file name under releases/latest/download');
});

test('the verify page shows the command a source checkout needs, and the refusal it gets without it', () => {
  const page = read('verify.html');
  assert.ok(page.includes('--allow-extra'), 'verify.html no longer shows the flag a source checkout needs');
  assert.match(page, /\d+ file\(s\) the manifest does not/, 'verify.html no longer shows the unrecorded-file refusal a source checkout gets without the flag');
  assert.ok(page.includes('VERDICT GREEN, then exit 0'), 'verify.html no longer states the verdict the working command produces');
  assert.ok(!page.includes('The v1.29.31 tag, checked that way, ends GREEN'), 'the false GREEN claim is back on verify.html');
});

test('the verify page calls this tree signed only when the signature names its manifest root', () => {
  const page = read('verify.html');
  const { signedNow } = require('../verify-page.js');
  const signedRelease = read('proof/message.txt').trim().split('|')[1];
  if (signedNow) {
    assert.ok(page.includes('signed release <code dir="ltr">v' + release), 'a signed tree does not name the release the signature covers');
    assert.ok(!page.includes('staged, not signed:'), 'a signed tree still says it is staged and unsigned');
  } else {
    assert.ok(page.includes('staged, not signed:'), 'an unsigned tree does not say it is staged and not signed');
    assert.ok(page.includes('last signed release <code dir="ltr">' + signedRelease + '</code>'), 'the page does not name the last signed release (' + signedRelease + ')');
    assert.ok(!page.includes('signed release <code dir="ltr">v' + release + '</code>'), 'an unsigned tree calls v' + release + ' the signed release');
  }
});
