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

test('the count sentence the generator emits is in the generated page and the language layer', () => {
  // The numbers are read from the files that hold them: a release that adds one file must not need this
  // test edited, and a page that quotes the old number must fail here.
  const sumsN = fs.readFileSync(path.join(ROOT, 'SHA256SUMS.txt'), 'utf8').split('\n').filter(l => l.trim() && !l.startsWith('#')).length;
  const man = JSON.parse(read('proof/manifest.json'));
  const manN = man.count;
  // Before a re-signing the manifest is the previous release's, so it lists one file fewer than this
  // tree's sums. Once it names this version, the only file it adds is the sums list itself.
  if (man.release === 'v' + JSON.parse(read('package.json')).version) {
    assert.equal(manN, sumsN + 1, 'the signed manifest should list the sums list itself and nothing else more');
  }
  const sentence = 'lists the ' + sumsN + ' signed site files; the manifest lists ' + manN + ' because it also lists';
  assert.ok(gen.includes("' + SUMS_COUNT + ' signed site files"), 'gen-pages.js no longer emits the count sentence');
  assert.ok(JSON.stringify(en).includes(sentence), 'the count sentence is not in i18n/en.json, so the page lost it');
  assert.ok(read('pqcheck.html').includes('يسرد ' + sumsN + ' ملفًا من ملفات الموقع الموقّعة'),
    'pqcheck.html lost the Arabic count sentence: a hand edit was reverted by a regeneration');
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
  assert.ok(page.includes('407 file(s) the manifest does not'), 'verify.html no longer shows the unrecorded-file refusal a source checkout gets without the flag');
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
