// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Claims on the pages that carry the site's argument, held to the files they describe.
// Each test names the sentence it guards, so a failure says which claim went stale.
const test = require('node:test'), assert = require('node:assert');
const fs = require('fs'), path = require('path');
const { root, read, pageText } = require('./helpers');

const manifest = JSON.parse(read('proof/manifest.json'));
// The page's own boolean, so the test asks the same question the page asks instead of a second copy.
const { signedNow } = require('../verify-page.js');

test('the verify page states the size of the set it actually checks, signed or not', () => {
  const src = read('verify-page.js');
  // The number is generated from the manifest; a written-out number goes stale the moment a file is added.
  assert.equal(/twenty-one|الواحد والعشرون|واحدًا وعشرين/.test(src), false, 'verify-page.js writes the file count out by hand');
  const page = read('verify.html');
  // The count is data, not part of a translated sentence (b77a002): the label is a key, the number sits in its own element.
  assert.ok(page.includes('<b dir="ltr">' + manifest.files.length + '</b>'), 'the verify page does not show the manifest size (' + manifest.files.length + ') as data');
  // The label is the same in both signing states: signing changes none of the files this page counts,
  // and a label that changed with it would put a new string in the language files, which are inside
  // SHA256SUMS.txt, every time the tree was signed. The state is stated on the line below the count.
  const enLabel = 'files in the release set';
  const arLabel = 'عدد الملفات في مجموعة الإصدار';
  assert.ok(pageText('verify.html').includes(enLabel), 'the English label for the file count is missing: ' + enLabel);
  assert.ok(page.includes(arLabel), 'the Arabic label for the file count is missing: ' + arLabel);
  // Calling an unsigned tree a signed set is the defect this release exists to end, so the page may
  // only use that phrase once the signature names this manifest's root.
  assert.ok(signedNow || !pageText('verify.html').includes('files in the signed set'), 'an unsigned tree is called a signed set');
  assert.equal(manifest.count, manifest.files.length, 'the manifest count field disagrees with its own file list');
});

test('the pages that count the font files agree with fonts.css', () => {
  const fonts = read('fonts/fonts.css');
  const n = new Set([...fonts.matchAll(/url\(([^)]+\.woff2)\)/g)].map(m => m[1])).size;
  assert.equal(n, 10, 'fonts.css now references ' + n + ' woff2 files: update the sentences in learn-pages.js and verify-page.js');
  assert.ok(read('learn-pages.js').includes('the ten woff2 font files it calls'), 'learn-pages.js font count');
  assert.ok(read('learn-pages.js').includes('وملفات الخطوط العشرة'), 'learn-pages.js font count (Arabic)');
  // The verify page states the count inside its definition of the signed set (v1.29.38), so the guard
  // follows the sentence there instead of the bullet it replaced.
  const vp = read('verify-page.js');
  assert.ok(vp.includes('the ten font files and the site icons'), 'verify-page.js font count');
  assert.ok(vp.includes('وملفات الخطوط العشرة وأيقونات الموقع'), 'verify-page.js font count (Arabic)');
});

test('the verify page counts what the site serves, and its categories cover the outside set', () => {
  // The card's numbers are the lengths of the lists it prints, computed when the page is built, so a
  // release that adds a file cannot leave a stale count behind. This holds the printed numbers to those
  // lists, and the lists to the outside set that the manifest and the publish scope define between them.
  const { outsideSets } = require('../verify-page.js');
  const { served, signed, outside, structural, proofMaterial, source, root, pending } = outsideSets;
  assert.equal(signed.size, manifest.files.length, 'the signed count is not the manifest size');
  assert.equal(served.length - signed.size, outside.length, 'served minus signed is not the outside count');
  // Five categories, because one of them only exists before a release is signed: a page or a script
  // this tree publishes that the last signature does not cover yet. It is named on the page with the
  // reason, it leaves the list by itself when the next signing covers it, and it is held here to the
  // published hash list so the category cannot quietly become a place to park a stray file.
  assert.equal(structural.length + proofMaterial.length + source.length + root.length + pending.length, outside.length,
    'the categories do not add up to the outside count');
  const sums = new Set(read('SHA256SUMS.txt').split('\n').filter(l => l && !l.startsWith('#')).map(l => l.split(/\s+/)[1]));
  const notPublished = pending.filter(p => !sums.has(p));
  assert.deepEqual(notPublished, [], 'the pending category names a file the published hash list does not carry');
  // The counts are data elements, never numbers inside a translated string: a number in the key makes
  // a new key every time the number moves, and the language files are inside the signed set, so a
  // release that adds one file would rewrite them after signing. v1.29.39 hit exactly that.
  const page = read('verify.html');
  assert.ok(page.includes('<b dir="ltr">' + served.length + '</b>'), 'the page does not print the derived served count');
  assert.ok(page.includes('<b dir="ltr">' + outside.length + '</b>'), 'the page does not print the derived outside count');
  const en = JSON.parse(read('i18n/en.json')).strings;
  const ar = JSON.parse(read('i18n/ar.json')).strings;
  const countKey = Object.keys(en).find(k => en[k].startsWith('The count.'));
  assert.ok(countKey, 'the count sentence is missing from en.json');
  assert.ok(!/[0-9]{2,}/.test(en[countKey]), 'the count sentence carries numbers, so its key moves with them: ' + en[countKey]);
  assert.ok(!/[0-9]{2,}/.test(ar[countKey]), 'the Arabic count sentence carries numbers');
});

test('the pending category exists only on an unsigned tree, and a signed tree refuses the same file', () => {
  // Both halves of one rule, held against the function the page itself calls. Before a signing, a
  // published file the signature does not cover is expected and named. After it, that same file is
  // exactly the failure this page exists to catch, so the check throws instead of listing it. Without
  // the second half the category would be a place for a stray published file to sit quietly inside a
  // signed release, and the guard that caught real defects this week would be gone.
  const { outsideResidual, outsideSets, signedForThisVersion } = require('../verify-page.js');
  const claimed = new Set();
  const sums = new Set(['new-page.html']);
  const unsigned = outsideResidual({ outside: ['new-page.html'], claimed, sums, signed: false });
  assert.deepEqual(unsigned.pending, ['new-page.html'], 'an unsigned tree does not name the file waiting for the next signing');
  assert.throws(
    () => outsideResidual({ outside: ['new-page.html'], claimed, sums, signed: true }),
    /this tree is signed and the signature does not cover new-page\.html/,
    'a signed tree lists a published file the signature does not cover instead of refusing it');
  // A file that fits no category fails on either tree: the pending category is the only state-dependent
  // one, and it never becomes a place to park a file that is not even in the published hash list. The
  // sentence differs because the two trees are failing for different reasons, and the message says which.
  assert.throws(() => outsideResidual({ outside: ['stray.html'], claimed, sums, signed: false }), /no category for stray\.html/);
  assert.throws(() => outsideResidual({ outside: ['stray.html'], claimed, sums, signed: true }), /signature does not cover stray\.html/);
  // And this tree's own page agrees with its own state: the item is there exactly when something is
  // pending, and a signed tree reports nothing pending at all.
  const page = read('verify.html');
  const printed = /<!--i18n-keep-->/.test(page) && /not covered by the last signature/.test(page);
  assert.equal(printed, outsideSets.pending.length > 0, 'the page and the computed pending list disagree');
  if (signedForThisVersion) assert.deepEqual(outsideSets.pending, [], 'a tree signed for its own version still reports pending files');
});

test('every file the verify page names as published exists', () => {
  const src = read('verify-page.js');
  const named = [...new Set([...src.matchAll(/dir="ltr">([A-Za-z0-9_./-]+\.(?:html|json|mjs|css|svg|png|txt|wasm))</g)].map(m => m[1]))];
  assert.ok(named.length > 10, 'no file names found to check');
  // tahsin-build.cdx.json is not in this tree: it is the syft scan the supply-chain workflow attaches
  // to a release, and the card says exactly that. Everything else the page names is a file this tree
  // publishes, and must be here.
  const RELEASE_ONLY = new Set(['tahsin-build.cdx.json']);
  const missing = named.filter(f => !RELEASE_ONLY.has(f) && !fs.existsSync(path.join(root, f)));
  assert.deepStrictEqual(missing, [], 'the verify page names files that do not exist');
});

test('the regulation board does not contradict its own entry', () => {
  // The Egypt entry quotes clauses 1.6.5.d and 4.2.5.i about quantum risk; the summary card used to
  // say no quantum clause had been read, which is the opposite of what the entry records.
  const s = read('src/regs.js');
  assert.ok(s.includes("clause: ['البند 1.6.5.d (ص 58) والبند 4.2.5.i (ص 136)'"), 'the Egypt clause line is not the one the entry records');
  assert.equal(s.includes('No quantum clause in the part read'), false, 'the old contradiction is back');
});

test('a symmetric key size is the key size, not the round count', () => {
  const { M } = require('./helpers');
  assert.equal(M.algoinfo.infoFor('ChaCha20-Poly1305').size, '256-bit');
  assert.equal(M.algoinfo.infoFor('AES-256-GCM').size, '256-bit');
  assert.equal(M.algoinfo.infoFor('AES-128-CBC').size, '128-bit');
});

test('the per-asset Shor line says when it is a bound, not this key', () => {
  const { M } = require('./helpers');
  const big = M.equations.explain('rsa', 4096).blocks[0].inputs[1];
  assert.ok(/RSA-3072 row/.test(big), big);
  assert.ok(/lower bound/.test(big), big);
  const exact = M.equations.explain('rsa', 2048).blocks[0].inputs[1];
  assert.equal(/bound/.test(exact), false, exact);
});

test('the home page prints the hash of the module it ships', () => {
  // build.js computed this block and never used it, so the footer never showed the hash while the
  // trust page told readers to compare it there. check-repro.js has been failing on that line.
  const crypto = require('crypto');
  const meta = JSON.parse(read('data/module-hash.json'));
  const actual = crypto.createHash('sha256').update(fs.readFileSync(path.join(root, 'tahsin.mjs'))).digest('hex');
  assert.equal(meta.sha256, actual, 'data/module-hash.json does not match tahsin.mjs');
  assert.ok(read('index.html').includes('<code dir="ltr">' + actual + '</code>'), 'index.html does not print the module hash in its footer');
});

test('the docs read the ranking test count from the test file, not from a written-out number', () => {
  const n = (read('tests/priority.test.js').match(/^test\(/gm) || []).length;
  assert.equal(/twelve tests|اثني عشر اختبارًا/.test(read('gen-pages.js')), false, 'gen-pages.js writes the ranking test count out by hand');
  assert.ok(pageText('docs.html').includes(n + ' tests'), 'docs.html does not state the ranking test count (' + n + ')');
  assert.ok(read('docs.html').includes(n + ' اختبارًا'), 'the Arabic sentence does not state the ranking test count');
});
