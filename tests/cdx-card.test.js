// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The verify page's card describes two SBOMs a release carries, and the sentence is only true if the
// pipeline does what it says: the release attaches the tree's own tahsin.cdx.json, the same bytes the
// site serves (scripts/make-sbom.mjs output), and the supply-chain workflow's syft scan under
// tahsin-build.cdx.json. These tests bind the sentence to those two files so the wording cannot drift
// from the assets again: v1.29.38 attached a syft document under the served file's name, and nothing
// failed while the card described the two as different files under one name.
const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const read = f => fs.readFileSync(path.join(ROOT, f), 'utf8');
const en = JSON.parse(read('i18n/en.json')).strings;
const ar = JSON.parse(read('i18n/ar.json')).strings;
const key = Object.keys(en).find(k => en[k].includes('tahsin.cdx.json') && en[k].includes('by structure'));
const workflow = read('.github/workflows/release-supply-chain.yml');

test('the card sentence exists in both languages and names both files', () => {
  assert.ok(key, 'the structural sentence is missing from i18n/en.json');
  assert.ok(ar[key], 'the structural sentence has no Arabic');
  for (const [lang, text] of [['en', en[key]], ['ar', ar[key]]]) {
    assert.ok(text.includes('tahsin.cdx.json'), lang + ': the sentence does not name the served SBOM');
    assert.ok(text.includes('tahsin-build.cdx.json'), lang + ': the sentence does not name the syft scan');
  }
});

test('the card says the release attaches the same bytes the site serves', () => {
  assert.match(en[key], /attaches those same bytes under that name/,
    'the sentence does not say the attached tahsin.cdx.json is the served file');
  assert.match(en[key], /what a reader downloads is the file the site serves/,
    'the sentence does not say the download equals the served file');
  assert.match(ar[key], /يرفق البايتات نفسها بهذا الاسم/,
    'the Arabic sentence does not say the same bytes are attached');
  // The old wording, which described two different documents under one name, must not come back.
  assert.ok(!/two different files/.test(en[key]), 'the card still says the two SBOMs are different files');
  assert.ok(!/ملفان مختلفان/.test(ar[key]), 'the Arabic card still says the two SBOMs are different files');
});

test('the workflow attaches the tree tahsin.cdx.json unchanged', () => {
  // A copy, not a regeneration: the asset must be the committed file, byte for byte.
  assert.match(workflow, /^\s*cp tahsin\.cdx\.json release-artifacts\/$/m,
    'the workflow does not copy the tree tahsin.cdx.json into the release artifacts');
  // No step may write syft's output to that name: that is the defect this release fixes.
  const out = /output-file:\s*release-artifacts\/([A-Za-z0-9._-]+)/.exec(workflow);
  assert.ok(out, 'the SBOM step has no output-file');
  assert.equal(out[1], 'tahsin-build.cdx.json', 'syft writes ' + out[1] + ', not tahsin-build.cdx.json');
  const art = /artifact-name:\s*([A-Za-z0-9._-]+)/.exec(workflow);
  assert.ok(art && art[1] === 'tahsin-build.cdx.json',
    'the artifact-name does not match the file the step writes');
});

test('the tree file the card calls the served SBOM is the generator output, not a syft build', () => {
  const bom = JSON.parse(read('tahsin.cdx.json'));
  assert.equal(bom.bomFormat, 'CycloneDX');
  assert.equal(bom.specVersion, '1.6');
  assert.ok(!bom.$schema, 'the tree copy carries $schema, which syft writes, not make-sbom.mjs');
  const tools = (bom.metadata && bom.metadata.tools && bom.metadata.tools.components) || [];
  assert.ok(tools.some(c => c.name === 'make-sbom.mjs'), 'the tree copy is not the make-sbom.mjs output');
});
