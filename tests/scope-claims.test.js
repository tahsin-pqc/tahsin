// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Audit findings 9 and 10 were claims, not behaviour. These tests keep the claims honest: no page may say the
// CycloneDX output was checked against the official schema, and no page may describe a pattern match as confirmed use.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const ROOT = path.join(__dirname, '..');
const pages = fs.readdirSync(ROOT).filter(f => f.endsWith('.html'));
// The English copy of a page lives in the language layer, not inline, so the claim checks read both.
const allText = () => pages.map(f => fs.readFileSync(path.join(ROOT, f), 'utf8'))
  .concat(['i18n/en.json', 'i18n/ar.json'].map(f => fs.readFileSync(path.join(ROOT, f), 'utf8'))).join('\n');

test('no page claims the CBOM output was validated against the CycloneDX schema', () => {
  const bad = [];
  for (const f of pages) {
    const html = fs.readFileSync(path.join(ROOT, f), 'utf8');
    if (/The file was checked against the official CycloneDX|تحقّقنا من صحة الملف مقابل مخطط/.test(html)) bad.push(f);
  }
  assert.deepEqual(bad, [], 'pages still claim schema validation: ' + bad.join(', '));
});

test('the pages that describe the CBOM export say validation is not built', () => {
  const html = allText();
  assert.match(html, /schema validation is not built/i);
  assert.match(html, /بالمخطط غير مبني/);
});

test('the static code scan is described as candidates, never as confirmed use', () => {
  const html = allText();
  assert.match(html, /A hit is a candidate, not proof of use/i);
  assert.match(html, /لا إثبات استخدام/);
  assert.ok(!/confirmed use of the algorithm\.\s*<\/b>/i.test(html), 'a page asserts confirmed use');
});

test('the readiness document states both scopes', () => {
  const doc = fs.readFileSync(path.join(ROOT, 'RELEASE_READINESS.md'), 'utf8');
  assert.match(doc, /every hit is a candidate/i);
  assert.match(doc, /not validated against the official schema/i);
});
