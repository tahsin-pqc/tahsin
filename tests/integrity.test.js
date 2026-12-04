// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
const test = require('node:test'), assert = require('node:assert');
const { M } = require('./helpers');
const a = () => M.analyze.analyze({ sources: [
  { label: 'scan.txt', text: 'RSA-2048', sha256: 'a'.repeat(64), bytes: 2048 },
  { label: 'pasted', text: 'ECDH-P256' }
] });

test('a file fingerprint reaches the report and the export', () => {
  const r = a();
  assert.equal(r.srcInfo[0].sha256, 'a'.repeat(64));
  assert.equal(r.srcInfo[0].bytes, 2048);
  const j = JSON.parse(M.exporter.toJSON(r, '2026-12-02'));
  assert.equal(j.inputs[0].sha256, 'a'.repeat(64));
  assert.equal(j.inputs[0].bytes, 2048);
});

test('an input that was not a file carries no fingerprint and says so in the report', () => {
  const r = a();
  assert.equal(r.srcInfo[1].sha256, '');
  assert.equal(JSON.parse(M.exporter.toJSON(r, '2026-12-02')).inputs[1].sha256, null);
  const html = M.report.report(r, 'en', '2026-12-02');
  assert.match(html, /SHA-256/);
  assert.match(html, /no fingerprint \(not a file\)/);
});

test('the report prints the hash it was given, unchanged', () => {
  const html = M.report.report(a(), 'en', '2026-12-02');
  assert.match(html, new RegExp('a'.repeat(64)));
});
