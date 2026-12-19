// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// A customer file names its own components, and those names become map keys in every grouping pass.
// Three real defects came from that, all reachable from a CycloneDX file a bank could hand over:
//   - src/core.js grouped with a plain {}, so a component named "__proto__" wrote count onto
//     Object.prototype and then vanished from the report; "constructor" produced an empty row.
//   - blast-core.js grouped locations by host in a plain {}, so a location of "__proto__:443" made
//     byHost['__proto__'] return Object.prototype and .push() threw: the graph never built.
//   - migration-plan.js grouped steps by asset name in a plain {}, same failure on an asset "__proto__".
// And src/core.js read a document that failed to parse as a plain list of lines, so a truncated CBOM
// produced eight invented "assets" and a Critical 0% readiness instead of an error.
// These tests hold all four.
const test = require('node:test'), assert = require('node:assert');
const fs = require('fs'), os = require('os'), path = require('path'), { spawnSync } = require('child_process');
const { M, root } = require('./helpers');
require(path.join(root, 'blast-core.js'));
const plan = require(path.join(root, 'migration-plan.js'));

const cbom = (names) => JSON.stringify({
  bomFormat: 'CycloneDX', specVersion: '1.6',
  components: names.map(n => ({ type: 'cryptographic-asset', name: n, cryptoProperties: { assetType: 'algorithm', algorithmProperties: { primitive: 'pke' } } })),
});

test('a component named __proto__ or constructor is reported, and pollutes nothing', () => {
  const before = Object.prototype.count;
  const a = M.core.analyze(cbom(['__proto__', 'constructor', 'RSA-1024']));
  assert.equal(Object.prototype.count, before, 'Object.prototype.count must not be written');
  assert.deepEqual(a.items.map(i => i.text), ['__proto__', 'constructor', 'RSA-1024']);
  assert.deepEqual(a.list.map(g => g.text).sort(), ['RSA-1024', '__proto__', 'constructor']);
  assert.equal(a.counts.total, 3);
  assert.equal(a.list.find(g => g.text === 'RSA-1024').count, 1);
  // No row may carry an undefined name (the "constructor" row used to render as "undefined").
  assert.ok(a.list.every(g => typeof g.text === 'string' && g.text.length > 0));
});

test('a document that does not parse is refused, not read as a list of lines', () => {
  const truncated = cbom(['RSA-1024']).slice(0, 120);
  const a = M.core.analyze(truncated);
  assert.equal(a.error, 'invalid-json');
  assert.deepEqual(a.items, []);
  assert.deepEqual(a.list, []);
  assert.equal(a.counts.total, 0);
  assert.equal(a.ready, null);
  // The report says it was refused and shows no counts at all.
  const h = M.core.reportHTML(a, 'en', '2026-12-19');
  assert.match(h, /This input was not read/);
  assert.ok(!/class="cards"/.test(h), 'a refusal must not print a scorecard');
  assert.match(M.core.reportMD(a, 'en', '2026-12-19'), /This input was not read/);
  assert.match(M.core.reportHTML(a, 'ar', '2026-12-19'), /لم تتم قراءة هذا الإدخال/);
});

test('XML is refused by name, because this reader has no XML path', () => {
  const a = M.core.analyze('<?xml version="1.0"?><nmaprun><host/></nmaprun>');
  assert.equal(a.error, 'xml-not-supported');
  assert.equal(a.counts.total, 0);
});

test('valid JSON that is not a CBOM is named, not reported as "no crypto found"', () => {
  for (const text of ['{"name":"x","version":"1.0.0"}', '{}', '[{"id":1}]']) {
    const a = M.core.analyze(text);
    assert.equal(a.error, 'not-a-cbom', text);
    assert.equal(a.counts.total, 0);
    assert.match(M.core.reportHTML(a, 'en', '2026-12-19'), /not a CycloneDX CBOM/);
  }
  // A JSON array of names is a plain list, read the same way the web parser reads it.
  const list = M.core.analyze('["RSA-2048","AES-256-GCM"]');
  assert.equal(list.error, undefined);
  assert.deepEqual(list.items.map(i => i.text), ['RSA-2048', 'AES-256-GCM']);
});

test('a text list still parses and still produces its numbers', () => {
  const a = M.core.analyze('RSA-1024\nAES-256-GCM\nML-KEM-768');
  assert.equal(a.error, undefined);
  assert.deepEqual(a.items.map(i => i.text), ['RSA-1024', 'AES-256-GCM', 'ML-KEM-768']);
  assert.equal(a.counts.total, 3);
  assert.equal(a.ready, 50);
});

test('cli.js exits non-zero on a file it cannot parse, and prints no report', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tahsin-cli-'));
  const f = path.join(dir, 'truncated.json');
  fs.writeFileSync(f, cbom(['RSA-1024']).slice(0, 120));
  const r = spawnSync(process.execPath, [path.join(root, 'cli.js'), f], { encoding: 'utf8' });
  assert.equal(r.status, 1, 'a refused document must not exit 0');
  assert.equal(r.stdout.trim(), '', 'no report on stdout');
  assert.match(r.stderr, /not read \(invalid-json\)/);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('blast radius builds a graph for a location whose host is __proto__', () => {
  const g = M.blast.build([
    { text: 'RSA-1024', type: 'algorithm', pr: 'P0', where: '__proto__:443' },
    { text: 'AES-256-GCM', type: 'algorithm', pr: 'P3', where: '__proto__:8443' },
  ]);
  assert.ok(g.nodes.size >= 4, 'two locations, two algorithms');
  assert.ok(g.edges.size >= 2);
});

test('migration plan builds steps for an asset named __proto__', () => {
  const p = plan.buildPlan([
    { asset: '__proto__', from: 'RSA-2048', to: 'ML-KEM-768' },
    { asset: 'constructor', from: 'RSA-2048', to: 'ML-KEM-768' },
  ], '');
  assert.equal(p.error, null);
  assert.deepEqual(p.steps.map(s => s.key), ['gate|', 'kex|a:__proto__', 'kex|a:constructor']);
});

test('a CSV cell that starts with a spreadsheet formula character stays text', () => {
  for (const v of ['=1+1', '+1+1', '-1+1', '@SUM(A1)', '\t=1+1']) {
    assert.match(M.util.csvCell(v), /^'/, v + ' must be prefixed');
  }
  assert.equal(M.util.csvCell('RSA-2048'), 'RSA-2048');
});

test('pqcheck import names the parse error instead of asking for a host declaration', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tahsin-pqcheck-'));
  const f = path.join(dir, 'truncated.json');
  fs.writeFileSync(f, cbom(['RSA-1024']).slice(0, 120));
  const env = Object.assign({}, process.env, { PQCHECK_KEY: path.join(dir, 'key.json'), NO_COLOR: '1' });
  const r = spawnSync(process.execPath, [path.join(root, 'cli', 'main.js'), 'import', f], { cwd: dir, env, encoding: 'utf8' });
  assert.equal(r.status, 2, r.stderr);
  assert.match(r.stderr, /Invalid JSON \(corrupt or truncated file\)/);
  assert.doesNotMatch(r.stderr, /no scope declared/, 'an unreadable document must not ask for a host declaration');
  assert.equal(fs.existsSync(path.join(dir, 'pqcheck-report-' + new Date().toISOString().slice(0, 10) + '.json')), false, 'no report was written');
  fs.rmSync(dir, { recursive: true, force: true });
});
