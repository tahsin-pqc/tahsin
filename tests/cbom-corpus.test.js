// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The public CBOM corpus: twelve real files from six public projects, and the counts this tool produces
// for each one. Two things are guarded here, and both were defects found by this corpus:
//   - a parser change that moves any recorded count (the fix is scripts/corpus-cbom.js, deliberately);
//   - a CBOM that reaches the command line and comes back with no assets, because the scope gate treated
//     the file and line a scanner recorded, or the asset's own id, as a host the reader had to declare.
const test = require('node:test'), assert = require('node:assert'), fs = require('fs'), os = require('os'), path = require('path'), { spawnSync } = require('child_process');
const root = path.join(__dirname, '..'), dir = path.join(__dirname, 'corpus', 'cbom');
const corpus = JSON.parse(fs.readFileSync(path.join(dir, 'corpus.json'), 'utf8')).files;
globalThis.window = globalThis;
require('../src/core.js'); require('../src/parsers.js');
const P = globalThis.PQCM.parsers;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cbom-corpus-'));

test('every corpus file parses to the counts recorded beside it', () => {
  assert.ok(corpus.length >= 10, 'the corpus shrank to ' + corpus.length + ' files');
  for (const e of corpus) {
    const r = P.parseSource(fs.readFileSync(path.join(dir, e.file), 'utf8'), { name: e.file });
    const now = { mode: r.mode, items: (r.items || []).length, skipped: (r.items && r.items.skipped) || 0, nonCrypto: r.nonCrypto || 0 };
    assert.deepEqual(now, e.expected, e.file + ': the parser now produces different counts; if that is intended, run node scripts/corpus-cbom.js and say why in the commit');
  }
});

test('every corpus file names its source, its commit and a licence this repository can redistribute', () => {
  for (const e of corpus) {
    assert.match(e.url, /^https:\/\/github\.com\/[^/]+\/[^/]+\/blob\/[0-9a-f]{40}\//, e.file + ' does not link to the exact file at the exact commit');
    assert.match(e.commit, /^[0-9a-f]{40}$/, e.file + ' does not name the commit it was taken from');
    assert.match(e.licence, /^(CC0-1\.0|Apache-2\.0|MIT)/, e.file + ' carries ' + e.licence + ', which cannot be redistributed from here');
    assert.ok(e.proves && e.proves.length > 30, e.file + ' does not say what it proves');
  }
});

test('a CBOM imports with no host declaration, and every asset in it reaches the report', () => {
  const env = Object.assign({}, process.env, { PQCHECK_KEY: path.join(tmp, 'key.json'), NO_COLOR: '1' });
  for (const f of ['cbomkit-keycloak.json', 'qtonic-nginx.json']) {
    const e = corpus.find(x => x.file === f);
    const out = path.join(tmp, f + '.report.json');
    const r = spawnSync(process.execPath, [path.join(root, 'cli', 'main.js'), 'import', path.join(dir, f), '--out', out], { cwd: tmp, env, encoding: 'utf8' });
    assert.ok([0, 1].includes(r.status), f + ': ' + r.stderr);
    assert.doesNotMatch(r.stderr, /no scope declared/, f + ' still demands a host declaration');
    assert.doesNotMatch(r.stderr, /outside your declaration/, f + ' still drops assets as out of scope');
    assert.match(r.stderr, /read as a CBOM/, f + ' does not say what it assumed');
    const d = JSON.parse(fs.readFileSync(out, 'utf8'));
    assert.equal(d.report.findings.length, e.expected.items, f + ' lost assets between the parser and the report');
    assert.equal(d.report.evidence[0].excluded_out_of_scope, 0, f + ' reports assets as out of scope');
  }
});

test('a CBOM in the older IBM dialect is refused with the sentence that names it', () => {
  const bad = path.join(tmp, 'ibm-dialect.json');
  fs.writeFileSync(bad, JSON.stringify({ bomFormat: 'CBOM', specVersion: '1.4-cbom-1.0', components: [] }));
  const env = Object.assign({}, process.env, { PQCHECK_KEY: path.join(tmp, 'key.json'), NO_COLOR: '1' });
  const r = spawnSync(process.execPath, [path.join(root, 'cli', 'main.js'), 'import', bad, '--out', path.join(tmp, 'never.json')], { cwd: tmp, env, encoding: 'utf8' });
  assert.match(r.stderr, /older IBM format/);
  assert.match(r.stderr, /convert it to CycloneDX 1\.6 or later/);
  assert.doesNotMatch(r.stderr, /no scope declared/);
  assert.ok(!fs.existsSync(path.join(tmp, 'never.json')), 'a refused file still produced a report');
});
