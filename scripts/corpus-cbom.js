// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Re-measures the counts recorded beside each file in tests/corpus/cbom/corpus.json.
//
// The corpus is real CBOMs from public projects. Each entry records what this tool produces for that
// file today: how many assets, how many were skipped as key material that names no algorithm, and how
// many components were not crypto at all. tests/cbom-corpus.test.js fails when a parser change moves any
// of them, so a skip that grows is a decision in a commit rather than a surprise in a report.
//
// Run: node scripts/corpus-cbom.js           rewrite the counts
//      node scripts/corpus-cbom.js --check   exit 1 when a recorded count no longer matches
const fs = require('fs'), path = require('path');
globalThis.window = globalThis;
require('../src/core.js'); require('../src/parsers.js'); require('../src/coverage.js');
const P = globalThis.PQCM.parsers;
const DIR = path.join(__dirname, '..', 'tests', 'corpus', 'cbom'), MF = path.join(DIR, 'corpus.json');
const check = process.argv.includes('--check');
const data = JSON.parse(fs.readFileSync(MF, 'utf8'));
const moved = [];
for (const e of data.files) {
  const r = P.parseSource(fs.readFileSync(path.join(DIR, e.file), 'utf8'), { name: e.file });
  const now = { mode: r.mode, items: (r.items || []).length, skipped: (r.items && r.items.skipped) || 0, nonCrypto: r.nonCrypto || 0 };
  const was = e.expected;
  if (JSON.stringify(now) !== JSON.stringify(was)) moved.push(e.file + ': was ' + JSON.stringify(was) + ', now ' + JSON.stringify(now));
  e.expected = now;
}
if (check) {
  if (moved.length) {
    console.error('the corpus counts moved:\n  ' + moved.join('\n  ') +
      '\nIf that is intended, run node scripts/corpus-cbom.js and say why in the commit.');
    process.exit(1);
  }
  console.log('corpus counts match the parser (' + data.files.length + ' files)');
} else {
  fs.writeFileSync(MF, JSON.stringify(data, null, 2) + '\n');
  console.log('corpus.json rewritten: ' + data.files.length + ' files' + (moved.length ? ', ' + moved.length + ' changed' : ', none changed'));
}
