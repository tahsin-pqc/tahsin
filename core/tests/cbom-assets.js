#!/usr/bin/env node
// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The reference core/tests/test_parity_cbom.py checks the C++ core against.
//
// It used to be the vendored Python package (python/tahsin/parsers.py). That package was deleted in
// v1.29.45 and this test kept importing it, so the step failed at the tag while the run that signed it
// reported success. Restoring the package to satisfy a test would have kept a dependency the tree does
// not use. The engine the site and the CLI actually run is the honest reference, so this reads the
// document with src/parsers.js and splits composite names with src/suites.js, the same two modules the
// report uses. Nothing here re-implements parsing: if either module changes its mind about a name, this
// reference changes with it and the C++ core has to follow.
//
// Usage:
//   node core/tests/cbom-assets.js <cbom.json>       the asset list, in document order
//   node core/tests/cbom-assets.js --expand <name>   one composite name, split into its parts
'use strict';
const fs = require('fs');
const path = require('path');
const { M } = require(path.join(__dirname, '..', '..', 'cli', 'lib', 'engine'));

if (process.argv[2] === '--expand') {
  const name = process.argv[3];
  if (!name) { console.error('usage: node core/tests/cbom-assets.js --expand <name>'); process.exit(2); }
  console.log(JSON.stringify({ parts: (M.suites.expand(name) || [[name, null]]).map(p => p[0]) }));
  process.exit(0);
}

const file = process.argv[2];
if (!file) { console.error('usage: node core/tests/cbom-assets.js <cbom.json>'); process.exit(2); }
const parsed = M.parsers.parseSource(fs.readFileSync(file, 'utf8'));
if (parsed.mode !== 'cbom') {
  console.log(JSON.stringify({ error: 'not-cbom', mode: parsed.mode, errors: parsed.errors || [] }));
  process.exit(0);
}
// Only cipher-suite names are split. An algorithm component keeps the name the document gives it, which
// is what tahsin-core does too; splitting those would invent assets the core is right not to invent.
const assets = [];
for (const item of parsed.items) {
  const parts = item.type === 'cipher suite' ? (M.suites.expand(item.text) || [[item.text, null]]) : [[item.text, null]];
  for (const part of parts) assets.push({ asset: part[0], role: part[1] || '', location: item.where || '' });
}
console.log(JSON.stringify({ assets }));
