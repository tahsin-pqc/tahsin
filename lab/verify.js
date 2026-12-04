#!/usr/bin/env node
// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// Check a Migration Lab result against its own hash and against the numbers inside it.
//
//   node lab/verify.js lab/examples/ml-dsa-65-sign.json
//   node lab/verify.js RESULT.json --expect-hash <sha256 from another source>
//   node lab/verify.js RESULT.json --check-build      also re-hash the build files in this checkout
//
// Exit 0 verified, 3 not verified, 2 usage or unreadable file.
const fs = require('fs');
const R = require('./result');

const args = process.argv.slice(2);
let file = null, expectHash = null, checkBuild = false, json = false, quiet = false;
for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === '--expect-hash') expectHash = args[++i];
  else if (a === '--check-build') checkBuild = true;
  else if (a === '--json') json = true;
  else if (a === '--quiet') quiet = true;
  else if (a.startsWith('--')) { console.error('tahsin-lab: unknown option ' + a); process.exit(2); }
  else if (!file) file = a;
  else { console.error('tahsin-lab: one result file at a time'); process.exit(2); }
}
if (!file) {
  console.error('usage: node lab/verify.js RESULT.json [--expect-hash HEX] [--check-build] [--json] [--quiet]');
  process.exit(2);
}

let doc;
try { doc = JSON.parse(fs.readFileSync(file, 'utf8')); }
catch (e) { console.error('tahsin-lab: cannot read ' + file + ': ' + e.message); process.exit(2); }

const v = R.verify(doc, { expectHash, checkBuild });
if (json) { process.stdout.write(JSON.stringify({ file, ok: v.ok, hash: v.hash, run_id: v.run_id, operation: v.operation, kind: v.kind, checks: v.checks }, null, 2) + '\n'); }
else {
  const head = (v.operation || 'unknown operation') + '  (' + (v.kind || 'unknown kind') + ')';
  if (!quiet) console.log((v.run_id || 'no run id') + '  ' + head);
  v.checks.forEach(c => { if (!quiet || !c.ok) console.log((c.ok ? '  ok   ' : '  FAIL ') + c.name.padEnd(28) + c.detail); });
  if (!quiet) console.log('  sha256 ' + (v.hash || 'none'));
  console.log(v.ok ? 'verified: the file is what was sealed, and its numbers agree with each other' : 'NOT VERIFIED: ' + v.checks.filter(c => !c.ok).map(c => c.name).join(', '));
}
process.exit(v.ok ? 0 : 3);
