#!/usr/bin/env node
// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
//
// CLI for the migration compatibility lab.
//
//   node lab/compatibility/run.js --repeat 3 --out lab/compatibility/results/run.json
//
// Options:
//   --openssl <path>   binary under test (default: $TAHSIN_OPENSSL or `openssl`)
//   --repeat <n>       handshakes per scenario (default 3)
//   --out <path>       write the result JSON here
//   --keep-logs <dir>  keep the raw client and server transcripts
//   --json             print the result JSON instead of the summary table
'use strict';

const fs = require('fs');
const path = require('path');

const { runMatrix } = require('./lib/matrix');

function parseArgs(argv) {
  const out = { repeat: 3, opensslPath: process.env.TAHSIN_OPENSSL || 'openssl', out: null, keepLogsDir: null, json: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const next = () => argv[++i];
    if (a === '--openssl') out.opensslPath = next();
    else if (a === '--repeat') out.repeat = Number(next());
    else if (a === '--out') out.out = next();
    else if (a === '--keep-logs') out.keepLogsDir = next();
    else if (a === '--json') out.json = true;
    else if (a === '--help' || a === '-h') {
      console.log(fs.readFileSync(__filename, 'utf8').split('\n').slice(2, 16).join('\n'));
      process.exit(0);
    } else {
      console.error(`unknown argument: ${a}`);
      process.exit(2);
    }
  }
  return out;
}

(async () => {
  const args = parseArgs(process.argv.slice(2));
  const result = await runMatrix({
    opensslPath: args.opensslPath,
    repeat: args.repeat,
    keepLogsDir: args.keepLogsDir
  });

  if (args.out) {
    fs.mkdirSync(path.dirname(path.resolve(args.out)), { recursive: true });
    fs.writeFileSync(args.out, JSON.stringify(result, null, 2) + '\n');
  }
  if (args.json) {
    process.stdout.write(JSON.stringify(result, null, 2) + '\n');
  } else {
    console.log(`openssl: ${result.environment.openssl.version || 'not available'}`);
    console.log(`groups:  ${(result.environment.openssl.groups || []).filter(g => /MLKEM/.test(g)).join(', ') || 'none'}`);
    console.log('');
    for (const s of result.scenarios) {
      const groups = s.attempts.map(a => a.observed.group || (a.observed.alert ? `alert ${a.observed.alert}` : 'no result')).join(', ');
      console.log(`${s.status.padEnd(10)} ${s.id.padEnd(40)} ${groups}`);
      if (s.reason) console.log(`           ${s.reason}`);
    }
    console.log('');
    console.log(`verdict: ${result.verdict}   (result_sha256 ${result.result_sha256.slice(0, 16)}...)`);
  }
  process.exit(result.verdict === 'fail' ? 1 : 0);
})().catch(err => {
  console.error(err && err.stack ? err.stack : String(err));
  process.exit(1);
});
