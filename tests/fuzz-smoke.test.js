// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
//
// The parsers are the whole attack surface: every byte the tool reads is text a stranger wrote.
// scripts/fuzz-parsers.js mutates each fixture and each synthetic format and holds six invariants;
// this test runs a short, fixed-seed pass so a regression shows up in npm test rather than at night.
//
// The nightly run is the same script with more iterations:
//   node scripts/fuzz-parsers.js --iterations 20000 --seed 1
// A failure prints the exact input and writes it to a file, which becomes a regression test here.
const test = require('node:test');
const assert = require('node:assert');
const path = require('node:path');
const F = require(path.join(__dirname, '..', 'scripts', 'fuzz-parsers.js'));

test('the parsers hold their invariants under mutation (fixed seed, 150 iterations)', () => {
  const started = Date.now();
  const { failures, stats } = F.run({ iterations: 150, seed: 7, keep: require('node:os').tmpdir() });
  const ms = Date.now() - started;
  assert.deepStrictEqual(failures, [], 'the fuzzer broke an invariant: ' + JSON.stringify(failures, null, 1));
  assert.ok(stats.iterations >= 150, 'expected 150 mutations, ran ' + stats.iterations);
  assert.ok(ms < 30000, '150 mutations took ' + ms + 'ms, which means one input is pathologically slow');
});

test('the fuzzer reproduces the same mutations from the same seed', () => {
  const a = F.mutate('TLS 1.2 ECDHE-RSA-AES128-GCM-SHA256', F.rng(11), 'TLS_AES_256_GCM_SHA384');
  const b = F.mutate('TLS 1.2 ECDHE-RSA-AES128-GCM-SHA256', F.rng(11), 'TLS_AES_256_GCM_SHA384');
  assert.equal(a, b, 'a seed has to mean one exact sequence, or a failure cannot be reproduced');
});
