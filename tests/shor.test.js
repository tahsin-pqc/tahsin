// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
const test = require('node:test'), assert = require('node:assert');
const fs = require('fs'), path = require('path');
const S = require('../src/shor.js');
const fx = n => fs.readFileSync(path.join(__dirname, 'fixtures', 'certs', n), 'utf8');
test('qft matches a naive DFT', () => {
  const n = 16, re = Float64Array.from({ length: n }, (_, i) => Math.sin(i) + i % 3), im = new Float64Array(n);
  const er = [], ei = [];
  for (let k = 0; k < n; k++) { let a = 0, b = 0; for (let j = 0; j < n; j++) { const ang = 2 * Math.PI * j * k / n; a += re[j] * Math.cos(ang); b += re[j] * Math.sin(ang); } er.push(a / 4); ei.push(b / 4); }
  S.qft(re, im);
  for (let k = 0; k < n; k++) { assert.ok(Math.abs(re[k] - er[k]) < 1e-9); assert.ok(Math.abs(im[k] - ei[k]) < 1e-9); }
});
test('quantum run keeps norm 1 and peaks sit at multiples of Q/r', () => {
  const rng = S.mulberry32(7), lg = S.quantumRun(15, 7, rng); // order of 7 mod 15 is 4
  assert.equal(lg.trueOrder, 4); assert.ok(Math.abs(lg.norm - 1) < 1e-9);
  let onPeaks = 0; for (let k = 0; k < 4; k++) onPeaks += lg.probs[k * lg.Q / 4];
  assert.ok(onPeaks > 0.999, 'peak mass ' + onPeaks);
});
test('factors every odd composite up to 91 and the factors are right', () => {
  let n = 0;
  for (let N = 9; N <= S.MAXN; N += 2) {
    let ps = false; for (let p = 2; p * p <= N; p++) if (N % p === 0) ps = true;
    let pp = false; for (let p = 2; p * p <= N; p++) if (N % p === 0) { let m = N; while (m % p === 0) m /= p; if (m === 1) pp = true; }
    if (!ps || pp) continue;
    for (let seed = 1; seed <= 3; seed++) {
      const res = S.factor(N, { rng: S.mulberry32(seed * 101 + N), maxTries: 40 });
      assert.ok(res.factors, 'no factors for ' + N); assert.equal(res.factors[0] * res.factors[1], N);
      assert.ok(res.factors[0] > 1 && res.factors[1] > 1);
      for (const r of res.runs) if (r.r) { assert.equal(S.powmod(r.a, r.r, N), 1); assert.equal(r.r % r.trueOrder, 0); }
      n++;
    }
  }
  assert.ok(n > 40);
});
test('15 and 21 give 3x5 and 3x7', () => {
  assert.deepEqual(S.factor(15, { rng: S.mulberry32(3), maxTries: 40 }).factors, [3, 5]);
  assert.deepEqual(S.factor(21, { rng: S.mulberry32(3), maxTries: 40 }).factors, [3, 7]);
});
test('rejects primes, prime powers and out-of-range', () => {
  assert.equal(S.factor(13).error, 'prime'); assert.equal(S.factor(25).error, 'primepower'); assert.equal(S.factor(1000003).error, 'range');
});
test('coprimeOnly always runs the quantum step', () => {
  for (let seed = 1; seed < 30; seed++) { const r = S.factor(15, { rng: S.mulberry32(seed), maxTries: 40, coprimeOnly: true }); assert.ok(r.runs.every(x => !x.lucky)); assert.deepEqual(r.factors, [3, 5]); }
});

// ---- What breaking a real key costs ----------------------------------------
// The page has to answer "what would it take to break my key", not only factor 15. These tests hold
// the cost function to the published table: an exact row when the key is that size, a labelled
// bound when it is not, and a refusal when the input is not a key at all.
