// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Tahsin toy Shor simulator. Educational only: a classical state-vector simulation of Shor's algorithm
// for tiny numbers (N <= 91). It is NOT quantum hardware and cannot break real keys.
// The modular exponentiation is applied as one permutation of basis states (an oracle), not built from gates.
(function (root) {
  const MAXN = 91;
  const gcd = (a, b) => { while (b) { [a, b] = [b, a % b]; } return a; };
  const powmod = (b, e, m) => { let r = 1 % m; b %= m; while (e > 0) { if (e & 1) r = (r * b) % m; b = (b * b) % m; e = Math.floor(e / 2); } return r; };
  function order(a, N) { let x = a % N, r = 1; while (x !== 1) { x = (x * a) % N; r++; if (r > N) return 0; } return r; }
  function mulberry32(s) { return function () { s |= 0; s = s + 0x6D2B79F5 | 0; let t = Math.imul(s ^ s >>> 15, 1 | s); t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t; return ((t ^ t >>> 14) >>> 0) / 4294967296; }; }
  function isPrime(n) { if (n < 2) return false; for (let i = 2; i * i <= n; i++) if (n % i === 0) return false; return true; }
  function primePower(n) { for (let p = 2; p * p <= n; p++) if (n % p === 0) { let m = n; while (m % p === 0) m /= p; return m === 1; } return false; }
  // in-place radix-2 FFT with e^{+2 pi i jk/n} (the quantum Fourier transform convention), scaled by 1/sqrt(n)
  function qft(re, im) {
    const n = re.length;
    for (let i = 1, j = 0; i < n; i++) { let bit = n >> 1; for (; j & bit; bit >>= 1) j ^= bit; j ^= bit; if (i < j) { let t = re[i]; re[i] = re[j]; re[j] = t; t = im[i]; im[i] = im[j]; im[j] = t; } }
    for (let len = 2; len <= n; len <<= 1) {
      const ang = 2 * Math.PI / len, wr = Math.cos(ang), wi = Math.sin(ang);
      for (let i = 0; i < n; i += len) { let cr = 1, ci = 0; for (let k = 0; k < len / 2; k++) {
        const a = i + k, b = a + len / 2, xr = re[b] * cr - im[b] * ci, xi = re[b] * ci + im[b] * cr;
        re[b] = re[a] - xr; im[b] = im[a] - xi; re[a] += xr; im[a] += xi; const nr = cr * wr - ci * wi; ci = cr * wi + ci * wr; cr = nr; } }
    }
    const s = 1 / Math.sqrt(n); for (let i = 0; i < n; i++) { re[i] *= s; im[i] *= s; }
  }
  function convergents(y, Q, maxDen) { // denominators of continued-fraction convergents of y/Q
    const out = []; let a = y, b = Q, h1 = 1, h0 = 0, k1 = 0, k0 = 1;
    while (b) { const q = Math.floor(a / b); [a, b] = [b, a - q * b]; const h2 = q * h1 + h0, k2 = q * k1 + k0; h0 = h1; h1 = h2; k0 = k1; k1 = k2; if (k1 > maxDen) break; if (k1 > 0) out.push(k1); }
    return out;
  }
  function pick(rng, probs) { let u = rng(), s = 0; for (let i = 0; i < probs.length; i++) { s += probs[i]; if (u < s) return i; } let k = probs.length - 1; while (k > 0 && !probs[k]) k--; return k; }
  // One run of the quantum part for a given coprime a. Returns the full log.
  function quantumRun(N, a, rng) {
    const t = Math.ceil(Math.log2(N * N)), Q = 1 << t, log = { N, a, t, Q, qubits: t + Math.ceil(Math.log2(N)) };
    const re = new Float64Array(Q * N), im = new Float64Array(Q * N), amp = 1 / Math.sqrt(Q);
    for (let x = 0; x < Q; x++) re[x * N + 1] = amp;                    // H on counting register, work = |1>
    // oracle: |x>|1> -> |x>|a^x mod N>
    const re2 = new Float64Array(Q * N), im2 = new Float64Array(Q * N);
    for (let x = 0; x < Q; x++) { const w = powmod(a, x, N); re2[x * N + w] = re[x * N + 1]; im2[x * N + w] = im[x * N + 1]; }
    // measure the work register
    const pw = new Float64Array(N);
    for (let x = 0; x < Q; x++) for (let w = 0; w < N; w++) { const i = x * N + w; pw[w] += re2[i] * re2[i] + im2[i] * im2[i]; }
    const w = pick(rng, pw); log.workMeasured = w; log.workProb = pw[w];
    const cr = new Float64Array(Q), ci = new Float64Array(Q), nrm = 1 / Math.sqrt(pw[w]);
    for (let x = 0; x < Q; x++) { cr[x] = re2[x * N + w] * nrm; ci[x] = im2[x * N + w] * nrm; }
    log.support = []; for (let x = 0; x < Q && log.support.length < 6; x++) if (cr[x] || ci[x]) log.support.push(x);
    qft(cr, ci);
    const py = new Float64Array(Q); let tot = 0; for (let y = 0; y < Q; y++) { py[y] = cr[y] * cr[y] + ci[y] * ci[y]; tot += py[y]; }
    log.norm = tot; log.probs = py;
    const y = pick(rng, py); log.y = y;
    // classical post-processing
    const r0 = order(a, N); log.trueOrder = r0; // only for checking; the algorithm itself does not use it
    log.denoms = convergents(y, Q, N); log.r = 0;
    for (const d of log.denoms) { for (let m = 1; m * d <= N; m++) if (powmod(a, m * d, N) === 1) { log.r = m * d; break; } if (log.r) break; }
    log.factors = null;
    if (log.r && log.r % 2 === 0) { const h = powmod(a, log.r / 2, N); if (h !== N - 1) { const p = gcd(h - 1, N), q = gcd(h + 1, N); if (p > 1 && p < N) log.factors = [p, N / p].sort((u, v) => u - v); else if (q > 1 && q < N) log.factors = [q, N / q].sort((u, v) => u - v); } }
    return log;
  }
  // Full Shor driver: picks a, handles trivial cases, repeats until factors are found or tries run out.
  function factor(N, opts) {
    opts = opts || {}; const rng = opts.rng || mulberry32((Math.random() * 4294967296) >>> 0), maxTries = opts.maxTries || 12;
    if (!Number.isInteger(N) || N < 4 || N > MAXN) return { error: 'range', N };
    if (N % 2 === 0) return { N, trivial: 'even', factors: [2, N / 2], runs: [] };
    if (isPrime(N)) return { error: 'prime', N };
    if (primePower(N)) return { error: 'primepower', N };
    const runs = [];
    for (let i = 0; i < maxTries; i++) {
      const a = opts.a && i === 0 ? opts.a : 2 + Math.floor(rng() * (N - 3));
      let a2 = a; if (opts.coprimeOnly) while (gcd(a2, N) > 1) a2 = 2 + Math.floor(rng() * (N - 3));
      const g = gcd(a2, N);
      if (g > 1) { runs.push({ N, a: a2, lucky: g, factors: [g, N / g].sort((u, v) => u - v) }); return { N, factors: runs[runs.length - 1].factors, runs }; }
      const lg = quantumRun(N, a2, rng); runs.push(lg); if (lg.factors) return { N, factors: lg.factors, runs };
    }
    return { N, factors: null, runs };
  }
  const api = { factor, quantumRun, qft, order, powmod, gcd, convergents, mulberry32, MAXN };
  root.PQCM = root.PQCM || {}; root.PQCM.shor = api;
  if (typeof module !== 'undefined') module.exports = api; else root.TahsinShor = api;
})(typeof window !== 'undefined' ? window : globalThis);
