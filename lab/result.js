// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// One Migration Lab run, sealed so it cannot be edited quietly.
//
// A result records what was tested, the source and target configuration, the environment, the library and
// tool versions, the exact command, how many times the operation ran, every raw observation, the timing
// distribution when a benchmark ran, and what was not tested. `seal()` adds two things on top: a run id
// derived from the rest of the file, and a SHA-256 over the format line plus the canonical JSON of
// everything except the hash itself. The canonical JSON and the hashing are the same code pqcheck uses
// for its signed reports (cli/lib/util.js), so a result and a report hash the same way.
//
// The hash proves the bytes have not changed since sealing. It does not prove the measurement is true:
// anyone can build a result with any numbers in it and seal it. What the verifier adds is that the three
// records of the same measurement (repeat.count, observations[], timing.samples) have to agree with each
// other and with the summary computed from them, so a resealed edit still shows.
const { sha256, canon } = require('../cli/lib/util');
const schema = require('./schema');

// One definition of the format id: schema.js owns it, and the validator refuses anything else.
const FORMAT = schema.FORMAT;
const HASH_ALG = 'sha256';
const UNIT = 'us';
const round = x => Math.round(x * 1000) / 1000;
const short = h => (h ? String(h).slice(0, 16) + '...' : 'none');

const without = (body, keys) => { const o = Object.assign({}, body); keys.forEach(k => delete o[k]); return o; };
const bytes = body => Buffer.from(FORMAT + '\n' + canon(body), 'utf8');
// The hash covers the whole file except the hash itself, run_id included.
const hashOf = body => sha256(bytes(without(body, ['hash'])));
// The run id is derived from everything except the hash and the id, so it is a second, independent tripwire.
const runIdOf = body => 'lab-' + sha256(bytes(without(body, ['hash', 'run_id']))).slice(0, 12);

function seal(body) {
  const out = JSON.parse(JSON.stringify(without(body, ['hash', 'run_id'])));
  out.run_id = runIdOf(out);
  out.hash = { alg: HASH_ALG, value: hashOf(out) };
  return out;
}

// Nearest-rank percentiles over the sorted samples: p50 of [1..10] is 5, p90 is 9. No interpolation, so a
// reader can find the number in the sample list. stdev is the sample standard deviation (n-1), 0 for n=1.
function distribution(samples, unit) {
  // The samples stay in the order they were measured, so they line up with observations[]; percentiles read
  // a sorted copy.
  const raw = (samples || []).map(Number), s = raw.slice().sort((a, b) => a - b), n = s.length;
  const pct = p => (n ? s[Math.min(n - 1, Math.max(0, Math.ceil(p * n) - 1))] : 0);
  const mean = n ? s.reduce((a, b) => a + b, 0) / n : 0;
  const stdev = n > 1 ? Math.sqrt(s.reduce((a, b) => a + (b - mean) * (b - mean), 0) / (n - 1)) : 0;
  return {
    unit: unit || UNIT, count: n, samples: raw, min: n ? s[0] : 0, max: n ? s[n - 1] : 0,
    mean: round(mean), stdev: round(stdev), p50: pct(0.5), p90: pct(0.9), p95: pct(0.95), p99: pct(0.99)
  };
}

// opts.expectHash  the hash this result must have (a value recorded somewhere else)
// opts.checkBuild  re-hash the build files that are present in this checkout and report drift
// opts.root        the checkout to read build files from (default: the repository this file lives in)
function verify(result, opts) {
  opts = opts || {};
  const out = { ok: false, checks: [] };
  const ck = (name, ok, detail) => { out.checks.push({ name, ok: !!ok, detail: detail || '' }); return !!ok; };
  const done = () => { out.ok = out.checks.every(c => c.ok); return out; };

  if (!result || typeof result !== 'object' || Array.isArray(result)) {
    ck('format', false, 'not a result object');
    return done();
  }
  if (!ck('format', result.format === FORMAT, String(result.format))) return done();

  const v = schema.validate(result);
  ck('required_fields', v.ok, v.problems.map(p => p.path + ' ' + p.message).join('; '));

  const h = result.hash && result.hash.value, recomputed = hashOf(result);
  ck('hash', !!result.hash && result.hash.alg === HASH_ALG && h === recomputed,
    'recorded ' + short(h) + ', recomputed over the file as it is now ' + short(recomputed));
  ck('run_id', result.run_id === runIdOf(result), 'run id is derived from the rest of the file, got ' + String(result.run_id));
  if (opts.expectHash) ck('expected_hash', h === opts.expectHash, 'expected ' + short(opts.expectHash) + ', file has ' + short(h));

  const t0 = Date.parse(result.started_at), t1 = Date.parse(result.finished_at);
  ck('timestamps', Number.isFinite(t0) && Number.isFinite(t1) && t1 >= t0,
    String(result.started_at) + ' -> ' + String(result.finished_at));

  const n = result.repeat && result.repeat.count;
  const obs = Array.isArray(result.observations) ? result.observations : [];
  const bench = result.operation && result.operation.kind === 'benchmark';
  const timing = result.timing;
  const samples = bench && timing && Array.isArray(timing.samples) ? timing.samples : null;
  ck('counts', obs.length === n && (!bench || (!!samples && timing.count === n && samples.length === n)),
    'repeat.count ' + n + ', observations ' + obs.length + ', samples ' + (samples ? samples.length : 'none'));
  ck('iterations', obs.length > 0 && obs.every((o, i) => o && o.iteration === i),
    'iterations must be 0..' + Math.max(0, obs.length - 1) + ' in order, each once');

  if (bench) {
    ck('timing_matches_observations', !!samples && obs.every((o, i) => samples[i] === o.duration_us),
      'timing.samples must repeat observations[].duration_us, in order');
    if (samples) {
      const d = distribution(samples, timing.unit), keys = Object.keys(d);
      ck('distribution', keys.every(k => JSON.stringify(timing[k]) === JSON.stringify(d[k])) && Object.keys(timing).length === keys.length,
        'summary must be what nearest-rank percentiles give for these samples');
    }
  }

  ck('kind_shape', bench
    ? !!(timing && typeof timing === 'object')
    : (timing === null && obs.every(o => typeof o.expected === 'string' && typeof o.observed === 'string')),
  bench ? 'a benchmark carries a timing block' : 'a compatibility run carries no timing and an outcome per attempt');
  ck('expectation', bench
    ? obs.every(o => o.ok === true)
    : obs.every(o => o.ok === (o.expected === o.observed)),
  bench ? 'every measured iteration is a completed run' : 'ok must be expected === observed');

  ck('not_tested', Array.isArray(result.not_tested) && result.not_tested.length > 0 && result.not_tested.every(s => typeof s === 'string' && s.trim().length > 0),
    'a result that claims nothing was left out is not trusted');

  if (opts.checkBuild && result.build && Array.isArray(result.build.files)) {
    const fs = require('fs'), path = require('path');
    const root = opts.root || path.join(__dirname, '..');
    const drift = [], absent = [];
    result.build.files.forEach(f => {
      const p = path.join(root, f.path);
      if (!fs.existsSync(p)) { absent.push(f.path); return; }
      const got = sha256(fs.readFileSync(p));
      if (got !== f.sha256) drift.push(f.path + ' now hashes ' + short(got));
    });
    ck('build_files', drift.length === 0, drift.length ? drift.join('; ') : 'every build file present here matches' + (absent.length ? ' (' + absent.join(', ') + ' not in this checkout)' : ''));
  }

  out.hash = h; out.run_id = result.run_id; out.generated_at = result.generated_at;
  out.operation = result.operation && result.operation.name; out.kind = result.operation && result.operation.kind;
  return done();
}

module.exports = { FORMAT, HASH_ALG, UNIT, seal, verify, hashOf, runIdOf, distribution };
