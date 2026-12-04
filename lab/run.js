#!/usr/bin/env node
// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// Run one named operation N times against a pinned build and write a sealed result.
//
//   node lab/run.js --op ml-dsa-65.sign --repeat 200 --warmup 20 --out lab/examples/ml-dsa-65-sign.json
//   node lab/run.js --list
//
// The setup step runs once and is not measured; the warmup iterations are not recorded; every measured
// iteration is one raw observation, and the timing block is the distribution over those samples.
const fs = require('fs'), os = require('os'), path = require('path'), crypto = require('crypto');
const { spawnSync } = require('child_process');
const R = require('./result');
const { ops, NODE } = require('./operations');

const ROOT = path.join(__dirname, '..');
const argv = process.argv.slice(2);
const has = n => argv.includes('--' + n);
function one(name, def) { const i = argv.indexOf('--' + name); return i >= 0 && argv[i + 1] !== undefined ? argv[i + 1] : def; }
function many(name) { const out = []; argv.forEach((a, i) => { if (a === '--' + name && argv[i + 1] !== undefined) out.push(argv[i + 1]); }); return out; }
const die = (m, code) => { console.error('tahsin-lab: ' + m); process.exit(code || 2); };

// What this harness never covers, whatever the operation: stated in every result so a reader does not have
// to infer it from the numbers.
const COMMON_NOT_TESTED = [
  'one host, one run: these numbers describe this machine at this moment, not a fleet, a peak or a worst case',
  'wall-clock time only: no CPU-time, memory, energy or power accounting',
  'no contention: one process, with no other load generated or measured alongside it'
];

const sha256File = p => crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
const pkgVersion = () => { try { return JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version; } catch (e) { return 'unknown'; } };

function git() {
  const c = spawnSync('git', ['rev-parse', '--short', 'HEAD'], { cwd: ROOT, encoding: 'utf8' });
  if (c.status !== 0) return { commit: null, dirty: null };
  const s = spawnSync('git', ['status', '--porcelain'], { cwd: ROOT, encoding: 'utf8' });
  return { commit: c.stdout.trim() || null, dirty: s.status === 0 ? s.stdout.trim().length > 0 : null };
}

// Every file the operation declares is hashed here, so the result names the exact bytes it ran against.
// "@node" is the interpreter itself, which is the pinned build for an operation that uses a Node built-in.
function build(op) {
  const files = (op.build || []).map(p => p === NODE
    ? { path: 'node', sha256: sha256File(process.execPath), bytes: fs.statSync(process.execPath).size, note: 'the interpreter that ran this operation, read from process.execPath' }
    : { path: p, sha256: sha256File(path.join(ROOT, p)), bytes: fs.statSync(path.join(ROOT, p)).size, note: 'declared by the operation as the build it ran against' });
  const versions = [{ name: 'node', version: process.version }, { name: 'openssl', version: process.versions.openssl || 'unknown' }];
  // A vendored dependency is named with the version the vendor manifest records, not with a guess.
  if (files.some(f => f.path.startsWith('vendor/noble/'))) {
    try {
      const m = JSON.parse(fs.readFileSync(path.join(ROOT, 'vendor/noble/MANIFEST.json'), 'utf8'));
      Object.keys(m.packages || {}).forEach(n => versions.push({ name: n, version: String(m.packages[n]) }));
    } catch (e) { /* the manifest is optional; the file hashes above are what pin the build */ }
  }
  return { files, versions };
}

function environment() {
  const cpus = os.cpus();
  return {
    os: { platform: os.platform(), release: os.release(), arch: os.arch() },
    cpu: { model: String((cpus[0] && cpus[0].model) || 'unknown').trim(), logical_cores: cpus.length },
    memory_bytes: os.totalmem(),
    runtime: { node: process.version, openssl: process.versions.openssl || 'unknown' }
  };
}

function main() {
  if (has('list')) {
    Object.keys(ops).sort().forEach(n => console.log(n.padEnd(26) + ops[n].kind.padEnd(14) + ops[n].description));
    return;
  }
  const name = one('op');
  if (!name) die('--op NAME is required (node lab/run.js --list)');
  const op = ops[name];
  if (!op) die('unknown operation ' + name + ' (node lab/run.js --list)');

  const count = Math.max(1, parseInt(one('repeat', String((op.defaults && op.defaults.repeat) || (op.kind === 'benchmark' ? 100 : 2))), 10));
  const warmup = Math.max(0, parseInt(one('warmup', String((op.defaults && op.defaults.warmup) || (op.kind === 'benchmark' ? 10 : 0))), 10));
  if (!Number.isInteger(count) || !Number.isInteger(warmup)) die('--repeat and --warmup must be whole numbers');

  const state = op.setup ? op.setup() : null;
  for (let i = 0; i < warmup; i++) op.run(state, i);

  const observations = [];
  const started_at = new Date().toISOString();
  if (op.kind === 'benchmark') {
    for (let i = 0; i < count; i++) {
      const t = process.hrtime.bigint();
      op.run(state, i);
      observations.push({ iteration: i, ok: true, duration_us: Math.round(Number(process.hrtime.bigint() - t) / 1000) });
    }
  } else {
    for (let i = 0; i < count; i++) {
      try {
        const r = op.run(state, i);
        observations.push(Object.assign({ iteration: i, ok: r.expected === r.observed, expected: String(r.expected), observed: String(r.observed) }, r.detail ? { detail: String(r.detail) } : {}));
      } catch (e) {
        // A check that throws is an observation, not a crashed run: the result records it and a reader sees it.
        observations.push({ iteration: i, ok: false, expected: 'completed', observed: 'error', detail: String((e && e.message) || e).slice(0, 300) });
      }
    }
  }
  const finished_at = new Date().toISOString();
  const g = git();

  const body = {
    format: R.FORMAT,
    generated_at: new Date().toISOString(),
    tool: { name: 'tahsin-lab', version: pkgVersion(), commit: g.commit, dirty: g.dirty },
    operation: { name, kind: op.kind, description: op.description, subject: op.subject || {} },
    config: op.config,
    build: build(op),
    environment: environment(),
    commands: [{ argv: ['node', 'lab/run.js'].concat(argv), exit_code: 0, cwd: '.' }],
    repeat: { count, warmup },
    started_at, finished_at,
    observations,
    timing: op.kind === 'benchmark' ? R.distribution(observations.map(o => o.duration_us)) : null,
    not_tested: (op.not_tested || []).concat(many('not-tested'), COMMON_NOT_TESTED),
    notes: (op.notes || []).concat(many('note'))
  };
  const result = R.seal(body);
  const v = R.verify(result);
  if (!v.ok) die('the runner produced a result its own verifier rejects: ' + v.checks.filter(c => !c.ok).map(c => c.name + ' (' + c.detail + ')').join('; '), 1);

  const out = one('out');
  const json = JSON.stringify(result, null, 2) + '\n';
  if (out) { fs.mkdirSync(path.dirname(path.resolve(out)), { recursive: true }); fs.writeFileSync(out, json); }
  else process.stdout.write(json);

  if (one('render')) {
    const { renderHtml } = require('./render');
    const html = one('render');
    fs.mkdirSync(path.dirname(path.resolve(html)), { recursive: true });
    fs.writeFileSync(html, renderHtml(result));
  }

  console.log(result.run_id + '  ' + name + '  ' + count + ' measured' + (warmup ? ', ' + warmup + ' warmup' : ''));
  if (result.timing) console.log('  us: min ' + result.timing.min + '  p50 ' + result.timing.p50 + '  p90 ' + result.timing.p90 + '  p99 ' + result.timing.p99 + '  max ' + result.timing.max + '  (nearest rank, ' + count + ' samples)');
  else console.log('  ' + observations.filter(o => o.ok).length + ' of ' + observations.length + ' attempts matched what was expected');
  console.log('  sha256 ' + result.hash.value);
  if (out) console.log('  wrote ' + out + (one('render') ? ' and ' + one('render') : ''));
  console.log('  verify: node lab/verify.js ' + (out || '<file>'));
}

main();
