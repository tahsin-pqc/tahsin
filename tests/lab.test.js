// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The Migration Lab result format: what a run records, what the hash covers, and what a verifier must refuse.
// These tests are written against the format first: a result has to survive an edit attempt from someone who
// has the tooling and can recompute the hash, so the checks go past "the hash matches" into the numbers.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs'), os = require('os'), path = require('path');
const { execFileSync, spawnSync } = require('child_process');
const root = path.join(__dirname, '..');
const R = require('../lab/result.js');
const S = require('../lab/schema.js');
const L = require('../lab/render.js');

// A small, complete result body, the way the runner builds one. Kept in one place so a schema change shows up
// as one edit here rather than a dozen.
function body(o) {
  return Object.assign({
    format: R.FORMAT,
    generated_at: '2026-12-04T01:00:00.000Z',
    tool: { name: 'tahsin-lab', version: '1.24.28', commit: 'e496015', dirty: false },
    operation: { name: 'demo.sign', kind: 'benchmark', description: 'sign 32 bytes', subject: { algorithm: 'ML-DSA-65' } },
    config: { source: { label: 'classical: RSA-2048', details: { alg: 'RSA' } }, target: { label: 'ML-DSA-65', details: { alg: 'ML-DSA-65' } } },
    build: { files: [{ path: 'vendor/noble/tahsin-dsa.bundle.js', sha256: 'a'.repeat(64), bytes: 1234 }], versions: [{ name: '@noble/post-quantum', version: '0.7.1' }] },
    environment: { os: { platform: 'linux', release: '7.3.4', arch: 'x64' }, cpu: { model: 'AMD EPYC 9655', logical_cores: 1 }, memory_bytes: 1073741824, runtime: { node: 'v22.23.5', openssl: '3.5.9' } },
    commands: [{ argv: ['node', 'lab/run.js', '--op', 'demo.sign', '--repeat', '5'], exit_code: 0 }],
    repeat: { count: 5, warmup: 1 },
    started_at: '2026-12-04T00:59:59.000Z',
    finished_at: '2026-12-04T01:00:00.000Z',
    observations: [11, 12, 13, 14, 15].map((us, i) => ({ iteration: i, ok: true, duration_us: us })),
    timing: R.distribution([11, 12, 13, 14, 15]),
    not_tested: ['no second machine', 'no contention from other processes'],
    notes: ['demo fixture']
  }, o || {});
}
const sealed = o => R.seal(body(o));
const bad = r => R.verify(r).checks.filter(c => !c.ok).map(c => c.name);

test('a sealed result verifies', () => {
  const r = sealed();
  const v = R.verify(r);
  assert.equal(v.ok, true, JSON.stringify(v.checks.filter(c => !c.ok)));
  assert.equal(v.hash, r.hash.value);
  assert.match(r.run_id, /^lab-[0-9a-f]{12}$/);
});

test('percentiles are nearest rank over the sorted samples, and say which unit', () => {
  const d = R.distribution([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
  assert.equal(d.unit, 'us');
  assert.equal(d.count, 10);
  assert.equal(d.min, 1);
  assert.equal(d.max, 10);
  assert.equal(d.p50, 5);
  assert.equal(d.p90, 9);
  assert.equal(d.p99, 10);
  assert.equal(d.mean, 5.5);
  assert.equal(R.distribution([7]).p50, 7);
  assert.equal(R.distribution([7]).stdev, 0);
});

test('editing a recorded number breaks the hash', () => {
  const r = sealed();
  r.timing.p50 = 1;
  assert.ok(bad(r).includes('hash'), bad(r).join(','));
});

test('editing one raw observation breaks the hash', () => {
  const r = sealed();
  r.observations[2].duration_us = 1;
  assert.ok(bad(r).includes('hash'), bad(r).join(','));
});

test('editing the prose a reader trusts breaks the hash', () => {
  const r = sealed();
  r.not_tested.pop();
  assert.ok(bad(r).includes('hash'), bad(r).join(','));
});

test('someone who reseals after editing is still caught: the numbers have to agree with each other', () => {
  // The forger has the tooling, so the hash is recomputed. What they cannot fix is that the summary, the
  // samples and the raw observations are three records of the same measurement.
  const a = sealed();
  a.timing.p50 = 1;
  const forged = R.seal(a);
  const names = bad(forged);
  assert.equal(R.verify(forged).ok, false);
  assert.ok(names.includes('distribution'), names.join(','));

  const b = sealed();
  b.observations[0].duration_us = 900;
  const forged2 = R.seal(b);
  assert.ok(bad(forged2).includes('timing_matches_observations'), bad(forged2).join(','));
});

test('dropping a run and resealing is caught by the count', () => {
  const r = sealed();
  r.observations.pop();
  r.timing = R.distribution(r.observations.map(o => o.duration_us));
  const forged = R.seal(r);
  const names = bad(forged);
  assert.ok(names.includes('counts'), names.join(','));
});

test('a run id that does not come from the rest of the file is caught', () => {
  const r = sealed();
  r.run_id = 'lab-000000000000';
  const forged = R.seal(r);
  // seal keeps a supplied run_id? it must not: it derives it. So forge by hand instead.
  forged.run_id = 'lab-000000000000';
  forged.hash = { alg: 'sha256', value: R.hashOf(forged) };
  assert.ok(bad(forged).includes('run_id'), bad(forged).join(','));
});

test('a compatibility result needs an outcome per attempt and no timing', () => {
  const r = sealed({
    operation: { name: 'demo.check', kind: 'compatibility', description: 'accept a valid signature', subject: { algorithm: 'ML-DSA-65' } },
    repeat: { count: 2, warmup: 0 },
    observations: [
      { iteration: 0, ok: true, expected: 'accept', observed: 'accept' },
      { iteration: 1, ok: false, expected: 'accept', observed: 'reject', detail: 'tampered message' }
    ],
    timing: null
  });
  const v = R.verify(r);
  assert.equal(v.ok, true, JSON.stringify(v.checks.filter(c => !c.ok)));

  const lying = R.seal(Object.assign({}, r, { observations: [{ iteration: 0, ok: true, expected: 'accept', observed: 'reject' }, r.observations[1]] }));
  assert.ok(bad(lying).includes('expectation'), bad(lying).join(','));
});

test('a benchmark without timing, or a compatibility run with it, is refused', () => {
  const a = sealed({ timing: null });
  assert.equal(R.verify(a).ok, false);
  assert.ok(bad(a).includes('kind_shape'));
  const b = sealed({
    operation: { name: 'demo.check', kind: 'compatibility', description: 'x', subject: {} },
    repeat: { count: 5, warmup: 0 },
    observations: [0, 1, 2, 3, 4].map(i => ({ iteration: i, ok: true, expected: 'a', observed: 'a' }))
  });
  assert.ok(bad(b).includes('kind_shape'), bad(b).join(','));
});

test('a result that claims nothing was skipped is refused', () => {
  const r = sealed({ not_tested: [] });
  assert.ok(bad(r).includes('not_tested'), bad(r).join(','));
});

test('a missing or mistyped field is named, not guessed at', () => {
  const r = sealed();
  delete r.environment.cpu;
  const p = S.validate(r);
  assert.equal(p.ok, false);
  assert.ok(p.problems.some(x => x.path === 'environment.cpu'), JSON.stringify(p.problems));
  const q = S.validate(Object.assign({}, sealed(), { repeat: { count: 'five', warmup: 0 } }));
  assert.ok(q.problems.some(x => x.path === 'repeat.count'));
  for (const junk of [null, 'x', 42, {}, { format: 'something/else' }]) assert.equal(S.validate(junk).ok, false);
});

test('an unknown top level field is refused unless it is inside extensions', () => {
  const r = sealed({ benchmark_note: 'hello' });
  assert.ok(S.validate(r).problems.some(x => x.path === 'benchmark_note'));
  const ok = sealed({ extensions: { benchmark_note: 'hello' } });
  assert.equal(S.validate(ok).ok, true);
  assert.equal(R.verify(ok).ok, true);
});

test('the committed schema file is what the generator writes', () => {
  const committed = fs.readFileSync(path.join(root, 'lab/schema.json'), 'utf8');
  assert.equal(committed, S.jsonText());
});

test('the runner measures a real operation and records where it ran', () => {
  const out = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'lab-')), 'r.json');
  execFileSync(process.execPath, [path.join(root, 'lab/run.js'), '--op', 'sha256-32b', '--repeat', '5', '--warmup', '1', '--out', out], { cwd: root });
  const r = JSON.parse(fs.readFileSync(out, 'utf8'));
  assert.equal(R.verify(r).ok, true, JSON.stringify(R.verify(r).checks.filter(c => !c.ok)));
  assert.equal(r.operation.name, 'sha256-32b');
  assert.equal(r.repeat.count, 5);
  assert.equal(r.observations.length, 5);
  assert.equal(r.timing.samples.length, 5);
  assert.equal(r.timing.unit, 'us');
  assert.ok(r.timing.p50 >= 0);
  assert.ok(r.environment.cpu.model.length > 0);
  assert.match(r.environment.runtime.node, /^v\d+/);
  assert.match(r.build.files[0].sha256, /^[0-9a-f]{64}$/);
  assert.ok(r.build.files[0].bytes > 0);
  assert.ok(r.not_tested.length > 0);
  assert.equal(r.commands[0].argv[0], 'node');
});

test('the runner records a compatibility attempt as expected against observed', () => {
  const out = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'lab-')), 'c.json');
  execFileSync(process.execPath, [path.join(root, 'lab/run.js'), '--op', 'ml-dsa-65.accept-reject', '--repeat', '2', '--out', out], { cwd: root });
  const r = JSON.parse(fs.readFileSync(out, 'utf8'));
  assert.equal(r.operation.kind, 'compatibility');
  assert.equal(r.timing, null);
  assert.equal(R.verify(r).ok, true, JSON.stringify(R.verify(r).checks.filter(c => !c.ok)));
  assert.deepEqual(r.observations.map(o => o.observed), ['accept', 'reject']);
  assert.ok(r.observations.every(o => o.ok === (o.expected === o.observed)));
});

test('the verifier command fails a tampered file with exit 3', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'lab-'));
  const good = path.join(dir, 'good.json'), badFile = path.join(dir, 'bad.json');
  fs.writeFileSync(good, JSON.stringify(sealed(), null, 2));
  const tampered = sealed();
  tampered.observations[0].duration_us = 1;
  fs.writeFileSync(badFile, JSON.stringify(tampered, null, 2));
  assert.equal(spawnSync(process.execPath, [path.join(root, 'lab/verify.js'), good]).status, 0);
  assert.equal(spawnSync(process.execPath, [path.join(root, 'lab/verify.js'), badFile]).status, 3);
  assert.equal(spawnSync(process.execPath, [path.join(root, 'lab/verify.js')]).status, 2);
});

test('every committed example is a result this format verifies', () => {
  const dir = path.join(root, 'lab/examples');
  const files = fs.readdirSync(dir).filter(f => f.endsWith('.json'));
  assert.ok(files.length >= 2, 'expected a benchmark example and a compatibility example');
  files.forEach(f => {
    const r = JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'));
    const v = R.verify(r);
    assert.equal(v.ok, true, f + ': ' + JSON.stringify(v.checks.filter(c => !c.ok)));
  });
});

test('the readable page carries the facts and loads nothing from outside', () => {
  const r = sealed();
  const html = L.renderHtml(r);
  assert.ok(html.includes('demo.sign'));
  assert.ok(html.includes(r.hash.value));
  assert.ok(html.includes('nearest rank'));
  assert.ok(html.includes('no second machine'));
  assert.ok(html.includes(String(r.timing.p50)));
  assert.ok(!/<(script|link|img|iframe)[^>]+(src|href)=["']?(https?:)?\/\//i.test(html), 'page must not load anything external');
  const text = L.renderText(r);
  assert.ok(text.includes(r.hash.value));
  assert.ok(text.includes('demo.sign'));
  assert.ok(text.includes('no second machine'));
});
