// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
const test = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');
const P = require('../migration-plan.js');
const A = require('../rehearsal-core.js');

const sha = async (s) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');
const mk = (asset, o) => Object.assign({ asset, type: 'protocol', status: 'vulnerable', usage_role: 'kex', priority: 'P2' }, o);
const planOf = (a, rules) => P.buildPlan(P.parseInput(JSON.stringify({ assets: a })).rows, rules);

const SAMPLE = [
  mk('TLS leaf cert', { type: 'certificate', usage_role: 'sig', priority: 'P1' }),
  mk('Example Root CA', { type: 'certificate', usage_role: 'ca', status: 'ok', priority: 'none' }),
  mk('api.example TLS', { usage_role: 'kex', priority: 'P1' }),
  mk('legacy 3DES store', { type: 'data', status: 'weak', usage_role: 'enc', priority: 'P0' })
];

test('protocol covers every plan step with the six assurance checks', () => {
  const pl = planOf(SAMPLE);
  assert.ok(!pl.error, 'plan builds');
  const proto = A.protocol(pl);
  assert.strictEqual(proto.format, 'tahsin-assurance/1');
  assert.strictEqual(proto.steps.length, pl.steps.length);
  const keys = Object.keys(A.CHECK_LABELS).sort();
  for (const e of proto.steps) assert.deepStrictEqual(Object.keys(e.checks).sort(), keys);
  const kex = proto.steps.find(e => e.kind === 'kex');
  assert.ok(kex, 'has a kex step');
  assert.ok(kex.needs_change && !kex.needs_human_confirmation);
  for (const k of ['support', 'trust_chain', 'negotiation', 'dependents', 'rollback', 'performance'])
    assert.ok(kex.checks[k].length > 0, 'kex step has ' + k + ' checks');
  const gate = proto.steps.find(e => e.kind === 'gate');
  assert.ok(gate && gate.needs_human_confirmation && !gate.needs_change);
  assert.ok(gate.checks.rollback.length > 0, 'gate carries a stop rule');
});

test('simulation moves states conservatively and never touches unknown assets', () => {
  const pl = planOf(SAMPLE);
  const rows = P.parseInput(JSON.stringify({ assets: SAMPLE })).rows;
  const sim = A.simulate(rows, pl);
  assert.strictEqual(sim.order_violations, 0);
  assert.strictEqual(sim.end_state['api.example TLS'].status, 'hybrid', 'kex lands at hybrid, not pqc');
  assert.strictEqual(sim.end_state['legacy 3DES store'].status, 'ok', 'replaced weak lands at ok');
  assert.strictEqual(sim.end_state['TLS leaf cert'].status, 'pqc', 'migrated signature lands at pqc');
  assert.strictEqual(sim.end_state['Example Root CA'].status, 'ok', 'unmoved asset keeps its status');
  const sum = o => Object.values(o).reduce((a, b) => a + b, 0);
  assert.strictEqual(sum(sim.before), sum(sim.after), 'no asset appears or vanishes');
});

test('simulation flags a hand-broken order instead of hiding it', () => {
  const pl = planOf(SAMPLE);
  // Reverse the steps: prerequisites now run after their dependents.
  const broken = Object.assign({}, pl, { steps: pl.steps.slice().reverse() });
  const sim = A.simulate(P.parseInput(JSON.stringify({ assets: SAMPLE })).rows, broken);
  assert.ok(sim.order_violations > 0, 'violations detected');
  assert.ok(sim.run.some(r => r.status === 'blocked'));
});

test('run log is repeatable: same input, same head', async () => {
  const pl = planOf(SAMPLE);
  const rows = P.parseInput(JSON.stringify({ assets: SAMPLE })).rows;
  const proto = A.protocol(pl), sim = A.simulate(rows, pl);
  const meta = { generated: '2026-12-04', generatedAt: '2026-12-04T21:00:00Z' };
  const l1 = await A.buildLog(proto, sim, meta, { baseline: 'b', simulatedEnd: 'e' }, sha);
  const l2 = await A.buildLog(proto, sim, meta, { baseline: 'b', simulatedEnd: 'e' }, sha);
  assert.strictEqual(l1.head, l2.head);
  assert.match(l1.head, /^[0-9a-f]{64}$/);
  assert.strictEqual(l1.lines.length, proto.steps.length + 1, 'header plus one line per step');
  assert.ok(l1.lines.every(l => l.lane === 'simulation'), 'engine writes only the simulation lane');
});

test('verifyLog accepts a sealed log and catches tampering at the right line', async () => {
  const pl = planOf(SAMPLE);
  const rows = P.parseInput(JSON.stringify({ assets: SAMPLE })).rows;
  const log = await A.buildLog(A.protocol(pl), A.simulate(rows, pl), {}, {}, sha);
  const jsonl = A.logToJSONL(log);
  const ok = await A.verifyLog(jsonl, sha);
  assert.ok(ok.ok && ok.checked === log.lines.length && ok.head === log.head);
  assert.deepStrictEqual(ok.lanes, { simulation: log.lines.length, staging: 0, production: 0 });
  const lines = jsonl.trim().split('\n');
  const rec = JSON.parse(lines[2]);
  rec.body.action_en = 'tampered';
  lines[2] = JSON.stringify(rec);
  const bad = await A.verifyLog(lines.join('\n'), sha);
  assert.ok(!bad.ok && bad.bad_line === 2, 'tamper reported at line 2');
});

test('staging and production records stay in their own lanes', async () => {
  const pl = planOf(SAMPLE);
  const rows = P.parseInput(JSON.stringify({ assets: SAMPLE })).rows;
  const log = await A.buildLog(A.protocol(pl), A.simulate(rows, pl), {}, {}, sha);
  const n = log.lines.length;
  const bad = await A.recordLine(log, 'simulation', { note: 'engine only' }, sha);
  assert.strictEqual(bad.error, 'badlane', 'engine lane cannot be appended by hand');
  await A.recordLine(log, 'staging', { step_key: 'x', rescan_fingerprint: 'f1', note: 'team re-scan' }, sha);
  await A.recordLine(log, 'production', { step_key: 'x', rescan_fingerprint: 'f2' }, sha);
  const v = await A.verifyLog(A.logToJSONL(log), sha);
  assert.ok(v.ok, 'mixed-lane chain still verifies');
  assert.deepStrictEqual(v.lanes, { simulation: n, staging: 1, production: 1 });
});

test('protocol refuses a broken plan instead of rehearsing it', () => {
  const res = A.protocol({ error: 'cycle' });
  assert.strictEqual(res.error, 'cycle');
});

test('verifyLog never calls an empty input intact and names the first failing check', async () => {
  const empty = await A.verifyLog('', sha);
  assert.strictEqual(empty.empty, true, 'empty input is reported as empty, not as an intact chain');
  assert.strictEqual(empty.checked, 0);
  assert.strictEqual((await A.verifyLog('   \n\n  ', sha)).empty, true, 'whitespace only is still empty');

  const pl = planOf(SAMPLE);
  const rows = P.parseInput(JSON.stringify({ assets: SAMPLE })).rows;
  const log = await A.buildLog(A.protocol(pl), A.simulate(rows, pl), {}, {}, sha);
  const lines = A.logToJSONL(log).trim().split('\n');
  assert.strictEqual((await A.verifyLog(lines.join('\n'), sha)).empty, false);

  const head = JSON.parse(lines[0]);
  head.body.note = 'edited head';
  const vHead = await A.verifyLog([JSON.stringify(head)].concat(lines.slice(1)).join('\n'), sha);
  assert.ok(!vHead.ok && vHead.bad_line === 0, 'a tampered head is line 1, not an unreadable log');
  assert.strictEqual(vHead.reason, 'hash');
  assert.strictEqual(vHead.checked, 0);

  const vJson = await A.verifyLog(['not json'].concat(lines.slice(1)).join('\n'), sha);
  assert.ok(!vJson.ok && vJson.reason === 'json' && vJson.bad_line === 0);

  const wrongLane = JSON.parse(lines[1]);
  wrongLane.lane = 'pretend';
  const vLane = await A.verifyLog([lines[0], JSON.stringify(wrongLane)].concat(lines.slice(2)).join('\n'), sha);
  assert.ok(!vLane.ok && vLane.reason === 'lane' && vLane.bad_line === 1);

  const badPrev = JSON.parse(lines[2]);
  badPrev.prev_hash = 'f'.repeat(64);
  const vPrev = await A.verifyLog([lines[0], lines[1], JSON.stringify(badPrev)].concat(lines.slice(3)).join('\n'), sha);
  assert.ok(!vPrev.ok && vPrev.reason === 'prev' && vPrev.bad_line === 2);
});
