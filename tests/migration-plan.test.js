// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
const test = require('node:test');
const assert = require('node:assert');
const P = require('../migration-plan.js');
const { enStrings } = require('./helpers');
const mk = (asset, o) => Object.assign({ asset, type: 'protocol', status: 'vulnerable', usage_role: 'kex', priority: 'P2' }, o);
const plan = (a, rules) => P.buildPlan(P.parseInput(JSON.stringify({ assets: a })).rows, rules);
const idx = (pl, name) => pl.steps.find(s => s.asset === name).step;

test('CA comes before leaf, key establishment before signature on same protocol', () => {
  const pl = plan([
    mk('TLS leaf cert', { type: 'certificate', usage_role: 'sig', priority: 'P1' }),
    mk('Root CA', { type: 'certificate', usage_role: 'sig', priority: 'P3' }),
    mk('TLS ECDHE key exchange', { priority: 'P3' })
  ]);
  assert.equal(pl.violations.length, 0);
  assert(idx(pl, 'Root CA') < idx(pl, 'TLS leaf cert'));
  assert(idx(pl, 'TLS ECDHE key exchange') < idx(pl, 'TLS leaf cert'));
});
test('prerequisite inherits the earlier priority and says so', () => {
  const pl = plan([mk('TLS leaf cert', { type: 'certificate', usage_role: 'sig', priority: 'P0' }), mk('Root CA', { type: 'certificate', usage_role: 'sig', priority: 'P3' })]);
  const ca = pl.steps.find(s => s.asset === 'Root CA');
  assert.equal(ca.effective, 'P0'); assert(ca.pulledForward);
  assert(P.reasonText(ca).en.includes('Moved earlier'));
});
test('weak assets have no prerequisites; ok/pqc/hybrid get no step', () => {
  const pl = plan([mk('SHA-1 cert', { status: 'weak', type: 'certificate', usage_role: 'sig', priority: 'P0' }), mk('AES', { status: 'ok' }), mk('ML-KEM', { status: 'pqc' }), mk('X', { status: 'hybrid' }), mk('TLS kex')]);
  assert.deepEqual(pl.steps.find(s => s.asset === 'SHA-1 cert').prereq, []);
  assert.equal(pl.skipped.length, 3);
});
test('no CA in input adds a find-the-CA step, not a guess', () => {
  const pl = plan([mk('TLS leaf cert', { type: 'certificate', usage_role: 'sig' })]);
  assert(pl.steps.some(s => s.kind === 'caq'));
});
test('signatures with no protocol group are not tied to key establishment; non-cert signatures skip trust', () => {
  const pl = plan([mk('JWT signing RS256', { type: 'key', usage_role: 'sig' }), mk('TLS kex')]);
  assert.deepEqual(pl.steps.find(s => s.asset === 'JWT signing RS256').prereq, [1]);
  assert(!pl.steps.some(s => s.kind === 'trust'));
});
test('custom rule orders, cycle is reported, unknown names warned', () => {
  const a = [mk('A kex', { priority: 'P3' }), mk('B kex', { priority: 'P1' })];
  const pl = plan(a, 'A kex > B kex');
  assert(idx(pl, 'A kex') < idx(pl, 'B kex'));
  assert.equal(plan(a, 'A kex > B kex\nB kex > A kex').error, 'cycle');
  assert.equal(plan(a, 'A kex > nope').warn.length, 1);
});
test('csv input, formula guard, bad input', () => {
  const r = P.parseInput('asset,priority,status\n"=SUM(1)",P1,vulnerable\n');
  assert.equal(r.rows.length, 1);
  const pl = P.buildPlan(r.rows, '');
  assert(P.toCSV(pl, false).includes("'=SUM(1)"));
  assert.equal(P.parseInput('{').error, 'json');
  assert.equal(P.parseInput('a,b\n1,2').error, 'cols');
  assert.equal(P.parseInput('').error, 'empty');
});
test('verify catches a bad order', () => {
  assert.equal(P.verify([{ step: 1, wave: 1, prereq: [2] }, { step: 2, wave: 1, prereq: [] }]).length, 1);
});

/* ---- ownership, completion, effort, critical path, exports ---- */
const fs = require('node:fs');
const path = require('node:path');
const chain = [
  mk('A kex', { priority: 'P3', effort_person_days: 3 }),
  mk('B kex', { priority: 'P1', effort_person_days: 4 }),
  mk('C kex', { priority: 'P2', effort_person_days: 1 })
];
const chainPlan = (opts) => P.buildPlan(P.parseInput(JSON.stringify({ assets: chain })).rows, 'A kex > B kex', opts || {});

test('owners: type, kind and default rules; bad lines are reported, not guessed', () => {
  const o = P.parseOwners('certificate = PKI team\nkind: gate = Security\n* = Platform\nnonsense line');
  assert.equal(o.byType.certificate, 'PKI team');
  assert.equal(o.byKind.gate, 'Security');
  assert.equal(o.def, 'Platform');
  assert.equal(o.bad.length, 1);
  assert.equal(o.bad[0].line, 4);
  assert.deepEqual(P.parseOwners('kind: gate: Security').byKind, { gate: 'Security' });
});
test('a kind rule beats a type rule; a step with no rule stays unassigned', () => {
  const pl = P.buildPlan(P.parseInput(JSON.stringify({ assets: [mk('TLS kex', { priority: 'P1' }), mk('TLS cert', { type: 'certificate', usage_role: 'sig', priority: 'P1' })] })).rows, '', { owners: P.parseOwners('* = Platform\nkind: gate = Security') });
  assert.equal(pl.steps.find(s => s.kind === 'gate').owner, 'Security');
  assert.equal(pl.steps.find(s => s.asset === 'TLS kex').owner, 'Platform');
  assert.equal(pl.effort.unassigned, 0);
  const none = chainPlan();
  assert(none.steps.every(s => s.owner === ''));
  assert(none.effort.unassigned === none.steps.length);
});
test('a completed step leaves the list, frees its dependants, and is reported as done', () => {
  const full = chainPlan();
  const b = full.steps.find(s => s.asset === 'B kex');
  const doneKey = full.steps.find(s => s.asset === 'A kex').key;
  const pl = chainPlan({ done: [doneKey] });
  assert.equal(pl.done.length, 1);
  assert.equal(pl.done[0].key, doneKey);
  assert(!pl.steps.some(s => s.asset === 'A kex'));
  assert(pl.steps.find(s => s.asset === 'B kex').wave < b.wave);
  assert.equal(pl.effort.total, 5); // B 4 + C 1, A is done
  assert.deepEqual(pl.violations, []);
});
test('a done key that is no longer in the plan is reported, not silently dropped', () => {
  const pl = chainPlan({ done: ['kex|a:a kex', 'kex|a:gone'] });
  assert.deepEqual(pl.doneStale, ['kex|a:gone']);
  assert.equal(pl.done.length, 1);
});
test('effort totals and per-owner split count only remaining steps', () => {
  const pl = chainPlan({ owners: P.parseOwners('kind: kex = NetOps') });
  assert.equal(pl.effort.total, 8);
  assert.equal(pl.effort.known, 3);
  assert.equal(pl.effort.unknown, 1); // the support gate has no estimate
  assert.equal(pl.effort.byOwner.NetOps, 8);
  assert.equal(pl.effort.unassigned, 1);
});
test('critical path is the longest chain of estimates, not the sum', () => {
  const pl = chainPlan();
  assert.equal(pl.criticalPath.days, 7);
  assert.deepEqual(pl.criticalPath.steps, [pl.steps.find(s => s.asset === 'A kex').step, pl.steps.find(s => s.asset === 'B kex').step]);
  assert.deepEqual(pl.criticalPath.assets, ['A kex', 'B kex']);
});
test('diff of two builds names added, removed and moved steps', () => {
  const before = chainPlan();
  const after = P.buildPlan(P.parseInput(JSON.stringify({ assets: chain.concat([mk('D kex', { priority: 'P2', effort_person_days: 2 })]) })).rows, 'A kex > B kex', { previous: before });
  assert.equal(after.diff.added.length, 1);
  assert.equal(after.diff.added[0].label, 'D kex');
  assert.equal(after.diff.removed.length, 0);
  assert.equal(after.diff.effort_before, 8);
  assert.equal(after.diff.effort_after, 10);
  const same = P.buildPlan(P.parseInput(JSON.stringify({ assets: chain })).rows, 'A kex > B kex', { previous: before });
  assert.equal(same.diff.same, true);
  const doneAfter = chainPlan({ done: ['kex|a:a kex'], previous: before });
  assert.equal(doneAfter.diff.completed.length, 1);
});
test('exports carry keys, owners, done rows, fingerprint and assumptions', () => {
  const pl = chainPlan({ done: ['kex|a:c kex'], owners: P.parseOwners('kind: kex = NetOps') });
  const csv = P.toCSV(pl, false);
  assert(csv.startsWith('\ufeffstate,step,wave,kind,key,asset'));
  assert(csv.includes('kex|a:b kex'));
  assert(csv.includes('NetOps'));
  assert(csv.includes('\r\ndone,'));
  const j = JSON.parse(P.toJSON(pl, false, '2026-12-03', 'A kex > B kex', { input: { name: 'scan.json', sha256: 'ab' }, fingerprint: 'f'.repeat(64), owners: { applied: 1 } }));
  assert.equal(j.version, P.VERSION);
  assert.equal(j.plan_fingerprint, 'f'.repeat(64));
  assert.equal(j.input.name, 'scan.json');
  assert.equal(j.completed.length, 1);
  assert.equal(j.steps.find(x => x.asset === 'B kex').owner, 'NetOps');
  assert.equal(j.critical_path.person_days, 7);
  assert.equal(j.assumptions.length, P.ASSUMPTIONS.length);
  assert.deepEqual(j.custom_rules, ['A kex > B kex']);
  assert(j.note.includes('Not a schedule'));
});
test('plan fingerprint changes with the steps and with the done list', async () => {
  const a = chainPlan(), b = chainPlan({ done: ['kex|a:a kex'] });
  const fa = await P.planFingerprint(a), fb = await P.planFingerprint(b);
  assert.equal(fa.hex.length, 64);
  assert.notEqual(fa.hex, fb.hex);
  assert.equal((await P.planFingerprint(a)).hex, fa.hex);
});
test('the page exposes the progress, ownership and compare controls in both languages', () => {
  const dir = path.join(__dirname, '..');
  const page = fs.readFileSync(path.join(dir, 'migration-plan.html'), 'utf8');
  const ui = fs.readFileSync(path.join(dir, 'migration-plan-ui.js'), 'utf8');
  for (const id of ['owners', 'done', 'fp', 'diff', 'cmp', 'ball', 'bdoneclear', 'bcopydone', 'bcopysum', 'copyst', 'copypan', 'doneboxwrap', 'cmpst'])
    assert(page.includes('id="' + id + '"'), 'missing control #' + id);
  const both = page + ui + '\n' + enStrings();
  for (const pair of [['المالك والفرق', 'Owners and teams'], ['الخطوات المنجزة', 'Completed steps'], ['قارن بتصدير سابق', 'Compare with an earlier export'], ['المسار الحرج', 'Critical path'], ['علّم الكل كمنجز', 'Mark all done'], ['الجهد الباقي', 'Effort left'], ['هذه الصفحة تحفظ قائمة المنجز في هذا التبويب فقط', 'This page keeps the done list in this tab only'], ['قرار منتج لا ميزة ناقصة', 'a product decision, not a missing feature']])
    assert(both.includes(pair[0]) && both.includes(pair[1]), 'not bilingual: ' + pair.join(' / '));
  assert(ui.includes("'Critical path'") && ui.includes("'Effort left'"));
});

test('a negative effort is unknown, never subtracted from the total', () => {
  const pl = plan([mk('A', { effort_person_days: -3 }), mk('B', { effort_person_days: 4 })]);
  assert.ok(pl.effort.total >= 0, 'effort left is never negative');
  assert.strictEqual(pl.effort.total, 4);
});
