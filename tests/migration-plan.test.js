const test = require('node:test');
const assert = require('node:assert');
const P = require('../migration-plan.js');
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
