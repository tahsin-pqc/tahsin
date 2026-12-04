// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
const test = require('node:test'), assert = require('node:assert');
const { M, read } = require('./helpers');
// The three per-asset fields the user sets in the results table: confidentiality lifetime,
// trust lifetime and change effort. They are optional; empty means the user did not say and
// the ranking falls back to the source-level lifetime, which must be visible in the reason.
const A = (text, over, extra) => M.analyze.analyze(Object.assign({ Y: 5, Z: 15, sources: [Object.assign({ label: 't', text, life: 10 }, extra || {})], over: over || {} }, {}));
const one = (text, over, extra) => A(text, over, extra).list[0];

test('without the three fields the order is the default and says so', () => {
  const g = one('ECDH-P256');
  assert.equal(g.pr, 'P2');
  assert.equal(g.ctx.cl, false); assert.equal(g.ctx.tl, false); assert.equal(g.ctx.ce, false);
  assert.match(g.prWhy[1], /Default order/);
  assert.match(g.prWhy[0], /الترتيب افتراضي/);
});

test('a confidentiality lifetime longer than the margin raises key exchange to P1', () => {
  const g = one('ECDH-P256', { 'ecdh-p256': { cl: 20 } });
  assert.equal(g.pr, 'P1');
  assert.equal(g.cl, 20);
  assert.match(g.prWhy[1], /confidentiality lifetime you entered is 20 years/);
  const short = one('ECDH-P256', { 'ecdh-p256': { cl: 3 } });
  assert.equal(short.pr, 'P2');
});

test('a trust lifetime longer than Z raises a signature to P2, a short one keeps it at P3', () => {
  assert.equal(one('ECDSA-P256').pr, 'P3');
  const long = one('ECDSA-P256', { 'ecdsa-p256': { tl: 20 } });
  assert.equal(long.pr, 'P2');
  assert.match(long.prWhy[1], /trust lifetime you entered is 20 years/);
  assert.equal(one('ECDSA-P256', { 'ecdsa-p256': { tl: 5 } }).pr, 'P3');
});

test('change effort moves the priority one step: hardware and vendor earlier, config later, library unchanged', () => {
  const key = 'ecdh-p256';
  assert.equal(one('ECDH-P256', { [key]: { ce: 'hardware' } }).pr, 'P1');
  assert.equal(one('ECDH-P256', { [key]: { ce: 'vendor' } }).pr, 'P1');
  assert.equal(one('ECDH-P256', { [key]: { ce: 'library' } }).pr, 'P2');
  const p1 = one('ECDH-P256', { [key]: { cl: 20, ce: 'config' } });
  assert.equal(p1.pr, 'P2', 'a quick configuration setting moves P1 back to P2');
  assert.match(p1.prWhy[1], /quick configuration setting/);
});

test('the fields never lower a broken asset: P0 stays P0', () => {
  const g = one('MD5', { md5: { cl: 1, tl: 1, ce: 'config' } });
  assert.equal(g.pr, 'P0');
  assert.equal(g.status, 'weak');
});

test('an unknown key or an out-of-range value changes nothing', () => {
  const a = A('ECDH-P256', { 'not-this-asset': { cl: 20 } });
  assert.equal(a.list[0].pr, 'P2');
  const b = A('ECDH-P256', { 'ecdh-p256': { cl: 500, tl: -3, ce: 'teleport' } });
  assert.equal(b.st.over['ecdh-p256'].cl, 100);
  assert.equal(b.st.over['ecdh-p256'].tl, 0);
  assert.equal(b.st.over['ecdh-p256'].ce, undefined);
});

test('the reason line names the fields that drove the position', () => {
  const g = one('ECDH-P256', { 'ecdh-p256': { cl: 20, ce: 'hardware' } });
  assert.match(g.prWhy[1], /confidentiality lifetime/);
  assert.match(g.prWhy[1], /hardware change/);
});

test('assets with user context are counted, and the count is zero when none are set', () => {
  assert.equal(A('ECDH-P256\nECDSA-P256').counts.withContext, 0);
  assert.equal(A('ECDH-P256\nECDSA-P256', { 'ecdh-p256': { cl: 20 } }).counts.withContext, 1);
});

test('the export carries the three fields and where they came from', () => {
  const a = A('ECDH-P256\nECDSA-P256', { 'ecdh-p256': { cl: 20, ce: 'hardware' } });
  const j = JSON.parse(M.exporter.toJSON(a, '2026-12-02'));
  const k = j.assets.find(x => /ECDH/i.test(x.asset)), s = j.assets.find(x => /ECDSA/i.test(x.asset));
  assert.equal(k.confidentiality_lifetime_years, 20);
  assert.equal(k.change_effort, 'hardware');
  assert.equal(k.context_source, 'user');
  assert.equal(s.context_source, 'default');
  assert.equal(s.change_effort, null);
  assert.ok(Array.isArray(k.priority_reason));
  const csv = M.exporter.toCSV(a);
  assert.match(csv.split('\r\n')[0], /confidentiality_lifetime_years,trust_lifetime_years,change_effort,context_source/);
});

test('same priority is ordered by the longer effective lifetime', () => {
  // Z is set high so both stay P2 and only the lifetime separates them.
  const a = M.analyze.analyze({ Y: 5, Z: 30, sources: [{ label: 't', text: 'ECDH-P256\nECDH-P384', life: 10 }], over: { 'ecdh-p384': { cl: 20 } } });
  assert.equal(a.list[0].pr, 'P2'); assert.equal(a.list[1].pr, 'P2');
  assert.equal(a.list[0].text, 'ECDH-P384');
});

// ---- exposure timeline ----
const T = (text, extra) => M.analyze.analyze(Object.assign({ Y: 5, Z: 15, now: 2026, sources: [Object.assign({ label: 't', text, life: 10 }, extra || {})] }, {}));

test('timeline: data still secret when the machine arrives gets a readable-in year', () => {
  const a = M.analyze.analyze({ Y: 5, Z: 15, now: 2026, sources: [{ label: 't', text: 'RSA-2048', life: 20 }] });
  assert.equal(a.timeline.machineYear, 2041);
  assert.equal(a.timeline.deadlineYear, 2036);
  assert.equal(a.timeline.exposed, 1);
  assert.equal(a.list[0].expYear, 2041);
});

test('timeline: data that expires before the machine arrives is not listed as exposed', () => {
  const a = M.analyze.analyze({ Y: 5, Z: 15, now: 2026, sources: [{ label: 't', text: 'RSA-2048', life: 5 }] });
  assert.equal(a.timeline.exposed, 0);
  assert.equal(a.list[0].expYear, null);
});

test('timeline: the per-asset confidentiality lifetime moves the year in and out', () => {
  const a = M.analyze.analyze({ Y: 5, Z: 15, now: 2026, sources: [{ label: 't', text: 'ECDH-P256', life: 5 }], over: { 'ecdh-p256': { cl: 30 } } });
  assert.equal(a.timeline.exposed, 1);
  assert.equal(a.list[0].expYear, 2041);
});

test('timeline: rows are ordered by the earliest deadline', () => {
  const a = M.analyze.analyze({ Y: 5, Z: 15, now: 2026, sources: [{ label: 't', text: 'RSA-2048\nECDH-P256', life: 20 }], over: { 'ecdh-p256': { cl: 40 } } });
  assert.equal(a.timeline.assets[0].text, 'ECDH-P256');
});

// ---- cross-source conflicts ----
test('the same asset with different values in two sources is reported, not merged', () => {
  const a = M.analyze.analyze({ Y: 5, Z: 15, sources: [{ label: 'ct', text: 'RSA-2048', life: 20 }, { label: 'scan', text: 'RSA-2048', life: 5 }] });
  assert.equal(a.conflicts.length, 1);
  const c = a.conflicts[0];
  assert.equal(c.asset, 'RSA-2048');
  assert.equal(c.field, 'priority');
  assert.equal(c.merged, false);
  assert.deepEqual(c.sources, ['ct', 'scan']);
  assert.equal(c.rows.find(r => r.src === 'ct').pr, 'P1');
  assert.equal(c.rows.find(r => r.src === 'scan').pr, 'P2');
  assert.equal(a.counts.conflicts, 1);
});

test('two sources that agree produce no conflict', () => {
  const a = M.analyze.analyze({ Y: 5, Z: 15, sources: [{ label: 'ct', text: 'RSA-2048', life: 5 }, { label: 'scan', text: 'RSA-2048', life: 5 }] });
  assert.equal(a.conflicts.length, 0);
  assert.equal(a.counts.conflicts, 0);
});

test('a conflict names every source involved, and one asset seen once is never a conflict', () => {
  const a = M.analyze.analyze({ Y: 5, Z: 15, sources: [{ label: 'a', text: 'RSA-2048', life: 20 }, { label: 'b', text: 'RSA-2048', life: 20 }, { label: 'c', text: 'RSA-2048', life: 5 }] });
  assert.equal(a.conflicts.length, 1);
  assert.deepEqual(a.conflicts[0].sources.sort(), ['a', 'b', 'c']);
  const one = M.analyze.analyze({ Y: 5, Z: 15, sources: [{ label: 'a', text: 'RSA-2048', life: 20 }] });
  assert.equal(one.conflicts.length, 0);
});

// Ranking honesty: the defaults, the exposure predicate and the at-risk count must agree with each other.
// One default set, defined once in src/core.js, and every page that shows Z reads it there. Two pages
// showing different Z for the same asset was a real defect (v1.20.24): the analyzer said 15 and the
// dashboard 10, so the same asset had two exposure years.
test('the default assumptions are defined once, and the three Z scenarios are distinct', () => {
  const { M, read } = require('./helpers');
  const d = M.analyze.defaults(), D = M.core.DEFAULTS;
  assert.equal(d.Z, D.Z, 'analyzer default Z comes from core DEFAULTS');
  assert.equal(d.Zopt, D.Zopt, 'analyzer default Z optimistic');
  assert.equal(d.Zcons, D.Zcons, 'analyzer default Z conservative');
  assert.equal(d.Y, D.Y, 'analyzer default Y');
  assert.deepEqual(d.units, D.units, 'analyzer default effort units');
  assert.ok(D.Zcons < D.Z && D.Z < D.Zopt, 'the three Z scenarios must be distinct and ordered');
  // The analyzer's own input fields are what a reader sees first, so they must be the same numbers.
  const tpl = read('tpl-main.html');
  const val = id => (tpl.match(new RegExp('id="' + id + '"[^>]*value="([0-9.]+)"')) || [])[1];
  assert.equal(+val('Z'), D.Z, 'the analyzer page input for Z');
  assert.equal(+val('Zo'), D.Zopt, 'the analyzer page input for the optimistic Z');
  assert.equal(+val('Zc'), D.Zcons, 'the analyzer page input for the conservative Z');
  assert.equal(+val('Y'), D.Y, 'the analyzer page input for Y');
  assert.equal(+val('team'), D.team, 'the analyzer page input for team size');
});

test('the timeline and the ranking use the same exposure predicate', () => {
  const { M } = require('./helpers');
  const a = M.analyze.analyze({ sources: [{ label: 's', text: 'RSA-2048\nECDSA-P256', life: 8 }] });
  for (const it of a.list) {
    const exposed = (it.status === 'vulnerable' || it.status === 'weak') && (it.role === 'sig' ? it.tl : it.cl) + a.st.Y > a.st.Z;
    assert.equal(!!it.expYear, exposed, it.text + ' timeline disagrees with the ranking');
  }
});

test('the at-risk count is the Mosca set, not every broken asset', () => {
  const { M } = require('./helpers');
  const a = M.analyze.analyze({ sources: [{ label: 's', text: 'RSA-2048\nMD5\nSHA-1', life: 8 }] });
  assert.ok(a.counts.atRisk <= a.mosca.scenarios.find(s => s.Z === a.st.Z).total, 'at-risk must not exceed the Mosca set');
  assert.equal(a.counts.brokenNow, a.counts.weak, 'broken today is reported separately');
});

test('a root CA or a firmware key does not sit at P3 by default', () => {
  const { M } = require('./helpers');
  const a = M.analyze.analyze({ sources: [{ label: 's', text: 'Root CA RSA-4096\nfirmware signing key ECDSA-P256', life: 8 }] });
  for (const it of a.list) assert.notEqual(it.pr, 'P3', it.text + ' is ' + it.pr);
});

test('the printed report carries migrated / need, not a percentage headline', () => {
  const { M } = require('./helpers');
  const a = M.analyze.analyze({ sources: [{ label: 's', text: 'RSA-2048\nML-KEM-768', life: 8 }] });
  const html = M.report.report(a, 'en', '2026-12-02');
  assert.ok(html.includes(a.migrated + ' / ' + a.need), 'numerator and denominator shown');
  assert.ok(!/Progress toward PQC<\/span>/.test(html), 'the percentage KPI is gone');
});

test('vendor lead time gives a separate start-by date and never changes the rank', () => {
  const base = A('ECDH-P256', { 'ecdh-p256': { cl: 20 } }), withLt = A('ECDH-P256', { 'ecdh-p256': { cl: 20, lt: 3 } });
  const b = base.list[0], w = withLt.list[0];
  assert.equal(w.pr, b.pr, 'lead time changed the rank');
  assert.ok(b.expDeadline && b.startBy == null, 'no lead time entered: the deadline stands alone');
  assert.equal(w.startBy, w.expDeadline - 3);
  const j = JSON.parse(M.exporter.toJSON(withLt, '2026-12-03')).assets[0];
  assert.equal(j.vendor_lead_time_years, 3); assert.equal(j.start_by_year, w.startBy);
});

test('context_source is reported per field, and the aggregate flag still says user when any field is set', () => {
  const a = A('ECDH-P256', { 'ecdh-p256': { cl: 20 } });
  const j = JSON.parse(M.exporter.toJSON(a, '2026-12-03')).assets[0];
  assert.equal(j.context_source, 'user');
  assert.deepEqual(j.context_source_fields, { confidentiality_lifetime: 'user', trust_lifetime: 'default', change_effort: 'default' });
  assert.match(M.exporter.toCSV(a).split('\r\n')[0], /context_source,context_source_confidentiality,context_source_trust,context_source_change_effort,vendor_lead_time_years,start_by_year/);
});

test('the ranking reason states the attack model for each role and names EO 14412 and M-26-15 as one published expression', () => {
  const k = A('ECDH-P256').list[0], s = A('ECDSA-P256').list[0];
  assert.match(k.prWhy[1], /decrypted later, so its exposure starts the day it is captured/);
  assert.match(s.prWhy[1], /only once an attacker can forge it/);
  for (const g of [k, s]) { assert.match(g.prWhy[1], /EO 14412 and OMB M-26-15/); assert.match(g.prWhy[1], /one published expression/); assert.match(g.prWhy[1], /neither binds a Gulf entity/); assert.ok(g.prWhy[0].length > 40); }
});

test('a lead time entered for an asset that has no migration deadline is said to be unused, not silently dropped', () => {
  const g = A('ECDH-P256', { 'ecdh-p256': { lt: 3 } }).list[0];
  assert.equal(g.startBy, null);
  const ex = M.explain.asset(g, A('ECDH-P256', { 'ecdh-p256': { lt: 3 } }).st);
  assert.match(ex.htmlEn, /lead time you entered \(3 years\) was not used/);
  assert.match(ex.htmlAr, /لم تُستعمل/);
  const w = A('ECDH-P256', { 'ecdh-p256': { cl: 20, lt: 3 } }); const g2 = w.list[0];
  assert.match(M.explain.asset(g2, w.st).htmlEn, /Start by/);
});
