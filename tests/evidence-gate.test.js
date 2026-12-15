// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The evidence gate: every finding carries the facts its score rests on, a confidence those facts
// support (or a sentence saying why none is claimed), and the limits that apply to that row.
//
// The numbers this test holds the report to are in tests/corpus/evidence-facts.json, counted from the
// documents alone. A finding may not claim the document stated a role, a size or a location for more
// assets than the document states. That is what stops a confidence from being manufactured: the facts
// are checked against the input, not against the previous output.
const test = require('node:test'), assert = require('node:assert'), fs = require('fs'), path = require('path');
const dir = path.join(__dirname, 'corpus', 'cbom');
const { M } = require('./helpers');
const facts = JSON.parse(fs.readFileSync(path.join(__dirname, 'corpus', 'evidence-facts.json'), 'utf8')).files;
const doc = f => fs.readFileSync(path.join(dir, f), 'utf8');
const run = f => M.analyze.analyze({ sources: [{ label: f, text: doc(f) }] });
const LEVELS = ['high', 'medium', 'low'];

test('every finding carries limits, and every ranked finding carries a confidence with its basis', () => {
  const bad = [];
  for (const f of Object.keys(facts)) {
    for (const g of run(f).list) {
      if (!Array.isArray(g.limits) || !g.limits.length) bad.push(f + ' ' + g.text + ': no limits');
      const ranked = ['P0', 'P1', 'P2', 'P3'].includes(g.pr);
      if (!g.confidence) { bad.push(f + ' ' + g.text + ': no confidence object'); continue; }
      if (ranked) {
        if (!LEVELS.includes(g.confidence.level)) bad.push(f + ' ' + g.text + ': ranked but no confidence level');
        if (!g.confidence.note) bad.push(f + ' ' + g.text + ': ranked but the confidence has no note');
        if (!Array.isArray(g.confidence.basis) || g.confidence.basis.length < 4) bad.push(f + ' ' + g.text + ': confidence without its four facts');
      } else {
        if (g.confidence.level !== null) bad.push(f + ' ' + g.text + ': unranked but a confidence level is printed');
        if (!g.confidence.note) bad.push(f + ' ' + g.text + ': unranked and no sentence saying why no confidence is claimed');
      }
      if (!['asset', 'rule', 'none'].includes(g.rationaleSource)) bad.push(f + ' ' + g.text + ': rationale source is ' + g.rationaleSource);
    }
  }
  assert.deepEqual(bad, [], 'a finding is missing the evidence behind its score');
});

test('no finding claims a fact the document does not state', () => {
  const bad = [];
  for (const [f, c] of Object.entries(facts)) {
    const list = run(f).list;
    const claims = k => list.filter(g => g.facts && g.facts[k] === 'document').length;
    // one finding may merge several components (a repeated asset), so the bound is per finding, and a
    // document with fewer stating components than the findings claiming one is the failure.
    if (claims('role') > c.crypto) bad.push(f + ': ' + claims('role') + ' findings claim a stated role, the document has ' + c.crypto + ' crypto components');
    if (claims('size') > c.crypto) bad.push(f + ': ' + claims('size') + ' findings claim a stated size, the document has ' + c.crypto + ' crypto components');
    // a protocol states one location and each of its cipher suites inherits it, so the bound is
    // components that state a location plus the suites the document lists.
    if (claims('location') > c.components + (c.suites || 0)) bad.push(f + ': ' + claims('location') + ' findings claim a location, the document has ' + c.components + ' components and ' + (c.suites || 0) + ' suites');
    if (c.roleStated === 0 && claims('role') > 0) bad.push(f + ': the document states no usage role for any component, yet ' + claims('role') + ' findings claim one');
    if (c.sizeStated === 0 && claims('size') > 0) bad.push(f + ': the document states no size, yet ' + claims('size') + ' findings claim one');
  }
  assert.deepEqual(bad, [], 'a finding claims evidence the document did not supply');
});

test('a usage role is either derived from the document, derived from a suite name, or stated as not applicable or unknown', () => {
  const bad = [];
  for (const f of Object.keys(facts)) {
    for (const g of run(f).list) {
      if (!['sig', 'conf', 'unknown', 'n/a'].includes(g.role)) bad.push(f + ' ' + g.text + ': role ' + g.role);
      if (!['cbom', 'suite', 'name', 'unknown', 'none'].includes(g.roleSrc)) bad.push(f + ' ' + g.text + ': roleSrc ' + g.roleSrc);
      if (g.role === 'n/a' && !['protocol', 'algorithm'].includes(g.type)) bad.push(f + ' ' + g.text + ': n/a role on a ' + g.type);
    }
  }
  assert.deepEqual(bad, [], 'a usage role is labelled with a source that does not exist');
});

test('the rendered report prints the evidence line in both languages, and a missing one fails here', () => {
  const a = M.analyze.analyze({ sources: [{ label: 'qtonic-nginx.json', text: doc('qtonic-nginx.json') }] });
  const en = M.report.report(a, 'en'), ar = M.report.report(a, 'ar');
  // The line is the confidence, its note, and the limits. If a future change drops it from the
  // template, this test goes red instead of the report going quiet.
  assert.match(en, /Confidence:/, 'the English report does not print a confidence');
  assert.match(en, /Limits:/, 'the English report does not print the limits');
  assert.match(en, /Every fact this score depends on is stated by the document\./, 'the English report prints no confidence note');
  assert.match(ar, /الثقة/, 'the Arabic report does not print a confidence');
  assert.match(ar, /الحدود/, 'the Arabic report does not print the limits');
  const rows = (en.match(/Confidence:/g) || []).length;
  assert.equal(rows, a.list.length, 'the evidence line is missing from some rows: ' + rows + ' of ' + a.list.length);
});

test('the browser presenter reads both report versions, and refuses an unknown one by name', () => {
  const P = require('../present-core.js');
  const wrap = body => JSON.stringify({ format: 'tahsin-signed-report/1', report: { format: body }, signature: {} });
  for (const v of ['tahsin-report/1', 'tahsin-report/2']) {
    const p = P.parse(wrap(v));
    assert.equal(p.ok, true, v + ' was refused: ' + p.error);
    assert.equal(p.version, v, 'the presenter did not report which version it read');
    assert.ok(p.version_note && p.version_note.length > 10, 'the presenter says nothing about the version it read');
  }
  const bad = P.parse(wrap('tahsin-report/9'));
  assert.equal(bad.ok, false, 'an unknown version was accepted');
  assert.equal(bad.error, 'unknown-version');
  assert.match(bad.known.join(','), /tahsin-report\/1,tahsin-report\/2/);
  // The signed message must carry the report's own version, or a v1 signature stops verifying.
  assert.match(P.BODIES['tahsin-report/1'], /older/);
});

test('the presenter page itself shows which report version the reader is looking at', () => {
  const page = fs.readFileSync(path.join(__dirname, '..', 'presenter.html'), 'utf8');
  // The built page, not the source: a regenerated page that loses the row fails here.
  assert.match(page, /صيغة التقرير/, 'the presenter page does not label the report format in Arabic');
  assert.match(page, /Report format/, 'the presenter page does not label the report format in English');
  assert.match(page, /verNote/, 'the presenter page does not print the note that says what a v1 report does not carry');
});

test('the verifier reads both report versions and says which one it read', async () => {
  const R = require('../cli/lib/report');
  assert.equal(R.FORMAT, 'tahsin-report/2', 'the current report version is not 2');
  assert.ok(R.FORMATS['tahsin-report/1'] && R.FORMATS['tahsin-report/2'], 'both versions must be known to the verifier');
  assert.match(R.msgFor({ format: 'tahsin-report/1' }).toString('utf8'), /^tahsin-report\/1\n/);
  assert.match(R.msgFor({ format: 'tahsin-report/2' }).toString('utf8'), /^tahsin-report\/2\n/);
  const v1 = await R.verify({ format: 'tahsin-signed-report/1', report: { format: 'tahsin-report/1' }, signature: {} }, {});
  assert.ok(v1.checks.map(c => c.name).includes('report_format'), 'the verifier does not report the report version');
  const v9 = await R.verify({ format: 'tahsin-signed-report/1', report: { format: 'tahsin-report/9' }, signature: {} }, {});
  const f = v9.checks.find(c => c.name === 'report_format');
  assert.equal(f.ok, false, 'an unknown report version must fail by name');
  assert.match(f.detail, /tahsin-report\/9/);
});
