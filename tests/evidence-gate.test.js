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

test('the report prints the confidence and the limits, not only the JSON', () => {
  const html = M.report.report(M.analyze.analyze({ sources: [{ label: 'qtonic-nginx.json', text: doc('qtonic-nginx.json') }] }), 'en');
  assert.match(html, /Confidence:/, 'the report does not print a confidence');
  assert.match(html, /Limits:/, 'the report does not print the limits');
});
