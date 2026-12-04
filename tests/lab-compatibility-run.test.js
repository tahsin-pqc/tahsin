// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The Migration Lab ships one result format. The compatibility harness had its own; this holds the conversion
// that folds it into `tahsin-lab-run/1`, so there is one thing to verify and one place the caveats live.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const R = require('../lab/result');
const { convert } = require('../lab/compatibility/to-lab-run');

const ROOT = path.join(__dirname, '..');
const source = JSON.parse(fs.readFileSync(path.join(ROOT, 'lab/compatibility/results/openssl-3.5.9-linux-x86_64.json'), 'utf8'));

test('the recorded compatibility run converts into a lab run its own verifier accepts', () => {
  const out = convert(source);
  const v = R.verify(out);
  assert.deepEqual(v.checks.filter(c => !c.ok).map(c => c.name + ': ' + c.detail), []);
  assert.equal(v.ok, true);
  assert.equal(out.format, R.FORMAT);
  assert.equal(out.operation.kind, 'compatibility');
  assert.equal(out.timing, null, 'a compatibility run makes no timing claim');
});

test('one observation per attempt, in order, with expected and observed written the same way', () => {
  const out = convert(source);
  const attempts = source.scenarios.reduce((n, s) => n + s.attempts.length, 0);
  assert.equal(out.observations.length, attempts);
  assert.equal(out.repeat.count, attempts);
  const ids = source.scenarios.map(s => s.id);
  out.observations.forEach((o, i) => {
    assert.equal(o.iteration, i);
    assert.equal(o.ok, o.expected === o.observed);
    assert.ok(ids.some(id => o.detail.startsWith(id)), 'the detail names its scenario: ' + o.detail.slice(0, 60));
  });
});

test('the recorded limitations travel with the result', () => {
  const out = convert(source);
  source.limitations.forEach(l => assert.ok(out.not_tested.includes(l), 'missing limitation: ' + l.slice(0, 40)));
  assert.ok(out.not_tested.length >= source.limitations.length + 1, 'the harness adds its own scope note');
  assert.ok(out.notes.some(n => /dirty: true/.test(n)), 'the dirty caveat is in the result, not only in a document');
});

test('a negotiated group that is not the expected one is a mismatch, not a pass', () => {
  const bad = JSON.parse(JSON.stringify(source));
  const s = bad.scenarios.find(x => x.attempts.length && x.attempts[0].observed.group);
  s.attempts[0].observed.group = 'SOMETHING-ELSE';
  const out = convert(bad);
  const mismatched = out.observations.filter(o => !o.ok);
  assert.ok(mismatched.length >= 1, 'the mismatch shows up as a failed observation');
  assert.match(mismatched[0].observed, /SOMETHING-ELSE/);
});

test('the committed lab run is the one the converter produces from the committed evidence', () => {
  const committed = JSON.parse(fs.readFileSync(path.join(ROOT, 'lab/results/openssl-3.5.9-tls13-compatibility.lab-run.json'), 'utf8'));
  const v = R.verify(committed);
  assert.equal(v.ok, true, JSON.stringify(v.checks.filter(c => !c.ok)));
  assert.equal(committed.extensions.compatibility.source_result_sha256, source.result_sha256);
  assert.equal(committed.observations.length, source.scenarios.reduce((n, s) => n + s.attempts.length, 0));
});
