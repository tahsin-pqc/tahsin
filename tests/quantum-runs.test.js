// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const d = JSON.parse(fs.readFileSync(__dirname + '/../data/quantum-runs.json', 'utf8'));
const { enStrings } = require('./helpers');

test('quantum runs file is well formed', () => {
  assert.ok(Array.isArray(d.runs) && d.runs.length >= 1);
  for (const r of d.runs) {
    assert.match(r.date, /^\d{4}-\d{2}-\d{2}$/);
    assert.match(String(r.job_id), /^\d+$/);
    assert.ok(Number.isInteger(r.shots) && r.shots > 0);
    const sum = ['00', '01', '10', '11'].reduce((a, k) => a + r.probabilities[k], 0);
    assert.ok(Math.abs(sum - 1) < 0.01, 'probabilities sum to 1');
  }
});

test('quantum runs file holds no secrets', () => {
  const t = fs.readFileSync(__dirname + '/../data/quantum-runs.json', 'utf8');
  assert.ok(!/token|secret|password|bearer/i.test(t.replace(/No token is stored here\./, '')));
});

test('quantum page shows the log labeled recorded, not live', () => {
  const h = fs.readFileSync(__dirname + '/../quantum.html', 'utf8') + '\n' + enStrings();
  assert.ok(h.includes('Recorded runs log'));
  assert.ok(h.includes('Recorded, not live'));
  for (const r of d.runs) assert.ok(h.includes(String(r.job_id)));
});
