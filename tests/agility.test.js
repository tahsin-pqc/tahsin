// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Crypto-agility self-assessment tests (roadmap phase 2.6).
const { M } = require('./helpers');
const assert = require('assert');
let n = 0; const t = (name, fn) => { fn(); n++; console.log('ok', name); };
const A = M.agility;

t('score math: all yes = 100, all no = 0, partial counts half', () => {
  const yes = {}; A.QUESTIONS.forEach(q => yes[q.id] = 'yes');
  assert.strictEqual(A.assess(yes).score, 100);
  assert.strictEqual(A.assess({}).score, 0);
  const half = {}; A.QUESTIONS.forEach((q, i) => half[q.id] = i % 2 ? 'yes' : 'partial');
  assert.strictEqual(A.assess(half).score, Math.round(100 * (4 * 2 + 4 * 1) / 16));
});

t('grade bands: >=70 high, >=40 medium, else low', () => {
  assert.strictEqual(A.assess({ inventory: 'yes', config: 'yes', library: 'yes', tls13: 'yes', rotation: 'yes', vendors: 'yes', testing: 'yes', longlived: 'partial' }).grade, 'high');
  assert.strictEqual(A.assess({ inventory: 'yes', config: 'yes', library: 'yes' }).grade, 'low');
  assert.strictEqual(A.assess({ inventory: 'yes', config: 'yes', library: 'yes', tls13: 'yes', rotation: 'yes', vendors: 'partial' }).grade, 'medium');
});

t('every non-yes answer yields its recommendation, bilingual', () => {
  const r = A.assess({ inventory: 'yes' });
  assert.strictEqual(r.recs.length, A.QUESTIONS.length - 1);
  r.recs.forEach(x => { assert.ok(x.rec[0].length > 10 && x.rec[1].length > 10); assert.ok(A.QUESTIONS.some(q => q.id === x.id)); });
  assert.strictEqual(A.assess({ inventory: 'yes', config: 'yes', library: 'yes', tls13: 'yes', rotation: 'yes', vendors: 'yes', testing: 'yes', longlived: 'yes' }).recs.length, 0);
});

t('unknown answer values fall back to no; labels exist for all grades and answers', () => {
  assert.strictEqual(A.assess({ inventory: 'maybe' }).score, 0);
  ['low', 'medium', 'high'].forEach(g => assert.ok(A.GRADE_TXT[g][0] && A.GRADE_TXT[g][1]));
  A.ANSWERS.forEach(a => assert.ok(A.ANSWER_TXT[a][0] && A.ANSWER_TXT[a][1]));
});

console.log(n + ' agility tests passed');
