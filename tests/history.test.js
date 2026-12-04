// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
const test = require('node:test'), assert = require('node:assert');
const { M } = require('./helpers');
const mem = () => { const d = {}; return { getItem: k => d[k] ?? null, setItem: (k, v) => { d[k] = v; }, removeItem: k => { delete d[k]; } }; };
test('history keeps at most 20 entries, aggregate only', () => {
  const s = mem(), a = M.analyze.analyze({ sources: [{ label: 'secret-name', text: 'RSA-2048' }] });
  // one row per day, so 25 distinct days: the cap is what this test is about
  for (let i = 0; i < 25; i++) M.history.save(a, '2026-01-' + String(i + 1).padStart(2, '0'), s);
  assert.equal(M.history.load(s).length, 20); assert.ok(!JSON.stringify(M.history.load(s)).includes('secret-name'));
});
test('one row per day: a second scan on the same day replaces that day\'s row', () => {
  const s = mem();
  const a = M.analyze.analyze({ sources: [{ label: 'x', text: 'RSA-2048' }] });
  const b = M.analyze.analyze({ sources: [{ label: 'x', text: 'RSA-2048\nML-KEM-768' }] });
  M.history.save(a, '2026-12-03', s); M.history.save(b, '2026-12-03', s);
  const h = M.history.load(s);
  assert.equal(h.length, 1); assert.equal(h[0].total, b.counts.total);
  // a stored file written before this rule still renders one row per day
  s.setItem(M.history.KEY, JSON.stringify([M.history.entry(b, '2026-12-03'), M.history.entry(a, '2026-12-03'), M.history.entry(a, '2026-12-02')]));
  const h2 = M.history.load(s); assert.equal(h2.length, 2); assert.equal(h2[0].total, b.counts.total);
});
test('delete and clear work; bad stored data is tolerated', () => {
  const s = mem(), a = M.analyze.analyze({ sources: [{ label: 'x', text: 'RSA-2048' }] });
  M.history.save(a, 'a', s); M.history.save(a, 'b', s); M.history.remove(0, s); assert.equal(M.history.load(s).length, 1);
  M.history.clear(s); assert.equal(M.history.load(s).length, 0); s.setItem(M.history.KEY, '{bad'); assert.deepEqual(M.history.load(s), []);
});

test('history loads newest day first whatever order it was stored in', () => {
  const s = mem();
  s.setItem(M.history.KEY, JSON.stringify([{ t: '2026-12-01', total: 1 }, { t: '2026-12-04', total: 1 }, { t: '2026-12-02', total: 1 }]));
  assert.deepStrictEqual(M.history.load(s).map(r => r.t), ['2026-12-04', '2026-12-02', '2026-12-01']);
});
