const test = require('node:test'), assert = require('node:assert');
const { M } = require('./helpers');
const mem = () => { const d = {}; return { getItem: k => d[k] ?? null, setItem: (k, v) => { d[k] = v; }, removeItem: k => { delete d[k]; } }; };
test('history keeps at most 20 entries, aggregate only', () => {
  const s = mem(), a = M.analyze.analyze({ sources: [{ label: 'secret-name', text: 'RSA-2048' }] });
  for (let i = 0; i < 25; i++) M.history.save(a, '2026-01-01', s);
  assert.equal(M.history.load(s).length, 20); assert.ok(!JSON.stringify(M.history.load(s)).includes('secret-name'));
});
test('delete and clear work; bad stored data is tolerated', () => {
  const s = mem(), a = M.analyze.analyze({ sources: [{ label: 'x', text: 'RSA-2048' }] });
  M.history.save(a, 'a', s); M.history.save(a, 'b', s); M.history.remove(0, s); assert.equal(M.history.load(s).length, 1);
  M.history.clear(s); assert.equal(M.history.load(s).length, 0); s.setItem(M.history.KEY, '{bad'); assert.deepEqual(M.history.load(s), []);
});
