// Scan history kept in the browser (localStorage) only. Nothing leaves the device. Stores aggregate numbers, never asset names.
(function (root) {
  const M = root.PQCM = root.PQCM || {};
  const KEY = 'tahsin.history.v1', MAX = 20;
  function store(s) { return s || (typeof localStorage !== 'undefined' ? localStorage : null); }
  function load(s) { try { const v = JSON.parse((store(s) || { getItem() { return null; } }).getItem(KEY) || '[]'); return Array.isArray(v) ? v : []; } catch (e) { return []; } }
  function entry(a, date) { const c = a.counts; return { t: date, org: String(a.st.org || '').slice(0, 60), total: c.total, atRisk: c.atRisk, vulnerable: c.vulnerable, weak: c.weak, review: c.review, pqc: c.pqc + c.hybrid, P0: c.P0, P1: c.P1, progress: a.progress, level: a.level, days: a.days, Z: a.st.Z, Y: a.st.Y }; }
  function save(a, date, s) { const h = load(s); h.unshift(entry(a, date)); h.length = Math.min(h.length, MAX); try { store(s).setItem(KEY, JSON.stringify(h)); return true; } catch (e) { return false; } }
  function clear(s) { try { store(s).removeItem(KEY); } catch (e) {} }
  function remove(i, s) { const h = load(s); h.splice(i, 1); try { store(s).setItem(KEY, JSON.stringify(h)); } catch (e) {} }
  M.history = { KEY, MAX, load, save, clear, remove, entry };
})(typeof window !== 'undefined' ? window : globalThis);
