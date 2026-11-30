// Scan history kept in the browser (localStorage) only. Nothing leaves the device. Stores aggregate numbers, never asset names.
(function (root) {
  const M = root.PQCM = root.PQCM || {};
  const KEY = 'tahsin.history.v1', MAX = 20;
  function store(s) { return s || (typeof localStorage !== 'undefined' ? localStorage : null); }
  const NUM = ['total', 'atRisk', 'vulnerable', 'weak', 'review', 'pqc', 'P0', 'P1'];
  // Rows come from localStorage, which anything on this origin can edit: coerce numbers, bound strings, drop bad rows.
  function clean(r) {
    if (!r || typeof r !== 'object' || Array.isArray(r)) return null;
    const o = { t: String(r.t == null ? '' : r.t).replace(/[^0-9A-Za-z:._ -]/g, '').slice(0, 30), org: String(r.org == null ? '' : r.org).slice(0, 60) };
    for (const k of NUM) { const n = Number(r[k]); o[k] = Number.isFinite(n) ? Math.max(0, Math.min(1e9, Math.round(n))) : 0; }
    const p = r.progress == null ? null : Number(r.progress); o.progress = Number.isFinite(p) ? Math.max(0, Math.min(100, Math.round(p))) : null;
    return o;
  }
  function load(s) { try { const v = JSON.parse((store(s) || { getItem() { return null; } }).getItem(KEY) || '[]'); return Array.isArray(v) ? v.map(clean).filter(Boolean).slice(0, MAX) : []; } catch (e) { return []; } }
  function entry(a, date) { const c = a.counts; return { t: date, org: String(a.st.org || '').slice(0, 60), total: c.total, atRisk: c.atRisk, vulnerable: c.vulnerable, weak: c.weak, review: c.review, pqc: c.pqc + c.hybrid, P0: c.P0, P1: c.P1, progress: a.progress, level: a.level, days: a.days, Z: a.st.Z, Y: a.st.Y }; }
  function save(a, date, s) { const h = load(s); h.unshift(entry(a, date)); h.length = Math.min(h.length, MAX); try { store(s).setItem(KEY, JSON.stringify(h)); return true; } catch (e) { return false; } }
  function clear(s) { try { store(s).removeItem(KEY); } catch (e) {} }
  function remove(i, s) { const h = load(s); h.splice(i, 1); try { store(s).setItem(KEY, JSON.stringify(h)); } catch (e) {} }
  M.history = { KEY, MAX, load, save, clear, remove, entry };
})(typeof window !== 'undefined' ? window : globalThis);
