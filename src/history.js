// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Scan history kept in the browser (localStorage) only. Nothing leaves the device. Stores aggregate numbers, never asset names.
(function (root) {
  const M = root.PQCM = root.PQCM || {};
  const KEY = 'tahsin.history.v1', MAX = 20;
  function store(s) { return s || (typeof localStorage !== 'undefined' ? localStorage : null); }
  // org is free text from localStorage: strip bidi/control characters so it cannot reorder the row.
  const cleanStr = v => (M.util && M.util.cleanName ? M.util.cleanName(v) : String(v == null ? '' : v));
  const NUM = ['total', 'atRisk', 'vulnerable', 'weak', 'review', 'pqc', 'P0', 'P1'];
  // Rows come from localStorage, which anything on this origin can edit: coerce numbers, bound strings, drop bad rows.
  function clean(r) {
    if (!r || typeof r !== 'object' || Array.isArray(r)) return null;
    const o = { t: String(r.t == null ? '' : r.t).replace(/[^0-9A-Za-z:._ -]/g, '').slice(0, 30), org: String(cleanStr(r.org)).slice(0, 60) };
    for (const k of NUM) { const n = Number(r[k]); o[k] = Number.isFinite(n) ? Math.max(0, Math.min(1e9, Math.round(n))) : 0; }
    const p = r.progress == null ? null : Number(r.progress); o.progress = Number.isFinite(p) ? Math.max(0, Math.min(100, Math.round(p))) : null;
    // pf records which readiness formula wrote the percentage and the migrated/need pair. Rows written
    // before the formula changed carry no pf: the page keeps them but must not present them as progress
    // against a row written after it.
    o.pf = Number(r.pf) === 2 ? 2 : null;
    ['migrated', 'need'].forEach(k => { const n = r[k] == null ? null : Number(r[k]); o[k] = n != null && Number.isFinite(n) ? Math.max(0, Math.min(1e9, Math.round(n))) : null; });
    return o;
  }
  // One malformed row must not throw away the rows around it: clean each row on its own.
  function load(s) {
    try {
      const v = JSON.parse((store(s) || { getItem() { return null; } }).getItem(KEY) || '[]');
      if (!Array.isArray(v)) return [];
      const seen = new Set();
      // rows written before the one-per-day rule can still hold duplicates: keep the newest of each day
      return v.slice(0, MAX).map(r => { try { return clean(r); } catch (e) { return null; } }).filter(Boolean).filter(r => (seen.has(r.t) ? false : (seen.add(r.t), true))).sort((x, y) => (x.t < y.t ? 1 : x.t > y.t ? -1 : 0));
    } catch (e) { return []; }
  }
  function entry(a, date) { const c = a.counts; return { t: date, org: String(a.st.org || '').slice(0, 60), total: c.total, atRisk: c.atRisk, vulnerable: c.vulnerable, weak: c.weak, review: c.review, pqc: c.pqc + c.hybrid, P0: c.P0, P1: c.P1, progress: a.progress, pf: 2, migrated: a.migrated == null ? null : a.migrated, need: a.need == null ? null : a.need, level: a.level, days: a.days, Z: a.st.Z, Y: a.st.Y }; }
  // one row per day: reloading the dashboard used to append an identical row for the same date.
  // A later scan on the same day replaces that day's row instead of stacking another one.
  function save(a, date, s) { const h = load(s).filter(r => r.t !== String(date)); h.unshift(entry(a, date)); h.length = Math.min(h.length, MAX); try { store(s).setItem(KEY, JSON.stringify(h)); return true; } catch (e) { return false; } }
  function clear(s) { try { store(s).removeItem(KEY); } catch (e) {} }
  function remove(i, s) { const h = load(s); h.splice(i, 1); try { store(s).setItem(KEY, JSON.stringify(h)); } catch (e) {} }
  M.history = { KEY, MAX, load, save, clear, remove, entry };
})(typeof window !== 'undefined' ? window : globalThis);
