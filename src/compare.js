// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Scan comparison: diff two exported JSON reports (the "Export JSON" shape) entirely client-side.
// Ported from the reviewed tahsin-pro history.py diff_runs idea. Both reports stay in the browser.
(function (root) {
  const M = root.PQCM = root.PQCM || {};
  const MAX_ASSETS = 200000; // bound on each side's asset list
  function assetsOf(j) {
    if (!j || typeof j !== 'object' || !Array.isArray(j.assets)) return null;
    const m = new Map();
    j.assets.slice(0, MAX_ASSETS).forEach(a => {
      if (!a || typeof a.asset !== 'string') return;
      const rec = {
        asset: a.asset.slice(0, 300),
        source: String(a.source == null ? '' : a.source).slice(0, 300),
        status: String(a.status || '').slice(0, 30),
        priority: String(a.priority || '').slice(0, 10),
        count: Math.max(0, Math.min(1e9, Math.round(Number(a.count) || 0)))
      };
      const k = (rec.asset + '|' + rec.source).toLowerCase();
      if (!m.has(k)) m.set(k, rec);
    });
    return m;
  }
  const HOT = p => p === 'P0' || p === 'P1';
  function sumOf(j) {
    const s = (j && typeof j === 'object' && j.summary && typeof j.summary === 'object') ? j.summary : {};
    const g = k => { const v = s[k]; return typeof v === 'number' && Number.isFinite(v) ? v : null; };
    const pr = j && typeof j === 'object' ? j.progress_percent : null;
    // Which readiness formula wrote the percentage. Two exports written by different formulas are not a
    // progress change, and the comparison says so instead of printing a delta that is only a redefinition.
    const pf = j && typeof j === 'object' && Number(j.progress_formula) === 2 ? 2 : null;
    return { total: g('total'), atRisk: g('atRisk'), P0: g('P0'), P1: g('P1'), progress: typeof pr === 'number' && Number.isFinite(pr) ? pr : null, progressFormula: pf };
  }
  // Throws Error('not-report-json') when either side lacks the exported shape.
  function compare(prev, curr) {
    const P = assetsOf(prev), C = assetsOf(curr);
    if (!P || !C) throw new Error('not-report-json');
    const before = sumOf(prev), after = sumOf(curr);
    const sameFormula = before.progressFormula === after.progressFormula;
    if (!sameFormula) { before.progress = null; after.progress = null; }
    const added = [], resolved = [], changed = [];
    for (const [k, c] of C) {
      const p = P.get(k);
      if (!p) added.push(c);
      else if (p.status !== c.status || p.priority !== c.priority) changed.push({ asset: c.asset, source: c.source, fromStatus: p.status, toStatus: c.status, from: p.priority, to: c.priority });
    }
    for (const [k, p] of P) if (!C.has(k)) resolved.push(p);
    // New P0/P1: assets that appeared already hot, or got hotter since the previous scan.
    const alerts = added.filter(a => HOT(a.priority))
      .concat(changed.filter(x => HOT(x.to) && !HOT(x.from)).map(x => ({ asset: x.asset, source: x.source, status: x.toStatus, priority: x.to })));
    return { added, resolved, changed, alerts, before, after, progressComparable: sameFormula };
  }
  M.compare = { compare, assetsOf };
})(typeof window !== 'undefined' ? window : globalThis);
