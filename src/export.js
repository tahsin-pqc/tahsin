// CSV / JSON export of an analysis. CSV cells are guarded against spreadsheet formula injection.
(function (root) {
  const M = root.PQCM = root.PQCM || {};
  const { csvCell } = M.util;
  const COLS = ['asset', 'type', 'class', 'family', 'status', 'usage_role', 'role_source', 'source', 'count', 'priority', 'data_lifetime_years', 'sensitivity', 'effort_person_days', 'locations'];
  function toCSV(a) {
    const rows = [COLS.join(',')];
    a.list.forEach(g => rows.push([g.text, g.type, g.cls, g.family, g.status, g.role, g.roleSrc, g.src, g.count, g.pr, g.life, g.sens, g.days, g.wheres.join(' | ')].map(csvCell).join(',')));
    return '\ufeff' + rows.join('\r\n');
  }
  function toJSON(a, date) {
    return JSON.stringify({
      tool: 'Tahsin PQC readiness', engine: a.version.engine, rules_date: a.version.rules, generated: date,
      organisation: a.st.org, assumptions: { Y: a.st.Y, Z_central: a.st.Z, Z_optimistic: a.st.Zopt, Z_conservative: a.st.Zcons, team: a.st.team, units: a.st.units },
      summary: a.counts, progress_percent: a.progress, risk_level: a.level, effort_person_days: a.days, effort_months: a.months,
      mosca: a.mosca.scenarios, plan: a.plan, notices: a.issues,
      assets: a.list.map(g => ({ asset: g.text, type: g.type, class: g.cls, family: g.family, status: g.status, usage_role: g.role, role_source: g.roleSrc, source: g.src, count: g.count, priority: g.pr, data_lifetime_years: g.life, sensitivity: g.sens, effort_person_days: g.days, locations: g.wheres }))
    }, null, 2);
  }
  M.exporter = { toCSV, toJSON, COLS };
})(typeof window !== 'undefined' ? window : globalThis);
