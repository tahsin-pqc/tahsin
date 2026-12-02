// CSV / JSON export of an analysis. CSV cells are guarded against spreadsheet formula injection.
(function (root) {
  const M = root.PQCM = root.PQCM || {};
  const { csvCell } = M.util;
  const COLS = ['asset', 'type', 'class', 'family', 'status', 'usage_role', 'role_source', 'source', 'count', 'priority', 'data_lifetime_years', 'confidentiality_lifetime_years', 'trust_lifetime_years', 'change_effort', 'context_source', 'exposure_year', 'migration_deadline_year', 'sensitivity', 'effort_person_days', 'locations'];
  function toCSV(a) {
    const rows = [COLS.join(',')];
    const ctx = g => (g.ctx && (g.ctx.cl || g.ctx.tl || g.ctx.ce)) ? 'user' : 'default';
    a.list.forEach(g => rows.push([g.text, g.type, g.cls, g.family, g.status, g.role, g.roleSrc, g.src, g.count, g.pr, g.life, g.cl, g.tl, g.ce || '', ctx(g), g.expYear || '', g.expDeadline || '', g.sens, g.days, g.wheres.join(' | ')].map(csvCell).join(',')));
    return '\ufeff' + rows.join('\r\n');
  }
  function toJSON(a, date) {
    return JSON.stringify({
      tool: 'Tahsin PQC readiness', engine: a.version.engine, rules_date: a.version.rules, generated: date,
      organisation: a.st.org, assumptions: { Y: a.st.Y, Z_central: a.st.Z, Z_optimistic: a.st.Zopt, Z_conservative: a.st.Zcons, team: a.st.team, units: a.st.units },
      summary: a.counts, progress_percent: a.progress, risk_level: a.level, effort_person_days: a.days, effort_months: a.months,
      inputs: a.srcInfo.map(x => ({ label: x.label, format: x.mode, bytes: x.bytes || null, sha256: x.sha256 || null, assets: x.n })),
      conflicts: (a.conflicts || []).map(c => ({ asset: c.asset, field: c.field, sources: c.sources, merged: false, values: c.rows })), mosca: a.mosca.scenarios, timeline: a.timeline ? { as_of_year: a.timeline.now, Z: a.timeline.Z, Y: a.timeline.Y, readable_from_year: a.timeline.machineYear, migration_deadline_year: a.timeline.deadlineYear, exposed_assets: a.timeline.exposed, total_assets: a.timeline.total } : null, plan: a.plan, notices: a.issues,
      assets: a.list.map(g => ({ asset: g.text, type: g.type, class: g.cls, family: g.family, status: g.status, usage_role: g.role, role_source: g.roleSrc, source: g.src, count: g.count, priority: g.pr, priority_reason: g.prWhy ? g.prWhy : null, data_lifetime_years: g.life, confidentiality_lifetime_years: g.cl, trust_lifetime_years: g.tl, change_effort: g.ce || null, context_source: (g.ctx && (g.ctx.cl || g.ctx.tl || g.ctx.ce)) ? 'user' : 'default', exposure_year: g.expYear || null, migration_deadline_year: g.expDeadline || null, adversary_gain: g.gain ? g.gain.en : null, adversary_gain_ar: g.gain ? g.gain.ar : null, sensitivity: g.sens, effort_person_days: g.days, locations: g.wheres }))
    }, null, 2);
  }
  // CycloneDX 1.6 CBOM export (roadmap phase 4.3). Every finding becomes one cryptographic-asset
  // component; the status/priority go into description, plainly marked as this tool's assessment.
  function toCBOM(a, date) {
    const AT = { protocol: 'protocol', certificate: 'certificate', 'cipher suite': 'algorithm', algorithm: 'algorithm', key: 'related-crypto-material', asset: 'algorithm' };
    let uuid = '00000000-0000-4000-8000-000000000000';
    try {
      const b = new Uint8Array(16); globalThis.crypto.getRandomValues(b);
      b[6] = (b[6] & 15) | 64; b[8] = (b[8] & 63) | 128;
      uuid = [...b].map(x => x.toString(16).padStart(2, '0')).join('').replace(/(.{8})(.{4})(.{4})(.{4})(.{12})/, '$1-$2-$3-$4-$5');
    } catch (e) {}
    return JSON.stringify({
      bomFormat: 'CycloneDX', specVersion: '1.6', serialNumber: 'urn:uuid:' + uuid, version: 1,
      metadata: { timestamp: new Date(date + 'T00:00:00Z').toISOString(), tools: [{ vendor: 'Tahsin', name: 'tahsin-pqc-ready', version: a.version.engine }] },
      components: a.list.map((g, i) => ({
        type: 'cryptographic-asset', 'bom-ref': 'asset-' + (i + 1), name: g.text,
        description: 'Tahsin readiness assessment (planning aid, not an audit): status=' + g.status + ', priority=' + g.pr + ', source=' + g.src,
        cryptoProperties: { assetType: AT[g.type] || 'algorithm' }
      }))
    }, null, 2);
  }
  // SARIF 2.1.0 export: one result per asset, so GitHub code scanning and other SARIF readers can
  // show the findings. The level follows the priority (P0 error, P1 warning, P2 and P3 note), and the
  // location is the scan output the asset was read from, because that file is where the evidence is.
  function toSARIF(a, date) {
    const LV = { P0: 'error', P1: 'warning', P2: 'note', P3: 'note', M: 'none' };
    const DESC = { P0: 'Broken or exposed today', P1: 'Urgent: migrate before the deadline', P2: 'Planned migration', P3: 'Later', M: 'Already quantum-resistant: nothing to migrate' };
    const rules = ['P0', 'P1', 'P2', 'P3', 'M'].map(p => ({
      id: 'tahsin/' + p, name: 'CryptoAsset' + p,
      shortDescription: { text: DESC[p] },
      defaultConfiguration: { level: LV[p] },
      helpUri: 'https://tahsin-pqc.github.io/tahsin/checklist.html'
    }));
    const results = a.list.map(g => ({
      ruleId: 'tahsin/' + g.pr,
      level: LV[g.pr] || 'note',
      message: { text: g.text + ' (' + g.type + ', ' + g.status + '): ' + (g.prWhy || ('priority ' + g.pr)) },
      locations: [{ physicalLocation: { artifactLocation: { uri: String((g.wheres && g.wheres[0]) || 'scan-output.txt').replace(/\\/g, '/') }, region: { startLine: 1 } } }],
      properties: { asset: g.text, priority: g.pr, status: g.status, family: g.family, source: g.src, effort_person_days: g.days }
    }));
    return JSON.stringify({
      $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
      version: '2.1.0',
      runs: [{
        tool: { driver: { name: 'Tahsin', informationUri: 'https://tahsin-pqc.github.io/tahsin/', version: String(a.version.engine), rules } },
        columnKind: 'utf16CodeUnits',
        results,
        properties: { generated: date, note: 'Planning aid, not an audit. The priorities are this tool assessment, not a compliance finding.' }
      }]
    }, null, 2);
  }
  M.exporter = { toCSV, toJSON, toCBOM, toSARIF, COLS };
})(typeof window !== 'undefined' ? window : globalThis);
