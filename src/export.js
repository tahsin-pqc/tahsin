// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// CSV / JSON export of an analysis. CSV cells are guarded against spreadsheet formula injection.
(function (root) {
  const M = root.PQCM = root.PQCM || {};
  const { csvCell } = M.util;
  const COLS = ['asset', 'type', 'class', 'family', 'status', 'usage_role', 'role_source', 'source', 'count', 'priority', 'data_lifetime_years', 'confidentiality_lifetime_years', 'trust_lifetime_years', 'change_effort', 'context_source', 'context_source_confidentiality', 'context_source_trust', 'context_source_change_effort', 'vendor_lead_time_years', 'start_by_year', 'exposure_year', 'migration_deadline_year', 'sensitivity', 'effort_person_days', 'locations', 'priority_explanation_en', 'priority_explanation_ar'];
  // The explanation is a pure function of the asset row and the run's settings, so it is computed here
  // and nowhere else: the CSV cell is the same string the table and the report print.
  const exOf = (g, st) => (M.explain ? M.explain.asset(g, st) : { en: '', ar: '' });
  function toCSV(a) {
    const rows = [COLS.join(',')];
    const ctx = g => (g.ctx && (g.ctx.cl || g.ctx.tl || g.ctx.ce || g.ctx.lt)) ? 'user' : 'default';
    const cs = (g, f) => (g.ctx && g.ctx[f]) ? 'user' : 'default';
    a.list.forEach(g => rows.push([g.text, g.type, g.cls, g.family, g.status, g.role, g.roleSrc, g.src, g.count, g.pr, g.life, g.cl, g.tl, g.ce || '', ctx(g), cs(g, 'cl'), cs(g, 'tl'), cs(g, 'ce'), g.lt != null ? g.lt : '', g.startBy || '', g.expYear || '', g.expDeadline || '', g.sens, g.days, g.wheres.join(' | '), exOf(g, a.st).en, exOf(g, a.st).ar].map(csvCell).join(',')));
    return '\ufeff' + rows.join('\r\n');
  }
  function toJSON(a, date) {
    return JSON.stringify({
      tool: 'Tahsin PQC readiness', engine: a.version.engine, rules_date: a.version.rules, generated: date,
      organisation: a.st.org, assumptions: { Y: a.st.Y, Z_central: a.st.Z, Z_optimistic: a.st.Zopt, Z_conservative: a.st.Zcons, team: a.st.team, days_per_month: a.st.daysPerMonth, units: a.st.units },
      summary: a.counts, progress_percent: a.progress, progress_formula: 2, risk_level: a.level, effort_person_days: a.days, effort_months: a.months,
      inputs: a.srcInfo.map(x => ({ label: x.label, format: x.mode, bytes: x.bytes || null, sha256: x.sha256 || null, assets: x.n })),
      coverage: a.coverage ? { answered: a.coverage.answered, total: a.coverage.total, verdict: a.coverage.verdict, silent: a.coverage.silent, questions: a.coverage.questions.map(q => ({ question: q.id, state: q.state, path: (a.coverage.at || {})[q.id] || null, negative_observations: q.neg || 0 })), fields: a.coverage.fields ? { total: a.coverage.fields.total, understood: a.coverage.fields.understood, unknown: a.coverage.fields.unknown } : null } : null,
      fingerprint: a.coverage && a.coverage.fingerprint ? { algorithm: a.coverage.fingerprint.alg, inputs: a.coverage.fingerprint.inputs, report_body: a.coverage.fingerprint.body, signature: 'BLOCKED: not signed in this working copy' } : null,
      conflicts: (a.conflicts || []).map(c => ({ asset: c.asset, field: c.field, sources: c.sources, merged: false, values: c.rows })), mosca: a.mosca.scenarios, timeline: a.timeline ? { as_of_year: a.timeline.now, Z: a.timeline.Z, Y: a.timeline.Y, readable_from_year: a.timeline.machineYear, migration_deadline_year: a.timeline.deadlineYear, exposed_assets: a.timeline.exposed, total_assets: a.timeline.total } : null, plan: a.plan, notices: a.issues,
      assets: a.list.map(g => ({ asset: g.text, type: g.type, class: g.cls, family: g.family, status: g.status, usage_role: g.role, role_source: g.roleSrc, source: g.src, count: g.count, priority: g.pr, priority_reason: g.prWhy ? g.prWhy : null, data_lifetime_years: g.life, confidentiality_lifetime_years: g.cl, trust_lifetime_years: g.tl, change_effort: g.ce || null, context_source: (g.ctx && (g.ctx.cl || g.ctx.tl || g.ctx.ce || g.ctx.lt)) ? 'user' : 'default', context_source_fields: { confidentiality_lifetime: (g.ctx && g.ctx.cl) ? 'user' : 'default', trust_lifetime: (g.ctx && g.ctx.tl) ? 'user' : 'default', change_effort: (g.ctx && g.ctx.ce) ? 'user' : 'default' }, vendor_lead_time_years: g.lt != null ? g.lt : null, start_by_year: g.startBy || null, exposure_year: g.expYear || null, migration_deadline_year: g.expDeadline || null, adversary_gain: g.gain ? g.gain.en : null, adversary_gain_ar: g.gain ? g.gain.ar : null, sensitivity: g.sens, effort_person_days: g.days, locations: g.wheres, priority_explanation: exOf(g, a.st) }))
    }, null, 2);
  }
  // CycloneDX 1.6 CBOM export (roadmap phase 4.3). Every finding becomes one cryptographic-asset
  // component. The status and priority are this tool's assessment, so they go into `properties`
  // under a tahsin: namespace and into the description, never into a CycloneDX field that would
  // read as a standard verdict. Only values the tool actually knows are emitted: an unknown
  // primitive stays "unknown" and an unknown key size is left out rather than guessed.
  // primitive values below are the CycloneDX 1.6 enum for algorithmProperties.primitive.
  const PRIM = ['drbg', 'mac', 'block-cipher', 'stream-cipher', 'signature', 'hash', 'pke', 'xof', 'kdf', 'key-agree', 'kem', 'ae', 'combiner', 'other', 'unknown'];
  const PROTO = ['tls', 'ssh', 'ipsec', 'ike', 'sstp', 'wpa', 'other', 'unknown'];
  // Key size or parameter set written in the asset name, or null when the name does not say.
  function paramOf(text) {
    const t = String(text || '').toLowerCase();
    let m = /(?:rsa|dh)[-_ ]?(\d{3,5})/.exec(t) || /(\d{3,5})[-_ ]?bit/.exec(t);
    if (m) return m[1];
    m = /ml-?kem-?(512|768|1024)/.exec(t); if (m) return m[1];
    m = /ml-?dsa-?(44|65|87)/.exec(t); if (m) return m[1];
    m = /slh-?dsa-?(128|192|256)/.exec(t); if (m) return m[1];
    m = /aes-?(128|192|256)/.exec(t); if (m) return m[1];
    m = /chacha20|chacha-20/.exec(t); if (m) return '256';
    m = /sha-?(1|224|256|384|512|3-?256|3-?512)/.exec(t); if (m) return m[1].replace('-', '');
    m = /(?:p-|secp|prime)(256|384|521)/.exec(t); if (m) return m[1];
    m = /(x25519|x448|ed25519|ed448)/.exec(t); if (m) return m[1];
    if (/(3des|tdea|des-?ede|cbc3)/.test(t)) return '168';
    return null;
  }
  // What the asset is used for, from the primitive family and the role the analysis assigned.
  function primitiveOf(g) {
    const t = String(g.text || '').toLowerCase(), f = g.family, r = g.role;
    if (/hmac|cmac|poly1305|\bgmac\b/.test(t)) return 'mac';
    if (/hkdf|pbkdf|kdf|scrypt|argon/.test(t)) return 'kdf';
    if (/shake/.test(t)) return 'xof';
    if (/ml-?kem|kyber/.test(t)) return 'kem';
    if (/ml-?dsa|dilithium|slh-?dsa|sphincs|falcon/.test(t)) return 'signature';
    if (/ecdsa|eddsa|ed25519|ed448|dsa|with-?rsa|withrsa|pss/.test(t)) return 'signature';
    if (/ecdh|ffdh|(^|[^a-z])dhe?([^a-z]|$)|x25519|x448|key-?agree|exchange/.test(t)) return 'key-agree';
    if (/rsa|elgamal/.test(t)) return r === 'sig' ? 'signature' : 'pke';
    if (/chacha|rc4|salsa/.test(t)) return 'stream-cipher';
    if (/gcm|ccm|poly1305-?aes|\baead\b/.test(t)) return 'ae';
    if (/aes|3des|des|idea|blowfish|cast|rc2|aria|camellia|sm4/.test(t)) return 'block-cipher';
    if (f === 'hash' || /sha|md5|md4|ripemd|blake/.test(t)) return 'hash';
    if (/secp|p-\d|curve/.test(t)) return r === 'sig' ? 'signature' : 'key-agree';
    return 'unknown';
  }
  const TAH = (name, v) => ({ name: 'tahsin:' + name, value: String(v) });
  function toCBOM(a, date) {
    const AT = { protocol: 'protocol', certificate: 'certificate', 'cipher suite': 'protocol', algorithm: 'algorithm', key: 'related-crypto-material', asset: 'algorithm' };
    let uuid = '00000000-0000-4000-8000-000000000000';
    try {
      const b = new Uint8Array(16); globalThis.crypto.getRandomValues(b);
      b[6] = (b[6] & 15) | 64; b[8] = (b[8] & 63) | 128;
      uuid = [...b].map(x => x.toString(16).padStart(2, '0')).join('').replace(/(.{8})(.{4})(.{4})(.{4})(.{12})/, '$1-$2-$3-$4-$5');
    } catch (e) {}
    return JSON.stringify({
      bomFormat: 'CycloneDX', specVersion: '1.6', serialNumber: 'urn:uuid:' + uuid, version: 1,
      metadata: {
        timestamp: new Date(date + 'T00:00:00Z').toISOString(),
        tools: [{ vendor: 'Tahsin', name: 'tahsin-pqc-ready', version: a.version.engine }],
        properties: [TAH('tool', 'Tahsin'), TAH('rules-date', a.version.rules), TAH('assessment', 'planning aid, not an audit')]
      },
      components: a.list.map((g, i) => {
        const assetType = AT[g.type] || 'algorithm', cp = { assetType };
        if (assetType === 'algorithm') {
          cp.algorithmProperties = { primitive: primitiveOf(g) };
          const p = paramOf(g.text); if (p) cp.algorithmProperties.parameterSetIdentifier = p;
        } else if (assetType === 'protocol') {
          const t = String(g.text || '');
          const proto = { type: /ssh/i.test(t) ? 'ssh' : 'tls' };
          const v = /tlsv?(1\.[0-3])|tls ?(1\.[0-3])/i.exec(t); if (v) proto.version = v[1] || v[2];
          if (g.type === 'cipher suite') proto.cipherSuites = [{ name: t }];
          cp.protocolProperties = proto;
        } else if (assetType === 'certificate') {
          cp.certificateProperties = { certificateFormat: 'X.509' };
        } else if (assetType === 'related-crypto-material') {
          cp.relatedCryptoMaterialProperties = { type: /private/i.test(String(g.text)) ? 'private-key' : 'public-key' };
          const p = paramOf(g.text); if (p) cp.relatedCryptoMaterialProperties.size = Number(p) || undefined;
        }
        const props = [TAH('priority', g.pr), TAH('status', g.status), TAH('class', g.cls), TAH('usage-role', g.role), TAH('source', g.src)];
        if (g.roleSrc) props.push(TAH('usage-role-source', g.roleSrc));
        if (g.days) props.push(TAH('effort-person-days', g.days));
        if (g.wheres && g.wheres.length) props.push(TAH('location', g.wheres.slice(0, 3).join(' | ')));
        return {
          type: 'cryptographic-asset', 'bom-ref': 'asset-' + (i + 1), name: g.text,
          description: 'Tahsin readiness assessment (planning aid, not an audit): ' + g.type + ', ' + g.status + ', priority ' + g.pr + ', from ' + g.src,
          cryptoProperties: cp,
          properties: props.filter(x => x.value !== 'undefined' && x.value !== 'null')
        };
      })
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
