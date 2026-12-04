// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// Exposure per host. Arithmetic only, from the engine's own Mosca inequality (X + Y > Z) and its cited resource estimates.
// It never says when a quantum computer will exist: nobody knows, so Z is shown as three labelled scenarios.
const { M } = require('./engine');
const S = require('./scope');
const IR = { label: 'NIST IR 8547 (final, Oct 2026)', url: 'https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf', says: 'quantum-vulnerable public-key algorithms: deprecated after 2030, disallowed after 2035 (NIST dates, not legal deadlines)' };
function resourceKey(text) {
  const t = String(text).toLowerCase(); let m;
  if ((m = /rsaencryption\s+(\d{3,5})|rsa[-_ ]?(\d{3,5})/.exec(t))) return 'RSA-' + (m[1] || m[2]);
  if ((m = /id-ecpublickey\s+(\d{3})/.exec(t))) return 'P-' + m[1];
  if (/prime256v1|secp256r1|p-?256/.test(t)) return 'P-256'; if (/secp384r1|p-?384/.test(t)) return 'P-384'; if (/secp521r1|p-?521/.test(t)) return 'P-521';
  return null;
}
function compute(a, o) {
  o = o || {}; const E = M.equations, st = a.st, Y = o.migrationYears != null ? o.migrationYears : st.Y, defaultsUsed = [];
  const Zs = [['optimistic', st.Zopt], ['central', st.Z], ['conservative', st.Zcons]];
  const quantumVuln = i => (i.status === 'vulnerable' || (i.status === 'weak' && i.cls !== 'broken' && i.family === 'public-key'));
  const hosts = new Map();
  a.items.forEach(i => { if (!quantumVuln(i)) return; const h = S.hostOf(i.where) || '(no host)'; (hosts.get(h) || hosts.set(h, []).get(h)).push(i); });
  const out = [];
  [...hosts.keys()].sort().forEach(h => {
    const its = hosts.get(h);
    // Confidentiality exposure uses key-establishment assets. Signature assets are a different risk (forgery, not decryption of recorded traffic).
    const kex = its.filter(i => i.role !== 'sig'), sigs = its.filter(i => i.role === 'sig');
    const X = o.secrecyYears != null ? o.secrecyYears : (kex.length ? Math.max(...kex.map(i => i.life)) : 0);
    const srcX = o.secrecyYears != null ? 'operator input (--secrecy-years)' : 'ASSUMPTION: engine default data lifetime; replace with how long this host\'s data must really stay secret';
    const rows = {}; its.forEach(i => { const k = resourceKey(i.text); if (k && E.SHOR_LOGICAL.rows[k]) rows[k] = Object.assign({ asset: i.text, key: k, logical_qubits: E.SHOR_LOGICAL.rows[k].qubits, toffoli_gates: E.SHOR_LOGICAL.rows[k].toffoli, interpolated: !!E.SHOR_LOGICAL.rows[k].interpolated, source: E.SHOR_LOGICAL.src }); });
    const unknown = []; if (!kex.length) unknown.push('no key-establishment asset was found for this host, so the recorded-traffic exposure cannot be computed');
    unknown.push('the date a quantum computer able to run Shor at these sizes will exist is not known, so no break year is given; Z below are scenarios, not forecasts');
    unknown.push('how long the data on this host must stay secret is not in the evidence' + (o.secrecyYears != null ? '' : '; the default above is an assumption'));
    const scenarios = kex.length ? Zs.map(([id, Z]) => { const r = E.mosca(X, Y, Z); return { id, Z, X, Y, sum: r.sum, exposed: r.exposed, margin_years: r.margin, arithmetic: X + ' + ' + Y + ' = ' + r.sum + (r.exposed ? ' > ' : ' <= ') + Z, source: E.MOSCA_SRC }; }) : [];
    const exposedIn = scenarios.filter(s => s.exposed).map(s => s.id);
    out.push({ host: h, key_establishment_assets: kex.map(i => i.text).filter((v, j, a2) => a2.indexOf(v) === j), signature_assets: sigs.map(i => i.text).filter((v, j, a2) => a2.indexOf(v) === j),
      X_years: kex.length ? X : null, X_source: kex.length ? srcX : null, Y_years: Y, Y_source: o.migrationYears != null ? 'operator input (--migration-years)' : 'ASSUMPTION: engine default migration time; replace with your own team\'s number',
      scenarios, exposed_in_scenarios: exposedIn, resource_estimates: Object.values(rows), nist_ir_8547: IR, not_known: unknown,
      statement: !kex.length ? 'Not computed: nothing in the evidence establishes keys for this host.' : exposedIn.length ? 'If data on this host must stay secret for ' + X + ' years and migration takes ' + Y + ' years, it is exposed in the ' + exposedIn.join(' and ') + ' scenario(s): the inequality X + Y > Z holds. This is arithmetic on stated assumptions, not a prediction.' : 'Under all three scenarios X + Y <= Z for ' + X + ' and ' + Y + ' years. This is arithmetic on stated assumptions, not a guarantee.' });
  });
  return { method: 'Mosca inequality, X (years the data must stay secret) + Y (years to migrate) > Z (years until a quantum computer breaks the key). Z is not known; three scenarios are shown.', mosca_source: E.MOSCA_SRC, hosts: out };
}
module.exports = { compute, resourceKey };
