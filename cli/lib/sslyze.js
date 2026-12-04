// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// sslyze --json_out: reads the result file. sslyze itself is never loaded or linked, only its output is read.
const arr = x => Array.isArray(x) ? x : [];
const SUITES = { ssl_2_0_cipher_suites: 'SSLv2', ssl_3_0_cipher_suites: 'SSLv3', tls_1_0_cipher_suites: 'TLSv1.0', tls_1_1_cipher_suites: 'TLSv1.1', tls_1_2_cipher_suites: 'TLSv1.2', tls_1_3_cipher_suites: 'TLSv1.3' };
function fromSslyze(text) {
  const d = JSON.parse(text), items = [], notes = [], seen = new Set(); let hosts = [];
  const add = i => { const k = i.where + '|' + i.type + '|' + i.text; if (!seen.has(k)) { seen.add(k); items.push(i); } };
  arr(d.server_scan_results).forEach(r => {
    const loc = r.server_location || {}, host = loc.hostname || loc.ip_address || '', where = host + ':' + (loc.port || 443); hosts.push(host);
    if (r.connectivity_status && r.connectivity_status !== 'COMPLETED') { notes.push(where + ': sslyze connectivity ' + r.connectivity_status); return; }
    const sr = r.scan_result || {};
    Object.keys(SUITES).forEach(k => { const res = sr[k] && sr[k].result; if (!res) return; const acc = arr(res.accepted_cipher_suites); if (!acc.length) return;
      add({ text: SUITES[k], type: 'protocol', where });
      acc.forEach(a => { const n = a.cipher_suite && a.cipher_suite.name; if (n) add({ text: n, type: 'cipher suite', where }); const ek = a.ephemeral_key; if (ek && ek.type_name && ek.size) add({ text: ek.type_name + ' ' + ek.size, type: 'key exchange group', where }); }); });
    const ec = sr.elliptic_curves && sr.elliptic_curves.result; if (ec) arr(ec.supported_curves).forEach(c => c && c.name && add({ text: c.name, type: 'key exchange group', where }));
    const ci = sr.certificate_info && sr.certificate_info.result;
    if (ci) arr(ci.certificate_deployments).forEach(dep => arr(dep.received_certificate_chain).slice(0, 4).forEach((c, i) => {
      const w = where + (i ? ' chain[' + i + ']' : '');
      const sig = (c.signature_algorithm_oid && c.signature_algorithm_oid.name) || c.signature_algorithm || '';
      const pk = c.public_key || {}, alg = String(pk.algorithm || c.public_key_algorithm || ''), size = pk.key_size || c.public_key_size || 0, curve = pk.curve_name || '';
      if (/^[A-Za-z0-9-]{3,60}$/.test(sig)) add({ text: sig, type: 'certificate', where: w, roleHint: 'sig' });
      if (/rsa/i.test(alg) && size) add({ text: 'rsaEncryption ' + size, type: 'certificate', where: w });
      else if (/ellipt|ec/i.test(alg) && (size || curve)) add({ text: 'id-ecPublicKey ' + (size || ''), type: 'certificate', where: w });
      else if (alg && /^[A-Za-z0-9-]{3,40}$/.test(alg)) add({ text: alg, type: 'certificate', where: w });
    }));
  });
  if (!hosts.length) notes.push('no server_scan_results in this sslyze JSON');
  return { items, notes };
}
module.exports = { fromSslyze };
