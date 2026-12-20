// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// Render a signed report as one self-contained HTML file (no scripts, no external assets, nothing fetched) or plain text.
// The renderer only re-displays fields that are in the signed report; it adds no numbers of its own.
const e = s => String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const CSS = 'body{font:15px/1.5 system-ui,sans-serif;max-width:60rem;margin:2rem auto;padding:0 1rem;color:#111}h1{font-size:1.5rem}h2{font-size:1.1rem;margin-top:2rem;border-bottom:1px solid #ccc}table{border-collapse:collapse;width:100%;font-size:.9rem}th,td{text-align:left;padding:.25rem .5rem;border-bottom:1px solid #ddd;vertical-align:top}.tw{overflow-x:auto}code{font:13px ui-monospace,monospace;word-break:break-all}.ok{color:#0a6b2d;font-weight:600}.bad{color:#b00020;font-weight:700}.note{background:#f5f5f0;padding:.6rem .8rem;border-left:3px solid #888}@media(max-width:760px){table{display:block;overflow-x:auto}th,td{white-space:normal}}';
function html(doc, ver, fp) {
  const r = doc.report, s = doc.signature, o = [];
  const row = c => '<tr>' + c.map(x => '<td>' + x + '</td>').join('') + '</tr>';
  o.push('<!doctype html><html lang="en" dir="ltr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>pqcheck report ' + e(r.generated_at.slice(0, 10)) + '</title><style>' + CSS + '</style></head><body>');
  o.push('<h1>Post-quantum readiness report</h1><p>' + e(r.generated_at) + ' &middot; pqcheck ' + e(r.tool.version) + ' &middot; operator ' + e(r.operator || 'not stated') + ' &middot; prepared by ' + e(r.prepared_by || 'Osama Mohamed (Tahsin)') + '</p>');
  if (r.assessment === 'public-view') o.push('<p class="note"><b>' + e(r.scope && r.scope.statement) + '</b></p>');
  o.push('<h2>Signature, checked when this page was made</h2><p class="' + (ver.ok ? 'ok' : 'bad') + '">' + (ver.ok ? 'ML-DSA-65 signature verifies' : 'SIGNATURE DID NOT VERIFY: do not rely on this report') + '</p>');
  o.push('<p>key_id <code>' + e(s.key_id) + '</code><br>report fingerprint (SHA-256 of canonical body) <code>' + e(fp) + '</code><br>supersedes <code>' + e(r.supersedes || 'none: first report in its chain') + '</code></p>');
  o.push('<p class="note">The key is self-issued. The signature shows this file is unedited and was made by the holder of that key. Compare key_id with one you got from the operator by another route. It does not show the findings are true or that the operator owns the scope.</p>');
  {
    // Every declared entry is printed with its type and whether a consent record exists for it, so a
    // declared entry with no record cannot sit next to the consent sentence and read as covered.
    const rows = (r.scope && Array.isArray(r.scope.rows) && r.scope.rows.length) ? r.scope.rows : null;
    const kindWord = k => k === 'owner' ? 'owner' : k === 'observer' ? 'external observer' : 'none recorded';
    const table = rows ? '<div class="tw"><table dir="ltr"><tr><th>declared entry</th><th>type</th><th>consent recorded</th></tr>' + rows.map(x => '<tr><td>' + e(x.entry) + '</td><td>' + e(x.entry_type) + '</td><td>' + (x.consent === 'none' ? '<b class="bad">none recorded</b>' : e(kindWord(x.consent)) + (x.person ? ' (' + e(x.person) + ')' : '')) + '</td></tr>').join('') + '</table></div>' : '<p>' + e(r.scope && r.scope.entries ? r.scope.entries.map(x => x.value).join(', ') : '') + '</p>';
    o.push('<h2>' + (r.assessment === 'public-view' ? 'Name looked at (not declared by its operator)' : 'Scope') + '</h2>' + table + '<p>' + e(r.scope && r.scope.statement || '') + '</p>');
  }
  const c = r.summary.counts || {};
  o.push('<h2>Summary</h2><p>' + ['total', 'vulnerable', 'weak', 'review', 'hybrid', 'pqc', 'ok'].filter(k => k in c).map(k => e(k) + ' ' + e(c[k])).join(' &middot; ') + '<br>readiness ' + e(r.summary.readiness_percent) + '% (internal indicator: migrated / need migration) &middot; overall risk ' + e(r.summary.risk_level) + '</p>');
  if (r.web && !(r.findings || []).length) o.push('<p class="note">These counts cover assets assessed from evidence you supplied, and this run assessed none. The web checks are listed below, under their own heading, and are not counted here.</p>');
  o.push('<h2>Post-quantum handshake test</h2>');
  if (r.pq_handshake && r.pq_handshake.length) { o.push('<div class="tw"><table dir="ltr"><tr><th>host</th><th>result</th></tr>' + r.pq_handshake.map(p => row([e(p.host + ':' + p.port), e(p.verdict)])).join('') + '</table></div><p class="note">This shows what the server chooses when offered a group. It does not show a key exchange completing: the probe holds no private half.</p>'); }
  else o.push('<p>NOT PERFORMED in this run. Imported files show what a server negotiated, not whether it accepts a post-quantum-only offer.</p>');
  o.push('<h2>Configuration checks</h2>' + (r.risk_checks ? '<div class="tw"><table dir="ltr"><tr><th>endpoint</th><th>result</th><th>check</th><th>evidence</th></tr>' + r.risk_checks.map(c => row([e(c.where), c.status === 'finding' ? '<b class="bad">RISK</b>' : c.status === 'ok' ? '<span class="ok">ok</span>' : 'not assessed', e(c.line), e(c.evidence)])).join('') + '</table></div>' : '<p>NOT PERFORMED in this run. These need a live handshake with a declared host.</p>'));
  if (r.web) { const w = r.web; o.push('<h2>Web checks on ' + e(w.origin) + '</h2><p>' + e(w.pages_fetched) + ' pages, ' + e(w.requests) + ' GET requests, ' + e(w.options.delay_ms) + ' ms between requests, robots.txt ' + (w.options.robots_obeyed === null ? 'not fetched (public view, headers of one response only)' : w.options.robots_obeyed ? 'obeyed' : '<b class="bad">NOT obeyed (operator override)</b>') + '. Passive and read-only. Severity is pqcheck\'s own rating, not CVSS.</p>');
    o.push(w.findings.length ? '<div class="tw"><table dir="ltr"><tr><th>severity</th><th>finding</th><th>count</th><th>evidence (first instances)</th><th>reference</th></tr>' + w.findings.map(f => row([e(f.severity), e(f.title) + '<br><code>' + e(f.id) + '</code>', e(f.count), f.instances.map(i => '<code>' + e(i.url) + '</code><br>' + e(i.evidence)).join('<hr>'), '<code>' + e(f.reference) + '</code>'])).join('') + '</table></div>' : '<p>These checks found nothing. That does not show the site is secure.</p>');
    o.push('<h3>Not covered</h3><ul>' + (w.not_covered || []).map(m => '<li>' + e(m) + '</li>').join('') + '</ul>'); }
  o.push('<h2>Findings</h2><div class="tw"><table dir="ltr"><tr><th>pri</th><th>status</th><th>asset</th><th>type</th><th>where</th></tr>' + r.findings.map(f => row([e(f.priority), e(f.status), e(f.asset), e(f.type), e((f.where || []).join(', '))])).join('') + '</table></div>');
  o.push('<h2>Exposure window</h2><p>' + e(r.exposure.method) + '</p>');
  (r.exposure.hosts || []).forEach(h => {
    o.push('<h3>' + e(h.host) + '</h3><p>X = ' + e(h.X_years) + ' years (' + e(h.X_source) + ')<br>Y = ' + e(h.Y_years) + ' years (' + e(h.Y_source) + ')</p><div class="tw"><table dir="ltr"><tr><th>scenario</th><th>Z</th><th>arithmetic</th><th></th></tr>' + h.scenarios.map(x => row([e(x.id), e(x.Z), e(x.arithmetic), x.exposed ? '<b class="bad">EXPOSED</b>' : 'ok'])).join('') + '</table></div>');
    if ((h.resource_estimates || []).length) o.push('<div class="tw"><table dir="ltr"><tr><th>algorithm</th><th>logical qubits</th><th>Toffoli gates</th><th>note</th></tr>' + h.resource_estimates.map(x => row([e(x.key), e(x.logical_qubits), e(Number(x.toffoli_gates).toExponential(2)), e(x.interpolated ? 'interpolated' : 'table row') + ' (Roetteler et al. 2017, Table 2)'])).join('') + '</table></div>');
    (h.not_known || []).forEach(n => o.push('<p>Not known: ' + e(n) + '</p>'));
  });
  o.push('<p>Z is a labelled scenario, not a forecast. Sources: ' + e(r.exposure.mosca_source) + '</p>');
  o.push('<h2>Evidence used</h2><div class="tw"><table dir="ltr"><tr><th>source</th><th>kind</th><th>assets</th><th>sha256</th></tr>' + r.evidence.map(x => row([e(x.label), e(x.kind), e(x.assets), '<code>' + e(x.sha256 || '') + '</code>'])).join('') + '</table></div>');
  o.push('<h2>Evidence not collected</h2>' + (r.evidence_missing.length ? '<ul>' + r.evidence_missing.map(m => '<li>' + e(m) + '</li>').join('') + '</ul><p>A missing source means that part of the picture is absent, not that it is clean.</p>' : '<p>none</p>'));
  o.push('<h2>Limits</h2><ul>' + r.limits.map(m => '<li>' + e(m) + '</li>').join('') + '</ul></body></html>');
  return o.join('\n');
}
function md(doc, ver, fp) {
  const r = doc.report, s = doc.signature, o = [], t = x => String(x == null ? '' : x).replace(/\|/g, '\\|').replace(/\n/g, ' ');
  o.push('# Post-quantum and web security report', '', r.generated_at + ' | pqcheck ' + r.tool.version + ' | operator ' + (r.operator || 'not stated') + ' | prepared by ' + (r.prepared_by || 'Osama Mohamed (Tahsin)'), '', ...(r.assessment === 'public-view' ? ['> **' + (r.scope && r.scope.statement) + '**', ''] : []), '## Signature', '', (ver.ok ? 'ML-DSA-65 signature verifies.' : '**SIGNATURE DID NOT VERIFY. Do not rely on this report.**') + ' key_id `' + s.key_id + '`, fingerprint `' + fp + '`, supersedes `' + (r.supersedes || 'none') + '`. The key is self-issued: compare key_id by another route.', '');
  if (r.web) { const w = r.web; o.push('## Web checks on ' + w.origin, '', w.pages_fetched + ' pages, ' + w.requests + ' GET requests, robots.txt ' + (w.options.robots_obeyed === null ? 'not fetched (public view)' : w.options.robots_obeyed ? 'obeyed' : '**NOT obeyed (operator override)**') + '. Severity is pqcheck\'s own rating, not CVSS.', '');
    if (w.findings.length) { o.push('| severity | finding | count | evidence | reference |', '|---|---|---|---|---|'); w.findings.forEach(f => o.push('| ' + [f.severity, f.title + ' (`' + f.id + '`)', f.count, f.instances.map(i => i.url + ': ' + i.evidence).join(' ; '), f.reference].map(t).join(' | ') + ' |')); } else o.push('These checks found nothing. That does not show the site is secure.');
    o.push('', '### Not covered', '', ...(w.not_covered || []).map(m => '- ' + m), ''); }
  if (r.risk_checks) { o.push('## Configuration checks', '', '| endpoint | result | check | evidence |', '|---|---|---|---|'); r.risk_checks.forEach(c => o.push('| ' + [c.where, c.status === 'finding' ? 'RISK' : c.status === 'ok' ? 'ok' : 'not assessed', c.line, c.evidence].map(t).join(' | ') + ' |')); o.push(''); }
  o.push('## Post-quantum handshake', ''); if (r.pq_handshake) r.pq_handshake.forEach(p => o.push('- ' + p.host + ':' + p.port + ': ' + p.verdict)); else o.push('NOT PERFORMED in this run.');
  o.push('', 'This shows what the server chooses when offered a group, not a completed key exchange.', '', '## Findings', '', '| priority | status | asset | type | where |', '|---|---|---|---|---|'); r.findings.forEach(f => o.push('| ' + [f.priority, f.status, f.asset, f.type, (f.where || []).join(', ')].map(t).join(' | ') + ' |'));
  o.push('', '## Evidence not collected', '', ...(r.evidence_missing.length ? r.evidence_missing.map(m => '- ' + m) : ['none']), '', '## Limits', '', ...r.limits.map(m => '- ' + m), '');
  return o.join('\n');
}
module.exports = { html, md };
