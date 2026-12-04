// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// Attestation chain: same scheme as the evidence pack on the site. A report's fingerprint is SHA-256 (lowercase hex) over the canonical
// bytes of its report body, and a newer report names the one it replaces in "supersedes". Diff is added / removed / changed per asset.
const { sha256, canon } = require('./util');
const fingerprint = report => sha256(Buffer.from(canon(report), 'utf8'));
const key = f => f.asset + ' | ' + f.type;
function diff(a, b) {
  const ma = new Map((a.findings || []).map(f => [key(f), f])), mb = new Map((b.findings || []).map(f => [key(f), f]));
  const added = [], removed = [], changed = [];
  [...mb.keys()].sort().forEach(k => { if (!ma.has(k)) added.push(mb.get(k)); });
  [...ma.keys()].sort().forEach(k => {
    if (!mb.has(k)) { removed.push(ma.get(k)); return; }
    const x = ma.get(k), y = mb.get(k), fields = {};
    ['status', 'priority', 'family'].forEach(n => { if (String(x[n]) !== String(y[n])) fields[n] = [x[n], y[n]]; });
    if ((x.where || []).join(',') !== (y.where || []).join(',')) fields.where = [x.where || [], y.where || []];
    if (Object.keys(fields).length) changed.push({ asset: k, fields });
  });
  return { added, removed, changed, from: { generated_at: a.generated_at, count: (a.findings || []).length }, to: { generated_at: b.generated_at, count: (b.findings || []).length } };
}
// docs: [{file, doc}] in any order. Returns ordered links and problems. Verification of each signature is done by the caller-supplied verify().
async function check(docs, verify) {
  const rows = [];
  for (const d of docs) { const v = await verify(d.doc); rows.push({ file: d.file, ok: v.ok, key_id: v.key_id, fp: d.doc.report ? fingerprint(d.doc.report) : null, supersedes: d.doc.report ? d.doc.report.supersedes || null : null, at: d.doc.report ? d.doc.report.generated_at : null, tier: d.doc.report && d.doc.report.assessment === 'public-view' ? 'public view (not authorised)' : 'declared scope', bad: v.checks ? v.checks.filter(c => !c.ok).map(c => c.name) : ['format'] }); }
  const byFp = new Map(rows.map(r => [r.fp, r])), problems = [];
  const heads = rows.filter(r => !rows.some(o => o.supersedes === r.fp)), roots = rows.filter(r => !r.supersedes || !byFp.has(r.supersedes));
  rows.forEach(r => { if (!r.ok) problems.push(r.file + ': signature or format check failed (' + r.bad.join(', ') + ')'); if (r.supersedes && !byFp.has(r.supersedes)) problems.push(r.file + ' names a predecessor (' + r.supersedes.slice(0, 12) + '...) that is not among the files given'); });
  if (roots.length > 1) problems.push('more than one chain start among the files: ' + roots.map(r => r.file).join(', '));
  if (heads.length > 1) problems.push('the chain forks: more than one newest report (' + heads.map(r => r.file).join(', ') + ')');
  const order = []; let cur = roots.length === 1 ? roots[0] : null; const seen = new Set();
  while (cur && !seen.has(cur.fp)) { seen.add(cur.fp); order.push(cur); cur = rows.find(r => r.supersedes === cur.fp); }
  if (order.length !== rows.length) problems.push('only ' + order.length + ' of ' + rows.length + ' files link into one line');
  for (let i = 1; i < order.length; i++) { if (order[i].at < order[i - 1].at) problems.push(order[i].file + ' is dated before the report it replaces'); if (order[i].key_id !== order[i - 1].key_id) problems.push(order[i].file + ' is signed by a different key than ' + order[i - 1].file + ' (a new key is not proof of the same operator)'); }
  return { ok: problems.length === 0, order, problems };
}
module.exports = { fingerprint, diff, check };
