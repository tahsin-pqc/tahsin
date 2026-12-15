// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
const fs = require('fs'), os = require('os'), path = require('path');
const { M, PQ, pkg } = require('./engine');
const { sha256, canon, clean } = require('./util');
const scope = require('./scope'), expo = require('./exposure');
// The signed wrapper keeps its version: its shape did not change. The report inside it did, so the
// report carries its own version and the verifier reads it.
//   tahsin-report/1  findings: asset, type, status, class, family, priority, count, where
//   tahsin-report/2  adds confidence (level, note, four facts, basis), limits (per finding) and
//                    rationale_source ('asset' | 'rule' | 'none')
// A v1 report is still verified and is reported as v1, because a signed report must stay verifiable
// for as long as its signature is checkable. A reader must not read a missing confidence in a v1
// report as "no limits": the field did not exist yet.
const FORMAT = 'tahsin-report/2', SIGNED = 'tahsin-signed-report/1';
const FORMATS = { 'tahsin-report/1': 'older: findings carry no confidence, limits or rationale_source',
  'tahsin-report/2': 'current: every finding carries confidence, limits and rationale_source' };
const LIMITS = [
  'This report lists the cryptographic algorithms that the named evidence showed. It is not an audit, a penetration test or legal or compliance advice.',
  'The signature proves that the holder of the signing key produced exactly this report. It does not prove that the findings are true, that the operator owns the scope, or that the organisation is secure.',
  'Only hosts inside the operator-declared scope are reported. Tahsin does not verify ownership of the scope.',
  'The raw TLS handshake recorded here was read without validating the target certificate: it describes what the target presented, not an authenticated peer. Every HTTP request the tool made to a declared host verified the certificate.',
  'Evidence that was not collected is listed under evidence_missing. A missing source means that part of the picture is absent, not that it is clean.',
  'Quantum-risk statuses come from algorithm names and sizes. Timing assumptions are scenarios, not forecasts.',
];
const LIMITS_PUBLIC = [
  'PUBLIC VIEW, NOT AN AUTHORISED ASSESSMENT. The operator of this name did not declare it. Findings describe only what a public visitor can see from a small, fixed set of requests.',
  'The signature proves that the holder of the signing key produced exactly this report. It does not prove that the findings are true. Nobody has stated that they own or may assess this name.',
  'This is not an audit, a penetration test or legal or compliance advice, and a clean result does not show the site is secure. The not-covered list on the report says what was not looked at.',
  'Quantum-risk statuses come from algorithm names and sizes. Timing assumptions are scenarios, not forecasts.',
];
// items: [{label, kind, items, notes, bytes, sha256}], returns the unsigned report body.
function buildReport(ev, o) {
  const sources = ev.map(e => ({ label: e.label, items: e.items, mode: e.kind, warnings: [] }));
  const a = M.analyze.analyze(Object.assign({ sources, org: o.org || '' }, o.settings || {}));
  const date = new Date().toISOString();
  const where = new Map();
  a.items.forEach(i => { const k = i.text.toLowerCase() + '|' + i.type; (where.get(k) || where.set(k, new Set()).get(k)).add(i.where || ''); });
  const analysis = JSON.parse(M.exporter.toJSON(a, date.slice(0, 10)));
  // Each finding now carries the evidence behind its score: the facts the document supplied, the
  // confidence those facts support (null with a stated reason when they do not support one), the
  // limits that apply to this row, and whether the reason shown is about this asset or is the rule's
  // own general reason.
  const findings = a.list.map(g => ({ asset: g.text, type: g.type, status: g.status, class: g.cls, family: g.family, priority: g.pr, count: g.count,
    where: [...(where.get(g.text.toLowerCase() + '|' + g.type) || [])].filter(Boolean).sort(),
    confidence: g.confidence ? { level: g.confidence.level, note: g.confidence.note, facts: g.confidence.facts, basis: g.confidence.basis } : null,
    limits: g.limits || [], rationale_source: g.rationaleSource || 'none' }));
  return {
    format: FORMAT, tool: { name: 'pqcheck', version: pkg.version, engine: a.version.engine, rules_date: a.version.rules }, prepared_by: 'Osama Mohamed (Tahsin)',
    ...(o.assessment ? { assessment: o.assessment, authorised: false } : {}),
    generated_at: date, operator: clean(o.by || ''), scope: o.scope, command: clean(o.command || ''),
    evidence: ev.map(e => ({ label: clean(e.label), kind: e.kind, sha256: e.sha256 || null, bytes: e.bytes || null, assets: e.items.length, excluded_out_of_scope: e.excluded || 0, unattributed: e.unattributed || 0, notes: (e.notes || []).map(clean) })),
    evidence_missing: o.missing || [], pq_handshake: o.pq && o.pq.length ? o.pq : null, web: o.web || null, risk_checks: o.checks && o.checks.length ? o.checks : null, supersedes: o.previous || null,
    summary: { counts: a.counts, readiness_percent: a.progress, risk_level: a.level },
    findings, exposure: expo.compute(a, { secrecyYears: o.secrecyYears, migrationYears: o.migrationYears }), analysis, limits: o.assessment === 'public-view' ? LIMITS_PUBLIC : LIMITS,
  };
}
// The signed message carries the report's OWN format string, not the current constant. Bumping
// FORMAT with the constant here would have changed the message under every signature already made
// and turned each existing report into a FAIL signature check; the version inside the report is
// already covered by the signature, so it is the one that must be signed over.
const msgFor = r => Buffer.from(((r && r.format) || FORMAT) + '\n' + canon(r), 'utf8');
function keyPath(p) { return p || process.env.PQCHECK_KEY || path.join(process.env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config'), 'pqcheck', 'key.json'); }
function loadKey(p, create) {
  const f = keyPath(p);
  if (fs.existsSync(f)) return { key: PQ.readKeyFile(JSON.parse(fs.readFileSync(f, 'utf8'))), file: f, created: false };
  if (!create) throw new Error('no signing key at ' + f + ' (run: pqcheck keygen)');
  const kp = PQ.keygen(); fs.mkdirSync(path.dirname(f), { recursive: true, mode: 0o700 });
  fs.writeFileSync(f, JSON.stringify(PQ.keyFile(kp), null, 2) + '\n', { mode: 0o600 });
  return { key: kp, file: f, created: true };
}
async function sign(report, k) {
  const sig = PQ.sign(msgFor(report), k.secretKey);
  return { format: SIGNED, report, signature: { alg: PQ.ALG, standard: PQ.FIPS, key_id: await PQ.keyId(k.publicKey), public_key_b64: PQ.b64(k.publicKey), signature_b64: PQ.b64(sig),
    signed_over: FORMAT + '\\n + canonical JSON of "report" (sorted keys, no whitespace), UTF-8' } };
}
async function verify(doc, o) {
  const out = { ok: false, checks: [] }, ck = (n, ok, d) => { out.checks.push({ name: n, ok: !!ok, detail: d || '' }); return ok; };
  if (!ck('format', doc && doc.format === SIGNED && doc.report && doc.signature, 'expected ' + SIGNED)) return out;
  // Which report version this is, said out loud. An unknown version fails by name rather than being
  // read as if it were the current one.
  const rv = doc.report && doc.report.format;
  if (!ck('report_format', Object.prototype.hasOwnProperty.call(FORMATS, rv), String(rv) + (FORMATS[rv] ? ' (' + FORMATS[rv] + ')' : ' is not a version this verifier knows; known: ' + Object.keys(FORMATS).join(', ')))) return out;
  out.report_format = rv;
  const s = doc.signature; let pk, sg;
  try { pk = PQ.unb64(s.public_key_b64); sg = PQ.unb64(s.signature_b64); } catch (e) { ck('encoding', false, 'key or signature is not base64'); return out; }
  ck('algorithm', s.alg === PQ.ALG, s.alg);
  ck('signature', PQ.verify(sg, msgFor(doc.report), pk), 'ML-DSA-65 over the canonical report');
  let id = ''; try { id = await PQ.keyId(pk); } catch (e) {} ck('key_id', id === s.key_id, id);
  if (o && o.trustKeyId) ck('trusted_key', o.trustKeyId === id, 'expected ' + o.trustKeyId + ', file has ' + id);
  if (o && o.inputs) o.inputs.forEach(f => { const h = sha256(fs.readFileSync(f)), hit = (doc.report.evidence || []).some(e => e.sha256 === h); ck('input ' + path.basename(f), hit, hit ? 'hash is listed in the report' : 'hash ' + h.slice(0, 16) + ' is not in the report'); });
  out.ok = out.checks.every(c => c.ok); out.key_id = id; out.generated_at = doc.report.generated_at; out.self_signed_note = 'The file carries its own public key. Compare key_id with one you got from the operator through another channel.';
  return out;
}
module.exports = { LIMITS_PUBLIC, buildReport, sign, verify, loadKey, keyPath, LIMITS, FORMAT, FORMATS, SIGNED, msgFor };
