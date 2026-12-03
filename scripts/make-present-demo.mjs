// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Builds present-demo.json, the synthetic set the presenter dashboard opens: four reports, all signed
// with a demo key derived from a fixed seed, all labelled as demo data in their own operator and
// command fields. Nothing here is a scan of anyone's site: the numbers are the lab samples with a
// degraded earlier state, so the chain and the diff have something true-shaped to show.
//
//   node scripts/make-present-demo.mjs            write present-demo.json
//   node scripts/make-present-demo.mjs --check    exit 1 if the file on disk is not what this produces
//
// The demo key is not a secret and proves nothing: it is regenerated from the seed below by anyone,
// and the page says so next to the badge.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
const require = createRequire(import.meta.url);
const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const { canon, sha256 } = require('../cli/lib/util');
const report = require('../cli/lib/report');
const PQ = require('../pqsign.js');
const out = path.join(root, 'present-demo.json');
const check = process.argv.includes('--check');

const SEED_TEXT = 'tahsin-presenter-demo-key-v1';
const KEY = PQ.keygen(new Uint8Array(crypto.createHash('sha256').update(SEED_TEXT).digest()));
const DEMO_OPERATOR = 'Tahsin demo data (synthetic). Not a scan of any site.';
const fp = r => sha256(Buffer.from(canon(r), 'utf8'));

function base(name) {
  const doc = JSON.parse(fs.readFileSync(path.join(root, 'tests/fixtures/present', name), 'utf8'));
  return doc.report;
}
// The dashboard reads findings, counts, exposure and the web block. `analysis` is the engine's own
// export and is megabytes of the same numbers; the page never opens it, so the demo does not carry it.
function trim(r) {
  const c = JSON.parse(JSON.stringify(r));
  delete c.analysis;
  if (c.web && Array.isArray(c.web.pages)) c.web.pages = c.web.pages.slice(0, 6);
  if (c.web && Array.isArray(c.web.path_checks)) c.web.path_checks = c.web.path_checks.slice(0, 6);
  if (c.evidence) c.evidence = c.evidence.map(e => ({ label: e.label, kind: e.kind, items: e.items, notes: e.notes, bytes: e.bytes, sha256: e.sha256 }));
  return c;
}
// Recompute the aggregate counts from the findings, using the same rules src/analyze.js uses, so a
// degraded demo report never shows a total its own findings contradict.
function recount(r) {
  const f = r.findings || [], c = r.summary.counts;
  // One row in findings is one unique asset (count is how many times it was seen), so the status
  // totals count rows, and only `raw` is weighted. Same rule as src/analyze.js.
  const cnt = (k, v) => f.filter(x => x[k] === v).length;
  c.raw = f.reduce((n, x) => n + (x.count || 1), 0);
  c.total = f.length;
  for (const k of ['vulnerable', 'weak', 'review', 'ok', 'pqc', 'hybrid']) c[k] = cnt('status', k);
  for (const p of ['P0', 'P1', 'P2', 'P3']) c[p] = cnt('priority', p);
  c.brokenNow = c.weak;
  const need = c.vulnerable + c.weak + c.pqc + c.hybrid;
  r.summary.readiness_percent = need ? Math.round(100 * c.pqc / need) : null;
  r.summary.risk_level = !c.total ? 'none' : c.P0 ? 'critical' : c.P1 ? 'high' : (c.P2 || c.P3 || c.review) ? 'medium' : 'low';
  return r;
}
// A worse earlier state: every asset drops `steps` steps down the status ladder and up the priority
// ladder, clamped at the ends. Deterministic, so the same file is produced on every run.
function degrade(r, steps) {
  const c = JSON.parse(JSON.stringify(r));
  const order = ['pqc', 'hybrid', 'ok', 'review', 'weak', 'vulnerable']; // best -> worst
  const pri = ['P0', 'P1', 'P2', 'P3']; // worst -> best
  for (const f of c.findings) {
    const s = order.indexOf(f.status), p = pri.indexOf(f.priority);
    if (s >= 0) f.status = order[Math.min(order.length - 1, s + steps)];
    if (p >= 0) f.priority = pri[Math.max(0, p - steps)];
  }
  return recount(c);
}
function shape(r, o) {
  r.operator = DEMO_OPERATOR;
  r.command = o.command;
  r.generated_at = o.at;
  r.supersedes = o.supersedes || null;
  r.scope.statement = o.statement;
  return r;
}

const pub = trim(base('public-view.json'));
const deep = trim(base('deep-mode.json'));
const HOST = 'tahsin-pqc.github.io';

// Oldest first. The newest carries the real lab sample's numbers; the two before it are the same
// asset list one and two steps worse, which is what the chain and the diff are for.
const t1 = shape(degrade(pub, 2), {
  at: '2026-09-12T09:10:00.000Z', command: 'demo — synthetic earlier state (' + HOST + ')',
  statement: 'Demo scope: ' + HOST + '. Synthetic report made for the presenter dashboard, not a scan run at this date.'
});
const t2 = shape(degrade(pub, 1), {
  at: '2026-10-24T09:10:00.000Z', command: 'demo — synthetic earlier state (' + HOST + ')',
  statement: 'Demo scope: ' + HOST + '. Synthetic report made for the presenter dashboard, not a scan run at this date.'
});
t2.supersedes = fp(t1);
const t3 = shape(JSON.parse(JSON.stringify(pub)), {
  at: pub.generated_at, command: 'demo — synthetic (' + HOST + ')',
  statement: 'Demo scope: ' + HOST + '. Numbers from the lab public-view sample; re-signed with the demo key so the set carries one key.'
});
t3.supersedes = fp(t2);
const t4 = shape(JSON.parse(JSON.stringify(deep)), {
  at: deep.generated_at, command: 'demo — synthetic (' + (deep.scope.entries[0] || {}).value + ')',
  statement: 'Demo scope: a local test site. Deep-mode lab sample, re-signed with the demo key.'
});

async function main() {
  const reports = [];
  for (const r of [t1, t2, t3, t4]) reports.push(await report.sign(r, KEY));
  const doc = {
    format: 'tahsin-present-demo/1',
    note: 'Synthetic demo data for presenter.html. Every report is signed with the demo key (seed "' + SEED_TEXT + '"), which anyone can regenerate: a verified badge on this set proves the file matches that key, not that a scan happened.',
    key_id: await PQ.keyId(KEY.publicKey),
    reports
  };
  const text = JSON.stringify(doc, null, 1) + '\n';
  if (check) {
    // ML-DSA-65 signing is randomised, so the bytes differ on every run. What has to stay fixed is
    // what the file says: the same four report bodies, in the same order, with the same fingerprints.
    const now = fs.existsSync(out) ? JSON.parse(fs.readFileSync(out, 'utf8')) : null;
    if (!now || !Array.isArray(now.reports) || now.reports.length !== reports.length) { console.error('present-demo.json is missing or has the wrong number of reports'); process.exit(1); }
    for (let i = 0; i < reports.length; i++) {
      if (fp(now.reports[i].report) !== fp(reports[i].report)) { console.error('report ' + i + ' is not what the generator produces'); process.exit(1); }
      if (now.reports[i].signature.key_id !== (await PQ.keyId(KEY.publicKey))) { console.error('report ' + i + ' is not signed with the demo key'); process.exit(1); }
    }
    console.log('present-demo.json matches the generator (' + reports.length + ' reports, same bodies and demo key)');
    return;
  }
  fs.writeFileSync(out, text);
  console.log('wrote present-demo.json: ' + reports.length + ' reports, ' + (text.length / 1024).toFixed(0) + ' KB, demo key ' + doc.key_id.slice(0, 16) + '…');
  for (const w of reports) console.log('  ' + w.report.scope.entries.map(e => e.value).join(',') + '  ' + w.report.generated_at + '  ' + fp(w.report).slice(0, 16) + '…  readiness ' + w.report.summary.readiness_percent + '%  ' + w.report.summary.risk_level);
}
main().catch(e => { console.error(e); process.exit(1); });
