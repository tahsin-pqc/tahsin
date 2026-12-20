#!/usr/bin/env node
// Node 18 does not define globalThis.crypto for a script file, and the vendored ML-DSA signer reads it:
// without this line keygen and every signing import fail with 'crypto.getRandomValues must be defined'.
globalThis.crypto ??= require('crypto').webcrypto;
// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
const fs = require('fs'), path = require('path');
const { M, PQ, pkg } = require('./lib/engine');
const { sha256, clean } = require('./lib/util');
const S = require('./lib/scope'), R = require('./lib/report'), I = require('./lib/importers'), D = require('./lib/deps'), msf = require('./lib/msf');
const FLAGS = require('./lib/flags');
const CMDS = require('./lib/commands');
// One table, two views: which options take a value (VAL, used by the parser) and which are switches. A flag
// that is not in the table is refused by name with exit 2, never ignored and never left to be read as a
// target. tests/cli-flags.test.js holds the table to the help text and to every option the code reads.
const VAL = new Set(Object.keys(FLAGS).filter(k => FLAGS[k] === 'value'));
// every command that gets a pqcheck-NAME entry point; a test keeps this equal to packaging/commands.txt and to the help text
const ALIASES = 'scan host web look osint import export verify scope selftest doctor keygen dash chain diff config report repo update-check serve'.split(' ');
function args(argv) {
  const pos = [], o = {}, unknown = [];
  for (let i = 0; i < argv.length; i++) { const a = argv[i];
    if (a === '--') { pos.push(...argv.slice(i + 1)); break; } // everything after it is a positional argument
    if (a.startsWith('--')) { const [k, v] = a.slice(2).split(/=(.*)/s);
      if (!(k in FLAGS)) { unknown.push('--' + k); continue; } // named and refused in main(); never ignored
      if (v !== undefined) { if (o[k] && !CMDS.LIST.has(k)) die('--' + k + ' is given twice and takes one value; the second would be ignored'); (o[k] = o[k] || []).push(v); }
      else if (FLAGS[k] === 'value') { const next = argv[i + 1];
        if (next === undefined || (next.startsWith('--') && next.slice(2).split(/=(.*)/s)[0] in FLAGS)) die('--' + k + ' needs a value');
        if (o[k] && !CMDS.LIST.has(k)) die('--' + k + ' is given twice and takes one value; the second would be ignored'); (o[k] = o[k] || []).push(argv[++i]); }
      else o[k] = [true]; }
    else pos.push(a); }
  return { pos, o, unknown, one: k => o[k] && o[k][0], all: k => o[k] || [], has: k => !!o[k] };
}
const die = m => { console.error('pqcheck: ' + m); process.exit(2); };
// --ca FILE trusts one extra CA for the requests that read a response (the deep web scan and the public
// view's one GET). It is the supported way to scan a host behind a private CA: verification stays on and
// the peer still has to prove its chain. A file that does not parse is a usage error, not a silent skip.
function caOption(a) {
  const f = a.one('ca'); if (!f) return undefined;
  let pem; try { pem = fs.readFileSync(f); } catch (e) { die('cannot read --ca ' + f + ': ' + e.message); }
  try { new (require('crypto').X509Certificate)(pem); } catch (e) { die('--ca ' + f + ' does not hold a PEM certificate: ' + e.message); }
  return pem;
}
const HELP = `pqcheck ${pkg.version} (part of Tahsin) - post-quantum cryptography readiness, from evidence you already hold

Usage: pqcheck <command> [options]
  host NAME          same as scan for one declared host: negotiated version, suite, groups, certificate
  scan TARGET...     probe hosts or CIDRs YOU declared (TLS handshakes only), then sign a report
  import FILE...     read nmap XML, tshark/pcap, sslyze JSON, testssl output, Metasploit XML, CBOM
  osint DOMAIN       Certificate Transparency names for a domain you declared (--probe to also probe them)
  verify REPORT      check a signed report offline (--inputs FILE... to check evidence hashes)
  export --to msf REPORT   write findings as a Metasploit resource script (--format rc|xml)
  scope add|show     manage the declaration of what you own (./pqcheck-scope.json)
  selftest           check this install on this machine (loopback only, writes nothing); paste the output in a bug report
  look DOMAIN        PUBLIC VIEW of any one domain: DNS, TLS, home-page headers. 13 operations, 1 per second. Not an authorised assessment
  web DOMAIN         deep passive web checks (crawl, cookies, CSP, SRI, exposed files, DNS email auth; --check-ports for well-known ports) on a declared host
  serve              a page on 127.0.0.1 for the same deep web scan, for a browser instead of a command (--port N, --open, --lang en|ar)
  repo PATH          count RSA/ECDSA/ECDH/DH in a source tree (code vs tests, docs, data), file:line for each
  dash REPORT...     terminal dashboard: one panel per tool, from what a signed report really collected
  update-check       tell me if a newer release exists (notify only; downloads and installs nothing)
  report REPORT      render a signed report as one self-contained HTML page
  chain REPORT...    check that signed reports link into one unedited line (supersedes fingerprints)
  diff OLD NEW       what was added, removed or changed between two signed reports
  config [set K V]   show or set defaults (./pqcheck.config.json, or --user for ~/.config/pqcheck)
  keygen             create an ML-DSA-65 signing key
  doctor             which external tools are installed and what each would add
  version | help

Scope: nothing is scanned, probed or reported unless it is inside your declaration.
  --scope FILE   declaration file (default ./pqcheck-scope.json)     --own A,B   declare inline for this run (recorded in the report)
Common: --out FILE  --key FILE  --by NAME  --org NAME  --previous REPORT  --host NAME (for files that name no host)
        exposure: --secrecy-years N (how long your data must stay secret)  --migration-years N (how long you need to migrate)
        effort:   --team N (engineers on the migration team, default 2)  --days-per-month N (productive days per engineer, default 18)
                  both are planning assumptions, not measurements; "pqcheck config" lists every planning constant with its source
        scan: --ports 443,8443 (default 443)  --max-hosts N (default 256)  --timeout MS
        --ca FILE (trust a private CA for the web checks; certificate verification is never turned off)
        unknown options are refused with exit 2 rather than ignored; each command's usage line lists the ones it takes
Exit codes: 0 ok, 1 findings need action at P0, 2 usage or scope error, 3 verification failed.

pqcheck is part of Tahsin, created and owned by Osama Mohamed, free under the MIT licence.
`;
function loadScope(a, needed) {
  const f = a.one('scope') || 'pqcheck-scope.json'; let entries = [], inline = false, decl = null;
  if (fs.existsSync(f)) { decl = JSON.parse(fs.readFileSync(f, 'utf8')); if (decl.format !== 'tahsin-scope/1') die(f + ' is not a pqcheck scope file'); entries = decl.entries; }
  if (a.has('own')) { a.all('own').join(',').split(',').filter(Boolean).forEach(x => { try { entries.push(S.parseEntry(x)); } catch (e) { die(e.message); } }); inline = true; const prevDecl = decl; entries = entries.filter((e, i, a2) => a2.findIndex(x => x.type === e.type && x.value === e.value) === i); decl = S.declaration(entries, a.one('by') || process.env.USER || '', true); if (prevDecl && prevDecl.consent) decl.consent = prevDecl.consent; }
  if (needed && !entries.length) die('no scope declared. Declare what you own first:\n  pqcheck scope add example.org 10.0.0.0/24\nor pass --own example.org for this run. Tahsin never touches anything outside the declaration.');
  return { entries, decl: decl || S.declaration([], a.one('by'), false), inline };
}
function filterScope(items, entries, host, kind) {
  const kept = []; let excluded = 0, unattr = 0; const outHosts = new Set();
  // A CBOM is a document a reader was handed, not a set of hosts. Its "where" is the file and line a
  // scanner found the algorithm in, or the asset's own bom-ref when it carries no evidence: neither is a
  // host, and neither can be covered by a declaration. Gating it dropped every asset of every real-world
  // CBOM tested (ten public files, ten empty reports), which reads as a tool that does not work. A CBOM is
  // therefore analysed in full, and the run says so instead of pretending a scope covered it.
  if (kind === 'cbom') { items.forEach(i => kept.push(i)); return { kept, excluded, unattr, outHosts, cbom: true }; }
  items.forEach(i => {
    let h = S.hostOf(i.where);
    if (!h) { if (host) { h = host.toLowerCase(); i = Object.assign({}, i, { where: host }); } else { unattr++; return; } }
    if (S.covers(entries, h)) kept.push(i); else { excluded++; outHosts.add(h); }
  });
  return { kept, excluded, unattr, outHosts };
}
function summary(r, file, plan) {
  const c = r.summary.counts, top = r.findings.filter(f => ['weak', 'vulnerable'].includes(f.status)).slice(0, 12);
  const L = ['', ...(r.assessment === 'public-view' ? ['*** ' + r.scope.statement, ''] : []), 'Tahsin readiness  ' + r.generated_at.slice(0, 10), (r.assessment === 'public-view' ? 'name (not declared): ' : 'scope: ') + (r.scope.entries.length ? r.scope.entries.map(e => e.value).join(', ') : '(no host declared: imported documents only)'),
    'assets ' + c.total + '   broken-today ' + c.weak + '   quantum-vulnerable ' + c.vulnerable + '   review ' + c.review + '   hybrid ' + c.hybrid + '   pqc ' + c.pqc + '   ok ' + c.ok,
    'readiness: ' + (r.summary.readiness_percent == null ? 'n/a (nothing to migrate yet counted)' : r.summary.readiness_percent + '% (internal indicator: migrated / need migration)') + '   overall risk: ' + r.summary.risk_level, ''];
  // The effort figures come from planning constants, not measurements. A reader who sees "12 person-days"
  // without that word reads it as a measurement, so the line carries the assumptions that produced it and
  // the constants themselves are printed by "pqcheck config" from the one table in src/core.js.
  // The effort and planning lines carry the assumptions that produced them (see cli/lib/planlines.js).
  const PL = require('./lib/planlines'), eff = PL.effortLine(r.analysis, plan);
  if (eff) L.push(eff);
  L.push(PL.constantsLine(r.analysis, plan), '');
  // What a parser dropped is part of the result, not a footnote: 23 assets and silence about 33 discarded
  // components reads as a complete report. The evidence note carries the number and this line repeats it.
  const skipped = (r.evidence || []).flatMap(e => (e.notes || [])
    .map(n => /^parser warning: key-material-skipped \((\d+) entries?\)$/.exec(n))
    .filter(Boolean).map(m => ({ label: e.label, n: +m[1] })));
  if (skipped.length) L.push('skipped ' + skipped.reduce((s, x) => s + x.n, 0) + '   key-material entries that name no algorithm, so they cannot be classified (in ' + skipped.map(x => x.label).join(', ') + ')');
  top.forEach(f => L.push(('  ' + f.priority).padEnd(5) + f.status.padEnd(11) + f.asset.slice(0, 44).padEnd(46) + (f.where[0] || '') + (f.where.length > 1 ? ' +' + (f.where.length - 1) : '')));
  if (r.web) { const w = r.web; L.push('web checks on ' + w.origin + '  (' + w.pages_fetched + ' pages, ' + w.requests + ' requests, robots.txt ' + (w.options.robots_obeyed === null ? 'not fetched, public view' : w.options.robots_obeyed ? 'obeyed' : 'IGNORED') + ')'); if (!w.findings.length) L.push('  no findings from these checks. That does not show the site is secure; see the not-covered list in the report.'); w.findings.forEach(f => { L.push('  ' + f.severity.toUpperCase().padEnd(7) + f.title + '  [' + f.id + '] x' + f.count); f.instances.slice(0, 2).forEach(i => L.push('           ' + i.url.replace(w.origin, '') + '  ' + i.evidence)); }); if (w.options.robots_obeyed !== null) L.push('  pages not followed: ' + w.skipped.robots_disallowed + ' by robots.txt, ' + w.skipped.left_in_queue_at_cap + ' past the page cap, ' + w.skipped.off_origin_links + ' off-origin links', ''); }
  // No prototype: c.where is a host read from the scan, and a location of "__proto__" used to throw here.
  if (r.risk_checks && r.risk_checks.length) { const by = Object.create(null); r.risk_checks.forEach(c => (by[c.where] = by[c.where] || []).push(c)); L.push('configuration checks (each line cites its evidence)'); Object.keys(by).forEach(w => { L.push('  ' + w); by[w].forEach(c => L.push('    ' + (c.status === 'finding' ? 'RISK     ' : c.status === 'ok' ? 'ok       ' : 'not assessed ').padEnd(13) + c.line + '\n                 evidence: ' + c.evidence)); }); L.push(''); } else L.push('configuration checks: NOT PERFORMED (they need a live handshake with a declared host; imports cannot prove them)', '');
  if (r.pq_handshake) { L.push('post-quantum handshake test'); r.pq_handshake.forEach(p => L.push('  ' + p.host + ':' + p.port + '  ' + p.verdict)); L.push(''); } else L.push('post-quantum handshake test: NOT PERFORMED (no host was probed by this run; imported files show what a server negotiated, not whether it accepts a PQ-only offer)', '');
  (r.exposure.hosts || []).forEach(h => { L.push('exposure  ' + h.host); if (!h.scenarios.length) { L.push('  ' + h.statement); return; }
    h.scenarios.forEach(x => L.push('  Z=' + String(x.Z).padEnd(3) + x.id.padEnd(13) + (x.arithmetic + "  ").padEnd(16) + (x.exposed ? 'EXPOSED' : 'ok')));
    L.push('  X=' + h.X_years + ' (' + h.X_source.split(':')[0].toLowerCase() + '), Y=' + h.Y_years + ' (' + h.Y_source.split(':')[0].toLowerCase() + '). Z is a scenario, not a forecast; no break date is claimed.'); (h.resource_estimates || []).slice(0, 6).forEach(e => L.push('  ' + e.key + ': ' + e.logical_qubits + ' logical qubits, ' + e.toffoli_gates.toExponential(2) + ' Toffoli' + (e.interpolated ? ' (interpolated)' : '') + ' [Roetteler et al. 2017, Table 2]')); L.push(''); });
  if (r.evidence_missing.length) { L.push('', 'not collected:'); r.evidence_missing.forEach(m => L.push('  - ' + m.tool + ': ' + m.would_add)); }
  L.push('', 'signed report: ' + file, 'check it:     pqcheck verify ' + file, 'Limits: the signature proves who produced this file and that it is unedited. It does not prove the findings are true.', '');
  return L.join('\n');
}
async function finish(a, ev, notes, ctx) {
  const sc = ctx.scope, by = a.one('by') || process.env.USER || '';
  let prev = null; if (a.one('previous')) { let pd; try { pd = JSON.parse(fs.readFileSync(a.one('previous'), 'utf8')); } catch (e) { die(a.one('previous') + ' is not JSON'); } if (!pd || pd.format !== R.SIGNED) die(a.one('previous') + ' is not a pqcheck signed report'); prev = require('./lib/chain').fingerprint(pd.report); }
  const missing = ctx.missing || [];
  // The planning constants the CLI can change are passed as settings, so the person-days and months in
  // this report come from the numbers the run actually used, and the printed lines name them.
  const plan = {};
  if (a.has('team')) plan.team = +a.one('team');
  if (a.has('days-per-month')) plan.daysPerMonth = +a.one('days-per-month');
  const rep = R.buildReport(ev, { scope: sc.decl, by, org: a.one('org'), command: ctx.command, previous: prev, missing, pq: ctx.pq || null, web: ctx.web || null, checks: ctx.checks || null, assessment: ctx.assessment || null, settings: plan, secrecyYears: a.has('secrecy-years') ? +a.one('secrecy-years') : undefined, migrationYears: a.has('migration-years') ? +a.one('migration-years') : undefined });
  const k = R.loadKey(a.one('key'), true); if (k.created) console.error('pqcheck: created a new signing key at ' + k.file + ' (keep it private; its key_id is shown by "pqcheck verify")');
  const doc = await R.sign(rep, k.key);
  const out = a.one('out') || ('pqcheck-report-' + rep.generated_at.slice(0, 10) + '.json');
  fs.writeFileSync(out, JSON.stringify(doc, null, 2) + '\n');
  console.log(summary(rep, out, plan)); notes.forEach(n => console.error('note: ' + n));
  return rep.findings.some(f => f.priority === 'P0') ? 1 : 0;
}
async function readInputs(a, files) {
  const out = [];
  for (const f of files) {
    try { out.push({ file: f, r: I.readFile(f, { kind: a.one('kind') }) }); } catch (e) { out.push({ file: f, error: e.message }); }
  }
  return out;
}
async function collect(a, files, scopeCtx, hostOpt, pre) {
  const ev = [], notes = [];
  const inputs = pre || await readInputs(a, files);
  for (const inp of inputs) {
    const f = inp.file;
    if (inp.error) { notes.push(f + ': ' + inp.error); ev.push({ label: path.basename(f), kind: 'unreadable', items: [], notes: [inp.error], sha256: null }); continue; }
    const r = inp.r;
    const fl = filterScope(r.items, scopeCtx.entries, hostOpt, r.kind);
    if (fl.cbom) notes.push(path.basename(f) + ': read as a CBOM, so every asset in it is analysed. A CBOM names the file and line where a scanner found each algorithm, or the asset id it gave it, never a host, so no host scope applies to it; nothing was probed.');
    if (fl.unattr) notes.push(path.basename(f) + ': ' + fl.unattr + ' finding(s) name no host, so they cannot be tied to your scope and were left out. Pass --host NAME if the whole file is about one declared host.');
    if (fl.excluded) notes.push(path.basename(f) + ': ' + fl.excluded + ' finding(s) on hosts outside your declaration were left out (' + [...fl.outHosts].slice(0, 5).join(', ') + (fl.outHosts.size > 5 ? ', ...' : '') + ')');
    ev.push({ label: path.basename(f), kind: r.kind, items: fl.kept, notes: (r.notes || []), bytes: r.bytes, sha256: sha256(r.buf), excluded: fl.excluded, unattributed: fl.unattr });
  }
  return { ev, notes };
}
const dsum = async () => (await D.check());
function missingFrom(dep, used) { return dep.filter(d => !d.found && !used.has(d.id)).map(d => ({ tool: d.id, would_add: d.adds })); }
async function main() {
  const a = args(process.argv.slice(2));
  if (a.unknown.length) die('unknown option' + (a.unknown.length > 1 ? 's ' : ' ') + a.unknown.join(', ') + '. Nothing is ignored silently: "pqcheck help" and each command\'s usage line list the options it takes.');
  // pqcheck-scan, pqcheck-web ... are symlinks to this file: the name they were started under picks the command
  const alias = /^pqcheck-([a-z-]+?)(\.js)?$/.exec(path.basename(process.argv[1] || '')); if (alias && ALIASES.includes(alias[1])) a.pos.unshift(alias[1]);
  let cmd = a.pos.shift();
  // A flag the table accepts but this command never reads used to pass silently: the language flag on the
  // version command printed the version and exited 0, and a repeated --out kept the first and dropped the
  // second. Each command's usage line is its documentation, so a flag outside that line is a usage error.
  if (cmd && CMDS.SUBSET[cmd]) {
    const bad = Object.keys(a.o).filter(k => !CMDS.SUBSET[cmd].has(k));
    if (bad.length) {
      const f = bad[0], who = CMDS.takers(f);
      die('--' + f + ' is not read by "' + cmd + '". ' + (who.length
        ? 'Commands that take it: ' + who.join(', ') + '.'
        : 'No command reads --' + f + '; the local page reads its language from the URL.'));
    }
  }
  const CFG = require('./lib/config'); let cfg; try { cfg = CFG.load(a.one('config')); } catch (e) { die(e.message); }
  if (!['config', 'version', 'help', undefined].includes(cmd)) Object.keys(cfg.values).forEach(k => { if (!a.has(k)) a.o[k] = [String(cfg.values[k])]; });
  if (cmd === 'config') {
    const sub = a.pos.shift(), target = a.one('config') || (a.has('user') ? CFG.userFile() : 'pqcheck.config.json');
    if (sub === 'set') { if (a.pos.length !== 2) die('usage: pqcheck config set KEY VALUE [--user]'); if (a.pos[0] === 'own') die('"own" is not a setting. Declare scope with "pqcheck scope add".'); if (!(a.pos[0] in CFG.KEYS)) die('unknown setting "' + a.pos[0] + '". Known: ' + Object.keys(CFG.KEYS).join(', ')); const cur = fs.existsSync(target) ? CFG.load(target).values : {}; cur[a.pos[0]] = isNaN(+a.pos[1]) || a.pos[1] === '' ? a.pos[1] : +a.pos[1]; CFG.save(target, cur); console.log('set ' + a.pos[0] + ' = ' + a.pos[1] + ' in ' + target); return; }
    console.log('config file: ' + (cfg.file || 'none found') + '   (looked in ./pqcheck.config.json and ' + CFG.userFile() + '; --config FILE to choose)\n'); Object.keys(CFG.KEYS).forEach(k => console.log('  ' + k.padEnd(16) + (k in cfg.values ? String(cfg.values[k]).padEnd(20) : '(not set)'.padEnd(20)) + CFG.KEYS[k]));
    console.log('\nA command-line flag always overrides the file. Scope is never set here: use "pqcheck scope add".');
    // Every planning constant in one place, with its value and where that value came from. These are
    // the numbers behind the effort and exposure lines; none of them is a measurement.
    console.log('\nplanning constants (assumptions, not measurements; changing one changes the output):');
    const CORE = M.core || M;
    CORE.planningRows('en').forEach(p => console.log('  ' + p.key.padEnd(16) + String(p.value).padEnd(8) + p.sourceWord.padEnd(12) + p.label + ' — ' + p.effect));
    return;
  }
  if (!cmd || cmd === 'help' || a.has('help') || a.has('h')) return console.log(HELP);
  if (cmd === 'version' || a.has('version')) return console.log('pqcheck ' + pkg.version + ' (engine ' + M.analyze.VERSION.engine + ', rules ' + M.analyze.VERSION.rules + ') - by Osama Mohamed');
  if (cmd === 'selftest') { const rows = await require('./lib/selftest').run(); rows.forEach(r => console.log(r.status.padEnd(5) + ' ' + r.name + (r.detail ? '\n        ' + r.detail : ''))); const f = rows.filter(r => r.status === 'FAIL').length; console.log('\n' + (f ? f + ' check(s) FAILED. Paste this whole output when you report it.' : 'All checks passed (SKIP means this machine cannot do that part, INFO is context).') + ' Loopback only; nothing was written or sent.'); process.exitCode = f ? 1 : 0; return; }
  if (cmd === 'keygen') { const f = R.keyPath(a.one('key')); if (fs.existsSync(f)) die(f + ' exists; not overwriting'); const k = R.loadKey(a.one('key'), true); console.log('key written to ' + k.file + ' (mode 600)\nkey_id ' + await PQ.keyId(k.key.publicKey)); return; }
  if (cmd === 'scope') {
    const sub = a.pos.shift(), f = a.one('scope') || 'pqcheck-scope.json';
    if (sub === 'add') { if (!a.pos.length) die('usage: pqcheck scope add ENTRY... (domain, host, IPv4 or CIDR)'); const cur = fs.existsSync(f) ? JSON.parse(fs.readFileSync(f, 'utf8')) : S.declaration([], a.one('by') || process.env.USER || ''); let add; try { add = a.pos.map(S.parseEntry); } catch (e) { die(e.message); }
      add.forEach(e => { if (!cur.entries.some(x => x.type === e.type && x.value === e.value)) cur.entries.push(e); }); cur.declared_at = new Date().toISOString(); fs.writeFileSync(f, JSON.stringify(cur, null, 2) + '\n'); console.log(f + ': ' + cur.entries.map(e => e.value).join(', ')); return; }
    if (sub === 'consent') {
      if (a.pos.length !== 1) die('usage: pqcheck scope consent ENTRY [--type owner|observer] [--person NAME --email ADDRESS --note TEXT]   (ENTRY is a domain, host or CIDR already declared with: pqcheck scope add)');
      if (!fs.existsSync(f)) die('no ' + f + '. Declare the entry first: pqcheck scope add ' + a.pos[0]);
      const cur = JSON.parse(fs.readFileSync(f, 'utf8')); let ent; try { ent = S.parseEntry(a.pos[0]); } catch (e) { die(e.message); }
      if (!cur.entries.some(x => x.type === ent.type && x.value === ent.value)) die(ent.value + ' is not declared in ' + f + '. Declare it first: pqcheck scope add ' + ent.value);
      let person = a.one('person'), email = a.one('email'); const note = a.one('note') || '';
      if ((!person || !email) && process.stdin.isTTY) { const rl = require('readline').createInterface({ input: process.stdin, output: process.stderr }), ask = q => new Promise(r => rl.question(q, r));
        console.error('Record who agreed to deep checks on ' + ent.value + '. This is your statement; pqcheck does not verify it. The date is recorded automatically.');
        if (!person) person = await ask('Name of the person who consents: '); if (!email) email = await ask('Their email address: '); rl.close(); }
      let c; try { c = S.makeConsent(ent.value, person, email, note, null, a.one('type') || 'owner'); } catch (e) { die(e.message + (process.stdin.isTTY || !/name is needed|email address is needed/.test(e.message) ? '' : ' (not a terminal: pass --person and --email)')); }
      cur.consent = (cur.consent || []).filter(x => x.entry !== c.entry).concat(c); fs.writeFileSync(f, JSON.stringify(cur, null, 2) + '\n');
      console.log('recorded in ' + f + ': ' + c.person + ' <' + c.email + '> for ' + c.entry + ', ' + (c.kind === 'observer' ? 'as an external observer' : 'as the owner') + ', on ' + c.recorded_at.slice(0, 10) + '\n' + S.CONSENT_NOTE); return; }
    if (sub === 'show') { if (!fs.existsSync(f)) die('no ' + f); const d = JSON.parse(fs.readFileSync(f, 'utf8')); console.log(d.entries.map(e => e.type.padEnd(7) + e.value).join('\n') + '\n' + d.statement + '\n' + ((d.consent || []).length ? 'consent recorded:\n' + d.consent.map(c => '  ' + c.entry + '  ' + S.consentKind(c) + '  ' + c.person + ' <' + c.email + '>  ' + c.recorded_at.slice(0, 10)).join('\n') + '\n' + S.CONSENT_NOTE : 'no consent recorded: host, scan, web and osint --probe refuse every entry until you run: pqcheck scope consent ENTRY')); return; }
    die('usage: pqcheck scope add|consent|show');
  }
  if (cmd === 'dash') {
    if (!a.pos.length) die('usage: pqcheck dash REPORT [MORE_REPORTS...] [--once] [--width N] [--ascii]');
    const D = require('./lib/dash'), CH = require('./lib/chain'), DEPS = require('./lib/deps');
    const build = async () => {
      const docs = a.pos.map(f => { try { return { file: f, doc: JSON.parse(fs.readFileSync(f, 'utf8')) }; } catch (e) { die(f + ': cannot read as JSON'); } });
      const last = docs.reduce((x, y) => (y.doc.report && y.doc.report.generated_at > x.doc.report.generated_at ? y : x));
      if (!last.doc.report) die('not a pqcheck signed report');
      return { file: last.file, color: !process.env.NO_COLOR && (a.has('color') || process.stdout.isTTY), report: last.doc.report, sig: await R.verify(last.doc, {}), deps: await DEPS.check(), liboqs: DEPS.liboqs(), chain: docs.length > 1 ? await CH.check(docs, d => R.verify(d, {})) : null };
    };
    let m = await build();
    const cols = () => +a.one('width') || process.stdout.columns || 80;
    if (a.has('once') || !process.stdout.isTTY) { console.log(D.frame(m, cols(), { ascii: a.has('ascii') })); return; }
    const out = process.stdout, draw = () => out.write('\x1b[H\x1b[2J' + D.frame(m, cols(), { ascii: a.has('ascii') }) + '\n');
    out.write('\x1b[?1049h\x1b[?25l'); draw(); process.stdin.setRawMode(true); process.stdin.resume(); out.on('resize', draw);
    const quit = () => { out.write('\x1b[?25h\x1b[?1049l'); process.stdin.setRawMode(false); process.exit(0); };
    process.stdin.on('data', async k => { const c = String(k); if (c === 'q' || c === '\x03') quit(); if (c === 'r') { m = await build(); draw(); } });
    return new Promise(() => {});
  }
  if (cmd === 'update-check') {
    const U = require('./lib/update'), r = await U.latest(+a.one('timeout') || 8000);
    console.log('installed: ' + pkg.version);
    if (r.status === 'ok') { const c = U.cmp(r.tag, pkg.version); console.log('latest release: ' + r.tag + ' (' + r.published + ')\n' + (c > 0 ? 'A newer release exists: ' + r.url + '\nNothing was downloaded or changed. Check the release checksums, then install it yourself (apt install ./pqcheck_*.deb, or re-run install.sh).' : c === 0 ? 'You are on the latest release.' : 'Your build is newer than the latest published release.')); }
    else { console.log('could not check: ' + r.detail + '. Not an error in your install; nothing was changed.'); if (r.status === 'error') process.exitCode = 4; }
    return;
  }
  if (cmd === 'serve') {
    // The same deep web scan as `web`, driven from a page served on the loopback interface. Nothing is
    // scanned until the declaration and the consent are in the form, which is the same gate the CLI applies.
    const SV = require('./lib/serve');
    const rawPort = a.one('port'), rawLang = a.one('lang');
    if (rawPort != null && (!/^[0-9]{1,5}$/.test(String(rawPort)) || +rawPort > 65535)) die('usage: pqcheck serve [--port N] [--open] [--lang en|ar]   (N is 0-65535; 0 picks a free port)');
    // --lang sets the language the page opens in; the page can still switch. Anything but en or ar is refused
    // here, before a server starts, rather than accepted and quietly served as English.
    if (rawLang != null && rawLang !== 'en' && rawLang !== 'ar') die('usage: pqcheck serve [--lang en|ar]   (the language the page opens in: en or ar; the page can switch afterwards)');
    const s = await SV.start({ port: rawPort == null ? 0 : +rawPort, lang: rawLang || undefined });
    console.log('deep scan page: ' + s.url);
    console.log('bound to 127.0.0.1 only. Open it in a browser on this machine; Ctrl+C stops it.');
    if (a.has('open')) {
      const o = D.which('termux-open') || D.which('xdg-open');
      if (o) { try { require('child_process').spawn(o, [s.url], { stdio: 'ignore', detached: true }).unref(); console.log('opened with ' + require('path').basename(o)); } catch (e) { console.error('could not open it: ' + e.message); } }
      else console.error('no termux-open or xdg-open here: open the URL above yourself.');
    }
    await new Promise(() => {});
  }
  if (cmd === 'report') {
    if (a.pos.length !== 1) die('usage: pqcheck report SIGNED_REPORT [--md] [--out FILE]');
    let d; try { d = JSON.parse(fs.readFileSync(a.pos[0], 'utf8')); } catch (e) { die(a.pos[0] + ': cannot read as JSON'); }
    const v = await R.verify(d, {}); if (!d.report) die('not a pqcheck signed report');
    const fpr = require('./lib/chain').fingerprint(d.report), RN = require('./lib/render'), md = a.has('md') || a.one('format') === 'md';
    const out = a.one('out') || a.pos[0].replace(/\.json$/, '') + (md ? '.md' : '.html');
    fs.writeFileSync(out, md ? RN.md(d, v, fpr) : RN.html(d, v, fpr));
    console.log('wrote ' + out + '  (one file; HTML has no scripts and loads nothing from the network)\nsignature at render time: ' + (v.ok ? 'ok' : 'FAILED, and the page says so'));
    if (!v.ok) process.exitCode = 3; return;
  }
  if (cmd === 'chain' || cmd === 'diff') {
    const CH = require('./lib/chain'), rd = f => { try { return JSON.parse(fs.readFileSync(f, 'utf8')); } catch (e) { die(f + ': cannot read as JSON'); } };
    if (cmd === 'chain') {
      if (a.pos.length < 1) die('usage: pqcheck chain REPORT... (any order)');
      const r = await CH.check(a.pos.map(f => ({ file: f, doc: rd(f) })), d => R.verify(d, {}));
      console.log('attestation chain, ' + a.pos.length + ' report(s)\n'); r.order.forEach((x, i) => console.log('  ' + (i + 1) + '. ' + x.file + '  ' + x.at + '  [' + x.tier + ']  fingerprint ' + x.fp.slice(0, 16) + '  key ' + (x.key_id || '?').slice(0, 12) + '  signature ' + (x.ok ? 'ok' : 'FAILED')));
      console.log(r.ok ? '\nCHAIN OK: every signature verifies and each report names the fingerprint of the one before it.\nThis shows the files are linked and unedited. It does not show nothing was left out: a report can be dropped from the line before the first one you hold.' : '\nCHAIN BROKEN:'); r.problems.forEach(p => console.log('  - ' + p));
      if (new Set(r.order.map(x => x.tier)).size > 1) console.log('\nThis chain mixes tiers: public-view reports are not authorised assessments and declared-scope reports are. Read each link by its own label.');
      if (!r.ok) process.exitCode = 3; return;
    }
    if (a.pos.length !== 2) die('usage: pqcheck diff OLD NEW');
    const [o, n] = a.pos.map(rd), [vo, vn] = [await R.verify(o, {}), await R.verify(n, {})];
    console.log('signature: old ' + (vo.ok ? 'ok' : 'FAILED') + ', new ' + (vn.ok ? 'ok' : 'FAILED') + (vo.ok && vn.ok ? '' : '   (the comparison still runs; do not rely on it)'));
    if (!o.report || !n.report) die('both files must be pqcheck signed reports');
    console.log('new report supersedes old: ' + (n.report.supersedes === CH.fingerprint(o.report) ? 'yes (fingerprint matches)' : n.report.supersedes ? 'NO, it names a different report' : 'not stated'));
    const tr = x => x.assessment === 'public-view' ? 'public view (not authorised)' : 'declared scope'; console.log('tier: old ' + tr(o.report) + ', new ' + tr(n.report) + (tr(o.report) !== tr(n.report) ? '   (different tiers: the two reports looked at different amounts, so a difference may only reflect that)' : ''));
    const d = CH.diff(o.report, n.report); console.log('from ' + d.from.count + ' findings (' + d.from.generated_at + ') to ' + d.to.count + ' (' + d.to.generated_at + '). Added ' + d.added.length + ', removed ' + d.removed.length + ', changed ' + d.changed.length + '.\n');
    d.added.forEach(f => console.log('  + ' + f.asset + ' [' + f.type + '] ' + f.status + ' ' + f.priority + '  ' + (f.where || []).join(', ')));
    d.removed.forEach(f => console.log('  - ' + f.asset + ' [' + f.type + '] ' + f.status + ' ' + f.priority + '  ' + (f.where || []).join(', ')));
    d.changed.forEach(c => console.log('  ~ ' + c.asset + '  ' + Object.entries(c.fields).map(([k, v]) => k + ': ' + JSON.stringify(v[0]) + ' -> ' + JSON.stringify(v[1])).join('; ')));
    if (a.has('json')) fs.writeFileSync(a.one('out') || 'pqcheck-diff.json', JSON.stringify(d, null, 2) + '\n'); return;
  }
  if (cmd === 'look') {
    if (a.pos.length !== 1) die('usage: pqcheck look DOMAIN   (public view of one domain name; see "pqcheck help")');
    const LK = require('./lib/look'); let r;
    // The flag is checked before anything is announced or contacted, so a bad --ca stops the run at once.
    const ca = caOption(a);
    console.error('PUBLIC VIEW of ' + a.pos[0] + ': not an authorised assessment. At most ' + LK.CEILING + ' network operations, one per second, one name. Nothing is crawled, enumerated or probed beyond that.');
    try { r = await LK.look(a.pos[0], { log: m => console.error('  ' + m), ca }); } catch (e) { die(e.message); }
    const nReq = r.requests_to_host, scope = S.declaration([S.parseEntry(r.name)], '', true);
    scope.statement = LK.STATEMENT(nReq); scope.assessment = 'public-view'; scope.authorised = false; delete scope.inline;
    const items = r.items.map(i => Object.assign({ where: r.name + ':443' }, i));
    const notes = r.notes.slice(); notes.unshift(r.operations + ' network operations in this run (' + (r.operations - nReq) + ' DNS queries, ' + nReq + ' requests to the host), at least ' + r.min_gap_ms + ' ms apart');
    const ev = [{ label: 'public-view:' + r.name, kind: 'tahsin-probe', items, notes, sha256: null }];
    process.exitCode = await finish(a, ev, [], { scope: { decl: scope, entries: scope.entries }, command: 'look ' + r.name, missing: [], pq: r.pq ? [r.pq] : [], checks: r.checks, web: r.web, assessment: 'public-view' }); return;
  }
  if (cmd === 'repo') {
    if (a.pos.length !== 1) die('usage: pqcheck repo PATH [--hours-per-site N] [--list] [--include-vendored] [--out counts.json]');
    if (!fs.existsSync(a.pos[0]) || !fs.statSync(a.pos[0]).isDirectory()) die(a.pos[0] + ' is not a directory');
    const r = require('./lib/repo').scan(a.pos[0], { hoursPerSite: a.has('hours-per-site') ? +a.one('hours-per-site') : null, includeVendored: a.has('include-vendored') });
    console.log('pqcheck repo ' + r.root + '  (' + r.source_files_read + ' source files read of ' + r.files_walked + ' walked)\n');
    r.families.forEach(x => console.log('  ' + x.family.padEnd(6) + String(x.call_sites).padStart(5) + ' code call sites   (tests ' + x.by_category.test + ', docs/comments ' + x.by_category.docs + ', data-like ' + x.by_category.data + ')' + (x.examples.length ? '   e.g. ' + x.examples.slice(0, 2).join(', ') : '')));
    if (a.has('list')) r.families.forEach(x => x.locations.forEach(l => console.log('    ' + x.family.padEnd(6) + l.at + '  [' + l.category + '] (' + l.matches + ')  ' + l.text)));
    console.log('  CODE call sites: ' + r.totals.code + '   not counted: tests ' + r.totals.test + ', docs/comments ' + r.totals.docs_and_comments + ', data-like ' + r.totals.data_like + (r.vendored_included ? '   (vendored/generated INCLUDED)' : '   (vendored/generated directories skipped)') + '\n  limit: sorted by path and line shape, not parsed; a string inside real code can still count as code. ' + r.certificate_count + ' certificates in ' + r.certificates.length + ' files');
    r.dependencies.forEach(d => console.log('  deps  ' + d.file + ': ' + d.libraries.join(', ')));
    console.log('\nmethod: ' + r.method + '\neffort: ' + r.effort.note + (r.effort.total_hours != null ? '\n  ' + r.effort.total_hours + ' hours' : '') + '\nwould sharpen: ' + r.would_sharpen.join('; ') + '\nThis output is unsigned counts, not a signed report.');
    if (a.one('out')) fs.writeFileSync(a.one('out'), JSON.stringify(r, null, 2) + '\n');
    return;
  }
  if (cmd === 'doctor') { const d = await dsum(); console.log('pqcheck ' + pkg.version + ' on node ' + process.version + ' (' + process.platform + ')\n'); d.forEach(t => console.log((t.found ? 'found    ' : 'missing  ') + t.id.padEnd(12) + (t.found ? (t.version || t.path) : 'would add: ' + t.adds))); console.log('\nTahsin runs without any of these. Each one adds evidence; none is bundled or required.'); return; }
  if (cmd === 'verify') {
    const f = a.pos[0]; if (!f) die('usage: pqcheck verify REPORT [--inputs FILE...]'); let doc; try { doc = JSON.parse(fs.readFileSync(f, 'utf8')); } catch (e) { die('cannot read ' + f); }
    const r = await R.verify(doc, { inputs: a.all('inputs').concat(a.has('inputs') ? a.pos.slice(1) : []), trustKeyId: a.one('trust-key-id') });
    r.checks.forEach(c => console.log((c.ok ? 'ok    ' : 'FAIL  ') + c.name.padEnd(20) + c.detail)); console.log(r.ok ? '\nVALID. key_id ' + r.key_id + '\n' + r.self_signed_note + '\nThis proves who signed it and that it is unedited. It does not prove the findings are true.' : '\nNOT VALID'); process.exit(r.ok ? 0 : 3);
  }
  if (cmd === 'export') {
    if (a.one('to') !== 'msf') die('usage: pqcheck export --to msf REPORT [--format rc|xml] [--out FILE]'); const f = a.pos[0]; if (!f) die('give the signed report to export'); const doc = JSON.parse(fs.readFileSync(f, 'utf8'));
    const v = await R.verify(doc); if (!v.ok) die('the report does not verify; refusing to export it into another tool'); const fmt = a.one('format') || 'rc';
    const txt = fmt === 'xml' ? msf.xmlExport(doc.report) : msf.resourceScript(doc.report, a.one('workspace')); const out = a.one('out') || ('pqcheck-msf.' + fmt); fs.writeFileSync(out, txt);
    return console.log('wrote ' + out + '\n' + (fmt === 'xml' ? 'load with: db_import ' + out : 'load with: msfconsole -q -r ' + out));
  }
  if (cmd === 'import') {
    if (!a.pos.length && !(a.one('from') === 'msf' && a.has('workspace'))) die('usage: pqcheck import FILE... [--host NAME]   |   pqcheck import --from msf FILE.xml   |   pqcheck import --from msf --workspace NAME');
    let files = a.pos.slice(), tmp = null;
    if (a.one('from') === 'msf' && a.has('workspace')) {
      const mc = D.which('msfconsole'); if (!mc) die('msfconsole is not installed. Run in Metasploit: db_export -f xml workspace.xml and give that file to pqcheck import.');
      const w = a.one('workspace'); if (!/^[A-Za-z0-9_.-]{1,40}$/.test(w)) die('bad workspace name'); tmp = path.join(require('os').tmpdir(), 'pqcheck-msf-' + process.pid + '.xml');
      await new Promise((res, rej) => require('child_process').execFile(mc, ['-q', '-x', 'workspace ' + w + '; db_export -f xml ' + tmp + '; exit'], { timeout: 300000 }, e => e ? rej(e) : res())).catch(e => die('msfconsole export failed: ' + e.message)); files.push(tmp);
    }
    // Read the files before asking for a declaration: a CBOM is analysed on its own evidence, so a run
    // that imports only CBOMs needs no host declaration at all. Any other input still does.
    const pre = await readInputs(a, files);
    // A document that claims the older IBM CBOM dialect and cannot be read in it stops here with the
    // sentence that names what is wrong, rather than asking for a host declaration it does not need or
    // writing a report whose asset list is empty because nothing could be read.
    for (const x of pre) {
      const notes = (x.r && x.r.notes) || [];
      const note = notes.find(n => /^parser error: cbom-1\.0-/.test(n)) || (x.error && /cbom-1\.0-/.test(x.error) ? 'parser error: ' + x.error : '');
      if (note) die(path.basename(x.file) + ': ' + M.report.issueText(note.replace(/^parser error: /, ''), 'en') + ' No report was written.');
      // A file the reader refused outright (truncated or corrupt JSON, XML it has no reader for, binary
      // input, a file that looks like it carries a secret, an over-size structured document) stops here
      // with the parser's own sentence. It used to fall through to the scope check and tell the operator
      // to declare a host for a document that needs none, hiding the real reason.
      if (x.r && x.r.failed) {
        const code = (notes.find(n => /^parser error: /.test(n)) || '').replace(/^parser error: /, '') || 'read-failed';
        die(path.basename(x.file) + ': ' + M.report.issueText(code, 'en') + ' Nothing was read, so no report was written.');
      }
    }
    const cbomOnly = pre.length > 0 && pre.every(x => x.r && x.r.kind === 'cbom');
    const sc = loadScope(a, !cbomOnly);
    const { ev, notes } = await collect(a, files, sc, a.one('host'), pre); if (tmp) { try { fs.unlinkSync(tmp); } catch (e) {} }
    const dep = await dsum(); process.exitCode = await finish(a, ev, notes, { scope: sc, command: 'import ' + a.pos.map(p => path.basename(p)).join(' '), missing: [] }); return;
  }
  if (cmd === 'host') { if (a.pos.length !== 1) die('usage: pqcheck host NAME'); }
  let isWeb = false; if (cmd === 'web') { isWeb = true; cmd = 'host'; if (a.pos.length !== 1) die('usage: pqcheck web DOMAIN [--ports 443] [--http] [--max-pages 50] [--delay-ms 500] [--ignore-robots] [--no-paths] [--check-ports] [--md FILE]'); }
  if (cmd === 'scan' || cmd === 'osint' || cmd === 'host') {
    const sc = loadScope(a, true), probe = require('./lib/probe'); let hosts = [], notes = [], osintEv = [];
    if (cmd === 'scan' || cmd === 'host') {
      if (!a.pos.length && !a.has('import')) die('usage: pqcheck scan TARGET... (host, name or CIDR inside your declared scope)');
      for (const t of a.pos) { if (!S.covers(sc.entries, t)) die(t + ' is not inside your declared scope. Tahsin only touches what you declared. Add it with: pqcheck scope add ' + t); try { /\/\d/.test(t) ? hosts.push(...S.expand(S.parseEntry(t).value, +(a.one('max-hosts') || 256))) : hosts.push(t.toLowerCase()); } catch (e) { die(e.message); } }
    } else {
      const dom = (a.pos[0] || '').toLowerCase(); if (!dom) die('usage: pqcheck osint DOMAIN [--probe]'); if (!S.covers(sc.entries, dom)) die(dom + ' is not inside your declared scope');
      const O = require('./lib/osint'); let names; try { names = await O.ctNames(dom); } catch (e) { die('Certificate Transparency lookup failed: ' + e.message + ' (this step needs internet access; nothing else was done)'); }
      console.log('Certificate Transparency: ' + names.length + ' name(s) under ' + dom); names.slice(0, 40).forEach(n => console.log('  ' + n.name.padEnd(48) + n.certificates + ' cert(s), last expiry ' + (n.latest_not_after || '?').slice(0, 10)));
      osintEv = [{ label: 'ct:' + dom, kind: 'ct-names', items: [], notes: ['CT names found: ' + names.length, 'names (first 200): ' + names.slice(0, 200).map(n => n.name).join(' ')], sha256: null }];
      if (a.has('probe')) { for (const n of names) { if (n.name.includes('*')) continue; if (await O.staysInside(n.name, dom)) hosts.push(n.name); else notes.push(n.name + ' skipped: its CNAME leaves your domain, so the endpoint is not yours'); } notes.push('probed names were not checked for the address being yours; a name inside your domain that points at a provider is probed through your own name only'); }
    }
    { const targets = cmd === 'osint' ? [a.pos[0].toLowerCase()] : a.pos.map(t => t.toLowerCase()), used = new Map();
      for (const t of targets) { const cs = S.consentFor(sc.decl, t); if (!cs.length) die('no consent is recorded for ' + t + '. Deep checks (' + (isWeb ? 'web' : cmd) + ') contact the host in ways a public visitor would not, so pqcheck needs the operator\'s recorded declaration first:\n  pqcheck scope add ' + t + '\n  pqcheck scope consent ' + t + '   (asks for the consenting person\'s name and email)\nThis records your statement and does not verify it.' + (require('net').isIP(t) ? '' : ' For a quick look at a domain you have no consent for, use: pqcheck look ' + t)); cs.forEach(c => used.set(c.entry + '|' + c.person, c)); }
      if (targets.length) {
        const recs = [...used.values()], rows = S.scopeRows(sc.decl), kinds = new Set(recs.map(c => S.consentKind(c)));
        sc.decl = Object.assign({}, sc.decl, { consent: recs, statement: S.consentStatement(recs), rows });
        // An external observer consent covers what anyone outside can see. A port scan is not that, so
        // it is refused rather than quietly dropped: a silent skip would leave a report that looks like
        // a clean scan of ports nobody was allowed to touch.
        const observer = kinds.has('observer');
        if (observer && !isWeb && (cmd === 'scan' || cmd === 'host' || (cmd === 'osint' && a.has('probe')))) die('this entry is declared with an external observer consent, which covers only what anyone outside can see: no port scan. Refusing rather than scanning ports the consent does not cover.\n  the same look without ports:  pqcheck web ' + targets[0] + '\n  or, if the domain is yours:   pqcheck scope consent ' + targets[0] + ' --type owner --person NAME --email ADDRESS');
        if (observer && isWeb && a.has('check-ports')) { delete a.o['check-ports']; console.error('external observer consent: the port scan is not run, whatever --check-ports says'); }
      } }
    const ports = (a.one('ports') || '443').split(',').map(Number).filter(p => p > 0 && p < 65536);
    const ca = caOption(a);
    let ev = osintEv.slice(); let pqRes = [], chkRes = [], webRes = null;
    if (isWeb) { const W = require('./lib/web'), host0 = hosts[0], port0 = +(a.one('ports') || (a.has('http') ? 80 : 443)); if (!host0) die('nothing to crawl'); const origin = (a.has('http') ? 'http' : 'https') + '://' + host0 + ((a.has('http') ? port0 === 80 : port0 === 443) ? '' : ':' + port0);
      console.error('crawling ' + origin + ' (GET only; max ' + (a.one('max-pages') || 50) + ' pages, ' + (a.one('delay-ms') || 500) + ' ms between requests; robots.txt ' + (a.has('ignore-robots') ? 'IGNORED by your flag' : 'obeyed') + ') ...');
      webRes = await W.scan(origin, { maxPages: +(a.one('max-pages') || 50), delayMs: +(a.one('delay-ms') || 500), ignoreRobots: a.has('ignore-robots'), paths: !a.has('no-paths'), timeout: +(a.one('timeout') || 6000), ca, ports: a.has('check-ports') ? [21, 22, 23, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8081, 8443, 9200, 27017] : null }); webRes.not_covered = W.NOT_COVERED; webRes.dns_checks.concat(webRes.port_checks).forEach(c => c.where = host0); chkRes.push(...webRes.dns_checks, ...webRes.port_checks); }
    if (hosts.length) { console.error('probing ' + hosts.length + ' host(s) on port(s) ' + ports.join(',') + ' ...'); const res = await probe.probeHosts(hosts, ports, { timeout: +(a.one('timeout') || 4000), ca, warnDays: a.has('expiry-warn-days') ? +a.one('expiry-warn-days') : undefined, maxChain: a.has('max-chain') ? +a.one('max-chain') : undefined }); const items = []; const pn = []; let open = 0;
      res.forEach(r => { if (r.pq) pqRes.push(r.pq); if (r.checks) chkRes.push(...r.checks); if (!r.closed) open++; r.items.forEach(i => items.push(i)); r.notes.forEach(n => pn.push(n)); }); pn.unshift(open + ' of ' + res.length + ' host:port pair(s) answered'); ev.push({ label: 'tahsin-probe', kind: 'tahsin-probe', items, notes: [...new Set(pn)].slice(0, 30), sha256: null }); }
    if (a.has('import')) { const c = await collect(a, a.all('import'), sc, a.one('host')); ev.push(...c.ev); notes.push(...c.notes); }
    if (!ev.length) die('nothing to report');
    const dep = await dsum(); process.exitCode = await finish(a, ev, notes, { scope: sc, command: cmd + ' ' + a.pos.join(' '), missing: missingFrom(dep, new Set()), pq: pqRes, checks: chkRes, web: webRes }); return;
  }
  die('unknown command "' + cmd + '". Try: pqcheck help');
}
main().catch(e => { console.error('pqcheck: ' + (e && e.message || e)); process.exit(2); });
