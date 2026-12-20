// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Two gates for the numbers Tahsin uses to plan rather than to measure.
//
// 1. Every planning constant is declared, with a source, in the one table (src/core.js PLANNING).
//    A constant added to DEFAULTS without a row there fails here, so a new assumption cannot ship
//    unlabelled and unsourced.
// 2. Every number the command line prints that came from such a constant says so on the line it
//    prints. This runs the real CLI on a real fixture and reads the lines it produced, because the
//    defect this guards against was a number that read as a measurement.
const test = require('node:test'), assert = require('node:assert'), fs = require('fs'), os = require('os'), path = require('path'), { spawnSync } = require('child_process');
const root = path.join(__dirname, '..');
const CORE = require('../src/core.js');
const A = require('../src/index.js').analyze.analyze;
const SRC = f => fs.readFileSync(path.join(root, f), 'utf8');

const flat = o => Object.keys(o).reduce((a, k) => a.concat(o[k] && typeof o[k] === 'object' ? Object.keys(o[k]).map(x => k + '.' + x) : [k]), []);

test('every planning constant has a row with a declared source, in both languages', () => {
  const rows = CORE.PLANNING;
  assert.ok(Array.isArray(rows) && rows.length >= 7, 'the planning table exists');
  const keys = rows.map(r => r.key);
  assert.equal(new Set(keys).size, keys.length, 'no duplicate rows: ' + keys.join(', '));
  rows.forEach(r => {
    assert.ok(r.source in CORE.SRC, r.key + ' declares a source the tool can print (' + r.source + ')');
    assert.equal(typeof r.value, 'number', r.key + ' has a numeric default');
    ['ar', 'en', 'effectAr', 'effectEn'].forEach(f => assert.ok(String(r[f] || '').trim().length > 3, r.key + ' has ' + f));
    const row = CORE.planningRows('en').find(x => x.key === r.key);
    assert.ok(row.sourceWord && row.sourceWord.length, r.key + ' prints the word for its source');
  });
  // The defaults are derived from the table, so the two cannot drift apart.
  flat(CORE.DEFAULTS).forEach(k => assert.ok(keys.includes(k), 'DEFAULTS.' + k + ' is a planning constant with no row in PLANNING'));
  keys.forEach(k => assert.ok(flat(CORE.DEFAULTS).includes(k), 'PLANNING.' + k + ' is not in DEFAULTS, so nothing reads it'));
});

test('no planning constant is hard-coded in the analysis: the months formula reads the setting', () => {
  const src = SRC('src/analyze.js');
  assert.match(src, /st\.daysPerMonth/, 'the months formula uses the editable setting');
  assert.ok(!/2 \* days \/ \(st\.team \* 18\)/.test(src), 'the old hard-coded 18 is gone');
  // The analyzer takes the value from settings and normalises it, like team and rate.
  assert.match(src, /st\.daysPerMonth = Math\.round\(num\(st\.daysPerMonth/, 'the setting is normalised with a bounded range');
  // Changing it changes the answer: same input, different productive days per month, different months.
  const one = { sources: [{ label: 'x', text: 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256', life: 10, sens: 'high' }] };
  const a = A(Object.assign({ daysPerMonth: 18 }, one));
  const b = A(Object.assign({ daysPerMonth: 4 }, one));
  assert.ok(a.days > 0 && b.days === a.days, 'person-days are the same input to both runs');
  assert.notEqual(a.months, b.months, 'months follow the productive days per month: ' + a.months + ' vs ' + b.months);
  assert.equal(A(Object.assign({ daysPerMonth: 0 }, one)).st.daysPerMonth, 1, 'a value below the range is clamped, like team and rate');
  assert.equal(A(Object.assign({ daysPerMonth: 'many' }, one)).st.daysPerMonth, CORE.DEFAULTS.daysPerMonth, 'a value that is not a number falls back to the declared default');
});

test('every assumption-derived number the CLI prints carries its label', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'pqcheck-plan-'));
  const env = Object.assign({}, process.env, { PQCHECK_KEY: path.join(tmp, 'key.json'), NO_COLOR: '1' });
  const r = spawnSync(process.execPath, [path.join(root, 'cli/main.js'), 'import', path.join(root, 'cli/test/fixtures/tls12-server.pcap'), '--own', '10.0.0.9', '--out', 'r.json'], { cwd: tmp, env, encoding: 'utf8' });
  assert.ok([0, 1].includes(r.status), 'the CLI ran: ' + r.stderr);
  const lines = r.stdout.split('\n');

  const readiness = lines.filter(l => /^readiness:/.test(l));
  assert.equal(readiness.length, 1, 'exactly one readiness line');
  assert.match(readiness[0], /\(internal indicator: migrated \/ need migration\)/, 'the readiness percentage is labelled in the report\'s own words');
  // The defect this guards: a bare percentage that a reader takes for a measurement.
  lines.forEach(l => { if (/\breadiness:/.test(l)) assert.ok(!/^\s*readiness: \d+%?\s*$/.test(l), 'no bare readiness percentage: ' + l); });

  const effort = lines.filter(l => /^effort:/.test(l));
  assert.equal(effort.length, 1, 'exactly one effort line');
  assert.match(effort[0], /planning assumptions, not benchmarks/, 'person-days say they are assumptions');
  assert.match(effort[0], /productive days\/month/, 'the effort line names the days-per-month constant it used');
  assert.match(effort[0], /days per asset type \(/, 'the effort line names the per-asset constants it used');

  const planning = lines.filter(l => /^planning constants:/.test(l));
  assert.equal(planning.length, 1, 'exactly one planning-constants line');
  assert.match(planning[0], /assumption, not a measurement/, 'the constants line says what they are');
  assert.match(planning[0], /changing any of them changes the numbers above/, 'and says that changing them changes the output');

  // The exposure block already labelled X, Y and Z; keep that, since it is the same claim.
  assert.match(r.stdout, /X=\d+ \(assumption\), Y=\d+ \(assumption\)\. Z is a scenario, not a forecast/, 'the exposure line keeps its labels');

  // And the constants themselves, with their sources, are one command away.
  const c = spawnSync(process.execPath, [path.join(root, 'cli/main.js'), 'config'], { cwd: tmp, env, encoding: 'utf8' });
  assert.equal(c.status, 0, c.stderr);
  CORE.PLANNING.forEach(p => {
    const row = c.stdout.split('\n').find(l => new RegExp('^\\s+' + p.key.replace('.', '\\.') + '\\s').test(l));
    assert.ok(row, 'pqcheck config lists ' + p.key);
    assert.match(row, new RegExp('\\b' + (p.source === 'your input' ? 'your input' : 'assumption') + '\\b'), p.key + ' prints its source');
  });
});

test('the constants are listed in docs/planning-constants.md, and the page cannot drift', () => {
  const doc = SRC('docs/planning-constants.md');
  CORE.PLANNING.forEach(r => {
    const row = doc.split('\n').find(l => l.startsWith('| `' + r.key + '` |'));
    assert.ok(row, 'docs/planning-constants.md lists ' + r.key);
    assert.ok(row.includes('| ' + r.value + ' |'), r.key + ' shows its default value');
    assert.ok(row.includes(r.source === 'your input' ? 'your input' : 'assumption'), r.key + ' shows its source');
  });
  assert.match(doc, /Changing any of them changes the output/, 'the page says changing a constant changes the output');
});

test('days_per_month is optional in a v2 report: it verifies without it, and the CLI does not invent it', async () => {
  const R = require('../cli/lib/report'), PL = require('../cli/lib/planlines');
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'pqcheck-opt-'));
  const env = Object.assign({}, process.env, { PQCHECK_KEY: path.join(tmp, 'key.json'), NO_COLOR: '1' });
  const run = args => spawnSync(process.execPath, [path.join(root, 'cli/main.js'), ...args], { cwd: tmp, env, encoding: 'utf8' });
  const r = run(['import', path.join(root, 'cli/test/fixtures/tls12-server.pcap'), '--own', '10.0.0.9', '--out', 'a.json']);
  assert.ok([0, 1].includes(r.status), r.stderr);

  const file = path.join(tmp, 'a.json');
  const doc = JSON.parse(fs.readFileSync(file, 'utf8'));
  assert.equal(doc.report.format, 'tahsin-report/2', 'the format is unchanged');
  assert.equal(typeof doc.report.analysis.assumptions.days_per_month, 'number', 'the report records the productive days per month it used');
  assert.match(PL.effortLine(doc.report.analysis, null), /\d+ productive days\/month/, 'and the line prints it');

  delete doc.report.analysis.assumptions.days_per_month;
  const k = R.loadKey(path.join(tmp, 'key.json'), false);
  const older = await R.sign(doc.report, k.key);
  const olderFile = path.join(tmp, 'older.json');
  fs.writeFileSync(olderFile, JSON.stringify(older, null, 2) + '\n');
  const v = run(['verify', olderFile]);
  assert.equal(v.status, 0, 'a v2 report without days_per_month still verifies: ' + v.stdout + v.stderr);
  assert.match(v.stdout, /tahsin-report\/2/, 'and it is read as v2: ' + v.stdout);

  const line = PL.effortLine(older.report.analysis, null);
  assert.match(line, /person-days/, 'the person-days are still printed');
  assert.match(line, /NOT RECORDED in this report/, 'and the missing days are named, not filled with a default');
  assert.ok(!/18 productive days\/month/.test(line), 'the line does not print a value the report never used');
  assert.match(PL.constantsLine(older.report.analysis, null), /productive days per month \(not recorded in this report\)/, 'the constants line says the same');
});
