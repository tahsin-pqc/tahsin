// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// One language per output: no Arabic in an English report, no English sentence in an Arabic one.
// The tool has two array conventions - labels are [ar, en], rule text is [en, ar] - so every
// consumer must index the right one. These tests pin the convention down for each kind of field.
const { M } = require('./helpers');
const assert = require('assert');
const AR = /[\u0600-\u06FF]/;
const SAMPLE = ['DES-CBC3-SHA', 'TLSv1.0', 'SHA1', 'HMAC-SHA1', 'ECDHE-RSA-AES128-GCM-SHA256',
  'rsaEncryption 2048', 'sha256WithRSAEncryption', 'X25519MLKEM768', 'AES-256-GCM', 'Frobnicate-9'].join('\n');
const mk = (extra) => M.analyze.analyze(Object.assign({ sources: [{ label: 'scan.txt', text: SAMPLE }] }, extra || {}));
const text = h => h.replace(/<[^>]+>/g, ' ').replace(/https?:\/\/\S+/g, ' ').replace(/&[a-z]+;/g, ' ').replace(/\s+/g, ' ');

let n = 0; const t = (name, fn) => { fn(); n++; console.log('ok', name); };

t('every per-asset reason is [Arabic, English] with the right language in each slot', () => {
  const a = mk();
  let seen = 0;
  a.list.forEach(g => {
    if (g.prWhy) {
      seen++;
      assert.ok(AR.test(g.prWhy[0]), g.text + ': Arabic reason at index 0 - ' + g.prWhy[0].slice(0, 40));
      assert.ok(!AR.test(g.prWhy[1]), g.text + ': no Arabic in the English reason');
      assert.ok(/[A-Za-z]{4}/.test(g.prWhy[1]), g.text + ': English reason at index 1');
    }
    assert.ok(AR.test(g.gain.ar.join(' ')), g.text + ': Arabic gain');
    assert.ok(!AR.test(g.gain.en.join(' ')), g.text + ': English gain has no Arabic');
    assert.ok(/[A-Za-z]{4}/.test(g.gain.en.join(' ')), g.text + ': English gain present');
  });
  assert.ok(seen >= 4, 'the sample produces reason lines to check');
});

t('rule text stays [English, Arabic] because the report indexes it that way', () => {
  const a = mk();
  a.list.forEach(g => (g.rules || []).forEach(r => {
    assert.ok(!AR.test(r.fix[0]) && AR.test(r.fix[1]), g.text + ': fix is [en, ar]');
    assert.ok(!AR.test(r.why[0]) && AR.test(r.why[1]), g.text + ': why is [en, ar]');
  }));
});

t('the English report and exec summary carry no Arabic, and the Arabic ones carry no English sentences', () => {
  const a = mk({ org: 'Bank' });
  const en = text(M.report.report(a, 'en', '2026-12-03'));
  const ar = text(M.report.report(a, 'ar', '2026-12-03'));
  assert.ok(!AR.test(en), 'English report has no Arabic characters');
  // Citations keep their English titles on purpose, so the Arabic side is checked against this
  // tool's own English wording rather than against English words in general.
  const OWN = ['At-risk or broken', 'At-risk assets', 'P0 now', 'P1 urgent', 'Migrated / need', 'Quantum-vulnerable',
    'Broken/obsolete', 'Needs review', 'Default order', 'From the data set', 'If this asset falls', 'Exposed under',
    'Not in this tool', 'Planning aid', 'Executive summary', 'Unique assets', 'Hybrid in transition'];
  OWN.forEach(x => assert.ok(ar.indexOf(x) < 0, 'Arabic report leaks English wording: ' + x));
  const enX = text(M.report.exec(a, 'en', '2026-12-03'));
  const arX = text(M.report.exec(a, 'ar', '2026-12-03'));
  assert.ok(!AR.test(enX), 'English exec summary has no Arabic characters');
  OWN.forEach(x => assert.ok(arX.indexOf(x) < 0, 'Arabic exec summary leaks English wording: ' + x));
});

t('migrated is a whole number of assets and hybrid is reported on its own', () => {
  const a = mk();
  assert.strictEqual(a.migrated, a.counts.pqc, 'migrated counts PQC assets only');
  assert.ok(Number.isInteger(a.migrated), 'migrated is an integer');
  const h = text(M.report.report(a, 'en', '2026-12-03'));
  assert.ok(/Migrated \/ need migration/.test(h), 'migrated / need card');
  if (a.counts.hybrid) assert.ok(/Hybrid in transition/.test(h), 'hybrid has its own card');
});

t('P0 and P1 are separate numbers, and the exposed count is labelled as a Mosca assumption', () => {
  const a = mk();
  const h = text(M.report.report(a, 'en', '2026-12-03'));
  assert.ok(!/P0 now \/ P1 urgent/.test(h), 'no "P0 now / P1 urgent" ratio label');
  assert.ok(/P0 now/.test(h) && /P1 urgent/.test(h), 'both priorities labelled');
  assert.ok(/Exposed under the Mosca assumptions/.test(h), 'exposed count labelled as an assumption');
  assert.ok(/planning numbers you set in step 2/.test(h), 'no placeholder wording');
  assert.ok(!/placeholder/i.test(h), 'no placeholder wording anywhere in the report');
});

console.log('# ' + n + ' bilingual tests passed');
