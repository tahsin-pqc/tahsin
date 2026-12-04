// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The deterministic explainer (src/explain.js). These are the four assertions the feature is worth
// having for: it names exactly the rules that fired and no others, every number in the sentence is a
// field the engine produced, the two languages carry the same facts, and an asset with no rules gets a
// sentence that says so instead of an empty string.
const test = require('node:test'), assert = require('node:assert');
const { M, read } = require('./helpers');

const run = (text, extra) => M.analyze.analyze({ sources: [Object.assign({ label: 't', items: [{ text }], mode: 'text' }, extra || {})] });
const one = (text, extra) => { const a = run(text, extra); return { a, g: a.list[0], st: a.st, e: M.explain.asset(a.list[0], a.st) }; };
const digits = s => String(s).match(/\d+/g) || [];
const ARABIC = /[\u0600-\u06FF]/;

// One asset per shape the engine can produce: vulnerable key exchange, weak key, weak hash, MAC,
// OK, pre-standard name only, hybrid, no rule at all, a cipher suite ranked by its weakest part, a
// final standard, and a signature.
const ASSETS = ['RSA-2048', 'RSA-1024', 'SHA-1', 'HMAC-SHA1', 'AES-256-GCM', 'Kyber768', 'X25519Kyber768', 'Frobnicate-9', 'TLS_RSA_WITH_3DES_EDE_CBC_SHA', 'ML-KEM-768', 'ECDSA-P256'];

// Every rule name the engine can print, read out of the engine itself rather than copied here: each
// probe is classified and the names come back from the rule objects. A probe that stops producing its
// rule fails the first test below instead of quietly weakening the others.
const PROBES = ['RSA-2048', 'ECDSA-P256', 'FFDHE-2048', 'ElGamal', 'DSA-1024', 'HMAC-MD5', 'MD5', 'SHA-1', 'ssh-rsa', 'ssh-dss', 'JWT none', '3DES', 'DES', 'TLSv1.0', 'AES-128', 'AES-256-GCM', 'TLSv1.2', 'Kyber768', 'ML-KEM-768', 'HMAC-SHA1', 'HMAC-SHA-256'];
const NAMES = {};
PROBES.forEach(p => (M.core.classify(p).rules || []).forEach(r => { NAMES[r.id] = r.name; }));

test('every rule the engine can emit has a name and an Arabic name', () => {
  ['rsa', 'ecc', 'dh', 'elgamal', 'dsa', 'hmacmd5', 'md5', 'sha1', 'sshrsa', 'sshdss', 'jwtnone', 'des3', 'des', 'tlsold', 'aes128', 'aes', 'tls', 'pqcpre', 'pqc'].forEach(id => {
    assert.ok(NAMES[id], 'no probe produced rule ' + id + ': the probe list in this test needs updating');
    assert.ok(M.explain.AR[id], 'rule ' + id + ' has no Arabic name in src/explain.js');
  });
});

test('the explanation names exactly the rules that fired', () => {
  ASSETS.forEach(name => {
    const { g, e } = one(name);
    const fired = (g.rules || []).map(r => r.id);
    const said = e.facts.filter(f => f.k === 'rules').reduce((a, f) => a.concat(f.rules.map(r => r.id)), []);
    assert.deepEqual(said, fired, name + ': the fact list names ' + said.join(',') + ' but the engine fired ' + fired.join(','));
    assert.equal(e.facts.filter(f => f.k === 'norules').length, fired.length ? 0 : 1, name + ': no-rules marker');
    fired.forEach(id => assert.ok(e.en.includes(NAMES[id]), name + ': English does not name ' + NAMES[id]));
    fired.forEach(id => assert.ok(e.ar.includes(M.explain.AR[id]), name + ': Arabic does not name ' + id));
  });
});

test('a rule that did not fire is never mentioned', () => {
  ASSETS.forEach(name => {
    const { g, e } = one(name);
    const fired = (g.rules || []).map(r => r.name || '');
    // The engine's own priority sentence (prWhy) is quoted as it stands, and it names another
    // algorithm to say it does not apply ("SHA-1's collision attacks do not break it"). The property
    // here is about the sentence this module writes, so the quoted clause is left out of the scan -
    // the same exclusion test 8 makes below, and prWhy is covered by the bilingual and priority tests.
    const prose = M.explain.render(e.facts.filter(f => f.k !== 'why'), 'en');
    Object.keys(NAMES).filter(id => !(g.rules || []).some(r => r.id === id)).forEach(id => {
      const nm = NAMES[id];
      // A name that is a substring of a name that did fire cannot be told apart in prose.
      if (fired.some(f => f.includes(nm))) return;
      assert.ok(!prose.includes(nm), name + ': English mentions ' + nm + ', which did not fire: ' + prose);
    });
  });
});

test('an asset whose only rule is the pre-standard name never mentions the quantum threat', () => {
  const { g, e } = one('Kyber768');
  assert.deepEqual(g.rules.map(r => r.id), ['pqcpre'], 'the probe must fire the pre-standard rule only');
  assert.ok(!/quantum/i.test(e.en), 'English says quantum: ' + e.en);
  assert.ok(!/كمّي/.test(e.ar), 'Arabic says quantum: ' + e.ar);
});

test('every number in the sentence is a field the engine produced', () => {
  ASSETS.forEach(name => {
    const { g, st, e } = one(name, { life: 10 });
    const fields = [g.expYear, g.expDeadline, g.expLife, g.days, g.cl, g.tl, g.life, g.weakRsa, st.Z, st.Y, st.now, g.cl + st.Y];
    const allowed = new Set(fields.filter(n => typeof n === 'number').map(String));
    // The priority is printed as P0..P3, so its own digit is a field too.
    digits(g.pr).forEach(d => allowed.add(d));
    (g.rules || []).forEach(r => digits(r.name).forEach(d => allowed.add(d)));
    // The engine's own priority sentence is quoted as it stands, so its numbers are engine fields too.
    if (g.prWhy) digits(g.prWhy.join(' ')).forEach(d => allowed.add(d));
    digits(e.en).forEach(d => assert.ok(allowed.has(d), name + ': English prints ' + d + ', which is not an engine field: ' + e.en));
    digits(e.ar).forEach(d => assert.ok(allowed.has(d), name + ': Arabic prints ' + d + ', which is not an engine field: ' + e.ar));
    // The facts themselves are the engine's fields, not a recomputation of them.
    const f = k => e.facts.find(x => x.k === k);
    if (f('exposure')) {
      assert.equal(f('exposure').year, g.expYear, name + ': exposure year');
      assert.equal(f('exposure').life, g.expLife, name + ': lifetime in the exposure sentence');
      assert.equal(f('deadline').year, g.expDeadline, name + ': deadline year');
      assert.equal(f('deadline').exp, g.expYear, name + ': deadline subtracts from the exposure year');
    }
    if (f('effort')) assert.equal(f('effort').days, g.days, name + ': effort days');
    if (f('life')) assert.equal(f('life').years, g.role === 'sig' ? g.tl : g.cl, name + ': lifetime');
    if (f('mosca')) { assert.equal(f('mosca').cl, g.cl, name + ': Mosca lifetime'); assert.equal(f('mosca').sum, g.cl + st.Y, name + ': Mosca sum'); }
  });
});

test('the two languages carry the same facts', () => {
  ASSETS.forEach(name => {
    const { e } = one(name);
    assert.ok(e.facts.length >= 2, name + ': an explanation of the priority and its rules at least');
    e.facts.forEach(f => {
      const ar = M.explain.clause(f, 'ar'), en = M.explain.clause(f, 'en');
      assert.ok(ar, name + ': fact ' + f.k + ' renders in Arabic');
      assert.ok(en, name + ': fact ' + f.k + ' renders in English');
      assert.ok(ARABIC.test(ar), name + ': fact ' + f.k + ' Arabic is Arabic: ' + ar);
      assert.ok(!ARABIC.test(en), name + ': fact ' + f.k + ' English carries Arabic: ' + en);
      // Every number the fact carries appears in both languages, so the two cannot drift apart.
      Object.keys(f).filter(k => typeof f[k] === 'number').forEach(k => {
        assert.ok(ar.includes(String(f[k])), name + ': fact ' + f.k + ' Arabic is missing ' + f[k] + ': ' + ar);
        assert.ok(en.includes(String(f[k])), name + ': fact ' + f.k + ' English is missing ' + f[k] + ': ' + en);
      });
    });
    assert.equal(e.ar.split('. ').length > 1, e.en.split('. ').length > 1, name + ': both are sentences');
  });
});

test('an asset with no rules gets a sentence that says so, not an empty string', () => {
  const { g, e } = one('Frobnicate-9');
  assert.equal((g.rules || []).length, 0, 'the probe must fire no rule');
  assert.ok(e.en.length > 0 && e.ar.length > 0, 'the explanation is not empty');
  assert.match(e.en, /No engine rule fired/);
  assert.match(e.ar, /لم تنطبق أي قاعدة/);
  assert.ok(!/Rules that fired/.test(e.en), 'it does not claim a rule fired: ' + e.en);
});

test('the sentences this module writes carry no advice', () => {
  // The engine's own priority sentence (prWhy) is quoted as it stands, so it is excluded here: what
  // this asserts is that nothing src/explain.js writes on its own recommends anything.
  const BAN = /should|consider|recommend|best practice|make sure|you may want|try to|plan to|we suggest/i;
  ASSETS.forEach(name => {
    const { e } = one(name);
    e.facts.filter(f => f.k !== 'why').forEach(f => {
      assert.ok(!BAN.test(M.explain.clause(f, 'en')), name + ': advice in fact ' + f.k + ': ' + M.explain.clause(f, 'en'));
    });
  });
});

test('a per-asset lifetime changes the sentence, not only the table', () => {
  const a = M.analyze.analyze({ sources: [{ label: 't', items: [{ text: 'RSA-2048' }], mode: 'text', life: 10 }], over: { 'rsa-2048': { cl: 20 } } });
  const g = a.list[0], e = M.explain.asset(g, a.st);
  assert.equal(g.cl, 20, 'the engine used the lifetime entered for the asset');
  assert.match(e.en, /20 years, entered for this asset/);
  assert.match(e.en, /The data lifetime plus the migration time is 20 \+ 5 = 25/);
  assert.match(e.ar, /20 سنة، أدخلته لهذا الأصل/);
});

test('the same text reaches the report, the CSV and the JSON export', () => {
  const a = run('RSA-1024'), g = a.list[0], e = M.explain.asset(g, a.st);
  assert.ok(M.report.report(a, 'en', '2026-12-03').includes(e.htmlEn), 'English report');
  assert.ok(M.report.report(a, 'ar', '2026-12-03').includes(e.htmlAr), 'Arabic report');
  const csv = M.exporter.toCSV(a);
  assert.ok(csv.split('\r\n')[0].includes('priority_explanation_en'), 'CSV header');
  assert.ok(csv.includes(M.util.csvCell(e.en)), 'CSV English cell');
  assert.ok(csv.includes(M.util.csvCell(e.ar)), 'CSV Arabic cell');
  const j = JSON.parse(M.exporter.toJSON(a, '2026-12-03'));
  assert.equal(j.assets[0].priority_explanation.en, e.en, 'JSON English');
  assert.equal(j.assets[0].priority_explanation.ar, e.ar, 'JSON Arabic');
});

test('the Arabic sentence cannot reorder its arithmetic, and carries no invisible characters', () => {
  const { a, e } = one('RSA-1024', { life: 15 });
  // In an RTL sentence the bidi algorithm reverses "2036 = 2041 - 5" and swaps the quotes around a
  // Latin file name. The markup isolates those runs; the plain text stays free of control characters.
  // The years come from the engine's own timeline, so a change of default assumption cannot leave a
  // stale year in this test.
  const tl = a.timeline;
  assert.match(e.htmlAr, new RegExp('<bdi dir="ltr" style="white-space:nowrap">' + tl.deadlineYear + ' = ' + tl.machineYear + ' \\u2212 ' + tl.Y + '</bdi>'));
  assert.match(e.htmlAr, /<bdi dir="ltr" style="white-space:nowrap">\u00abt\u00bb<\/bdi>/);
  const BIDI = /[\u061C\u200B\u200E\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/;
  assert.ok(!BIDI.test(e.ar), 'Arabic plain text carries a bidi control character');
  assert.ok(!BIDI.test(e.en), 'English plain text carries a bidi control character');
  // Both renderings are built from the same segments, so neither can carry a fact the other lacks.
  const strip = h => h.replace(/<[^>]+>/g, '').replace(/&#39;/g, "'").replace(/&quot;/g, '"').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
  assert.equal(strip(e.htmlAr), e.ar);
  assert.equal(strip(e.htmlEn), e.en);
});

test('the asset table renders it as an expandable sentence with no JavaScript of its own', () => {
  const ui = read('src/ui.js');
  assert.match(ui, /<details class="ex"><summary>/, 'the row uses <details>, which the browser opens without script');
  assert.match(ui, /M\.explain\.asset\(g, last\.st\)/, 'the row reads the explanation from the engine output');
});

test('a row shows one language, not both', () => {
  // The row used to print the page's sentence and then the other language's under it, which read as a
  // mixed-language cell on a page whose claim is that it speaks Arabic properly. The printed report
  // always drew one language; the row now does the same, and the page's own switch gets the other one.
  const ui = read('src/ui.js'), at = ui.indexOf('<details class="ex"'), end = ui.indexOf('</details>', at);
  const row = ui.slice(at, end);
  const count = s => row.split(s).length - 1;
  assert.equal(count('ex.htmlAr'), 1, 'the Arabic sentence is drawn once in the row');
  assert.equal(count('ex.htmlEn'), 1, 'the English sentence is drawn once in the row');
  assert.equal(count('<p>'), 1, 'the row has one paragraph');
  assert.ok(!/lang="(en|ar)"/.test(row), 'the row does not print the other language beside its own');
});
