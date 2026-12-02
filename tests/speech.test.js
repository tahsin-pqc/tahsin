// "Listen to the summary": the decision about whether the device can read Arabic aloud, and the text
// it would read. The rule under test is the honest one: no Arabic voice means no reading, never
// Arabic read with an English voice.
const { M } = require('./helpers');
const assert = require('assert');
let n = 0; const t = (name, fn) => { fn(); n++; console.log('ok', name); };
const a = M.analyze.analyze({ sources: [{ label: 'scan.txt', text: 'TLS_RSA_WITH_AES_128_CBC_SHA\nML-KEM-768', life: 15 }] });
const plan = o => M.speech.plan(o);
const AR_EG = { name: 'Microsoft Hoda', lang: 'ar-EG' }, AR_SA = { name: 'Majed', lang: 'ar-SA' }, EN = { name: 'Samantha', lang: 'en-US' };

t('no speech support means no reading, and it says why', () => {
  assert.deepStrictEqual(plan({ supported: false, voices: [AR_EG], text: 'x' }), { can: false, reason: 'unsupported' });
});

t('a device with no Arabic voice is refused, not faked', () => {
  const p = plan({ supported: true, voices: [EN], text: 'ملخص' });
  assert.strictEqual(p.can, false);
  assert.strictEqual(p.reason, 'no-arabic-voice');
});

t('an Arabic voice is used, Egyptian first', () => {
  const p = plan({ supported: true, voices: [EN, AR_SA, AR_EG], text: 'ملخص' });
  assert.strictEqual(p.can, true);
  assert.strictEqual(p.voice, 'Microsoft Hoda');
  assert.strictEqual(p.lang, 'ar-EG');
});

t('any Arabic voice is better than none', () => {
  const p = plan({ supported: true, voices: [EN, AR_SA], text: 'ملخص' });
  assert.strictEqual(p.can, true);
  assert.strictEqual(p.voice, 'Majed');
});

t('empty text is not read', () => {
  assert.strictEqual(plan({ supported: true, voices: [AR_EG], text: '   ' }).reason, 'no-text');
});

t('the executive summary is four plain sentences with no markup', () => {
  const ar = M.report.execLines(a, 'ar');
  assert.strictEqual(ar.length, 4);
  for (const line of ar) {
    assert.ok(line.length > 40, 'line too short: ' + line);
    assert.ok(!/[<>]/.test(line), 'markup leaked into the spoken text: ' + line);
    assert.ok(!/undefined|NaN/.test(line), 'placeholder leaked: ' + line);
  }
  assert.ok(/أولوية P0/.test(ar[1]), 'priority sentence missing');
  assert.ok(/تقدير الجهد/.test(ar[3]), 'effort sentence missing');
});

t('the spoken text is the same summary the report prints', () => {
  const html = M.report.report(a, 'ar', '2026-12-02');
  for (const line of M.report.execLines(a, 'ar')) assert.ok(html.includes(line.replace(/&/g, '&amp;')), 'report is missing: ' + line.slice(0, 40));
});

t('the listen control is outside the printable report', () => {
  const html = M.report.report(a, 'ar', '2026-12-02');
  assert.ok(!html.includes('id="listen"'), 'the report carries the control');
  assert.ok(!/speechSynthesis/.test(html), 'the report references speech');
});

console.log(n + ' speech tests passed');
