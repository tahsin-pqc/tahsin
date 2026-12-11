// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Claims about what has and has not been tested are records, not sentences. "Tested on four cases" typed into
// a page stays true-looking after a fifth case is added, and "not tested on X" goes false the day someone runs
// it. data/claims.json holds the cases and the clause, so both are edited in one place and the number is
// counted from the list. The date on the negative clause is the day it was last true, because a claim that no
// run has happened cannot be re-derived from anything.
const fs = require('fs'), path = require('path');
const DATA = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'data', 'claims.json'), 'utf8'));

// A negative claim can point at a record in this repository instead of carrying its numbers as text.
// "real_scanner_output" says how many documents the CBOM corpus holds, so those counts are read from
// tests/corpus/cbom/corpus.json: add a file there and the sentence moves without anyone editing it.
// "Real" is what the record does not mark "built": true, which is how the two documents written in
// this repository are separated from the twelve taken from published scanner output.
const CORPUS = require('../tests/corpus/cbom/corpus.json').files;
function corpusCounts() {
  const real = CORPUS.filter(f => !f.built);
  return { total: CORPUS.length, real: real.length, sources: new Set(real.map(f => f.source)).size };
}
const fill = (text, derived) => derived
  ? String(text).replace(/\{(\w+)\}/g, (m, k) => (k in derived ? String(derived[k]) : m))
  : String(text);

const clean = (t, lang) => String(t).replace(lang === 'ar' ? /^و/ : /^and\s+/i, '').trim();
const join = (rawItems, lang, sep) => {
  const items = rawItems.map(t => clean(t, lang));
  if (!items.length) return '';
  if (items.length === 1) return items[0];
  const glue = sep === 'semicolon' ? (lang === 'ar' ? '؛ ' : '; ') : (lang === 'ar' ? '، ' : ', ');
  const last = (lang === 'ar' ? 'و' : 'and ') + items[items.length - 1];
  return items.slice(0, -1).join(glue) + glue + last;
};

// claimText(id) returns [arabic, english] for P(ar, en).
function claimText(id) {
  const c = DATA.claims[id];
  if (!c) throw new Error('data/claims.json has no claim: ' + id);
  const render = lang => {
    const lead = (c.lead[lang] || '').replace('{n}', String(c.cases[lang].length));
    const body = join(c.cases[lang], lang, c.join);
    const neg = c.not_run[lang] || '';
    const asOf = c.as_of || DATA.as_of;
    return lead + ': ' + body + '. ' + neg + (asOf ? stamp(asOf, lang) : '');
  };
  return [render('ar'), render('en')];
}

// The date closes a negative claim, on pages whose whole job is to look careful, and an ISO date
// breaks at its hyphens: "2026-" ends one line and "12-10)" starts the next, which reads as a bug.
// The date is one token, so it is marked LTR (in Arabic that puts the closing parenthesis on the
// correct side) and never wrapped.
const stamp = (asOf, lang) => lang === 'ar'
  ? ' (آخر تحقق من هذا النفي: <span dir="ltr" style="white-space:nowrap">' + asOf + '</span>)'
  : ' (last true on <span dir="ltr" style="white-space:nowrap">' + asOf + '</span>)';

// A negative claim: text plus the date it was last true, until a record of a run replaces it.
function claimNegative(id) {
  const c = (DATA.negatives || {})[id];
  if (!c) throw new Error('data/claims.json has no negative claim: ' + id);
  const render = lang => {
    const asOf = c.as_of || DATA.as_of;
    if (c.runs && c.runs.length) {
      const r = c.runs[0];
      return (lang === 'ar' ? 'جُرّب: التشغيل ' + r.run_id + ' بتاريخ ' + r.date + '. ' : 'Tested: run ' + r.run_id + ' on ' + r.date + '. ') + fill(c.text[lang], c.derive === 'cbom_corpus' ? corpusCounts() : null);
    }
    return fill(c.text[lang], c.derive === 'cbom_corpus' ? corpusCounts() : null) + (asOf ? stamp(asOf, lang) : '');
  };
  return [render('ar'), render('en')];
}

module.exports = { claimText, claimNegative, DATA };
