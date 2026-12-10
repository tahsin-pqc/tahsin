// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Claims about what has and has not been tested are records, not sentences. "Tested on four cases" typed into
// a page stays true-looking after a fifth case is added, and "not tested on X" goes false the day someone runs
// it. data/claims.json holds the cases and the clause, so both are edited in one place and the number is
// counted from the list. The date on the negative clause is the day it was last true, because a claim that no
// run has happened cannot be re-derived from anything.
const fs = require('fs'), path = require('path');
const DATA = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'data', 'claims.json'), 'utf8'));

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
    return lead + ': ' + body + '. ' + neg + (asOf ? (lang === 'ar' ? ' (آخر تحقق من هذا النفي: ' + asOf + ')' : ' (last true on ' + asOf + ')') : '');
  };
  return [render('ar'), render('en')];
}

// A negative claim: text plus the date it was last true, until a record of a run replaces it.
function claimNegative(id) {
  const c = (DATA.negatives || {})[id];
  if (!c) throw new Error('data/claims.json has no negative claim: ' + id);
  const render = lang => {
    const asOf = c.as_of || DATA.as_of;
    if (c.runs && c.runs.length) {
      const r = c.runs[0];
      return (lang === 'ar' ? 'جُرّب: التشغيل ' + r.run_id + ' بتاريخ ' + r.date + '. ' : 'Tested: run ' + r.run_id + ' on ' + r.date + '. ') + c.text[lang];
    }
    return c.text[lang] + (asOf ? (lang === 'ar' ? ' (آخر تحقق من هذا النفي: ' + asOf + ')' : ' (last true on ' + asOf + ')') : '');
  };
  return [render('ar'), render('en')];
}

module.exports = { claimText, claimNegative, DATA };
