// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Published pages: the promises the site makes about itself, checked on the built files.
// These are the page-level versions of the rules the tool ships under: every page is a complete
// standalone document, nothing on a page reaches out to another host, and no page claims the tool
// is compliant, certified or audited. The claim list is deliberately explicit: a loose regex over
// the words "approved" or "certified" would flag the legitimate uses (NIST-approved strength,
// "not a certified measure"), so the test forbids the claims we must never make and requires the
// disclaimers we must always show.
const fs = require('fs'), path = require('path');
const assert = require('assert');
let n = 0; const t = (name, fn) => { fn(); n++; console.log('ok', name); };
const root = path.join(__dirname, '..');
const PAGES = ['index.html', 'verify.html', 'docs.html', 'trust.html', 'developers.html', 'api.html', 'quantum.html',
  'checklist.html', 'playbook.html', 'glossary.html', 'faq.html', 'privacy.html', 'terms.html',
  'copyright.html', '404.html'];
const read = f => fs.readFileSync(path.join(root, f), 'utf8');

t('every page is a complete standalone document', () => {
  for (const f of PAGES) {
    const h = read(f);
    for (const [what, re] of [['title', /<title>[^<]{4,}<\/title>/], ['description', /<meta name="description" content="[^"]{20,}"/],
      ['canonical', /<link rel="canonical" href="https:\/\/tahsin-pqc\.github\.io\/tahsin\//],
      ['og:title', /<meta property="og:title"/], ['og:description', /<meta property="og:description"/],
      ['og:image', /<meta property="og:image" content="https:\/\//], ['lang', /<html lang="ar" dir="rtl">/]]) {
      assert.ok(re.test(h), f + ' has no ' + what);
    }
  }
});

t('no page loads a subresource from another host', () => {
  const external = [];
  for (const f of PAGES) {
    const h = read(f);
    const refs = [];
    for (const m of h.matchAll(/<(?:script|img|iframe|source)\b[^>]*\bsrc="([^"]+)"/gi)) refs.push(m[1]);
    for (const m of h.matchAll(/<link\b[^>]*\bhref="([^"]+)"/gi)) {
      const tag = m[0];
      if (/rel="(canonical|alternate)"/i.test(tag)) continue; // metadata, not a request
      refs.push(m[1]);
    }
    for (const m of h.matchAll(/url\(\s*['"]?([^'")]+)['"]?\s*\)/gi)) refs.push(m[1]);
    for (const m of h.matchAll(/@import\s+(?:url\()?['"]?([^'")\s;]+)/gi)) refs.push(m[1]);
    for (const r of refs) if (/^(https?:)?\/\//i.test(r)) external.push(f + ' -> ' + r);
  }
  assert.deepStrictEqual(external, [], 'external subresources found');
});

t('the pages that show a readiness number carry the disclaimer', () => {
  const h = read('index.html');
  assert.ok(h.includes('ليست معيارًا رسميًا ولا درجة معتمدة'), 'no Arabic disclaimer');
  assert.ok(h.includes('not an official standard or certified score'), 'no English disclaimer');
});

t('every page that shows a result also says it is not an audit', () => {
  for (const f of ['index.html', 'docs.html', 'terms.html', 'faq.html', 'trust.html', 'api.html', 'developers.html']) {
    const h = read(f);
    assert.ok(/ليست تدقيق|لا تُصدر شهادة|ليست شهادة|ولا شهادة امتثال|هل هي تدقيق/.test(h), f + ' never says it is not an audit');
  }
});

t('no page claims compliance, certification or an audit', () => {
  const FORBIDDEN = [
    'SAMA compliant', 'SAMA certified', 'compliant with SAMA', 'certified by SAMA',
    'متوافق مع ساما', 'معتمد من ساما', 'متوافق مع تعميم ساما', 'اجتزنا التدقيق',
    'passed the audit', 'audit passed', 'ISO 27001 certified', 'NIST certified',
    'شهادة امتثال معتمدة', 'certificate of compliance issued'
  ];
  const hits = [];
  for (const f of PAGES) {
    const h = read(f);
    for (const phrase of FORBIDDEN) if (h.toLowerCase().includes(phrase.toLowerCase())) hits.push(f + ': ' + phrase);
  }
  assert.deepStrictEqual(hits, [], 'forbidden claim language found');
});

console.log(n + ' publish tests passed');
