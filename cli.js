#!/usr/bin/env node
// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Usage: node cli.js [--lang ar|en|both] [--format md|html] input.(json|txt) > report
const fs = require('fs'), P = require('./src/core.js');
const a = process.argv.slice(2), VAL = ['--lang', '--format'];
const opt = n => { const i = a.indexOf('--' + n); return i > -1 ? a[i + 1] : null; };
const file = a.find((x, i) => !x.startsWith('--') && !VAL.includes(a[i - 1]));
const fail = m => { console.error('tahsin: ' + m); process.exit(1); };
if (!file) fail('usage: node cli.js [--lang ar|en|both] [--format md|html] input.json');
let text; try { const st = fs.statSync(file); if (!st.isFile()) fail(file + ' is not a file'); if (st.size > 64 * 1024 * 1024) fail(file + ' is larger than 64 MB; this reader holds the whole file in memory, so use pqcheck (node cli/main.js), which streams and caps its own reads'); text = fs.readFileSync(file, 'utf8'); } catch (e) { fail('cannot read ' + file + ' (' + (e.code || e.message) + ')'); }
const lang = opt('lang') || 'both', fmt = opt('format') || 'md', d = new Date().toISOString().slice(0, 10);
if (!['ar', 'en', 'both'].includes(lang) || !['md', 'html'].includes(fmt)) fail('invalid --lang or --format');
const res = P.analyze(text), langs = lang === 'both' ? ['en', 'ar'] : [lang];
// A document that does not parse is an error with a non-zero exit, never a report: a script that pipes
// this output must not see a "report" built from a file the tool could not read.
const WHY = {
  'invalid-json': 'the JSON does not parse, so it is truncated, corrupt, or not JSON',
  'xml-not-supported': 'XML is not read by this reader; the site or pqcheck reads nmap XML',
  'not-a-cbom': 'the JSON is valid but is not a CycloneDX CBOM (no bomFormat, components or services)'
};
if (res.error) fail('this input was not read (' + res.error + '): ' + (WHY[res.error] || 'the reader refused it') + '. Nothing was analysed.');
if (fmt === 'html') console.log('<meta charset="utf-8">' + langs.map(l => P.reportHTML(res, l, d)).join('<hr>'));
else console.log(langs.map(l => P.reportMD(res, l, d)).join('\n\n---\n\n'));
