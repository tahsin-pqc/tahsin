#!/usr/bin/env node
// Usage: node cli.js input.(json|txt) [--lang ar|en|both] [--format md|html] > report
const fs = require('fs'), P = require('./src/core.js');
const a = process.argv.slice(2); const file = a.find(x => !x.startsWith('--'));
const opt = n => { const i = a.indexOf('--' + n); return i > -1 ? a[i + 1] : null; };
if (!file) { console.error('Usage: node cli.js input.json [--lang ar|en|both] [--format md|html]'); process.exit(1); }
const res = P.analyze(fs.readFileSync(file, 'utf8')), lang = opt('lang') || 'both', fmt = opt('format') || 'md', d = new Date().toISOString().slice(0, 10);
const langs = lang === 'both' ? ['en', 'ar'] : [lang];
if (fmt === 'html') console.log('<meta charset="utf-8">' + langs.map(l => P.reportHTML(res, l, d)).join('<hr>'));
else console.log(langs.map(l => P.reportMD(res, l, d)).join('\n\n---\n\n'));
