// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
const fs = require('fs'), path = require('path'), vm = require('vm');
const root = path.join(__dirname, '..');
require(path.join(root, 'src/index.js'));
const M = globalThis.PQCM;
const read = f => fs.readFileSync(path.join(root, f), 'utf8');
// Every page carries keys and the Arabic default; the English wording lives in i18n/en.json. A test
// that looks for English text reads the page and the language file together.
const enStrings = () => Object.values(JSON.parse(read('i18n/en.json')).strings).join('\n');
const pageText = f => read(f) + '\n' + enStrings();
const run = (text, extra) => M.analyze.analyze(Object.assign({ sources: [Object.assign({ label: 't', text }, extra || {})] }, {}));
const cls = t => M.core.classify(t);
module.exports = { M, root, read, run, cls, fs, path, vm, enStrings, pageText };
