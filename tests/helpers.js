const fs = require('fs'), path = require('path'), vm = require('vm');
const root = path.join(__dirname, '..');
require(path.join(root, 'src/index.js'));
const M = globalThis.PQCM;
const read = f => fs.readFileSync(path.join(root, f), 'utf8');
const run = (text, extra) => M.analyze.analyze(Object.assign({ sources: [Object.assign({ label: 't', text }, extra || {})] }, {}));
const cls = t => M.core.classify(t);
module.exports = { M, root, read, run, cls, fs, path, vm };
