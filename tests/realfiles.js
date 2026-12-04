// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Runs Tahsin parsers over real public files in a directory. Usage: node tests/realfiles.js DIR
const fs = require('fs'), path = require('path'); require('../src/index.js'); const M = globalThis.PQCM;
const dir = process.argv[2] || '/downloads/real';
for (const f of fs.readdirSync(dir).filter(x => !/^tree/.test(x) && fs.statSync(path.join(dir, x)).isFile()).sort()) {
  const text = fs.readFileSync(path.join(dir, f), 'utf8');
  let r; try { r = M.parsers.parseSource(text); } catch (e) { console.log(f.padEnd(52), 'CRASH', e.message); continue; }
  const a = M.analyze.analyze({ sources: [{ label: f, text }] });
  const st = {}; r.items.forEach(i => { const k = M.core.classify(i.text).status; st[k] = (st[k] || 0) + 1; });
  console.log(f.padEnd(52), r.mode.padEnd(6), 'items=' + String(r.items.length).padEnd(4), JSON.stringify(st), 'err=' + r.errors, 'warn=' + r.warnings, 'unknown=' + (a.list.filter(x => x.cls === 'unknown').length));
}
