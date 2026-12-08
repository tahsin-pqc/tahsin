// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Regenerates verify-offline/DEPS.tsv: the sizes and SHA-256 of every file in the verification set,
// read from the tree. The set is the one the table already lists, so this rewrites values and never
// invents a path; a new file joins the set by being added to the table once, deliberately.
//
//   node scripts/make-deps.mjs          # rewrite DEPS.tsv
//   node scripts/make-deps.mjs --check  # exit 1 if DEPS.tsv does not describe the files on disk
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const table = path.join(root, 'verify-offline', 'DEPS.tsv');
const rows = fs.readFileSync(table, 'utf8').split('\n')
  .filter(l => l.trim() && !l.startsWith('#'))
  .slice(1).map(l => l.split('\t')[0]);
if (!rows.length) {
  console.error('DEPS.tsv lists no files: refusing to write an empty set');
  process.exit(1);
}
const line = p => {
  const abs = p.startsWith('tree/') ? path.join(root, p.slice('tree/'.length)) : path.join(root, 'verify-offline', p);
  const buf = fs.readFileSync(abs);
  return p + '\t' + buf.length + '\t' + crypto.createHash('sha256').update(buf).digest('hex');
};
const next = ['path\tbytes\tsha256', ...rows.map(line)].join('\n') + '\n';
const current = fs.readFileSync(table, 'utf8');
if (process.argv.includes('--check')) {
  if (current !== next) {
    console.error('DEPS.tsv is stale: run node scripts/make-deps.mjs');
    process.exit(1);
  }
  console.log('DEPS.tsv matches the ' + rows.length + ' files it lists');
  process.exit(0);
}
fs.writeFileSync(table, next);
console.log('DEPS.tsv: ' + rows.length + ' files');
