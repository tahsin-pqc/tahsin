// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The CLI reference is generated from the CLI, and this holds it there: a flag that exists but is
// undocumented, or a document that describes a flag the binary does not read, fails here.
const test = require('node:test'), assert = require('node:assert');
const fs = require('node:fs'), path = require('node:path');
const { execFileSync } = require('node:child_process');
const root = path.join(__dirname, '..');
const read = f => fs.readFileSync(path.join(root, f), 'utf8');

test('docs/CLI.md is what cli/main.js says it is', () => {
  const out = execFileSync(process.execPath, ['scripts/gen-cli-doc.mjs', '--check'], { cwd: root, encoding: 'utf8' });
  assert.match(out, /docs\/CLI\.md matches cli\/main\.js/);
});

test('every flag the CLI reads appears in the reference', () => {
  const src = read('cli/main.js');
  const flags = [...new Set([...src.matchAll(/a\.(?:has|one|all)\('([a-z0-9-]+)'\)/g)].map(m => m[1]))];
  const doc = read('docs/CLI.md');
  const missing = flags.filter(f => !doc.includes('`--' + f + '`'));
  assert.deepStrictEqual(missing, [], 'flags read by cli/main.js but missing from docs/CLI.md: ' + missing.join(', '));
});

test('every command the CLI dispatches appears in the reference', () => {
  const src = read('cli/main.js');
  const aliasesM = /const ALIASES = '([^']+)'\.split\(' '\)/.exec(src);
  const aliases = (aliasesM ? aliasesM[1] : '').split(/\s+/).filter(Boolean);
  const doc = read('docs/CLI.md');
  const missing = aliases.filter(c => !doc.includes('`pqcheck ' + c + '`'));
  assert.deepStrictEqual(missing, [], 'commands in ALIASES but missing from docs/CLI.md: ' + missing.join(', '));
});
