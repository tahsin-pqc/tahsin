// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// A generated page must not carry terminal control codes. With FORCE_COLOR or CLICOLOR_FORCE inherited from
// the caller, a captured command's output can arrive wrapped in ANSI escapes, which changes the page bytes
// and breaks the signed hash for a reason nobody would find. The generators set NO_COLOR; this test holds it.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const ROOT = path.join(__dirname, '..');

test('no generated page contains an ANSI escape byte', () => {
  const pages = fs.readdirSync(ROOT).filter((f) => f.endsWith('.html'));
  assert.ok(pages.length >= 30, 'the pages should be present');
  const bad = pages.filter((p) => fs.readFileSync(path.join(ROOT, p), 'utf8').includes('\u001b'));
  assert.deepStrictEqual(bad, [], 'a page carries an ESC byte: a generator inherited colour output');
});

test('the generators turn colour off for themselves', () => {
  for (const f of ['build.js', 'gen-pages.js', 'build-esm.js']) {
    const s = fs.readFileSync(path.join(ROOT, f), 'utf8');
    assert.match(s, /process\.env\.NO_COLOR = '1'/, f + ' must set NO_COLOR');
    assert.match(s, /process\.env\.FORCE_COLOR = '0'/, f + ' must set FORCE_COLOR=0');
  }
});
