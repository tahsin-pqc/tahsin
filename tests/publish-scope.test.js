// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// GitHub Pages serves this branch as it stands, so anything not excluded is downloadable by a stranger.
// These tests hold the publish scope: source, tests, fixtures and tooling stay out of the published copy,
// and no published page asks for a path that the exclude list removes.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const config = fs.readFileSync(path.join(ROOT, '_config.yml'), 'utf8');
const excluded = (() => {
  const lines = config.split('\n');
  const out = [];
  let inExclude = false;
  for (const line of lines) {
    if (/^exclude:\s*$/.test(line)) { inExclude = true; continue; }
    if (inExclude && /^\S/.test(line)) break;
    if (inExclude) {
      const m = /^\s*-\s*(\S+)\s*$/.exec(line);
      if (m) out.push(m[1].replace(/\/$/, ''));
    }
  }
  return out;
})();

test('every source, test and tooling directory is excluded from the published copy', () => {
  for (const dir of ['tests', 'cli', 'core', 'python', 'scripts', 'worker', 'lab', 'cpp', 'packaging']) {
    assert.ok(fs.existsSync(path.join(ROOT, dir)), dir + ' should exist in the repository');
    assert.ok(excluded.includes(dir), dir + '/ is served to strangers unless it is in _config.yml exclude');
  }
});

test('no published page loads a script or stylesheet from an excluded directory', () => {
  const pages = fs.readdirSync(ROOT).filter((f) => f.endsWith('.html'));
  const offenders = [];
  for (const page of pages) {
    const html = fs.readFileSync(path.join(ROOT, page), 'utf8');
    const refs = [...html.matchAll(/(?:src|href)="([^"]+)"/g)].map((m) => m[1]);
    for (const ref of refs) {
      const clean = ref.replace(/^\.\//, '').split('?')[0].split('#')[0];
      for (const dir of excluded) {
        if (clean.startsWith(dir + '/')) offenders.push(page + ' -> ' + ref);
      }
    }
  }
  assert.deepStrictEqual(offenders, [], 'a page cannot load something the exclude list removes');
});

test('the exclude list still publishes the runtime directories the pages need', () => {
  for (const dir of ['i18n', 'vendor', 'fonts', 'proof', 'data', 'src']) {
    assert.ok(!excluded.includes(dir), dir + '/ is loaded or fetched at runtime and must stay published');
  }
});

// The directories were excluded and the files beside the pages were not: a live scan found build.js,
// gen-pages.js and friends downloadable from the site. A root script that requires a Node builtin cannot run
// in a browser, so it is build tooling and has no business being served. This holds the rule for every file
// that exists now and for the next one someone adds.
test('every root script that needs Node is excluded from the published copy', () => {
  const fs = require('fs');
  const nodeOnly = /require\(['"](fs|path|child_process|os|crypto|vm|url)['"]\)|from ['"]node:/;
  const leaks = [];
  for (const f of fs.readdirSync(ROOT)) {
    if (!/\.(js|mjs)$/.test(f)) continue;
    const p = path.join(ROOT, f);
    if (!fs.statSync(p).isFile()) continue;
    const src = fs.readFileSync(p, 'utf8');
    if (nodeOnly.test(src) && !excluded.includes(f)) leaks.push(f);
  }
  assert.deepStrictEqual(leaks, [], 'these root scripts need Node and are still served: ' + leaks.join(', '));
});
