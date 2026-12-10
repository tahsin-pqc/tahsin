// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The tree is the input to a release, and a path nobody declared is how a release goes wrong quietly.
// v1.29.44 shipped a `node_modules` symlink that pointed at the machine that prepared it: it was in no
// signed list and in no published file, so every check passed, but _config.yml excludes node_modules and
// Jekyll resolves its excludes, so the Pages build died on the dangling link and the site kept serving
// the previous release while the run went green. These two tests hold the tree itself: no symbolic link,
// and no path that is neither published, nor served-and-declared, nor deliberately dropped.
const { test } = require('node:test');
const assert = require('node:assert');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');

function tracked() {
  return execFileSync('git', ['ls-files', '-s'], { cwd: ROOT, encoding: 'utf8' })
    .trim().split('\n').filter(Boolean).map(line => {
      const [meta, p] = line.split('\t');
      return { mode: meta.split(' ')[0], path: p };
    });
}

// The same reader verify-page.js uses, so the test and the page agree on what _config.yml drops.
function yamlList(name) {
  const out = [];
  let on = false;
  for (const line of fs.readFileSync(path.join(ROOT, '_config.yml'), 'utf8').split('\n')) {
    if (new RegExp('^' + name + ':\\s*$').test(line)) { on = true; continue; }
    if (on && /^\S/.test(line)) break;
    if (on) { const m = /^\s*-\s*"?([^"\s]+)"?\s*$/.exec(line); if (m) out.push(m[1].replace(/\/$/, '')); }
  }
  return out;
}

test('the tree carries no symbolic link', () => {
  const links = tracked().filter(t => t.mode === '120000').map(t => t.path);
  assert.deepEqual(links, [],
    'a symbolic link is in the tree: ' + links.join(', ') + '. It is not a published file and not a ' +
    'declared source file, and a dangling one stops the Pages build (v1.29.44). Remove it before committing.');
});

test('every tracked path is published, declared as served-outside-the-signature, or dropped by _config.yml', () => {
  const { outsideSets } = require(path.join(ROOT, 'verify-page.js'));
  // The signed set is proof/manifest.json's, the one the site's verify page checks against; the outside
  // set is the served files that page names a category for. Together they are every path the site serves.
  const published = outsideSets.signed;
  const servedOutside = new Set(outsideSets.outside);
  const EXCLUDED = yamlList('exclude');
  const droppedByConfig = p => EXCLUDED.some(x => p === x || p.startsWith(x + '/'));
  // Jekyll skips dot-paths and underscore-paths unless include names them, so those never reach the site.
  const dotPath = p => p.split('/').some(s => s.startsWith('.') || s.startsWith('_'));
  const undeclared = tracked().map(t => t.path)
    .filter(p => !published.has(p) && !servedOutside.has(p) && !droppedByConfig(p) && !dotPath(p));
  assert.deepEqual(undeclared, [],
    'paths in the tree that fit none of the sets the release declares: ' + undeclared.join(', ') +
    '. Publish the path, declare which served-outside category it belongs to in verify-page.js, or drop it in _config.yml.');
});
