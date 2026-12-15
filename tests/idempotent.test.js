// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// A generator that appends instead of replacing, or that silently skips a source change, is a defect
// this repository has already shipped twice: stacked skip links on four pages, and a commit whose
// message claimed five classification fixes while its content was three generated files. Neither was
// caught by a diffstat. This test catches the class: run every generator twice on a copy of the tree
// and require that the second run changes nothing.
const test = require('node:test'), assert = require('node:assert');
const fs = require('fs'), os = require('os'), path = require('path'), cp = require('child_process'), crypto = require('crypto');

const root = path.join(__dirname, '..');
const STEPS = [
  ['build-esm.js'],
  ['build.js'],
  ['gen-pages.js'],
  ['commit-build.js'],
  ['scripts/apply-design.js', 'scan-diff.html', 'evidence-pack.html', 'migration-plan.html', 'readiness-badge.html'],
  ['scripts/csp-hash.js', 'scan-diff.html', 'evidence-pack.html', 'migration-plan.html', 'readiness-badge.html'],
  ['scripts/pin-scripts.js'],
  ['hash-assets.js'],
];

function snapshot(dir) {
  const out = new Map();
  const walk = d => {
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      if (e.name === '.git' || e.name === 'node_modules') continue;
      const p = path.join(d, e.name);
      if (e.isDirectory()) walk(p);
      else if (e.isFile()) out.set(path.relative(dir, p), crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex'));
    }
  };
  walk(dir);
  return out;
}

test('running every generator twice changes nothing the second time', { timeout: 180000 }, () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'tahsin-idem-'));
  try {
    // .probe-* are render probes tests/dated-claims.test.js writes into the root for the length of one
    // Chrome run and then removes. They are not part of the tree, and copying one raced its removal
    // (ENOENT lstat on .probe-ar-deep.html), so the copy skips them the way it skips .git.
    const transient = f => /[\\/]\.probe-[^\\/]*$/.test(f);
    fs.cpSync(root, tmp, { recursive: true, filter: s => !/[\\/](\.git|node_modules)$/.test(s) && !transient(s) });
    const run = () => {
      for (const [file, ...args] of STEPS) cp.execFileSync(process.execPath, [file, ...args], { cwd: tmp, stdio: 'pipe' });
    };
    run();
    const first = snapshot(tmp);
    run();
    const second = snapshot(tmp);
    const changed = [...second.keys()].filter(f => first.get(f) !== second.get(f));
    const added = [...second.keys()].filter(f => !first.has(f));
    assert.deepStrictEqual(changed, [], 'the second generator run changed: ' + changed.join(', '));
    assert.deepStrictEqual(added, [], 'the second generator run added: ' + added.join(', '));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
