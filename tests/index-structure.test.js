// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Guards the home page against the defect this release fixed: index.html and tpl-main.html each
// carried a second copy of a block of the page, starting mid-tag, which duplicated 56 element ids.
// index.html is generated from tpl-main.html by build.js, so the two properties that keep it from
// happening again are (a) no element id appears twice in either file, and (b) build.js on the
// committed template reproduces the committed index.html byte for byte.
const test = require('node:test'), assert = require('node:assert');
const fs = require('fs'), path = require('path'), crypto = require('crypto'), cp = require('child_process');
const root = path.join(__dirname, '..');
const read = f => fs.readFileSync(path.join(root, f), 'utf8');
const sha = b => crypto.createHash('sha256').update(b).digest('hex');

const ids = html => [...html.matchAll(/\sid="([^"]+)"/g)].map(m => m[1]);
function duplicates(file) {
  const seen = new Set(), dup = new Set();
  for (const id of ids(read(file))) { if (seen.has(id)) dup.add(id); else seen.add(id); }
  return [...dup];
}

test('index.html has no duplicate element id', () => {
  assert.deepStrictEqual(duplicates('index.html'), []);
});

test('tpl-main.html has no duplicate element id', () => {
  assert.deepStrictEqual(duplicates('tpl-main.html'), []);
});

test('the home page carries each template section once', () => {
  // The duplicated block repeated the modules section and the tool section. Counting the section
  // ids in the generated page catches a second copy even when its ids were renamed.
  for (const id of ['modules', 'tool', 'stepper']) {
    const n = (read('index.html').match(new RegExp('<[^>]*\\sid="' + id + '"', 'g')) || []).length;
    assert.equal(n, 1, 'index.html carries id="' + id + '" ' + n + ' time(s)');
  }
});

test('build.js on the committed template reproduces the committed index.html', () => {
  const before = sha(fs.readFileSync(path.join(root, 'index.html')));
  cp.execFileSync(process.execPath, ['build.js'], { cwd: root, stdio: ['ignore', 'ignore', 'pipe'] });
  const after = sha(fs.readFileSync(path.join(root, 'index.html')));
  assert.equal(after, before, 'build.js changed index.html: the template and the page disagree');
});
