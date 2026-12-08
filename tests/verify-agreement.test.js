// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The verify page and the verification set it describes must agree with the tree that ships them, and
// with each other. This is the check that was missing at v1.29.32: the live page printed
// "DEPS.tsv d20f4cdd", "README.md 446a563d 11546 bytes" and "anchor-example.txt a4001b0e" while the
// files beside it were 6cd7217d, 99fc1d4b at 11352 bytes and d4a9984c, and its core line disagreed with
// the anchor example in the same release. Every test in the repository passed, because none of them
// compared the page with the tree. A hash on a page is a claim about bytes; these tests make it one.
const test = require('node:test'), assert = require('node:assert');
const fs = require('fs'), path = require('path'), crypto = require('crypto');
const ROOT = path.join(__dirname, '..');
const read = f => fs.readFileSync(path.join(ROOT, f), 'utf8');
const sha256 = f => crypto.createHash('sha256').update(fs.readFileSync(path.join(ROOT, f))).digest('hex');

const page = read('verify.html');
const block = /# the verification set: core ([0-9a-f]{64})[\s\S]*?<\/code><\/pre>/.exec(page);
const PKG = JSON.parse(read('package.json'));
const ANCHOR = read('verify-offline/anchor-example.txt');
const ANCHOR_RELEASE = (/^release: (v\d+\.\d+\.\d+)$/m.exec(ANCHOR) || [])[1];
// The anchor is written after signing, from the signed tree, so before a re-signing it still names the
// previous release. Comparing its core and page with this tree then compares two releases, which proves
// nothing. The two checks below run as soon as the anchor names this version, which the publish step
// regenerates it to do; until then they are BLOCKED on that signing action and say so.
const ANCHOR_STALE = ANCHOR_RELEASE === 'v' + PKG.version ? false
  : 'BLOCKED on the signing step, not skipped by choice: the anchor names ' + ANCHOR_RELEASE + ', this tree is v' + PKG.version;

test('the verify page carries a verification-set block', () => {
  assert.ok(block, 'verify.html has no "# the verification set: core" block');
});

test('every hash and size the verify page prints is the file the tree ships', () => {
  const rows = [...block[0].matchAll(/^([0-9a-f]{64})\s+(\d+)\s+([\w./-]+)/gm)];
  assert.ok(rows.length >= 4, 'the table lists ' + rows.length + ' files');
  const bad = [];
  for (const [, hash, bytes, name] of rows) {
    const rel = 'verify-offline/' + name;
    if (!fs.existsSync(path.join(ROOT, rel))) { bad.push(name + ' is listed and missing'); continue; }
    if (sha256(rel) !== hash) bad.push(name + ' hashes to ' + sha256(rel) + ', the page prints ' + hash);
    if (fs.statSync(path.join(ROOT, rel)).size !== Number(bytes)) bad.push(name + ' is ' + fs.statSync(path.join(ROOT, rel)).size + ' bytes, the page prints ' + bytes);
  }
  assert.deepEqual(bad, [], bad.join(' | '));
});

test('the page core line and the anchor core line are the same set', { skip: ANCHOR_STALE }, () => {
  const anchor = ANCHOR;
  const aCore = /^core: ([0-9a-f]{64})$/m.exec(anchor);
  assert.ok(aCore, 'anchor-example.txt has no core: line');
  assert.equal(aCore[1], block[1], 'the page and the anchor it ships with name different cores');
});

test('the anchor pins the page that ships beside it', { skip: ANCHOR_STALE }, () => {
  const anchor = ANCHOR;
  const aPage = /^page: ([0-9a-f]{64})$/m.exec(anchor);
  assert.ok(aPage, 'anchor-example.txt has no page: line');
  assert.equal(aPage[1], sha256('verify.html'), 'the anchor pins a page that is not the page in this tree');
});

test('the anchor and the signed manifest describe the same release when they name the same one', () => {
  // Before a re-signing the anchor names the previous release and the manifest is staged for the next
  // one, so the two are allowed to differ about which release they name. When they name the same
  // release, every value the anchor quotes has to be that release's: a root or a sequence number that
  // drifted would send a reader to a signature that does not cover this tree.
  const anchor = read('verify-offline/anchor-example.txt');
  const rel = /^release: (v\d+\.\d+\.\d+)$/m.exec(anchor);
  assert.ok(rel, 'anchor-example.txt has no release: line');
  const man = JSON.parse(read('proof/manifest.json'));
  if (rel[1] !== man.release) return;
  const root = /^root: ([0-9a-f]{64})$/m.exec(anchor);
  assert.equal(root[1], man.root, 'the anchor names another root than the signed manifest');
  const seq = /^seq: (\d+)$/m.exec(anchor);
  const entries = read('proof/log.jsonl').split('\n').filter(l => l.trim()).length;
  assert.equal(Number(seq[1]), entries, 'the anchor names another log position than the log holds');
  // The signed manifest lists the release manifest and the sums list on top of the files the release
  // manifest itself lists. Before a re-signing it is still the previous release's list, so the
  // relation is only asserted once it names this tree.
  const pkg = JSON.parse(read('package.json'));
  if (man.release === 'v' + pkg.version) {
    assert.equal(man.count, JSON.parse(read('RELEASE-MANIFEST.json')).count + 2, 'the signed manifest and the release manifest disagree about the set');
  }
});
