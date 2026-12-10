// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The install documents name two .deb files, and both went stale at publish time for three releases
// running: the name a reader downloads, and the name the local build writes. Each time a test found it
// after the fact and a hand edited the sentence. The rewrite now runs in the signing flow
// (scripts/sync-install-docs.mjs, called from proof.yml before the sign step), so these two tests are
// the specification it has to satisfy rather than the only thing standing between the tree and a stale
// install command.
const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const read = f => fs.readFileSync(path.join(ROOT, f), 'utf8');

test('a .deb under dist/ follows the tree and every other name follows the release', async () => {
  const { rewrite } = await import('../scripts/sync-install-docs.mjs');
  const v = { release: '9.9.9', tree: '8.8.8' };
  assert.equal(rewrite('sudo apt install ./pqcheck_1.2.3_all.deb', v), 'sudo apt install ./pqcheck_9.9.9_all.deb',
    'the package a reader downloads must be the release being signed');
  assert.equal(rewrite('writes `dist/pqcheck_1.2.3_all.deb`', v), 'writes `dist/pqcheck_8.8.8_all.deb`',
    'the local build must be the version this tree builds, and the dist/ prefix is what says so');
  assert.equal(rewrite('and the installed `pqcheck version` reports 1.2.3', v),
    'and the installed `pqcheck version` reports 8.8.8', 'the installed CLI reports the tree version');
  // One line can carry both, which is how docs/INSTALL.md's table row is written.
  const both = 'install ./pqcheck_1.2.3_all.deb ... writes `dist/pqcheck_1.2.3_all.deb`';
  assert.equal(rewrite(both, v), 'install ./pqcheck_9.9.9_all.deb ... writes `dist/pqcheck_8.8.8_all.deb`');
  // Idempotent: running it on its own output changes nothing, so the flow can run it more than once.
  assert.equal(rewrite(rewrite(both, v), v), rewrite(both, v));
});

test('the committed install documents already say what the rule says', async () => {
  const { rewrite, DOCS, inputs } = await import('../scripts/sync-install-docs.mjs');
  const v = inputs();
  for (const f of DOCS) {
    const text = read(f);
    assert.ok(!/pqcheck_<version>_all\.deb/.test(text), f + ' still uses a .deb placeholder');
    assert.equal(rewrite(text, v), text,
      f + ' names a .deb the rule does not allow: the published release is ' + v.release +
      ' and this tree builds ' + v.tree + '. Run node scripts/sync-install-docs.mjs');
    assert.ok(text.includes('pqcheck_' + v.release + '_all.deb'),
      f + ' does not name pqcheck_' + v.release + '_all.deb, the package the published release carries');
  }
});
