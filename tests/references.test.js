// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Every standards reference the site carries has to be current, and has to say so when it is not.
//
// NIST SP 800-107 Rev.1 was the citation for HMAC-SHA1 in this repository. NIST decided to withdraw
// it on 20 December 2022 and moved its content into a CMVP Implementation Guidance and into SP
// 800-224, so the panel was citing a withdrawn publication by name with no link, on a page whose
// promise is that a claim can be traced. These tests keep that from coming back: no withdrawn
// publication, and the HMAC references name the current document and say the replacement is a draft.
const test = require('node:test');
const assert = require('assert');
const fs = require('fs'), path = require('path');
const repo = path.join(__dirname, '..');
const src = fs.readdirSync(path.join(repo, 'src')).filter(f => f.endsWith('.js'))
  .map(f => ({ file: 'src/' + f, text: fs.readFileSync(path.join(repo, 'src', f), 'utf8') }));

// Withdrawn by NIST on 2022-12-20: https://csrc.nist.gov/pubs/sp/800/107/r1/final
const WITHDRAWN = ['800-107'];

test('no source file cites a withdrawn NIST publication', () => {
  for (const { file, text } of src) {
    for (const w of WITHDRAWN) {
      assert.ok(!text.includes(w), file + ' still cites NIST SP ' + w + ', which NIST has withdrawn');
    }
  }
});

test('the built bundle does not carry the withdrawn citation either', () => {
  const bundle = path.join(repo, 'tahsin.mjs');
  if (!fs.existsSync(bundle)) return;
  const text = fs.readFileSync(bundle, 'utf8');
  for (const w of WITHDRAWN) assert.ok(!text.includes(w), 'tahsin.mjs still carries NIST SP ' + w);
});

test('the HMAC references name the current standard and say the replacement is a draft', () => {
  const core = src.find(f => f.file === 'src/core.js').text;
  const algo = src.find(f => f.file === 'src/algoinfo.js').text;
  for (const text of [core, algo]) {
    assert.ok(/FIPS 198-1/.test(text), 'the HMAC reference must name FIPS 198-1');
    assert.ok(/800-224/.test(text), 'the HMAC reference must name the replacement SP 800-224');
    assert.ok(/initial public draft|مسودة أولى/.test(text), 'the replacement must be described as a draft');
  }
  assert.ok(/csrc\.nist\.gov\/pubs\/fips\/198-1\/final/.test(core), 'FIPS 198-1 must carry its csrc.nist.gov page');
  assert.ok(/csrc\.nist\.gov\/pubs\/sp\/800\/224\/ipd/.test(core), 'SP 800-224 must carry its csrc.nist.gov draft page');
});

test('the SHA-1 signature point still cites SP 800-131A Rev.2, which is current', () => {
  const core = src.find(f => f.file === 'src/core.js').text;
  const algo = src.find(f => f.file === 'src/algoinfo.js').text;
  assert.ok(/SP 800-131A Rev\.2/.test(core), 'SP 800-131A Rev.2 must still carry the SHA-1 signature point');
  assert.ok(/csrc\.nist\.gov\/pubs\/sp\/800\/131\/a\/r2\/final/.test(algo), 'SP 800-131A Rev.2 must carry its csrc.nist.gov page');
});
