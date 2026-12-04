// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
const test = require('node:test'), assert = require('node:assert');
const { check, PAGES } = require('../scripts/check-pages.js');
// The top menu and the footer are rendered from nav.js. A page that also keeps its own copy of the
// menu script runs it twice, so one click toggles the panel twice and it never opens on a phone;
// a CSP hash list that no longer matches the page does the same, because the script never runs.
for (const f of PAGES) {
  test('shared nav, footer and CSP hashes are current in ' + f, () => {
    assert.deepEqual(check(f), [], f + ' is stale: run node scripts/apply-design.js ' + f + ' && node scripts/csp-hash.js ' + f);
  });
}
