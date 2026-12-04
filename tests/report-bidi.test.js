// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// The report table is a table of Latin identifiers: algorithm names, cipher suites, host:port.
// Inside an RTL page those runs used to be pushed off the left edge, so an Arabic reader saw the
// end of "rsaEncryption 2048" and the middle of "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256". The page
// is LTR and every table is pinned LTR, and a table wider than a phone screen scrolls in its own
// box instead of leaving the page.
const test = require('node:test'), assert = require('node:assert');
const RN = require('../cli/lib/render');

const doc = {
  report: {
    generated_at: '2026-12-03T10:00:00Z', tool: { version: '1.24.11' }, operator: null,
    scope: { statement: 'declared', rows: [{ entry: '127.0.0.1', entry_type: 'host', consent: 'owner' }] },
    summary: { counts: { total: 1, vulnerable: 1 }, readiness_percent: 0, overall_risk: 'high' },
    findings: [{ priority: 'P2', status: 'vulnerable', asset: 'rsaEncryption 2048', type: 'certificate', where: ['127.0.0.1:4443'] }],
    risk_checks: [], evidence: [], evidence_missing: [], limits: ['a limit'],
    exposure: { method: 'mosca', hosts: [] }, pq_handshake: null, web: null,
  },
  signature: { key_id: 'k1' },
};

test('report: the page and every table are pinned LTR, and a wide table scrolls in its own box', () => {
  const html = RN.html(doc, { ok: true }, 'fp');
  assert.match(html, /<html lang="en" dir="ltr">/);
  const tables = html.match(/<table dir="ltr">/g) || [];
  assert.ok(tables.length >= 1, 'every table must carry dir="ltr"');
  assert.equal((html.match(/<table dir="ltr">/g) || []).length, (html.match(/<div class="tw"><table dir="ltr">/g) || []).length,
    'every table must sit inside the scroll box');
  assert.match(html, /\.tw\{overflow-x:auto\}/);
  assert.match(html, /rsaEncryption 2048/);
});
