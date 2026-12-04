// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
const test = require('node:test'), assert = require('node:assert');
const fs = require('fs'), path = require('path');
const { M } = require('./helpers');
const J = M.jscrypto;
const fx = n => fs.readFileSync(path.join(__dirname, 'fixtures', 'js', n), 'utf8');

test('a TypeScript file is scanned with line numbers and the algorithm literals on each line', () => {
  const r = J.scanText(fx('app.ts'), 'app.ts');
  assert.equal(r.ok, true, r.error);
  const rsa = r.findings.find(f => f.algorithm === 'rsa-oaep');
  assert.ok(rsa, JSON.stringify(r.findings));
  assert.equal(rsa.api, 'WebCrypto subtle');
  assert.equal(rsa.line, 5);
  assert.ok(r.findings.some(f => f.algorithm === 'aes-128-cbc' && f.line === 12));
  assert.ok(r.findings.some(f => f.algorithm === 'md5' && f.line === 13));
});

test('a comment line is not reported as a call', () => {
  const r = J.scanText(fx('app.ts'), 'app.ts');
  assert.equal(r.findings.some(f => f.line === 1), false);
});

test('a dynamic algorithm is a hint, never an invented algorithm', () => {
  const r = J.scanText(fx('app.ts'), 'app.ts');
  const dyn = r.findings.find(f => f.line === 7);
  assert.ok(dyn, JSON.stringify(r.findings.map(f => f.line)));
  assert.equal(dyn.algorithm, '');
  assert.equal(dyn.hint, 'algorithm-dynamic');
  assert.ok(r.notes.includes('js-dynamic-algorithm'));
  assert.equal(r.items.some(i => i.where.startsWith('app.ts:7')), false);
});

test('weak calls in JavaScript are found and classified by the normal rules', () => {
  const r = J.scanText(fx('weak.js'), 'weak.js');
  assert.equal(r.ok, true, r.error);
  const none = r.findings.find(f => f.rule === 'jwt-none');
  assert.ok(none, JSON.stringify(r.findings));
  assert.equal(none.algorithm, 'none');
  assert.ok(r.items.some(i => i.text === 'des-ede3-cbc'));
  assert.ok(r.items.some(i => i.text === 'sha1'));
  const res = M.analyze.analyze({ sources: [{ label: 'code', items: r.items, mode: 'code' }] });
  assert.ok(res.counts.total >= 2, JSON.stringify(res.counts));
  assert.ok(res.list.some(g => /md5|sha1|des/i.test(g.text)), JSON.stringify(res.list.map(g => g.text)));
});

test('Math.random, an old TLS version and a disabled certificate check are reported as hints', () => {
  const r = J.scanText(fx('app.ts'), 'app.ts');
  const hints = r.findings.map(f => f.hint).filter(Boolean);
  assert.ok(hints.includes('weak-random'), hints.join(','));
  assert.ok(hints.includes('tls-old'), hints.join(','));
  assert.ok(hints.includes('tls-no-verify'), hints.join(','));
});

test('a file with no crypto call says so instead of returning a silent empty result', () => {
  const r = J.scanText(fx('clean.js'), 'clean.js');
  assert.equal(r.ok, true);
  assert.equal(r.findings.length, 0);
  assert.ok(r.notes.includes('js-no-crypto-calls'));
});

test('only JavaScript and TypeScript extensions are read', () => {
  assert.equal(J.scanText(fx('clean.js'), 'clean.py').error, 'not-js');
  assert.equal(J.scanText(fx('clean.js'), 'clean.tsx').ok, true);
  assert.equal(J.scanText('', 'empty.js').error, 'empty');
});

test('scanning several files keeps the file name on every finding', () => {
  const r = J.scanFiles([{ name: 'a.js', text: fx('weak.js') }, { name: 'b.ts', text: fx('app.ts') }, { name: 'c.py', text: 'x' }]);
  assert.equal(r.ok, true);
  assert.ok(r.findings.every(f => f.file === 'a.js' || f.file === 'b.ts'), JSON.stringify(r.findings.map(f => f.file)));
  assert.ok(r.notes.some(n => n.startsWith('js-file-failed:')), JSON.stringify(r.notes));
});

// The cap was checked inside the per-line rule loop and returned from that one rule, so the next line
// kept adding findings: a file with thousands of crypto calls reported thousands of findings. The cap
// now stops the scan, and the result says it stopped rather than looking complete.
test('the finding cap is enforced and the scan says that it stopped', () => {
  const line = "const c = crypto.subtle.encrypt('aes-128-cbc', key, data);\n";
  const r = J.scanText(line.repeat(J.LIMITS.findings + 50), 'many.js');
  assert.equal(r.ok, true, r.error);
  assert.equal(r.findings.length, J.LIMITS.findings, 'the cap did not stop the scan');
  assert.ok(r.notes.includes('js-findings-truncated'), JSON.stringify(r.notes));
});

test('a file under the cap does not report a truncation', () => {
  const r = J.scanText("const c = crypto.subtle.encrypt('aes-128-cbc', key, data);\n", 'one.js');
  assert.equal(r.findings.length, 1);
  assert.equal(r.notes.includes('js-findings-truncated'), false);
});
