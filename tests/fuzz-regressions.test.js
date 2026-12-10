// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
//
// The inputs the fuzzer broke, kept so they can never break quietly again.
//
// The first one is a denial of service in the browser-side parse. scripts/fuzz-parsers.js found it at
// seed 1, iteration 118: a text whose ninth line is 324,711 characters long, among ordinary testssl
// output, took 42,537ms in parseSource. The long line alone took 5ms, the rest of the file alone 5ms,
// and the long line cut to 200 characters 13ms, so the cost came from the combination. The cause was
// the algorithm pattern's unbounded `[A-Za-z0-9]+WithRSA`: on a long run of word characters it
// consumed the whole run at every start position before failing, which is quadratic. The tool invites
// people to paste scanner output, so a pasted line could freeze the tab.
//
// Two changes came out of it, and both are held here: the quantifier is bounded, and a line longer
// than 4,096 characters is not handed to the classifier at all. A skipped line is counted and its
// length reported, because the tool's claim is that it says what it did not analyse.
const test = require('node:test');
const assert = require('node:assert');
const { M, fs, path } = require('./helpers');

const PREFIX = '  Please file bugs @ https://tes';
const SUFFIX = 'ttssl.sh/bugs/';
const LONG = 324711;
const longLine = PREFIX + 'A'.repeat(LONG - PREFIX.length - SUFFIX.length) + SUFFIX;

// The input as the fuzzer built it: the long line at index 9 of the testssl fixture.
function hostile() {
  const lines = fs.readFileSync(path.join(__dirname, 'fixtures', 'testssl-example.com.txt'), 'utf8').split('\n');
  lines.splice(9, 0, longLine);
  return lines.join('\n');
}

test('a 324,711-character line among testssl output parses in milliseconds, not 42 seconds', () => {
  const text = hostile();
  const started = Date.now();
  const r = M.parsers.parseSource(text);
  const ms = Date.now() - started;
  assert.ok(ms < 500, 'the input that took 42,537ms took ' + ms + 'ms, so the quadratic path is back');
  assert.ok(r.items.length > 0, 'the ordinary lines around it must still be read');
});

test('a line too long to classify is reported with its count and its length, not silently dropped', () => {
  const r = M.parsers.parseSource(hostile());
  assert.ok(r.warnings.includes('lines-too-long'), 'the report has to say the line was skipped: ' + JSON.stringify(r.warnings));
  assert.equal(r.skippedLines, 1);
  assert.equal(r.longestLine, LONG);
  const a = M.analyze.analyze({ sources: [{ label: 'scan.txt', text: hostile() }] });
  const notice = a.issues.find(i => i.code === 'lines-too-long');
  assert.ok(notice, 'the notice must reach the report: ' + JSON.stringify(a.issues.map(i => i.code)));
  assert.equal(notice.n, 1);
  assert.equal(notice.max, LONG);
});

test('bounding the algorithm pattern did not cost it any real names', () => {
  for (const name of ['TLS_AES_256_GCM_SHA384', 'ECDHE-RSA-AES128-GCM-SHA256', 'sha256WithRSAEncryption', 'X25519MLKEM768', 'RSA-2048', 'ML-DSA-65']) {
    const c = M.core.classify(name);
    assert.ok(c && c.name, name + ' is no longer recognised');
  }
});

test('a line under the cap is still classified, so the cap is not doing the parsers work', () => {
  const line = 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 '.repeat(80).slice(0, 3800); // one long but ordinary cipher line
  const r = M.parsers.parseSource(line + '\nTLSv1.2');
  assert.ok(!r.warnings.includes('lines-too-long'), 'a 3,800-character line is inside the cap');
  assert.ok(r.items.length > 0, 'and it must still produce assets');
});
