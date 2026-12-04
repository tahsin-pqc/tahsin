// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Streaming reader tests: windowing, line splitting across boundaries, cancel, secret scan
// across a window boundary, and parity with the whole-text scanner.
const { M } = require('./helpers');
const S = M.stream, P = M.parsers;
const assert = require('assert');
let n = 0; const t = (name, fn) => { const r = fn(); if (r && r.then) return r.then(() => { n++; console.log('ok', name); }); fn = null; n++; console.log('ok', name); };
const MB = 1024 * 1024;

const tests = [
  t('chunks: fixed windows cover the blob exactly, progress reaches size', async () => {
    const size = 9 * MB + 123;
    const blob = new Blob([new Uint8Array(size)]);
    const got = []; let lastProgress = 0;
    for await (const buf of S.chunks(blob, { chunkSize: 4 * MB, onProgress: (d, s) => { lastProgress = d; assert.strictEqual(s, size); } })) got.push(buf.length);
    assert.deepStrictEqual(got, [4 * MB, 4 * MB, MB + 123]);
    assert.strictEqual(lastProgress, size);
  }),

  t('lines: CRLF, LF, and a final line without newline', async () => {
    const blob = new Blob(['a\r\nb\nc']);
    const out = [];
    for await (const l of S.lines(blob, {})) out.push(l);
    assert.deepStrictEqual(out, ['a', 'b', 'c']);
  }),

  t('lines: a line spanning many windows stays one line', async () => {
    const long = 'x'.repeat(9 * MB); // crosses the 4 MB window boundary twice
    const blob = new Blob([long + '\nend']);
    const out = [];
    for await (const l of S.lines(blob, {})) out.push(l);
    assert.strictEqual(out.length, 2);
    assert.strictEqual(out[0].length, 9 * MB);
    assert.strictEqual(out[1], 'end');
  }),

  t('lines: over-long line is refused', async () => {
    const blob = new Blob(['y'.repeat(S.MAX_LINE + 1)]);
    let code = '';
    try { for await (const l of S.lines(blob, {})) void l; } catch (e) { code = e.code; }
    assert.strictEqual(code, 'line-too-long');
  }),

  t('cancel: stops reading', async () => {
    const blob = new Blob([new Uint8Array(20 * MB)]);
    const signal = { cancelled: false };
    let code = '', windows = 0;
    try {
      for await (const buf of S.chunks(blob, { signal, onProgress: () => { windows++; signal.cancelled = true; } })) void buf;
    } catch (e) { code = e.code; }
    assert.strictEqual(code, 'cancelled');
    assert.ok(windows <= 2, 'stopped early, windows=' + windows);
  }),

  t('secret scan: pattern spanning a window boundary is caught', async () => {
    const pad = 'z'.repeat(S.CHUNK - 10); // secret header starts 10 bytes before the boundary
    const blob = new Blob([pad + '-----BEGIN PRIVATE KEY-----' + 'q'.repeat(100)]);
    const r = await S.scanSecrets(blob, {});
    assert.strictEqual(r.secret, true);
  }),

  t('secret scan: clean file passes, whole file is read', async () => {
    const body = 'TLSv1.2 offered\nAES-256-GCM\n'.repeat(1000);
    const blob = new Blob([body]);
    const r = await S.scanSecrets(blob, {});
    assert.strictEqual(r.secret, false);
    assert.strictEqual(r.bytesRead, blob.size);
  }),

  t('streamTextScan: identical items to the whole-text path', async () => {
    const lines = [];
    for (let i = 0; i < 500; i++) lines.push('TLSv1.0 offered', 'ECDHE-RSA-AES128-SHA', 'rsaEncryption', 'Public-Key: (2048 bit)', 'SSLv3 not offered (OK)', 'AES-256-GCM-SHA384', 'plain line ' + i);
    const text = lines.join('\n');
    const viaStream = (await S.streamTextScan(new Blob([text]), {})).items;
    const viaText = P.textScan(text);
    assert.deepStrictEqual(viaStream, viaText);
  }),

  t('streamTextScan: item cap truncates early', async () => {
    const text = 'TLSv1.0 offered\n'.repeat(5000);
    const r = await S.streamTextScan(new Blob([text]), { maxItems: 100 });
    assert.strictEqual(r.truncated, true);
    assert.strictEqual(r.items.length, 100);
    assert.ok(r.lines < 5000);
  })
];

Promise.all(tests.map(p => Promise.resolve(p))).then(() => console.log('stream.test.js: ' + n + ' tests passed'), e => { console.error(e); process.exit(1); });

// items-mode: a pre-parsed (streamed) source flows through analyze without text.
const st0 = M.analyze.analyze({ sources: [{ label: 'big.log', mode: 'scan', items: [{ text: 'TLSv1.0', type: 'protocol', where: '' }] }] });
assert.ok(st0.counts.total === 1 && st0.srcInfo[0].mode === 'scan', 'items-mode source analysed');
console.log('stream.test.js: items-mode analyse ok');
