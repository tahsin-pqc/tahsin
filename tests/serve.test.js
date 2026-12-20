// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Tests for `pqcheck serve`: the loopback page that drives the deep web scan.
// No outside network: the target is a local HTTPS server started here.
const test = require('node:test'), assert = require('node:assert'), fs = require('fs'), os = require('os'), path = require('path'), https = require('https');
const root = path.join(__dirname, '..'), fx = f => path.join(root, 'cli/test/fixtures', f);
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'serve-'));
process.env.PQCHECK_KEY = path.join(tmp, 'key.json');
const SV = require('../cli/lib/serve');
// The TLS identity for the local target is made in this process, not read from a file: a private key
// committed to the tree ships in every source archive and every scanner flags it (GHSA-5qfq-96qp-h265).
const ID = require('../cli/lib/loopcert').newPair();

async function withServer(fn) {
  const hits = [];
  const srv = https.createServer({ key: ID.key, cert: ID.cert }, (q, r) => {
    hits.push(q.url);
    r.setHeader('content-type', 'text/html');
    r.end('<html><head><title>t</title></head><body><a href="/a">a</a></body></html>');
  });
  await new Promise(r => srv.listen(0, '127.0.0.1', r));
  const port = srv.address().port;
  try { return await fn('https://127.0.0.1:' + port, hits, ID.cert); } finally { await new Promise(r => srv.close(r)); }
}

const post = (url, fields) => fetch(url, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(fields).toString() });

test('serve: the form loads on the token path only, carries no script, and offers the declaration and the consent', async () => {
  const s = await SV.start({ port: 0 });
  try {
    const page = await (await fetch(s.url)).text();
    assert.match(page, /name="domain"/); assert.match(page, /name="declare"/); assert.match(page, /name="person"/); assert.match(page, /name="email"/);
    assert.ok(!/<script/i.test(page), 'the page carries no script');
    assert.match(page, /Content-Security-Policy/);
    assert.match(page, /127\.0\.0\.1 only/);
    assert.equal((await fetch(s.url.replace(s.token, 'not-the-token'))).status, 404, 'another token is refused');
    assert.equal((await fetch(s.url.replace(/\/$/, '') + '/report')).status, 404, 'no report before a scan');
  } finally { await s.close(); }
});

test('serve: no scan without the declaration, the consent, or a usable domain', async () => {
  const s = await SV.start({ port: 0 });
  try {
    const noDecl = await post(s.url + 'scan', { domain: 'example.com', person: 'Osama Mohamed', email: 'o@example.com' });
    assert.equal(noDecl.status, 400); assert.match(await noDecl.text(), /No scan without the declaration/);
    const noConsent = await post(s.url + 'scan', { domain: 'example.com', declare: 'on', person: '', email: '' });
    assert.equal(noConsent.status, 400); assert.match(await noConsent.text(), /consenting person/);
    const cidr = await post(s.url + 'scan', { domain: '10.0.0.0/24', declare: 'on', person: 'Osama Mohamed', email: 'o@example.com' });
    assert.equal(cidr.status, 400); assert.match(await cidr.text(), /not a network/);
  } finally { await s.close(); }
});

test('serve: a declared scan runs the same engine, renders the report, and offers the signed JSON', async () => {
  await withServer(async (origin, hits, ca) => {
    const fields = { domain: '127.0.0.1', declare: 'on', person: 'Osama Mohamed', email: 'o@example.com', note: 'test', maxpages: '2', delay: '0' };
    // The local server's certificate is not in any trust store, so the scan is given that CA: verification
    // stays on and the peer still has to prove its chain (the same route a private CA takes, --ca FILE).
    const out = await SV.runScan(fields, { origin, ca });
    assert.equal(out.doc.format, 'tahsin-signed-report/1');
    assert.equal(out.ver.ok, true, 'the report it renders verifies');
    assert.match(out.html, /Tahsin/);
    assert.match(out.html, /this run assessed none/, 'the zero asset count is explained, not left to read as "nothing found"');
    assert.ok(!/<script/i.test(out.html), 'the rendered report carries no script');
    const s = await SV.start({ port: 0 });
    try {
      const r = await post(s.url + 'scan', fields);
      assert.equal(r.status, 200);
      const page = await r.text();
      assert.match(page, /tahsin-signed-report|Tahsin/);
      assert.match(page, /href="\/[a-f0-9]+\/report" download/, 'the result page links the signed JSON');
      const rep = await fetch(s.url + 'report');
      assert.equal(rep.status, 200);
      assert.match(rep.headers.get('content-disposition'), /attachment; filename="pqcheck-report-/);
      const doc = JSON.parse(await rep.text());
      assert.equal(doc.format, 'tahsin-signed-report/1');
    } finally { await s.close(); }
  });
});

test('serve: the real command accepts --port N, prints one URL, and refuses a bad port', async () => {
  const cp = require('child_process'), main = path.join(root, 'cli/main.js');
  const bad = cp.spawnSync(process.execPath, [main, 'serve', '--port', 'nope'], { cwd: tmp, env: process.env, encoding: 'utf8', timeout: 20000 });
  assert.equal(bad.status, 2); assert.match(bad.stderr, /usage: pqcheck serve/);
  const ch = cp.spawn(process.execPath, [main, 'serve', '--port', '0'], { cwd: tmp, env: process.env, stdio: ['ignore', 'pipe', 'pipe'] });
  try {
    const url = await new Promise((res, rej) => {
      let out = ''; const t = setTimeout(() => rej(new Error('no URL printed: ' + out)), 15000);
      ch.stdout.on('data', d => { out += d; const m = out.match(/http:\/\/127\.0\.0\.1:\d+\/[a-f0-9]+\//); if (m) { clearTimeout(t); res(m[0]); } });
      ch.on('exit', c => { clearTimeout(t); rej(new Error('exited ' + c + ': ' + out)); });
    });
    assert.ok(!/:0\//.test(url), 'a real port, not 0: ' + url);
    const page = await (await fetch(url)).text();
    assert.match(page, /name="domain"/);
  } finally { ch.kill('SIGKILL'); }
});

test('serve: the form records which declaration was chosen, and an observer scan carries it into the report', async () => {
  await withServer(async origin => {
    const s = await SV.start({ port: 0 });
    try {
      const page = await (await fetch(s.url)).text();
      assert.match(page, /name="kind" value="owner"/); assert.match(page, /name="kind" value="observer"/);
      assert.match(page, /scans no ports in either case/);
      const fields = { domain: '127.0.0.1', declare: 'on', person: 'Osama Mohamed', email: 'o@example.com', kind: 'observer', maxpages: '2', delay: '0' };
      const r = await post(s.url + 'scan', fields);
      assert.equal(r.status, 200);
      const rep = JSON.parse(await (await fetch(s.url + 'report')).text());
      assert.equal(rep.report.scope.consent[0].kind, 'observer');
      assert.equal(rep.report.scope.rows[0].consent, 'observer');
      assert.match(rep.report.scope.statement, /as an external observer of 127\.0\.0\.1/);
    } finally { await s.close(); }
  });
});
test('serve: a page cap or delay that is not a number is refused by name, never turned into NaN', async () => {
  // A NaN cap is a cap no comparison ever reaches: the crawl runs unbounded. A NaN delay is 0 ms. Both
  // went into the signed report as null, so the report could not say what limits the run had. Proven
  // before the fix: maxpages=abc fetched 81 pages and the report recorded max_pages: null.
  await withServer(async (origin, hits, ca) => {
    for (const bad of [{ maxpages: 'abc' }, { delay: 'abc' }, { maxpages: '50 pages' }, { delay: '1e3' }]) {
      hits.length = 0;
      await assert.rejects(() => SV.runScan(Object.assign({ domain: '127.0.0.1', declare: 'on', person: 'Osama Mohamed', email: 'o@example.com' }, bad), { origin, ca }),
        /must be a whole number/, JSON.stringify(bad) + ' is refused');
      assert.equal(hits.length, 0, JSON.stringify(bad) + ' sends no request at all');
    }
    const ok = await SV.runScan({ domain: '127.0.0.1', declare: 'on', person: 'Osama Mohamed', email: 'o@example.com', maxpages: '3', delay: '0' }, { origin, ca });
    assert.equal(ok.doc.report.web.options.max_pages, 3);
    assert.equal(ok.doc.report.web.options.delay_ms, 0);
    const clamped = await SV.runScan({ domain: '127.0.0.1', declare: 'on', person: 'Osama Mohamed', email: 'o@example.com', maxpages: '9999', delay: '0' }, { origin, ca });
    assert.equal(clamped.doc.report.web.options.max_pages, 200, 'a number out of range is clamped, and the report says the value used');
  });
});

test('serve: the form answers 400 with the reason when the cap cannot be read', async () => {
  const s = await SV.start({ port: 0 });
  try {
    const r = await post(s.url + 'scan', { domain: 'example.com', declare: 'on', person: 'Osama Mohamed', email: 'o@example.com', maxpages: 'abc' });
    assert.equal(r.status, 400);
    assert.match(await r.text(), /Max pages must be a whole number/);
  } finally { await s.close(); }
});
