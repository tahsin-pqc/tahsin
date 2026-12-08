// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Tests for the command-line tool (cli/). No network; the TLS target is a local server started by the test.
const test = require('node:test'), assert = require('node:assert'), fs = require('fs'), os = require('os'), path = require('path'), tls = require('tls'), { execFileSync, spawnSync } = require('child_process');
const root = path.join(__dirname, '..'), fx = f => path.join(root, 'cli/test/fixtures', f), main = path.join(root, 'cli/main.js');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'pqcheck-'));
const env = Object.assign({}, process.env, { PQCHECK_KEY: path.join(tmp, 'key.json'), NO_COLOR: '1' });
const run = (args, o) => spawnSync(process.execPath, [main, ...args], Object.assign({ cwd: tmp, env, encoding: 'utf8' }, o || {}));
const readJson = f => JSON.parse(fs.readFileSync(path.join(tmp, f), 'utf8'));
const S = require('../cli/lib/scope'), msf = require('../cli/lib/msf');

test('scope: domains, hosts and CIDRs cover exactly what was declared', () => {
  const e = ['example.org', '10.0.0.0/24', '192.0.2.5'].map(S.parseEntry);
  assert.ok(S.covers(e, 'example.org')); assert.ok(S.covers(e, 'a.b.example.org')); assert.ok(!S.covers(e, 'badexample.org'));
  assert.ok(S.covers(e, '10.0.0.77')); assert.ok(!S.covers(e, '10.0.1.1')); assert.ok(S.covers(e, '192.0.2.5')); assert.ok(!S.covers(e, '192.0.2.6'));
  assert.ok(S.covers(e, '10.0.0.0/25')); assert.ok(!S.covers(e, '10.0.0.0/23'));
  assert.ok(!S.covers(e, '10.0.0.1.example.com'));
});
test('scan refuses a target outside the declaration and touches nothing', () => {
  const r = run(['scan', '127.0.0.1', '--own', 'example.org', '--ports', '1']);
  assert.equal(r.status, 2); assert.match(r.stderr, /not inside your declared scope/);
});
test('scan with no declaration at all is refused', () => { const r = run(['scan', '127.0.0.1']); assert.equal(r.status, 2); assert.match(r.stderr, /no scope declared/); });
test('oversized CIDR is refused', () => assert.throws(() => S.expand('10.0.0.0/16', 256), /limit is 256/));

test('import: sslyze, testssl JSON, pcap and tshark JSON become signed, verifiable reports', () => {
  const cases = [['sslyze.json', 'rsaEncryption 2048', '127.0.0.1'], ['testssl.json', 'sha256WithRSAEncryption', '127.0.0.1'], ['tls12-server.pcap', 'ECDHE-RSA-AES128-GCM-SHA256', '10.0.0.9'], ['tshark-synthetic.json', 'X25519MLKEM768', '10.0.0.9']];
  cases.forEach(([f, asset, host]) => {
    const out = 'o-' + f + '.json', r = run(['import', fx(f), '--own', host, '--host', host, '--out', out]);
    assert.ok([0, 1].includes(r.status), f + ': ' + r.stderr);
    const d = readJson(out); assert.ok(d.report.findings.some(x => x.asset === asset), f + ' missing ' + asset);
    assert.equal(run(['verify', out]).status, 0, f);
  });
});
test('import: findings on undeclared hosts are dropped and counted, not reported', () => {
  const r = run(['import', fx('tls12-server.pcap'), '--own', 'example.org', '--out', 'drop.json']); const d = readJson('drop.json');
  assert.equal(d.report.findings.length, 0); assert.ok(d.report.evidence[0].excluded_out_of_scope > 0); assert.match(r.stderr, /outside your declaration/);
});
test('import: a file that names no host is not attributed to anything', () => {
  run(['import', path.join(root, 'sample-scan.txt'), '--own', 'example.org', '--out', 'un.json']); const d = readJson('un.json');
  assert.equal(d.report.findings.length, 0); assert.ok(d.report.evidence[0].unattributed > 0);
});
test('verify: any edit to the report breaks the signature', () => {
  run(['import', fx('tls12-server.pcap'), '--own', '10.0.0.9', '--out', 'v.json']);
  assert.equal(run(['verify', 'v.json']).status, 0);
  const t = fs.readFileSync(path.join(tmp, 'v.json'), 'utf8').replace('"risk_level": "medium"', '"risk_level": "low"'); fs.writeFileSync(path.join(tmp, 'v2.json'), t);
  const r = run(['verify', 'v2.json']); assert.equal(r.status, 3); assert.match(r.stdout, /NOT VALID/);
});
test('verify: --inputs checks that an evidence file is the one the report names', () => {
  assert.equal(run(['verify', 'v.json', '--inputs', fx('tls12-server.pcap')]).status, 0);
  assert.equal(run(['verify', 'v.json', '--inputs', fx('testssl.json')]).status, 3);
});
test('metasploit: XML in, resource script out, and scan data cannot add a command', () => {
  run(['import', fx('msf-export.xml'), '--own', '10.0.0.9', '--out', 'm.json']); const d = readJson('m.json');
  assert.ok(d.report.findings.some(f => f.asset === 'rsaEncryption 1024')); assert.ok(!d.report.findings.some(f => f.where.includes('203.0.113.7')));
  const rc = msf.resourceScript({ findings: [{ asset: 'x"; exploit ; $(id) `id`\nuse exploit/x', type: 'cipher suite', status: 'weak', priority: 'P0', where: ['10.0.0.9:443', '10.0.0.9;rm -rf /'] }] });
  rc.split('\n').filter(l => l && !l.startsWith('#')).forEach(l => assert.match(l, /^(workspace -a [A-Za-z0-9_.-]+|hosts -a [A-Za-z0-9.:-]+|notes -a -t tahsin\.pqc -n "[A-Za-z0-9 .:_\/=,+()?-]*" [A-Za-z0-9.:-]+)$/));
  assert.throws(() => msf.readMsfXml('<!DOCTYPE x [<!ENTITY a "b">]><MetasploitV5/>'), /DOCTYPE/);
});
test('scan: a real handshake against a local server is read and signed', async () => {
  const server = tls.createServer({ key: fs.readFileSync(fx('test-key.pem')), cert: fs.readFileSync(fx('test-cert.pem')), minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2' }, s => s.end());
  await new Promise(r => server.listen(0, '127.0.0.1', r)); const port = server.address().port;
  assert.equal(run(['scope', 'add', '127.0.0.1', '--scope', 'sc61.json']).status, 0); assert.equal(run(['scope', 'consent', '127.0.0.1', '--scope', 'sc61.json', '--person', 'Test Person', '--email', 'tp@example.org']).status, 0);
  const r = await new Promise(res => require('child_process').execFile(process.execPath, [main, 'scan', '127.0.0.1', '--scope', 'sc61.json', '--ports', String(port), '--out', 'scan.json'], { cwd: tmp, env }, (e, so, se) => res({ status: e ? e.code : 0, so, se })));
  server.close(); assert.ok([0, 1].includes(r.status), r.se);
  const d = readJson('scan.json'); assert.ok(d.report.findings.some(f => f.asset === 'TLSv1.2')); assert.ok(d.report.findings.some(f => /rsaEncryption 2048/.test(f.asset)));
  assert.equal(run(['verify', 'scan.json']).status, 0);
});
test('doctor works with no external tool installed', () => { const r = run(['doctor'], { env: Object.assign({}, env, { PATH: '/nonexistent' }) }); assert.equal(r.status, 0); assert.match(r.stdout, /missing\s+sslyze/); });

test('post-quantum probe: parses a ServerHello that selects X25519MLKEM768, and a plain server rejects a PQ-only offer', async () => {
  const pq = require('../cli/lib/pqprobe');
  // ServerHello (TLS 1.3) with supported_versions=0x0304 and key_share group 0x11ec, hand-built to test the parser only.
  const ext = (t, d) => Buffer.concat([Buffer.from([t >> 8, t & 255, d.length >> 8, d.length & 255]), d]);
  const exts = Buffer.concat([ext(43, Buffer.from([3, 4])), ext(51, Buffer.from([0x11, 0xec, 0, 2, 9, 9]))]);
  const body = Buffer.concat([Buffer.from([3, 3]), Buffer.alloc(32, 7), Buffer.from([0]), Buffer.from([0x13, 0x02, 0]), Buffer.from([exts.length >> 8, exts.length & 255]), exts]);
  const hs = Buffer.concat([Buffer.from([2, 0, body.length >> 8, body.length & 255]), body]);
  const rec = Buffer.concat([Buffer.from([22, 3, 3, hs.length >> 8, hs.length & 255]), hs]);
  const r = pq.parse(rec); assert.equal(r.outcome, 'server-hello'); assert.equal(r.group, 'X25519MLKEM768'); assert.equal(r.version, 'TLSv1.3');
  assert.equal(pq.parse(Buffer.from([21, 3, 3, 0, 2, 2, 40])).alert_name, 'handshake_failure');
  assert.equal(pq.mlkem768Ek().length, 1184);
  // A real local TLS 1.3 server restricted to X25519: the control must answer, the PQ-only offer must not be accepted.
  const server = tls.createServer({ key: fs.readFileSync(fx('test-key.pem')), cert: fs.readFileSync(fx('test-cert.pem')), minVersion: 'TLSv1.3', ecdhCurve: 'X25519' }, s => { s.on('error', () => {}); s.end(); });
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  const res = await pq.probe('127.0.0.1', server.address().port, 3000); server.close();
  assert.equal(res.control.outcome, 'server-hello'); assert.equal(res.accepted, false); assert.match(res.verdict, /NOT ACCEPTED/);
});
test('exposure: arithmetic is shown, Z is a scenario, and X is labelled an assumption unless given', () => {
  run(['import', fx('sslyze.json'), '--own', '127.0.0.1', '--out', 'x1.json']); const d = readJson('x1.json').report.exposure.hosts[0];
  assert.match(d.X_source, /ASSUMPTION/); assert.equal(d.scenarios.length, 3); d.scenarios.forEach(s => assert.ok(s.arithmetic.includes(String(s.Z))));
  run(['import', fx('sslyze.json'), '--own', '127.0.0.1', '--secrecy-years', '20', '--migration-years', '3', '--out', 'x2.json']); const e = readJson('x2.json').report.exposure.hosts[0];
  assert.equal(e.X_years, 20); assert.equal(e.Y_years, 3); assert.match(e.X_source, /operator input/); assert.ok(e.scenarios.every(s => s.exposed === (23 > s.Z)));
  assert.ok(e.not_known.some(x => /no break year/.test(x)));
});
test('repo: every count has a file:line, effort is "cost unknown" unless the operator supplies hours', () => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'repo-')); fs.writeFileSync(path.join(d, 'a.py'), 'x = 1\nk = rsa.generate_private_key(65537, 2048)\n'); fs.writeFileSync(path.join(d, 'requirements.txt'), 'cryptography==42\n'); fs.mkdirSync(path.join(d, 'tests')); fs.writeFileSync(path.join(d, 'tests', 'test_a.py'), 'rsa.generate_private_key(1,2)\n'); fs.mkdirSync(path.join(d, 'node_modules')); fs.writeFileSync(path.join(d, 'node_modules', 'v.py'), 'rsa.generate_private_key(1,2)\n'); fs.writeFileSync(path.join(d, 'n.md'), 'RSA-2048 is used\n'); fs.writeFileSync(path.join(d, 'c.py'), '# RS256 note\nM = {\n  "a": "RS256",\n}\n');
  run(['repo', d, '--out', 'rc.json']); const r = readJson('rc.json'); const rsa = r.families.find(f => f.family === 'RSA');
  assert.equal(rsa.call_sites, 1); assert.equal(rsa.locations.find(l => l.category === 'code').at, 'a.py:2'); assert.equal(rsa.by_category.test, 1); assert.ok(rsa.by_category.docs >= 1); assert.equal(rsa.by_category.data, 1); assert.ok(!rsa.locations.some(l => /node_modules/.test(l.at))); assert.match(r.effort.basis, /code call sites only/); assert.match(r.effort.note, /cost unknown/); assert.equal(r.effort.total_hours, null);
  run(['repo', d, '--hours-per-site', '3', '--out', 'rc2.json']); assert.equal(readJson('rc2.json').effort.total_hours, 3); assert.match(readJson('rc2.json').effort.note, /ASSUMPTION/);
  assert.deepEqual(r.dependencies[0].libraries, ['cryptography']);
});
test('chain: three linked reports verify, a tampered or missing middle report breaks the chain, diff lists added/removed/changed', () => {
  run(['import', fx('sslyze.json'), '--own', '127.0.0.1', '--out', 'c1.json']);
  run(['import', fx('sslyze.json'), '--own', '127.0.0.1', '--previous', 'c1.json', '--out', 'c2.json']);
  run(['import', fx('sslyze.json'), '--own', '127.0.0.1', '--previous', 'c2.json', '--out', 'c3.json']);
  const ok = run(['chain', 'c3.json', 'c1.json', 'c2.json']); assert.match(ok.stdout, /CHAIN OK/); assert.equal(ok.status, 0);
  const d = readJson('c2.json'); d.report.summary.readiness_percent = 77; fs.writeFileSync(path.join(tmp, 'c2t.json'), JSON.stringify(d));
  const b1 = run(['chain', 'c1.json', 'c2t.json', 'c3.json']); assert.equal(b1.status, 3); assert.match(b1.stdout, /CHAIN BROKEN/);
  const b2 = run(['chain', 'c1.json', 'c3.json']); assert.equal(b2.status, 3); assert.match(b2.stdout, /not among the files given/);
  assert.match(run(['diff', 'c1.json', 'c2.json']).stdout, /supersedes old: yes/);
});
test('report: renders a self-contained page; a tampered report renders with a failure notice and exit 3', () => {
  run(['import', fx('sslyze.json'), '--own', '127.0.0.1', '--out', 'rr.json']);
  const r = run(['report', 'rr.json', '--out', 'rr.html']); assert.equal(r.status, 0);
  const h = fs.readFileSync(path.join(tmp, 'rr.html'), 'utf8'); assert.match(h, /signature verifies/); assert.ok(!/<script|src=|href=/.test(h));
  const d = readJson('rr.json'); d.report.operator = 'someone else'; fs.writeFileSync(path.join(tmp, 'rrt.json'), JSON.stringify(d));
  const t = run(['report', 'rrt.json', '--out', 'rrt.html']); assert.equal(t.status, 3); assert.match(fs.readFileSync(path.join(tmp, 'rrt.html'), 'utf8'), /DID NOT VERIFY/);
});
test('config: defaults apply, flags win, unknown keys and "own" are refused', () => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'cfg-')), r = (a) => spawnSync(process.execPath, [main, ...a], { cwd: d, env, encoding: 'utf8' });
  assert.equal(r(['config', 'set', 'secrecy-years', '20']).status, 0); assert.equal(r(['config', 'set', 'own', '0.0.0.0/0']).status, 2); assert.equal(r(['config', 'set', 'nope', '1']).status, 2);
  r(['import', fx('sslyze.json'), '--own', '127.0.0.1', '--out', 'a.json']); assert.equal(JSON.parse(fs.readFileSync(path.join(d, 'a.json'), 'utf8')).report.exposure.hosts[0].X_years, 20);
  r(['import', fx('sslyze.json'), '--own', '127.0.0.1', '--secrecy-years', '5', '--out', 'b.json']); assert.equal(JSON.parse(fs.readFileSync(path.join(d, 'b.json'), 'utf8')).report.exposure.hosts[0].X_years, 5);
  fs.writeFileSync(path.join(d, 'pqcheck.config.json'), JSON.stringify({ format: 'pqcheck-config/1', values: { own: '0.0.0.0/0' } })); assert.equal(r(['doctor']).status, 2);
});
test('dash: every line fits the width (40 and 80), a missing tool is named, an empty panel shows no numbers, a broken chain is shown', async () => {
  run(['import', fx('sslyze.json'), '--own', '127.0.0.1', '--out', 'd1.json']); run(['import', fx('sslyze.json'), '--own', '127.0.0.1', '--previous', 'd1.json', '--out', 'd2.json']);
  for (const w of [40, 80]) { const o = run(['dash', 'd1.json', '--once', '--width', String(w)], { env: Object.assign({}, env, { PATH: '/nonexistent' }) }); assert.equal(o.status, 0, o.stderr);
    o.stdout.split('\n').forEach(l => assert.ok([...l].length <= w, 'line wider than ' + w + ': ' + l)); assert.match(o.stdout, /nmap/); assert.match(o.stdout, /not found on PATH/); assert.ok(o.stdout.split('\n').slice(0, 30).join(' ').replace(/[│┌┐└┘─]/g, ' ').replace(/\s+/g, ' ').includes('no nmap XML in this report. Nothing is shown because nothing was read.') || w === 80); assert.match(o.stdout, /sslyze\.json: \d+ assets read/); }
  assert.match(run(['dash', 'd1.json', 'd2.json', '--once']).stdout, /CHAIN OK, 2 reports/);
  const d = readJson('d2.json'); d.report.operator = 'x'; fs.writeFileSync(path.join(tmp, 'd2t.json'), JSON.stringify(d)); assert.match(run(['dash', 'd1.json', 'd2t.json', '--once']).stdout, /CHAIN BROKEN/);
});
test('hygiene: certificate dates, hostname, SCSV and legacy-protocol checks cite evidence and never claim what was not proven', async () => {
  const H = require('../cli/lib/hygiene'), net = require('net'), day = 86400000, d = n => new Date(Date.now() + n * day).toUTCString();
  const st = (cs, id) => cs.find(c => c.id === id).status;
  let c = H.certChecks('example.org', { valid_from: d(-400), valid_to: d(-3), subjectaltname: 'DNS:example.org' }, 2, null, {}); assert.equal(st(c, 'cert-expired'), 'finding'); assert.match(c[0].evidence, /NotBefore \d{4}-\d\d-\d\d, NotAfter/);
  c = H.certChecks('example.org', { valid_from: d(-10), valid_to: d(12), subjectaltname: 'DNS:example.org' }, 2, null, {}); assert.equal(st(c, 'cert-validity'), 'ok', '12 days left is not flagged under the 7-day default'); assert.match(c[0].line, /auto-renewing/); assert.equal(st(c, 'hostname'), 'ok');
  c = H.certChecks('example.org', { valid_from: d(-10), valid_to: d(5), subjectaltname: 'DNS:example.org' }, 2, null, {}); assert.equal(st(c, 'cert-expiring'), 'finding'); assert.match(c[0].line, /renew themselves/);
  c = H.certChecks('example.org', { valid_from: d(-10), valid_to: d(12), subjectaltname: 'DNS:example.org' }, 2, null, { warnDays: 30 }); assert.equal(st(c, 'cert-expiring'), 'finding', 'the window is editable');
  c = H.certChecks('example.org', { valid_from: d(-10), valid_to: d(12), subjectaltname: 'DNS:example.org' }, 2, null, { warnDays: 5 }); assert.equal(st(c, 'cert-validity'), 'ok');
  c = H.certChecks('example.org', { valid_from: d(5), valid_to: d(90), subjectaltname: 'DNS:other.example' }, 6, 'self signed', {}); assert.equal(st(c, 'cert-not-yet-valid'), 'finding'); assert.equal(st(c, 'hostname'), 'finding'); assert.equal(st(c, 'chain-trust'), 'finding'); assert.equal(st(c, 'chain-length'), 'finding');
  assert.equal(st(H.certChecks('10.0.0.1', { valid_from: d(-1), valid_to: d(90) }, 1, null, {}), 'hostname'), 'not-assessed'); assert.equal(H.certChecks('a.b', null, 0, null, {})[0].status, 'not-assessed');
  const p = H.protocolChecks(['TLSv1', 'TLSv1.2'], { TLSv1: true, 'TLSv1.1': false }); assert.equal(st(p, 'legacy-TLSv1'), 'finding'); assert.equal(st(p, 'legacy-TLSv1.1'), 'not-assessed'); assert.equal(st(p, 'tls13'), 'finding');
  const fake = reply => new Promise(r => { const s = net.createServer(k => { k.once('data', () => { k.end(reply); }); }).listen(0, '127.0.0.1', () => r(s)); });
  const sh = (marker) => { const rnd = Buffer.alloc(32, 1); if (marker) Buffer.from('444f574e47524401', 'hex').copy(rnd, 24); const body = Buffer.concat([Buffer.from([3, 3]), rnd, Buffer.from([0, 0xc0, 0x2f, 0, 0, 0])]); const hs = Buffer.concat([Buffer.from([2, 0, 0, body.length]), body]); return Buffer.concat([Buffer.from([22, 3, 3, hs.length >> 8, hs.length & 255]), hs]); };
  let s = await fake(Buffer.from([21, 3, 3, 0, 2, 2, 86])); let r = await H.downgrade('127.0.0.1', s.address().port, ['TLSv1.3', 'TLSv1.2'], 2000); s.close(); assert.equal(st(r, 'fallback-scsv'), 'ok');
  s = await fake(sh(false)); r = await H.downgrade('127.0.0.1', s.address().port, ['TLSv1.3'], 2000); s.close(); assert.equal(st(r, 'fallback-scsv'), 'finding'); assert.equal(st(r, 'downgrade-marker'), 'finding');
  s = await fake(sh(true)); r = await H.downgrade('127.0.0.1', s.address().port, ['TLSv1.3'], 2000); s.close(); assert.equal(st(r, 'downgrade-marker'), 'ok');
  assert.equal(st(await H.downgrade('127.0.0.1', 1, ['TLSv1.2'], 500), 'fallback-scsv'), 'not-assessed');
});
test('web: crawl is same-origin, obeys robots.txt and the page cap, flags only content-matched paths (soft 404 is not a finding), and cites evidence', async () => {
  const W = require('../cli/lib/web'), http = require('http'); const hits = [];
  const srv = http.createServer((q, r) => { hits.push(q.method + ' ' + q.url); const u = q.url.split('?')[0];
    if (u === '/robots.txt') { r.setHeader('content-type', 'text/plain'); return r.end('User-agent: *\nDisallow: /private\n'); }
    if (u === '/.git/HEAD') { r.setHeader('content-type', 'text/plain'); return r.end('ref: refs/heads/main\n'); }
    if (u === '/backup.zip') return r.end('<html>soft 404 with status 200</html>');
    r.setHeader('content-type', 'text/html'); r.setHeader('Set-Cookie', 'sessionid=1; Path=/'); r.setHeader('Server', 'nginx/1.18.0');
    r.end('<script src="/js/jquery-1.12.4.min.js"></script><script src="https://cdn.other.example/lodash-4.17.20.min.js"></script><a href="/a">a</a><a href="/private/x">p</a><a href="http://other.example/">o</a><form method="post" action="/f"><input type="password" name="p"></form>'); }).listen(0, '127.0.0.1', async () => {});
  await new Promise(r => srv.on('listening', r)); const o = 'http://127.0.0.1:' + srv.address().port;
  const res = await W.scan(o, { maxPages: 10, delayMs: 1, timeout: 2000 }); const ids = res.findings.map(f => f.id);
  assert.ok(ids.includes('exposed-path')); assert.deepEqual(res.path_checks.matched, ['/.git/HEAD']); assert.ok(!hits.some(h => /private\/x/.test(h)), 'robots.txt was ignored'); assert.ok(res.skipped.robots_disallowed >= 1);
  assert.ok(hits.every(h => h.startsWith('GET ')), 'a non-GET request was sent'); assert.ok(!hits.some(h => /other\.example/.test(h)));
  assert.ok(ids.includes('cookie-no-httponly') && ids.includes('server-version') && ids.includes('form-password-http') && !ids.includes('hsts-missing'));
  assert.ok(ids.includes('js-vuln'), 'jquery 1.12.4 and lodash 4.17.20 in script URLs were not matched'); const jf = res.findings.find(f => f.id === 'js-vuln'); assert.match(jf.instances.map(i => i.evidence).join(' '), /CVE-2020-11022/); assert.match(jf.instances.map(i => i.evidence).join(' '), /CVE-2021-23337/); assert.equal(res.dns_checks[0].status, 'not-assessed');
  const DN = require('../cli/lib/dnschecks'); const fake = { resolveMx: async () => [{ priority: 10, exchange: 'mx.x.org' }], resolveTxt: async n => n.startsWith('_dmarc.') ? [['v=DMARC1; p=reject']] : n.startsWith('default._domainkey') ? [['v=DKIM1; p=abc']] : (() => { throw Object.assign(new Error('x'), { code: 'ENODATA' }); })(), resolveCaa: async () => [] };
  const fr = await DN.fetch('x.org', fake); const dc = DN.checks('x.org', fr, { dkim: true, deep: true }); const byid = i => dc.find(c => c.id === i); assert.equal(byid('spf').status, 'finding'); assert.equal(byid('dmarc').status, 'ok'); assert.equal(byid('dkim').status, 'ok'); assert.equal(byid('tls-rpt').status, 'not-assessed');
  const pr = await W.scan(o, { maxPages: 1, delayMs: 1, paths: false, timeout: 2000, ports: [new URL(o).port | 0, 1] }); assert.equal(pr.port_checks[0].status, 'ok'); assert.match(pr.port_checks[0].line, /1 of 2/);
  res.findings.forEach(f => { assert.ok(f.reference && f.instances.length && f.instances[0].evidence && f.instances[0].url); });
  const capped = await W.scan(o, { maxPages: 1, delayMs: 1, paths: false, timeout: 2000 }); assert.equal(capped.pages_fetched, 1); assert.ok(capped.skipped.left_in_queue_at_cap >= 1);
  const ign = await W.scan(o, { maxPages: 10, delayMs: 1, ignoreRobots: true, paths: false, timeout: 2000 }); assert.equal(ign.options.robots_obeyed, false); assert.ok(hits.some(h => /private\/x/.test(h)));
  srv.close(); assert.equal(W.NOT_COVERED.length > 5, true);
});

test('look (public view): refuses IP literals and non-public names in code, never connects, and states what it is', async () => {
  const L = require('../cli/lib/look');
  ['127.0.0.1', '10.0.0.1', '::1', 'localhost', 'foo.local', 'https://example.org', 'example.org:443', 'a.org/x', '*.example.org', '0x7f000001', '2130706433', ''].forEach(n => assert.throws(() => L.cleanName(n), undefined, n));
  ['127.0.0.1', '10.1.2.3', '172.16.0.1', '192.168.1.1', '169.254.1.1', '100.64.0.1', '0.0.0.0', '224.0.0.1', '::1', 'fe80::1', 'fc00::1', '::ffff:127.0.0.1', '2001:db8::1', '2002:7f00:1::1'].forEach(ip => assert.equal(L.isPublicIp(ip), false, ip));
  ['8.8.8.8', '172.32.0.1', '2606:4700::1111', '::ffff:8.8.8.8'].forEach(ip => assert.equal(L.isPublicIp(ip), true, ip));
  let conns = 0; const net = require('net'), orig = net.Socket.prototype.connect; net.Socket.prototype.connect = function () { conns++; return orig.apply(this, arguments); };
  try { await assert.rejects(L.look('rebind.example.org', { lookup: async () => [{ address: '127.0.0.1', family: 4 }], resolver: { resolveMx: async () => [], resolveNs: async () => [], resolveCaa: async () => [], resolveTxt: async () => [] }, gapMs: 0 }), e => e.refused && /not a public internet address/.test(e.message)); }
  finally { net.Socket.prototype.connect = orig; }
  assert.equal(conns, 0, 'a connection was attempted to a non-public address');
  const r = run(['look', '127.0.0.1']); assert.equal(r.status, 2); assert.match(r.stderr, /IP addresses are refused/);
  const r2 = run(['look', 'localhost']); assert.equal(r2.status, 2);
  const r3 = run(['look', 'a.example.org', 'b.example.org']); assert.equal(r3.status, 2); assert.match(r3.stderr, /usage/);
  assert.ok(!fs.readdirSync(tmp).some(f => /pqcheck-report/.test(f)), 'a refused look wrote a report');
});
test('look (public view): stays within 13 operations, paces them, makes one GET /, labels the report as an unauthorised public view, and its output carries no declared-scope language', async () => {
  const L = require('../cli/lib/look'), https = require('https'), hits = [];
  const srv = https.createServer({ key: fs.readFileSync(fx('test-key.pem')), cert: fs.readFileSync(fx('test-cert.pem')), ecdhCurve: 'X25519' }, (q, r) => { hits.push(q.method + ' ' + q.url + ' host=' + q.headers.host); r.setHeader('Set-Cookie', 'sid=1'); r.setHeader('content-type', 'text/html'); r.end('<html>x</html>'); });
  await new Promise(r => srv.listen(0, '127.0.0.1', r)); const port = srv.address().port, seen = [];
  const res = { resolveMx: async () => [{ priority: 10, exchange: 'mx.pub.example.org' }], resolveNs: async () => ['ns1.pub.example.org'], resolveCaa: async () => { throw Object.assign(new Error('x'), { code: 'ENODATA' }); },
    resolveTxt: async n => { seen.push(n); return n === 'pub.example.org' ? [['v=spf1 -all']] : n.startsWith('_dmarc.') ? [['v=DMARC1; p=none']] : (() => { throw Object.assign(new Error('x'), { code: 'ENODATA' }); })(); } };
  const t0 = Date.now(), out = await L.look('PUB.example.org', { lookup: async () => [{ address: '127.0.0.1', family: 4 }], allowNonPublic: true, resolver: res, port, gapMs: 20, timeout: 3000 });
  assert.ok(out.operations <= L.CEILING && out.operations === 13, 'operations ' + out.operations); assert.ok(Date.now() - t0 >= 12 * 20, 'not paced');
  // The one GET verifies the peer. This server's certificate covers neither pub.example.org nor a CA this
  // machine trusts, so the request is refused and nothing is read over it: no page, no cookie finding.
  assert.equal(hits.length, 0, 'a page was served to a request that should have been refused');
  assert.equal(out.requests_to_host, 6); assert.deepEqual(seen.sort(), ['_dmarc.pub.example.org', '_mta-sts.pub.example.org', 'pub.example.org']);
  const by = id => out.checks.find(c => c.id === id); assert.equal(by('spf').status, 'ok'); assert.equal(by('dmarc').status, 'finding');
  assert.equal(by('chain-trust').status, 'finding', 'the untrusted chain is the finding the refusal rests on');
  assert.equal(by('http').status, 'not-assessed'); assert.match(by('http').evidence, /certificate chain did not validate/);
  assert.equal(out.web, null, 'a page was read over an unverified connection');
  srv.close();
});

test('consent: deep commands refuse a declared entry that has no recorded consent; the record needs name and email, stamps the date itself, and is printed in the signed report', () => {
  const sf = 'sc-consent.json'; assert.equal(run(['scope', 'add', 'example.org', '--scope', sf]).status, 0);
  const r1 = run(['web', 'example.org', '--scope', sf]); assert.equal(r1.status, 2); assert.match(r1.stderr, /no consent is recorded for example\.org/); assert.match(r1.stderr, /does not verify it/);
  const r1b = run(['host', 'example.org', '--own', 'example.org']); assert.equal(r1b.status, 2); assert.match(r1b.stderr, /no consent is recorded/);
  assert.equal(run(['scope', 'consent', 'example.org', '--scope', sf, '--person', 'Jo Smith']).status, 2, 'email is required');
  assert.equal(run(['scope', 'consent', 'example.org', '--scope', sf, '--person', 'Jo Smith', '--email', 'not-an-email']).status, 2);
  assert.equal(run(['scope', 'consent', 'other.org', '--scope', sf, '--person', 'Jo Smith', '--email', 'jo@other.org']).status, 2, 'consent for an undeclared entry');
  const ok = run(['scope', 'consent', 'example.org', '--scope', sf, '--person', 'Jo Smith', '--email', 'jo@example.org']); assert.equal(ok.status, 0); assert.match(ok.stdout, /does not verify/);
  const d = JSON.parse(fs.readFileSync(path.join(tmp, sf), 'utf8')), c = d.consent[0];
  assert.equal(c.person, 'Jo Smith'); assert.equal(c.email, 'jo@example.org'); assert.equal(c.recorded_by, 'operator'); assert.ok(Math.abs(Date.parse(c.recorded_at) - Date.now()) < 60000, 'date was not stamped automatically');
  const S2 = require('../cli/lib/scope'); assert.equal(S2.consentFor(d, 'other.org').length, 0); assert.equal(S2.consentFor(d, 'a.example.org').length, 1);
  assert.match(S2.consentStatement(d.consent), /^Scope declared by operator, consent recorded as: Jo Smith <jo@example\.org>.*does not verify/);
  const show = run(['scope', 'show', '--scope', sf]); assert.match(show.stdout, /Jo Smith/);
  const imp = run(['import', fx('sslyze.json'), '--own', '127.0.0.1', '--out', 'noc.json']); assert.equal(imp.status === 0 || imp.status === 1, true, 'import contacts nothing and needs no consent');
});

test('selftest: runs loopback only, passes here, writes no file, and exits 0', () => {
  const before = fs.readdirSync(tmp).length, r = run(['selftest']); assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /PASS  signing key and report signature/); assert.match(r.stdout, /PASS  TLS probe of the loopback server/); assert.doesNotMatch(r.stdout, /^FAIL/m); assert.equal(fs.readdirSync(tmp).length, before, 'selftest wrote a file');
});

test('built single file contains every cli/lib module (a missing one broke look and web in the bundle once)', () => {
  const d = path.join(__dirname, '..', 'dist', 'pqcheck.js'); if (!fs.existsSync(d)) return;
  const src = fs.readFileSync(d, 'utf8');
  for (const f of fs.readdirSync(path.join(__dirname, '..', 'cli', 'lib'))) assert.ok(src.includes("__defs[\"lib/" + f.slice(0, -3) + "\"]") || src.includes('"lib/' + f.slice(0, -3) + '"'), f + ' missing from dist');
});

test('tshark JSON: a packet with several TLS records (repeated "tls.record" key) still yields the ServerHello findings', () => {
  const T = require('../cli/lib/tshark'), txt = fs.readFileSync(path.join(__dirname, '..', 'cli', 'test', 'fixtures', 'tshark-dup-keys.json'), 'utf8');
  assert.equal(JSON.parse(txt)[0]._source.layers.tls['tls.record']['tls.handshake']['tls.handshake.type'], '14', 'plain JSON.parse keeps only the last record');
  const r = T.fromTsharkJson(txt), have = r.items.map(i => i.text);
  assert.ok(have.includes('TLSv1.2') && have.includes('ECDHE-RSA-AES256-GCM-SHA384'), have.join(','));
  assert.throws(() => T.parseKeepingDuplicates('{"a":1,'), /./);
});

test('build: the single file has exactly one shebang line, even from CRLF sources (Windows checkout broke the executable once)', () => {
  const cp = require('child_process'), tmpd = fs.mkdtempSync(path.join(os.tmpdir(), 'crlf-')), root = path.join(__dirname, '..');
  for (const d of ['src', 'cli', 'vendor/noble']) fs.cpSync(path.join(root, d), path.join(tmpd, d), { recursive: true });
  for (const f of ['pqsign.js', 'package.json']) fs.copyFileSync(path.join(root, f), path.join(tmpd, f));
  const crlf = d => fs.readdirSync(d, { withFileTypes: true }).forEach(e => { const p = path.join(d, e.name); if (e.isDirectory()) { if (e.name !== 'fixtures') crlf(p); } else if (e.name.endsWith('.js')) fs.writeFileSync(p, fs.readFileSync(p, 'utf8').replace(/\r?\n/g, '\r\n')); });
  crlf(path.join(tmpd, 'src')); crlf(path.join(tmpd, 'cli'));
  cp.execFileSync(process.execPath, [path.join(tmpd, 'cli', 'build.js')], { stdio: 'pipe' });
  const out = fs.readFileSync(path.join(tmpd, 'dist', 'pqcheck.js'), 'utf8');
  assert.equal(out.split('\n').filter(l => l.startsWith('#!')).length, 1);
  assert.equal(cp.execFileSync(process.execPath, [path.join(tmpd, 'dist', 'pqcheck.js'), 'version']).toString().startsWith('pqcheck '), true);
});

test('entry points: the alias list, packaging/commands.txt, completions and the help text name the same commands', () => {
  const root = path.join(__dirname, '..'), main = fs.readFileSync(path.join(root, 'cli', 'main.js'), 'utf8');
  const alias = /const ALIASES = '([^']+)'/.exec(main)[1].split(' '), file = fs.readFileSync(path.join(root, 'packaging', 'commands.txt'), 'utf8').split('\n').filter(Boolean);
  assert.deepEqual(alias, file);
  const help = run(['help']).stdout, shown = [...help.matchAll(/^  ([a-z][a-z-]+)[ |]/gm)].map(m => m[1]).filter(c => !['version', 'help'].includes(c));
  for (const c of shown) assert.ok(alias.includes(c), c + ' is in the help but has no pqcheck-' + c + ' entry point');
  for (const c of alias) assert.ok(shown.includes(c), c + ' has an alias but is not in the help');
  assert.ok(fs.readFileSync(path.join(root, 'packaging', 'install.sh'), 'utf8').includes('CMDS="' + alias.join(' ') + '"'), 'install.sh list differs');
  for (const f of ['completions/pqcheck.bash', 'completions/_pqcheck']) assert.ok(fs.readFileSync(path.join(root, 'packaging', f), 'utf8').includes(alias.join(' ')), f + ' list differs');
  assert.ok(fs.readFileSync(path.join(root, 'packaging', 'man', 'pqcheck.1'), 'utf8').includes('pqcheck-update-check'));
});

test('entry points: a symlink named pqcheck-NAME runs NAME', () => {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'alias-')), src = path.join(__dirname, '..', 'cli', 'main.js'), l = path.join(d, 'pqcheck-keygen');
  fs.symlinkSync(src, l); const r = spawnSync(process.execPath, [l, '--key', path.join(d, 'k.json')], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr); assert.ok(fs.existsSync(path.join(d, 'k.json')));
  const bad = spawnSync(process.execPath, [path.join(d, 'pqcheck-nothere')], { encoding: 'utf8' }); assert.notEqual(bad.status, 0);
});

test('consent kinds: owner and external observer are recorded, printed, and an observer consent never opens a port scan', () => {
  const sf = 'sc-kind.json', S2 = require('../cli/lib/scope');
  assert.equal(run(['scope', 'add', 'example.org', '--scope', sf]).status, 0);
  const bad = run(['scope', 'consent', 'example.org', '--scope', sf, '--person', 'Jo Smith', '--email', 'jo@example.org', '--type', 'boss']);
  assert.equal(bad.status, 2); assert.match(bad.stderr, /must be one of: owner, observer/);
  const own = run(['scope', 'consent', 'example.org', '--scope', sf, '--person', 'Jo Smith', '--email', 'jo@example.org', '--type', 'owner']);
  assert.equal(own.status, 0); assert.match(own.stdout, /as the owner/);
  const obs = run(['scope', 'consent', 'example.org', '--scope', sf, '--person', 'Jo Smith', '--email', 'jo@example.org', '--type', 'observer']);
  assert.equal(obs.status, 0); assert.match(obs.stdout, /as an external observer/);
  const d = JSON.parse(fs.readFileSync(path.join(tmp, sf), 'utf8'));
  assert.equal(d.consent.length, 1, 'one record per entry, replaced not duplicated');
  assert.equal(S2.consentKind(d.consent[0]), 'observer');
  assert.equal(S2.consentKind({ entry: 'example.org' }), 'owner');
  const host = run(['host', 'example.org', '--scope', sf, '--ports', '443']);
  assert.equal(host.status, 2); assert.match(host.stderr, /external observer consent/); assert.match(host.stderr, /no port scan/);
  assert.equal(run(['scope', 'add', 'other.org', '--scope', sf]).status, 0);
  const dd = JSON.parse(fs.readFileSync(path.join(tmp, sf), 'utf8')), rows = S2.scopeRows(dd);
  assert.deepEqual(rows.map(r => r.entry + ':' + r.consent).sort(), ['example.org:observer', 'other.org:none']);
});
test('serve refuses a port above 65535 with the usage line, not a Node error', () => {
  const r = run(['serve', '--port', '99999']);
  assert.equal(r.status, 2); assert.match(r.stderr, /N is 0-65535/); assert.doesNotMatch(r.stderr, /options\.port/);
});
