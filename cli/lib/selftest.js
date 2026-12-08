// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// pqcheck selftest: checks that this install works on THIS machine. Loopback only: it starts a throwaway TLS server on 127.0.0.1,
// uses a throwaway signing key in memory, writes no file, and contacts nothing else. Output is meant to be pasted into a bug report.
const os = require('os'), tls = require('tls'), net = require('net');
async function run() {
  const rows = [], add = (name, status, detail) => rows.push({ name, status, detail: String(detail || '') });
  const step = async (name, fn) => { try { const r = await fn(); if (r && r.skip) add(name, 'SKIP', r.skip); else add(name, 'PASS', r && r.ok); } catch (e) { add(name, 'FAIL', e && e.message || e); } };
  const E = require('./engine'), R = require('./report'), PQ = E.PQ, { fingerprint } = require('./chain'), L = require('./look'), hyg = require('./hygiene');
  add('system', 'INFO', `pqcheck ${E.pkg.version} | node ${process.version} | openssl ${process.versions.openssl} | ${process.platform} ${process.arch} | ${os.type()} ${os.release()}`);
  await step('signing key and report signature', async () => {
    const kp = PQ.keygen(), rep = R.buildReport([{ label: 'selftest', kind: 'list', items: [{ text: 'RSA-2048', type: 'algorithm', where: 'selftest' }], notes: [], sha256: null }], { scope: { format: 'tahsin-scope/1', entries: [{ type: 'host', value: '127.0.0.1' }], statement: 'selftest' }, by: 'selftest', command: 'selftest' });
    const doc = await R.sign(rep, kp), v = await R.verify(doc, {});
    if (!v.ok) throw new Error('a fresh signature did not verify');
    doc.report.operator = 'edited'; if ((await R.verify(doc, {})).ok) throw new Error('an edited report still verified');
    return { ok: 'ML-DSA-65 sign and verify work; an edited report is rejected; fingerprint ' + fingerprint(rep).slice(0, 16) };
  });
  await step('classification engine', async () => { const a = E.M.analyze.analyze({ sources: [{ label: 't', mode: 'list', items: [{ text: 'RSA-2048', type: 'algorithm' }, { text: 'ML-KEM-768', type: 'algorithm' }], warnings: [] }] }); const s = a.list.map(g => g.text + '=' + g.status).join(', '); if (!/RSA-2048=vulnerable/i.test(s)) throw new Error('unexpected classification: ' + s); return { ok: s }; });
  let srv, port;
  await step('loopback TLS server starts', async () => { const kp = hyg.loopKeyPair(); srv = tls.createServer({ key: kp.key, cert: kp.cert, minVersion: 'TLSv1.2', ecdhCurve: 'X25519' }, s => { s.on('error', () => {}); s.end('HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n'); }); await new Promise((res, rej) => { srv.once('error', rej); srv.listen(0, '127.0.0.1', res); }); port = srv.address().port; return { ok: '127.0.0.1:' + port }; });
  if (srv) {
    await step('TLS probe of the loopback server', async () => { const r = await require('./probe').probeEndpoint('127.0.0.1', port, { timeout: 4000 }); const p = r.items.filter(i => i.type === 'protocol').map(i => i.text); if (!p.includes('TLSv1.3') && !p.includes('TLSv1.2')) throw new Error('no TLS 1.2 or 1.3 handshake completed'); return { ok: 'protocols seen: ' + p.join(', ') + '; ' + r.items.length + ' items; ' + r.checks.length + ' configuration checks' }; });
    await step('raw post-quantum ClientHello test', async () => { const r = await require('./pqprobe').probe('127.0.0.1', port, 4000); if (!r.verdict) throw new Error('no verdict'); return { ok: 'control ' + r.control.outcome + ' ' + (r.control.version || '') + '; ' + r.verdict.split(':')[0] }; });
    srv.close();
  }
  await step('legacy TLS 1.0/1.1 control (can this Node speak them?)', async () => { const a = await hyg.clientCanSpeak('TLSv1'), b = await hyg.clientCanSpeak('TLSv1.1'); return { ok: 'TLS 1.0: ' + (a ? 'yes' : 'no') + ', TLS 1.1: ' + (b ? 'yes' : 'no') + (a && b ? '' : ' (when no, "TLS 1.0/1.1 is off" is reported as not assessed, never as a pass)') }; });
  await step('hybrid group support in this OpenSSL', async () => { try { tls.createSecureContext({ ecdhCurve: 'X25519MLKEM768' }); return { ok: 'X25519MLKEM768 known to this Node' }; } catch (e) { return { skip: 'this Node/OpenSSL does not know X25519MLKEM768 (needs Node 24+); the raw ClientHello test still works' }; } });
  await step('public-view refusals', async () => { ['127.0.0.1', 'localhost', 'a.org/x'].forEach(n => { let t = false; try { L.cleanName(n); } catch (e) { t = true; } if (!t) throw new Error(n + ' was accepted'); }); if (L.isPublicIp('10.0.0.1') || L.isPublicIp('::1') || !L.isPublicIp('8.8.8.8')) throw new Error('address classification is wrong'); return { ok: 'IP literals, localhost, paths and private addresses refused' }; });
  await step('external tools (all optional)', async () => { const d = await require('./deps').check(); return { ok: d.map(t => t.id + ':' + (t.found ? 'found' : 'missing')).join(' ') }; });
  add('not tested here', 'INFO', 'DNS and internet access (the self-test contacts nothing outside this machine), the systemd timer, and any real host. Try "pqcheck look example.org" for a first public-view run.');
  return rows;
}
module.exports = { run };
