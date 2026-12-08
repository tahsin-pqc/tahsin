// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// Active TLS probe of hosts the operator declared. Plain TLS handshakes, nothing else: no payloads, no exploit checks.
const net = require('net'), tls = require('tls');
const { certInfo, certItems } = require('./asn1'), pqprobe = require('./pqprobe'), hyg = require('./hygiene');
const VERS = [['SSLv3', null], ['TLSv1', 'TLSv1'], ['TLSv1.1', 'TLSv1.1'], ['TLSv1.2', 'TLSv1.2'], ['TLSv1.3', 'TLSv1.3']];
const GROUPS = ['X25519MLKEM768', 'SecP256r1MLKEM768', 'X25519', 'prime256v1', 'secp384r1', 'secp521r1'];

function tcpOpen(host, port, timeout) {
  return new Promise(res => {
    const s = net.connect({ host, port }); let done = false;
    const end = ok => { if (!done) { done = true; s.destroy(); res(ok); } };
    s.setTimeout(timeout, () => end(false)); s.on('connect', () => end(true)); s.on('error', () => end(false));
  });
}
function hs(host, port, opt, timeout) {
  return new Promise(res => {
    let done = false, s;
    const end = r => { if (!done) { done = true; try { s && s.destroy(); } catch (e) {} res(r); } };
    try {
      // tls-noverify: this is a handshake, not a request. The probe measures the peer's TLS configuration, and
      // a chain that does not validate is itself a finding, so the handshake must complete either way. No
      // payload, no HTTP request, no credentials: nothing here is trusted, and the verdict is recorded in
      // authError below and reported by certChecks as chain-trust. This is the only place under cli/ that
      // turns verification off, and tests/tls-noverify.test.js fails if another one appears.
      const o = Object.assign({ host, port, rejectUnauthorized: false, ciphers: 'ALL:@SECLEVEL=0' }, opt);
      if (!net.isIP(host)) o.servername = host;
      s = tls.connect(o, () => {
        const r = { protocol: s.getProtocol(), cipher: s.getCipher(), eph: s.getEphemeralKeyInfo ? s.getEphemeralKeyInfo() : null };
        try { r.chain = []; let c = s.getPeerCertificate(true), seen = new Set(); while (c && c.raw && !seen.has(c.fingerprint256) && r.chain.length < 6) { seen.add(c.fingerprint256); r.chain.push(c.raw); c = c.issuerCertificate; } } catch (e) {}
        try { const c = s.getPeerCertificate(); if (c && c.raw) r.cert = { valid_from: c.valid_from, valid_to: c.valid_to, subject: c.subject, subjectaltname: c.subjectaltname, raw: c.raw }; } catch (e) {}
        r.authError = s.authorizationError ? String(s.authorizationError.message || s.authorizationError) : null;
        end(r);
      });
      s.setTimeout(timeout, () => end(null)); s.on('error', () => end(null));
    } catch (e) { end(null); }
  });
}
// Probe one host:port. Returns { items, notes, supported } where every item carries where=host:port.
async function probeEndpoint(host, port, o) {
  const to = o.timeout || 4000, where = host + ':' + port, items = [], notes = [], seenItem = new Set();
  const add = i => { const k = i.type + '|' + i.text; if (!seenItem.has(k)) { seenItem.add(k); items.push(Object.assign({ where }, i)); } };
  const supported = []; let leaf = null, certR = null;
  for (const [id, mv] of VERS) {
    if (!mv) continue;
    let r = await hs(host, port, { minVersion: mv, maxVersion: mv }, to);
    if (!r) continue;
    supported.push(mv);
    add({ text: mv === 'TLSv1' ? 'TLSv1.0' : mv, type: 'protocol' });
    if (!leaf && r.chain && r.chain.length) leaf = r.chain;
    if (!certR && r.cert && (mv === 'TLSv1.3' || mv === 'TLSv1.2' || !supported.some(x => x === 'TLSv1.3' || x === 'TLSv1.2'))) certR = r;
    if (mv === 'TLSv1.3') { add({ text: r.cipher.name, type: 'cipher suite' }); continue; }
    // TLS 1.2 and older: the client picks what it offers, so every accepted suite can be listed by excluding each winner in turn.
    let excl = [], n = 0;
    while (r && n++ < 40) {
      add({ text: r.cipher.name, type: 'cipher suite' });
      excl.push(r.cipher.standardName ? r.cipher.name : r.cipher.name);
      r = await hs(host, port, { minVersion: mv, maxVersion: mv, ciphers: 'ALL:@SECLEVEL=0:' + excl.map(x => '!' + x).join(':') }, to);
    }
    if (n >= 40) notes.push('cipher enumeration for ' + mv + ' stopped at 40 suites');
  }
  if (!supported.length) notes.push('no TLS handshake completed on ' + where + ' (closed, not TLS, or filtered)');
  // Key-exchange groups, tested by offering one group at a time on TLS 1.3 (or 1.2 when 1.3 is absent).
  if (supported.includes('TLSv1.3') || supported.includes('TLSv1.2')) {
    const v = supported.includes('TLSv1.3') ? 'TLSv1.3' : 'TLSv1.2';
    for (const g of GROUPS) {
      let r; try { r = await hs(host, port, { minVersion: v, maxVersion: v, ecdhCurve: g }, to); } catch (e) { r = null; }
      if (r) { const nm = (r.eph && r.eph.name) || g; add({ text: nm, type: 'key exchange group' }); }
    }
    if (!supported.includes('TLSv1.3') || true) {
      // If this Node's OpenSSL does not know the hybrid group names, nothing was tested for them. Say so.
      try { tls.createSecureContext({ ecdhCurve: 'X25519MLKEM768' }); } catch (e) { notes.push('depending on the Node build, its OpenSSL may not offer X25519MLKEM768; the separate raw ClientHello post-quantum test (pq_handshake in the report) does not depend on it'); }
    }
  }
  if (leaf) leaf.forEach((der, i) => { try { certItems(certInfo(der), where + (i ? ' chain[' + i + ']' : '')).forEach(add); } catch (e) { notes.push('could not read certificate ' + i + ' on ' + where); } });
  let pq = null;
  if (supported.length) { try { pq = await pqprobe.probe(host, port, to); if (pq.accepted) add({ text: 'X25519MLKEM768', type: 'key exchange group' }); } catch (e) { notes.push('post-quantum handshake test failed to run on ' + where + ': ' + e.message); } }
  let checks = [];
  if (supported.length) {
    try { checks = checks.concat(hyg.protocolChecks(supported, { TLSv1: await hyg.clientCanSpeak('TLSv1'), 'TLSv1.1': await hyg.clientCanSpeak('TLSv1.1') })); } catch (e) {}
    try { checks = checks.concat(hyg.certChecks(host, certR && certR.cert, certR && certR.chain ? certR.chain.length : 0, certR && certR.authError, o)); } catch (e) { notes.push('certificate checks failed on ' + where + ': ' + e.message); }
    try { checks = checks.concat(await hyg.downgrade(host, port, supported, to)); } catch (e) { notes.push('downgrade check failed on ' + where + ': ' + e.message); }
    try { checks.push(await hyg.hsts(host, port, to, { ca: o.ca })); } catch (e) {}
    checks.forEach(c => { c.where = where; });
  }
  return { where, supported, items, notes, pq, checks };
}
async function pool(list, n, fn) { const out = []; let i = 0; await Promise.all(Array.from({ length: Math.min(n, list.length) }, async () => { while (i < list.length) { const k = i++; out[k] = await fn(list[k]); } })); return out; }
async function probeHosts(hosts, ports, o) {
  o = o || {};
  const targets = []; hosts.forEach(h => ports.forEach(p => targets.push([h, p])));
  const res = await pool(targets, o.concurrency || 8, async ([h, p]) => {
    if (!(await tcpOpen(h, p, o.connectTimeout || 2500))) return { where: h + ':' + p, closed: true, items: [], notes: [], supported: [] };
    return probeEndpoint(h, p, o);
  });
  return res;
}
module.exports = { probeHosts, probeEndpoint, tcpOpen, GROUPS, hs };
