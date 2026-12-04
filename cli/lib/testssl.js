// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// testssl.sh --jsonfile. Only the lines that name a protocol, a suite, a certificate algorithm or a key-exchange group are read.
const PROTO = { SSLv2: 'SSLv2', SSLv3: 'SSLv3', TLS1: 'TLSv1.0', TLS1_1: 'TLSv1.1', TLS1_2: 'TLSv1.2', TLS1_3: 'TLSv1.3' };
const SIG = { 'SHA256 with RSA': 'sha256WithRSAEncryption', 'SHA384 with RSA': 'sha384WithRSAEncryption', 'SHA512 with RSA': 'sha512WithRSAEncryption', 'SHA1 with RSA': 'sha1WithRSAEncryption', 'MD5 with RSA': 'md5WithRSAEncryption',
  'ECDSA with SHA256': 'ecdsa-with-SHA256', 'ECDSA with SHA384': 'ecdsa-with-SHA384', 'ECDSA with SHA512': 'ecdsa-with-SHA512', 'SHA256 with ECDSA': 'ecdsa-with-SHA256', 'SHA384 with ECDSA': 'ecdsa-with-SHA384' };
function fromTestssl(text) {
  const d = JSON.parse(text), items = [], notes = [], seen = new Set(); const rows = Array.isArray(d) ? d : (d.scanResult || []);
  const add = i => { const k = i.where + '|' + i.type + '|' + i.text; if (!seen.has(k)) { seen.add(k); items.push(i); } };
  const flat = []; rows.forEach(r => { if (Array.isArray(r.serverDefaults)) flat.push(...r.serverDefaults.map(x => Object.assign({ ip: r.ip, port: r.port }, x))); if (Array.isArray(r.protocols)) flat.push(...r.protocols.map(x => Object.assign({ ip: r.ip, port: r.port }, x))); if (Array.isArray(r.ciphers)) flat.push(...r.ciphers.map(x => Object.assign({ ip: r.ip, port: r.port }, x))); if (r.id) flat.push(r); });
  flat.forEach(r => {
    const host = String(r.ip || '').split('/')[0]; if (!host || host === '/') return; const where = host + ':' + (r.port || 443), f = String(r.finding || ''), id = String(r.id || '');
    if (PROTO[id] && /^offered/i.test(f)) add({ text: PROTO[id], type: 'protocol', where });
    else if (/^cipher-/.test(id) || /^cipher_/.test(id)) { const m = f.split(/\s+/).find(x => /^[A-Za-z0-9]+[-_][A-Za-z0-9_-]+$/.test(x) && !/^x[0-9a-f]{2,4}$/.test(x) && !/^TLSv?1|^SSLv/.test(x)); if (m) add({ text: m, type: 'cipher suite', where }); }
    else if (id === 'cert_signatureAlgorithm') { const s = SIG[f.trim()] || f.trim(); if (/^[A-Za-z0-9 -]{3,60}$/.test(s)) add({ text: s, type: 'certificate', where, roleHint: 'sig' }); }
    else if (id === 'cert_keySize') { const m = /^(RSA|EC|DSA|ECDSA)\s+(\d{2,5})\s+bits/i.exec(f); if (m) add({ text: (/^rsa$/i.test(m[1]) ? 'rsaEncryption ' : /^dsa$/i.test(m[1]) ? 'DSA ' : 'id-ecPublicKey ') + m[2], type: 'certificate', where }); }
    else if (/^(FS_ECDHE_curves|ECDHE_curves)$/.test(id)) f.split(/[\s,]+/).filter(x => /^[A-Za-z0-9_-]{3,40}$/.test(x)).forEach(x => add({ text: x, type: 'key exchange group', where }));
  });
  if (!rows.some(r => /^cipher/.test(r.id || ''))) notes.push('this testssl run listed no cipher suites (run it with -E or without -p/-S only); suites are therefore not in this evidence');
  return { items, notes };
}
module.exports = { fromTestssl };
