// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// tshark -T json -Y tls.handshake ... ; reads the fields tshark itself decoded.
const T = require('./tlsnames'), { certItems } = require('./asn1');
const arr = x => x == null ? [] : Array.isArray(x) ? x : [x];
const num = s => { s = String(s); return s.startsWith('0x') ? parseInt(s, 16) : parseInt(s, 10); };
function walk(o, f) { if (o && typeof o === 'object') { if (!Array.isArray(o)) Object.keys(o).forEach(k => { f(k, o[k]); }); Object.values(o).forEach(v => walk(v, f)); } }
// tshark -T json repeats a key when a packet holds several records (e.g. "tls.record" twice: ServerHello, then ServerHelloDone).
// JSON.parse keeps only the LAST copy, which hides the ServerHello. This reader keeps every copy: a repeated key becomes an array.
function parseKeepingDuplicates(text) {
  let i = 0;
  const ws = () => { while (i < text.length && ' \t\r\n'.includes(text[i])) i++; };
  const str = () => { const st = i; i++; while (text[i] !== '"') { if (i >= text.length) throw new Error('unterminated string'); if (text[i] === '\\') i++; i++; } i++; return JSON.parse(text.slice(st, i)); };
  const val = () => {
    ws(); const c = text[i];
    if (c === '{') { i++; const o = {}; ws(); if (text[i] === '}') { i++; return o; }
      for (;;) { ws(); const k = str(); ws(); if (text[i++] !== ':') throw new Error('expected : at ' + i); const v = val();
        if (Object.prototype.hasOwnProperty.call(o, k)) { if (!o[k] || !o[k].__dup) Object.defineProperty(o, k, { value: Object.assign([o[k]], { __dup: true }), enumerable: true, writable: true, configurable: true }); o[k].push(v); } else o[k] = v;
        ws(); if (text[i] === ',') { i++; continue; } if (text[i] === '}') { i++; return o; } throw new Error('bad object at ' + i); } }
    if (c === '[') { i++; const a = []; ws(); if (text[i] === ']') { i++; return a; }
      for (;;) { a.push(val()); ws(); if (text[i] === ',') { i++; continue; } if (text[i] === ']') { i++; return a; } throw new Error('bad array at ' + i); } }
    if (c === '"') return str();
    const m = /^-?\d+(\.\d+)?([eE][+-]?\d+)?|^true|^false|^null/.exec(text.slice(i, i + 40)); if (!m) throw new Error('bad value at ' + i); i += m[0].length; return JSON.parse(m[0]);
  };
  const v = val(); ws(); if (i < text.length) throw new Error('trailing text at ' + i); return v;
}
function fromTsharkJson(text) {
  const data = parseKeepingDuplicates(text), items = [], notes = [], seen = new Set();
  const add = i => { const k = i.where + '|' + i.type + '|' + i.text; if (!seen.has(k)) { seen.add(k); items.push(i); } };
  arr(data).forEach(pk => {
    const l = pk && pk._source && pk._source.layers; if (!l) return;
    const ip = l.ip || l.ipv6 || {}, t = l.tcp || {};
    const src = (ip['ip.src'] || ip['ipv6.src'] || '?'), sp = t['tcp.srcport'] || '?', where = src + ':' + sp;
    const found = { suite: [], ver: [], grp: [], hs: [] };
    walk(l.tls || l.ssl || {}, (k, v) => {
      if (k === 'tls.handshake.type') found.hs.push(...arr(v).map(String));
      if (k === 'tls.handshake.ciphersuite') found.suite.push(...arr(v).map(String));
      if (k === 'tls.handshake.extensions.supported_version') found.ver.push(...arr(v).map(String));
      if (k === 'tls.handshake.extensions_key_share_selected_group') found.grp.push(...arr(v).map(String));
    });
    if (!found.hs.includes('2')) return; // only a ServerHello says what the server chose
    const sv = found.ver[0], rv = arr((l.tls || {})['tls.record']).map(r => r && r['tls.record.version']).find(x => x != null);
    const ver = T.ver(num(sv != null ? sv : rv));
    if (ver) add({ text: ver, type: 'protocol', where });
    if (found.suite[0] != null) { const n = num(found.suite[0]); add({ text: T.cipher(n) || ('TLS cipher suite ' + T.hex4(n)), type: 'cipher suite', where }); }
    if (found.grp[0] != null) { const n = num(found.grp[0]); add({ text: T.group(n) || ('TLS group ' + T.hex4(n)), type: 'key exchange group', where }); }
  });
  if (!items.length) notes.push('no ServerHello in the tshark JSON: run tshark with -Y "tls.handshake.type == 2" -T json');
  return { items, notes };
}
module.exports = { fromTsharkJson, parseKeepingDuplicates };
