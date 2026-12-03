'use strict';
// tshark -T json -Y tls.handshake ... ; reads the fields tshark itself decoded.
const T = require('./tlsnames'), { certItems } = require('./asn1');
const arr = x => x == null ? [] : Array.isArray(x) ? x : [x];
const num = s => { s = String(s); return s.startsWith('0x') ? parseInt(s, 16) : parseInt(s, 10); };
function walk(o, f) { if (o && typeof o === 'object') { if (!Array.isArray(o)) Object.keys(o).forEach(k => { f(k, o[k]); }); Object.values(o).forEach(v => walk(v, f)); } }
function fromTsharkJson(text) {
  const data = JSON.parse(text), items = [], notes = [], seen = new Set();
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
    const sv = found.ver[0], rv = ((l.tls || {})['tls.record'] || {})['tls.record.version'];
    const ver = T.ver(num(sv != null ? sv : rv));
    if (ver) add({ text: ver, type: 'protocol', where });
    if (found.suite[0] != null) { const n = num(found.suite[0]); add({ text: T.cipher(n) || ('TLS cipher suite ' + T.hex4(n)), type: 'cipher suite', where }); }
    if (found.grp[0] != null) { const n = num(found.grp[0]); add({ text: T.group(n) || ('TLS group ' + T.hex4(n)), type: 'key exchange group', where }); }
  });
  if (!items.length) notes.push('no ServerHello in the tshark JSON: run tshark with -Y "tls.handshake.type == 2" -T json');
  return { items, notes };
}
module.exports = { fromTsharkJson };
