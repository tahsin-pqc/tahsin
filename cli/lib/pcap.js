// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// Reads a capture file (pcap or pcapng) and reports what each server actually negotiated in the TLS handshake.
// Only server-side handshake messages are findings: ServerHello (version, suite, key-exchange group) and Certificate (TLS 1.2 and older, in the clear).
const T = require('./tlsnames'), { certInfo, certItems } = require('./asn1');
function frames(b) {
  const out = [], u32 = (o, le) => le ? b.readUInt32LE(o) : b.readUInt32BE(o);
  const m = b.readUInt32BE(0);
  if (m === 0x0a0d0d0a) { // pcapng
    let o = 0, le = true; const links = [];
    while (o + 12 <= b.length) {
      const type = b.readUInt32LE(o); let len = b.readUInt32LE(o + 4);
      if (type === 0x0a0d0d0a) { le = b.readUInt32LE(o + 8) === 0x1a2b3c4d; len = le ? b.readUInt32LE(o + 4) : b.readUInt32BE(o + 4); }
      else len = le ? b.readUInt32LE(o + 4) : b.readUInt32BE(o + 4);
      if (len < 12 || o + len > b.length) break;
      const bt = type === 0x0a0d0d0a ? type : (le ? b.readUInt32LE(o) : b.readUInt32BE(o));
      if (bt === 1) links.push(le ? b.readUInt16LE(o + 8) : b.readUInt16BE(o + 8));
      else if (bt === 6) { const id = u32(o + 8, le), cl = u32(o + 20, le); out.push({ link: links[id], data: b.subarray(o + 28, o + 28 + cl) }); }
      else if (bt === 3) { const cl = u32(o + 8, le); out.push({ link: links[0], data: b.subarray(o + 12, o + 12 + cl) }); }
      o += len;
    }
    return out;
  }
  let le;
  if (m === 0xa1b2c3d4 || m === 0xa1b23c4d) le = false; else if (m === 0xd4c3b2a1 || m === 0x4d3cb2a1) le = true; else throw new Error('not a pcap or pcapng file');
  const link = u32(20, le) & 0x0fffffff; let o = 24;
  while (o + 16 <= b.length) { const cl = u32(o + 8, le); if (o + 16 + cl > b.length) break; out.push({ link, data: b.subarray(o + 16, o + 16 + cl) }); o += 16 + cl; }
  return out;
}
function l3(f) { // returns ip packet buffer or null
  const d = f.data;
  if (f.link === 1) { let o = 12, et = d.readUInt16BE(o); o += 2; while ((et === 0x8100 || et === 0x88a8) && o + 4 <= d.length) { et = d.readUInt16BE(o + 2); o += 4; } return (et === 0x0800 || et === 0x86dd) ? d.subarray(o) : null; }
  if (f.link === 113) return d.subarray(16);
  if (f.link === 276) return d.subarray(20);
  if (f.link === 101 || f.link === 12 || f.link === 228 || f.link === 229) return d;
  if (f.link === 0 || f.link === 108) return d.subarray(4);
  return null;
}
function tcp(ip) {
  const v = ip[0] >> 4; let src, dst, p, proto;
  if (v === 4) { const ihl = (ip[0] & 15) * 4; proto = ip[9]; src = [...ip.subarray(12, 16)].join('.'); dst = [...ip.subarray(16, 20)].join('.'); p = ip.subarray(ihl, ip.readUInt16BE(2)); }
  else if (v === 6) { proto = ip[6]; const g = o => { const a = []; for (let i = 0; i < 8; i++) a.push(ip.readUInt16BE(o + i * 2).toString(16)); return a.join(':'); }; src = g(8); dst = g(24); p = ip.subarray(40); }
  else return null;
  if (proto !== 6 || p.length < 20) return null;
  const off = (p[12] >> 4) * 4;
  return { src, dst, sp: p.readUInt16BE(0), dp: p.readUInt16BE(2), seq: p.readUInt32BE(4), syn: !!(p[13] & 2), payload: p.subarray(off) };
}
function streams(buf) {
  const flows = new Map();
  frames(buf).forEach(f => { let ip; try { ip = l3(f); } catch (e) { return; } if (!ip || ip.length < 20) return; let t; try { t = tcp(ip); } catch (e) { return; } if (!t) return;
    const k = t.src + '|' + t.sp + '|' + t.dst + '|' + t.dp; let fl = flows.get(k); if (!fl) flows.set(k, fl = { src: t.src, sp: t.sp, dst: t.dst, dp: t.dp, segs: [], isn: null });
    if (t.syn) fl.isn = t.seq + 1; if (t.payload.length) fl.segs.push({ seq: t.seq, data: t.payload }); });
  flows.forEach(fl => { // order by sequence, drop retransmitted bytes
    fl.segs.sort((a, b) => a.seq - b.seq); const parts = []; let next = fl.segs.length ? fl.segs[0].seq : 0;
    fl.segs.forEach(s => { if (s.seq + s.data.length <= next) return; const skip = Math.max(0, next - s.seq); parts.push(s.data.subarray(skip)); next = s.seq + s.data.length; });
    fl.bytes = Buffer.concat(parts);
  });
  return [...flows.values()];
}
function records(b) { // handshake bytes only, from TLS records that start at offset 0 of the stream
  let o = 0; const hs = []; let alert = 0;
  while (o + 5 <= b.length) { const ct = b[o], len = b.readUInt16BE(o + 3); if (ct < 20 || ct > 23 || b[o + 1] !== 3) break; if (o + 5 + len > b.length) break; if (ct === 22) hs.push(b.subarray(o + 5, o + 5 + len)); if (ct === 21) alert++; if (ct === 20) break; o += 5 + len; }
  return { hs: Buffer.concat(hs) };
}
function messages(h) { const out = []; let o = 0; while (o + 4 <= h.length) { const len = h.readUIntBE(o + 1, 3); if (o + 4 + len > h.length) break; out.push({ type: h[o], body: h.subarray(o + 4, o + 4 + len) }); o += 4 + len; } return out; }
function serverHello(b) {
  let o = 2; const rand = b.subarray(2, 34); o = 34; const sl = b[o++]; o += sl; const suite = b.readUInt16BE(o); o += 3;
  let ver = b.readUInt16BE(0), group = null;
  const HRR = Buffer.from('cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c', 'hex');
  if (o + 2 <= b.length) { let el = b.readUInt16BE(o); o += 2; const end = o + el;
    while (o + 4 <= end) { const t = b.readUInt16BE(o), l = b.readUInt16BE(o + 2); const d = b.subarray(o + 4, o + 4 + l); if (t === 43 && l === 2) ver = d.readUInt16BE(0); if (t === 51 && l >= 2) group = d.readUInt16BE(0); o += 4 + l; } }
  return { ver, suite, group, hrr: rand.equals(HRR) };
}
function certs(b) { const out = []; let o = 0; const total = b.readUIntBE(0, 3); o = 3; const end = 3 + total; while (o + 3 <= end && o + 3 <= b.length) { const l = b.readUIntBE(o, 3); o += 3; out.push(b.subarray(o, o + l)); o += l; } return out; }
function analyzeCapture(buf) {
  const items = [], notes = [], seen = new Set(); let hellos = 0, serverFlows = 0;
  const add = i => { const k = i.where + '|' + i.type + '|' + i.text; if (!seen.has(k)) { seen.add(k); items.push(i); } };
  streams(buf).forEach(fl => {
    const ms = messages(records(fl.bytes).hs);
    if (ms.some(m => m.type === 1)) hellos++;
    const sh = ms.find(m => m.type === 2); if (!sh) return;
    let s; try { s = serverHello(sh.body); } catch (e) { return; }
    if (s.hrr) { notes.push('a HelloRetryRequest from ' + fl.src + ':' + fl.sp + ' was seen; the retried handshake is reported if it is in the capture'); return; }
    serverFlows++;
    const where = fl.src + ':' + fl.sp, v = T.ver(s.ver) || ('unknown version ' + T.hex4(s.ver));
    add({ text: v, type: 'protocol', where });
    add({ text: T.cipher(s.suite) || ('TLS cipher suite ' + T.hex4(s.suite)), type: 'cipher suite', where });
    if (s.group != null) add({ text: T.group(s.group) || ('TLS group ' + T.hex4(s.group)), type: 'key exchange group', where });
    const cm = ms.find(m => m.type === 11);
    if (cm) { try { certs(cm.body).slice(0, 4).forEach((d, i) => certItems(certInfo(d), where + (i ? ' chain[' + i + ']' : '')).forEach(add)); } catch (e) { notes.push('certificate from ' + where + ' could not be read'); } }
    else if (s.ver >= 0x0304) notes.push(where + ' negotiated TLS 1.3: the certificate is encrypted, so it is not in this capture');
  });
  if (!serverFlows) notes.push('no ServerHello found: the capture holds no complete TLS handshake from a server');
  return { items, notes, hellos, servers: serverFlows };
}
module.exports = { analyzeCapture, serverHello, messages, records };
