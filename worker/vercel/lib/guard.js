// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Shared destination guard for the Vercel probes. A name is not an address: a public-looking DNS name can
// resolve to 10.0.0.5, to 127.0.0.1, or to the cloud metadata address 169.254.169.254 (wildcard DNS makes
// that one line), and a name the attacker controls can answer public on the check and private on the
// connect. So the resolved address is checked, and the connection is pinned to the address that was
// checked, with the name carried only as SNI. MIT licence, Copyright (c) 2026 Osama Mohamed.
const dns = require('node:dns');

function isDnsName(value) {
  if (typeof value !== 'string' || value.length < 4 || value.length > 253) return false;
  if (!/^[A-Za-z0-9.-]+$/.test(value)) return false;
  const labels = value.replace(/\.$/, '').split('.');
  if (labels.length < 2) return false;
  if (!labels.every((l) => l.length > 0 && l.length <= 63 && !l.startsWith('-') && !l.endsWith('-'))) return false;
  if (labels.every((l) => /^[0-9]+$/.test(l))) return false;
  const reserved = ['.local', '.internal', '.localhost', '.localdomain', '.home.arpa', '.test', '.invalid', '.example', '.onion'];
  const lower = '.' + value.toLowerCase().replace(/\.$/, '');
  if (reserved.some((s) => lower.endsWith(s))) return false;
  return true;
}

// A name is not an address. "example.com" can resolve to 10.0.0.5, to 127.0.0.1, or to the cloud metadata
// address 169.254.169.254 - wildcard DNS services such as 169.254.169.254.nip.io make that a one-line
// attack, and a name the attacker controls can answer public on the check and private on the connect
// (DNS rebinding). So the address is checked, not the name, and the connection is pinned to the address
// that was checked: tls.connect receives the IP and the name only as SNI.
const V4_BLOCKED = [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15],
  ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4],
];
function v4ToInt(a) {
  const parts = String(a).split('.');
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    if (!/^[0-9]{1,3}$/.test(p)) return null;
    const v = Number(p);
    if (v > 255) return null;
    n = n * 256 + v;
  }
  return n;
}
function v4Blocked(a) {
  const n = v4ToInt(a);
  if (n === null) return true;
  for (const [net, bits] of V4_BLOCKED) {
    const base = v4ToInt(net);
    const size = Math.pow(2, 32 - bits);
    if (n >= base && n < base + size) return true;
  }
  return false;
}
function expandV6(addr) {
  let a = String(addr).toLowerCase();
  const zone = a.indexOf('%');
  if (zone !== -1) a = a.slice(0, zone);
  if (a.indexOf('.') !== -1) {
    const last = a.slice(a.lastIndexOf(':') + 1);
    const n = v4ToInt(last);
    if (n === null) return null;
    a = a.slice(0, a.lastIndexOf(':') + 1) + (n >>> 16).toString(16) + ':' + (n & 0xffff).toString(16);
  }
  const halves = a.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - head.length - tail.length;
  if (halves.length === 1 ? head.length !== 8 : missing < 0) return null;
  const groups = halves.length === 1 ? head : head.concat(new Array(missing).fill('0'), tail);
  const out = [];
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    out.push(parseInt(g, 16));
  }
  return out.length === 8 ? out : null;
}
// Global unicast only. Loopback, unspecified, unique-local, link-local, multicast, documentation, NAT64 and
// anything carrying an embedded IPv4 that is itself blocked are refused. Unknown shapes are refused too.
function isPublicAddress(addr) {
  if (typeof addr !== 'string' || !addr) return false;
  const a = addr.trim();
  if (a.indexOf(':') === -1) return v4ToInt(a) !== null && !v4Blocked(a);
  const g = expandV6(a);
  if (!g) return false;
  const allZero = g.every((x) => x === 0);
  if (allZero) return false;
  if (g.slice(0, 7).every((x) => x === 0) && g[7] === 1) return false; // ::1
  if ((g[0] & 0xfe00) === 0xfc00) return false; // fc00::/7 unique-local
  if ((g[0] & 0xffc0) === 0xfe80) return false; // fe80::/10 link-local
  if ((g[0] & 0xff00) === 0xff00) return false; // ff00::/8 multicast
  if (g[0] === 0x2001 && g[1] === 0x0db8) return false; // 2001:db8::/32 documentation
  if (g[0] === 0x0064 && g[1] === 0xff9b) return false; // 64:ff9b::/96 NAT64
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) {
    const v4 = ((g[6] << 16) >>> 0) + g[7];
    const dotted = [(v4 >>> 24) & 255, (v4 >>> 16) & 255, (v4 >>> 8) & 255, v4 & 255].join('.');
    return !v4Blocked(dotted); // ::ffff:a.b.c.d
  }
  return true;
}

// Every address the name resolves to must be public: one private answer is enough to refuse, because the
// resolver's order is not a promise about which address a connect would use.
async function checkAddress(host, lookup) {
  let answers;
  try {
    answers = await lookup(host, { all: true, verbatim: true });
  } catch (e) {
    return { ok: false, reason: 'the name did not resolve (' + String((e && e.code) || e) + ')' };
  }
  const list = (answers || []).map((a) => (typeof a === 'string' ? a : a && a.address)).filter(Boolean);
  if (!list.length) return { ok: false, reason: 'the name resolved to nothing' };
  const bad = list.filter((a) => !isPublicAddress(a));
  if (bad.length) {
    return { ok: false, reason: 'the name resolves to an address this function will not connect to (' + bad[0] + '); private, loopback, link-local, metadata and reserved ranges are refused', addresses: list };
  }
  return { ok: true, address: list[0], addresses: list };
}

module.exports = { isDnsName, isPublicAddress, checkAddress, defaultLookup: dns.promises.lookup };
