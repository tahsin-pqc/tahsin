// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Destination guard shared by api/handshake.js and api/headers.js (MIT licence, part of Tahsin).
// The leading underscore keeps Vercel from publishing this file as a route.
//
// The rule: a name is never trusted, only the address that will actually be connected to. The caller
// resolves once with resolvePublic(), refuses unless EVERY answer is public, and then connects to that one
// address by IP literal (the name goes only in SNI and the Host header). Connecting to a literal means
// there is no second lookup an attacker's DNS could answer differently (DNS rebinding), and the socket's
// remoteAddress is checked again once connected.
//
// worker/handshake.js carries a byte-identical copy of the block between the two GUARD markers, because a
// Worker pasted into the Cloudflare dashboard cannot import this file. tests/ssrf-guard.test.js fails if the
// two copies drift apart. The block is written to stand alone: it needs no import, so the same text runs in
// Node and in a Worker. resolvePublic() sits outside the markers because it needs node:dns, which a Worker
// does not have; that is the one thing the Worker copy cannot do, and worker/handshake.js says so where it
// uses the rule.
'use strict';
const dns = require('node:dns');
const net = require('node:net');

// GUARD-BEGIN
const BLOCKED_V4 = [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16],
  ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4],
];
// Cloud metadata services. Most sit inside a range blocked above; 168.63.129.16 (Azure) is a public
// address and is only caught here.
const METADATA_V4 = ['169.254.169.254', '169.254.170.2', '169.254.169.123', '100.100.100.200', '192.0.0.192', '168.63.129.16'];

function parseV4(s) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(s));
  if (!m) return null;
  let n = 0;
  for (let i = 1; i <= 4; i += 1) {
    const part = Number(m[i]);
    if (part > 255) return null;
    n = n * 256 + part;
  }
  return n;
}

function parseV6(input) {
  const s = String(input).toLowerCase();
  if (!/^[0-9a-f:.]+$/.test(s)) return null; // no zone id, no brackets, nothing unexpected
  const halves = s.split('::');
  if (halves.length > 2 || (halves.length === 2 && halves[0].includes('.'))) return null;
  const groups = (part) => {
    if (part === '') return [];
    const pieces = part.split(':');
    const out = [];
    for (let i = 0; i < pieces.length; i += 1) {
      const x = pieces[i];
      if (x.includes('.')) {
        const v = i === pieces.length - 1 ? parseV4(x) : null;
        if (v === null) return null;
        out.push(Math.floor(v / 65536), v % 65536);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(x)) return null;
        out.push(parseInt(x, 16));
      }
    }
    return out;
  };
  const head = groups(halves[0]);
  if (!head) return null;
  if (halves.length === 1) return head.length === 8 ? head : null;
  const tail = groups(halves[1]);
  if (!tail) return null;
  const fill = 8 - head.length - tail.length;
  if (fill < 1) return null;
  return head.concat(new Array(fill).fill(0), tail);
}

// Address family without an import: net.isIP when the runtime has node:net (Node does), the two parsers
// below when it does not (a Cloudflare Worker pasting this block has no node:net). The fallback is strict
// about leading zeros, so both paths agree that 01.2.3.4 is not an address rather than reading it as 1.2.3.4.
function isIp(value) {
  const s = String(value);
  if (typeof net !== 'undefined' && net && typeof net.isIP === 'function') return net.isIP(s);
  const v4 = parseV4(s);
  if (v4 !== null && s.split('.').every((p) => String(Number(p)) === p)) return 4;
  return parseV6(s) ? 6 : 0;
}

// { ok: true } only for a global unicast address this service may connect to. Anything it cannot parse,
// and every form it does not recognise as public, is refused.
function classifyIp(ip) {
  const kind = isIp(ip);
  if (kind === 4) {
    const n = parseV4(ip);
    if (n === null) return { ok: false, reason: 'unparseable address' };
    if (METADATA_V4.includes(String(ip))) return { ok: false, reason: 'cloud metadata address' };
    for (const [base, bits] of BLOCKED_V4) {
      const size = 2 ** (32 - bits);
      if (Math.floor(n / size) === Math.floor(parseV4(base) / size)) return { ok: false, reason: 'non-public IPv4 range ' + base + '/' + bits };
    }
    return { ok: true };
  }
  if (kind === 6) {
    const g = parseV6(ip);
    if (!g) return { ok: false, reason: 'unparseable address' };
    // Allow-list: global unicast 2000::/3 only. That alone refuses ::, ::1, ::ffff:0:0/96 (IPv4-mapped),
    // 64:ff9b::/96 (NAT64), fc00::/7 (unique local, includes fd00:ec2::254), fe80::/10 and ff00::/8.
    if ((g[0] & 0xe000) !== 0x2000) return { ok: false, reason: 'non-public IPv6 range' };
    if (g[0] === 0x2001 && g[1] < 0x200) return { ok: false, reason: 'IPv6 special-purpose range 2001::/23' }; // Teredo, benchmarking, ORCHID
    if (g[0] === 0x2001 && g[1] === 0x0db8) return { ok: false, reason: 'IPv6 documentation range' };
    if (g[0] === 0x2002) return { ok: false, reason: 'IPv6 6to4 range' }; // embeds an IPv4 address we would have to trust
    if (g[0] === 0x3fff && g[1] < 0x1000) return { ok: false, reason: 'IPv6 documentation range' };
    return { ok: true };
  }
  return { ok: false, reason: 'not an IP address' };
}

// GUARD-END

// Resolve a name once and accept it only if every answer is public. One private answer among public ones
// is refused, not filtered: which answer the OS would pick is exactly what a rebinding attacker controls.
async function resolvePublic(host, opts = {}) {
  const lookup = opts.lookup || ((h, o) => dns.promises.lookup(h, o));
  const timeoutMs = opts.timeoutMs || 3000;
  let timer;
  let answers;
  try {
    answers = await Promise.race([
      lookup(host, { all: true, verbatim: true }),
      new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('dns timeout')), timeoutMs); }),
    ]);
  } catch {
    return { ok: false, reason: 'the name did not resolve' };
  } finally {
    clearTimeout(timer);
  }
  if (!Array.isArray(answers) || !answers.length) return { ok: false, reason: 'the name did not resolve' };
  for (const a of answers) {
    const verdict = classifyIp(a && a.address);
    if (!verdict.ok) return { ok: false, reason: 'the name resolves to an address this service will not connect to' };
  }
  return { ok: true, address: answers[0].address, family: answers[0].family };
}
module.exports = { classifyIp, resolvePublic, parseV4, parseV6 };