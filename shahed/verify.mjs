#!/usr/bin/env node
// Shahed verifier (JavaScript, Node 18+ / browsers). Usage: node verify.mjs LOG.jsonl ...
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
const HEX64 = /^[0-9a-f]{64}$/, ZERO = '0'.repeat(64);
function canonStr(x) {
  if (x === null || typeof x === 'string' || typeof x === 'boolean') return JSON.stringify(x);
  if (typeof x === 'number') { if (!Number.isInteger(x)) throw new Error('float not allowed'); return JSON.stringify(x); }
  if (Array.isArray(x)) return '[' + x.map(canonStr).join(',') + ']';
  return '{' + Object.keys(x).sort().map(k => JSON.stringify(k) + ':' + canonStr(x[k])).join(',') + '}';
}
function entryHash(r) {
  const { entry_hash, ...rest } = r;
  return createHash('sha256').update(Buffer.from(canonStr(rest), 'utf8')).digest('hex');
}
export function verifyLines(lines) {
  let prev = ZERO, lastT = '', domain = null, n = 0;
  for (n = 0; n < lines.length; n++) {
    let r;
    try {
      r = JSON.parse(lines[n]);
      if (r.v !== 1) return [false, `BROKEN at seq ${n}: unsupported version`];
      if (r.seq !== n) return [false, `BROKEN at seq ${n}: seq is ${r.seq}`];
      if (domain === null) domain = r.domain;
      if (r.domain !== domain) return [false, `BROKEN at seq ${n}: domain changed`];
      if (!HEX64.test(String(r.prev_hash ?? '')) || r.prev_hash !== prev) return [false, `BROKEN at seq ${n}: prev_hash does not match previous entry`];
      if (entryHash(r) !== r.entry_hash) return [false, `BROKEN at seq ${n}: entry_hash does not match content`];
      const t = r.observed_at ?? '';
      if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(t) || t < lastT) return [false, `BROKEN at seq ${n}: observed_at missing, malformed or earlier than previous entry`];
      lastT = t;
    } catch (e) { return [false, `BROKEN at seq ${n}: unreadable entry`]; }
    prev = r.entry_hash;
  }
  if (domain === null) return [false, 'BROKEN: empty log'];
  return [true, `OK ${n} entries, head ${prev}`];
}
if (import.meta.url === `file://${process.argv[1]}`) {
  if (process.argv.length < 3) { console.error('usage: verify.mjs LOG.jsonl ...'); process.exit(2); }
  let bad = false;
  for (const p of process.argv.slice(2)) {
    const [ok, msg] = verifyLines(readFileSync(p, 'utf8').split('\n').filter(l => l.trim()));
    console.log(`${p}: ${msg}`); bad ||= !ok;
  }
  process.exit(bad ? 1 : 0);
}
