// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// The declaration of what the operator owns. Nothing is scanned, probed or reported on outside it.
const net = require('net');
const ip4 = s => { const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s); if (!m) return null; const p = m.slice(1).map(Number); if (p.some(x => x > 255)) return null; return ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3]; };
const ip4s = n => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
const HOST = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
function parseEntry(raw) {
  const v = String(raw).trim().toLowerCase().replace(/\.$/, '');
  if (!v) throw new Error('empty scope entry');
  const m = /^(.+)\/(\d{1,2})$/.exec(v);
  if (m) {
    const base = ip4(m[1]), bits = +m[2];
    if (base === null || bits > 32) throw new Error('bad CIDR: ' + raw + ' (IPv4 only)');
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    return { type: 'cidr', value: ip4s((base & mask) >>> 0) + '/' + bits };
  }
  if (ip4(v) !== null) return { type: 'host', value: v };
  if (net.isIPv6(v)) return { type: 'host', value: v };
  if (v.startsWith('*.')) { const d = v.slice(2); if (!HOST.test(d)) throw new Error('bad domain: ' + raw); return { type: 'domain', value: d }; }
  if (!HOST.test(v)) throw new Error('bad host or domain: ' + raw);
  return { type: 'domain', value: v };
}
function cidrRange(c) { const [b, bits] = c.split('/'); const base = ip4(b), n = +bits; const size = Math.pow(2, 32 - n); return [base, base + size - 1]; }
// A name is covered by a domain entry when it is the domain or a subdomain of it.
function covers(entries, target) {
  const t = String(target).trim().toLowerCase().replace(/\.$/, '');
  const m = /^(.+)\/(\d{1,2})$/.exec(t);
  if (m) { // a CIDR target must sit wholly inside one declared CIDR
    const [lo, hi] = cidrRange(parseEntry(t).value);
    return entries.some(e => e.type === 'cidr' && (r => lo >= r[0] && hi <= r[1])(cidrRange(e.value)));
  }
  const n = ip4(t);
  return entries.some(e => {
    if (e.type === 'host') return e.value === t;
    if (e.type === 'cidr') return n !== null && (r => n >= r[0] && n <= r[1])(cidrRange(e.value));
    if (e.type === 'domain') return n === null && !net.isIPv6(t) && (t === e.value || t.endsWith('.' + e.value));
    return false;
  });
}
function expand(cidr, max) {
  const [lo, hi] = cidrRange(cidr), bits = +cidr.split('/')[1], out = [];
  const a = bits >= 31 ? lo : lo + 1, b = bits >= 31 ? hi : hi - 1;
  if (b - a + 1 > max) throw new Error(cidr + ' is ' + (b - a + 1) + ' hosts; the limit is ' + max + ' (raise it with --max-hosts)');
  for (let i = a; i <= b; i++) out.push(ip4s(i));
  return out;
}
// ---- consent record: the operator's statement that a named person agreed to deep checks. Recorded, never verified. ----
const EMAIL = /^[^\s@<>"',;]+@[^\s@<>"',;]+\.[^\s@<>"',;]{2,}$/;
// Two kinds of consent record, both the operator's statement and neither verified. The owner record
// covers what only the owner can see (ports, a handshake the server would not give a stranger); the
// observer record covers what anyone outside can see, and nothing else.
const CONSENT_KINDS = ['owner', 'observer'];
const consentKind = c => (c && CONSENT_KINDS.includes(c.kind) ? c.kind : 'owner');
const KIND_WORDS = { owner: 'as the owner', observer: 'as an external observer' };
function makeConsent(entry, person, email, note, now, kind) {
  const e = parseEntry(entry); person = String(person || '').replace(/\s+/g, ' ').trim(); email = String(email || '').trim();
  const k = kind == null || kind === '' ? 'owner' : String(kind).trim().toLowerCase();
  if (!CONSENT_KINDS.includes(k)) throw new Error('the consent type must be one of: ' + CONSENT_KINDS.join(', '));
  if (person.length < 2 || person.length > 120 || /[\u0000-\u001f\u007f]/.test(person)) throw new Error('the consenting person\'s name is needed (2 to 120 characters)');
  if (!EMAIL.test(email) || email.length > 200) throw new Error('the consenting person\'s email address is needed and must look like name@company.tld');
  return { entry: e.value, entry_type: e.type, kind: k, person, email, recorded_at: (now || new Date()).toISOString(), note: String(note || '').replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, 300), recorded_by: 'operator' };
}
// The consent records that cover a target. A deep command refuses a target with none.
const consentFor = (decl, target) => ((decl && decl.consent) || []).filter(c => { try { return covers([parseEntry(c.entry)], target); } catch (e) { return false; } });
const CONSENT_NOTE = 'This records the operator\'s statement. Tahsin does not verify that the person agreed, that they are who they say, or that they may consent for the organisation.';
function consentStatement(records) { return 'Scope declared by operator, consent recorded as: ' + records.map(c => c.person + ' <' + c.email + '>, ' + (KIND_WORDS[consentKind(c)] || KIND_WORDS.owner) + ' of ' + c.entry + ', recorded ' + c.recorded_at.slice(0, 10) + (c.note ? ' (' + c.note + ')' : '')).join('; ') + '. ' + CONSENT_NOTE; }
// Every declared entry, with its type and whether a consent record exists for it. A declared entry
// with no record is printed as such, so it cannot sit next to a consent sentence and read as covered.
function scopeRows(decl) {
  const recs = (decl && decl.consent) || [];
  return ((decl && decl.entries) || []).map(e => {
    const c = recs.filter(x => x.entry === e.value)[0];
    return { entry: e.value, entry_type: e.type, consent: c ? consentKind(c) : 'none', person: c ? c.person : null, recorded_at: c ? c.recorded_at : null };
  });
}
const consentKindFor = (decl, target) => { const c = consentFor(decl, target)[0]; return c ? consentKind(c) : null; };
function declaration(entries, by, inline) {
  return { format: 'tahsin-scope/1', declared_by: by || '', declared_at: new Date().toISOString(), inline: !!inline,
    entries: entries.map(e => typeof e === 'string' ? parseEntry(e) : e), statement: 'The operator states that they own or are authorised to assess every entry. Tahsin does not verify ownership.' };
}
// Host part of a "where" string such as 10.0.0.5:443, [::1]:443, name/1.2.3.4 or a bare name.
function hostOf(where) {
  let s = String(where || '').trim().toLowerCase();
  if (!s) return '';
  const br = /^\[([^\]]+)\](?::\d+)?$/.exec(s); if (br) return br[1];
  s = s.split(/\s+/)[0].split('/')[0];
  if (net.isIPv6(s)) return s;
  return s.replace(/:\d+$/, '');
}
module.exports = { makeConsent, consentFor, consentStatement, scopeRows, consentKind, consentKindFor, CONSENT_KINDS, CONSENT_NOTE, parseEntry, covers, expand, declaration, hostOf, ip4 };
