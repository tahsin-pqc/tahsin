// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// Defensive OSINT on a domain the operator declared: Certificate Transparency names for that domain, nothing else.
// The only third party contacted is the public CT log search (crt.sh), and only with the operator's own domain as the query.
const https = require('https'), dns = require('dns').promises;
function fetchCT(domain, timeout) {
  return new Promise((res, rej) => {
    const req = https.get({ host: 'crt.sh', path: '/?q=' + encodeURIComponent('%.' + domain) + '&output=json', headers: { 'user-agent': 'pqcheck (defensive CT lookup of an operator-declared domain)' }, timeout: timeout || 30000 }, r => {
      if (r.statusCode !== 200) { r.resume(); return rej(new Error('crt.sh answered HTTP ' + r.statusCode)); }
      let b = ''; r.setEncoding('utf8'); r.on('data', c => { b += c; if (b.length > 40e6) req.destroy(new Error('answer too large')); }); r.on('end', () => { try { res(JSON.parse(b)); } catch (e) { rej(new Error('crt.sh did not return JSON')); } });
    });
    req.on('timeout', () => req.destroy(new Error('crt.sh timed out'))); req.on('error', rej);
  });
}
async function ctNames(domain, opt) {
  const rows = await (opt && opt.fetch ? opt.fetch(domain) : fetchCT(domain));
  const names = new Map();
  rows.forEach(r => String(r.name_value || '').split('\n').forEach(n => {
    n = n.trim().toLowerCase().replace(/^\*\./, '');
    if (!n || !(n === domain || n.endsWith('.' + domain))) return; // anything outside the declared domain is dropped, not reported
    const e = names.get(n) || { name: n, certs: 0, issuers: new Set(), last: '' };
    e.certs++; if (r.issuer_name) e.issuers.add(String(r.issuer_name).slice(0, 120)); if (r.not_after && r.not_after > e.last) e.last = r.not_after; names.set(n, e);
  }));
  return [...names.values()].map(e => ({ name: e.name, certificates: e.certs, issuers: [...e.issuers].slice(0, 3), latest_not_after: e.last })).sort((a, b) => a.name < b.name ? -1 : 1);
}
// A name is probed only when no CNAME on its path leaves the declared domain.
async function staysInside(name, domain) {
  let cur = name;
  for (let i = 0; i < 8; i++) { let c; try { c = await dns.resolveCname(cur); } catch (e) { return true; } if (!c.length) return true; cur = c[0].toLowerCase().replace(/\.$/, ''); if (!(cur === domain || cur.endsWith('.' + domain))) return false; }
  return false;
}
module.exports = { ctNames, staysInside };
