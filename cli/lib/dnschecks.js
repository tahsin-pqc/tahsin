// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// DNS email-authentication and CAA checks for a declared host (deep mode). Records are read once each from the
// resolver in use; no DNSSEC validation. DKIM is tried at a short list of common selectors: that can show
// presence, never absence. Used by pqcheck web; pqcheck look has its own counted fetch with the same logic.
const dns = require('dns');
const R = (id, status, line, evidence) => ({ id, status, line, evidence });
const SELECTORS = ['default', 'google', 'selector1', 'selector2', 'mail', 'k1', 'dkim', 's1', 's2'];
// fetch(name, res, op): op(what, fn) wraps each query (look counts operations; web passes (_, fn) => fn()).
async function fetch(name, res, op) {
  op = op || ((w, fn) => fn()); res = res || dns.promises;
  const rec = {}, errs = {};
  const q = async (id, what, fn) => { try { rec[id] = await op('DNS ' + what, fn); } catch (e) { rec[id] = null; errs[id] = e.code || e.message; } };
  await q('mx', 'MX ' + name, () => res.resolveMx(name));
  await q('txt', 'TXT ' + name, () => res.resolveTxt(name));
  await q('dmarc', 'TXT _dmarc.' + name, () => res.resolveTxt('_dmarc.' + name));
  await q('mta_sts', 'TXT _mta-sts.' + name, () => res.resolveTxt('_mta-sts.' + name));
  await q('tls_rpt', 'TXT _smtp._tls.' + name, () => res.resolveTxt('_smtp._tls.' + name));
  await q('caa', 'CAA ' + name, () => res.resolveCaa ? res.resolveCaa(name) : Promise.reject({ code: 'UNSUPPORTED' }));
  rec.dkim = [];
  for (const s of SELECTORS) { try { const t = await op('TXT ' + s + '._domainkey.' + name, () => res.resolveTxt(s + '._domainkey.' + name)); if ((t || []).some(a => /v=DKIM1|k=|p=/i.test(a.join('')))) rec.dkim.push(s); } catch (e) {} }
  return { rec, errs };
}
const txt = r => (r || []).map(a => a.join('')), has = (r, re) => txt(r).filter(s => re.test(s));
// checks(name, {rec, errs}, opts): risk-check rows. opts.dkim=false skips the selector-hint rows (public view).
function checks(name, f, opts) {
  opts = opts || {}; const { rec, errs } = f, out = [];
  const none = id => errs[id] === 'ENODATA' || errs[id] === 'ENOTFOUND', fail = id => errs[id] && !none(id);
  const mail = !!(rec.mx && rec.mx.length);
  if (mail) out.push(R('mx', 'ok', rec.mx.length + ' mail exchanger(s) published', 'MX: ' + rec.mx.slice(0, 4).map(x => x.priority + ' ' + x.exchange).join(', ')));
  const spf = has(rec.txt, /^v=spf1(\s|$)/i);
  if (spf.length > 1) out.push(R('spf', 'finding', 'more than one SPF record', 'TXT at ' + name + ' has ' + spf.length + ' records starting v=spf1; RFC 7208 section 4.5 says that is a permanent error'));
  else if (spf.length) out.push(R('spf', /\s[-~?]all\s*$/i.test(spf[0]) ? 'ok' : 'finding', /\s[-~?]all\s*$/i.test(spf[0]) ? 'SPF record present' : 'SPF record has no closing all mechanism', 'TXT at ' + name + ': ' + spf[0].slice(0, 160)));
  else if (fail('txt')) out.push(R('spf', 'not-assessed', 'SPF not assessed', 'TXT query failed: ' + errs.txt));
  else if (mail) out.push(R('spf', 'finding', 'no SPF record although the domain publishes MX', 'TXT at ' + name + ' has no record starting v=spf1'));
  else out.push(R('spf', 'not-assessed', 'no SPF record; the domain publishes no MX', 'TXT at ' + name + ' has no record starting v=spf1. Without MX this may be intended, so it is not rated.'));
  const dmr = has(rec.dmarc, /^v=DMARC1\s*;/i);
  if (dmr.length) { const p = /;\s*p\s*=\s*(none|quarantine|reject)/i.exec(dmr[0]); out.push(R('dmarc', p && /none/i.test(p[1]) ? 'finding' : 'ok', 'DMARC record present' + (p ? ', policy ' + p[1].toLowerCase() : ', no p= tag found'), 'TXT at _dmarc.' + name + ': ' + dmr[0].slice(0, 160) + (p && /none/i.test(p[1]) ? ' (p=none only monitors; it does not tell receivers to reject)' : ''))); }
  else if (fail('dmarc')) out.push(R('dmarc', 'not-assessed', 'DMARC not assessed', 'TXT query failed: ' + errs.dmarc));
  else if (mail) out.push(R('dmarc', 'finding', 'no DMARC record although the domain publishes MX', 'no TXT record starting v=DMARC1 at _dmarc.' + name));
  else out.push(R('dmarc', 'not-assessed', 'no DMARC record; the domain publishes no MX', 'no TXT record starting v=DMARC1 at _dmarc.' + name + '. Not rated.'));
  const mts = has(rec.mta_sts, /^v=STSv1\s*;/i);
  if (mts.length) out.push(R('mta-sts', 'ok', 'MTA-STS record present', 'TXT at _mta-sts.' + name + ': ' + mts[0].slice(0, 120) + (opts.deep ? '' : ' (the policy file itself was not fetched: that would be a second HTTPS request)')));
  else if (mail) out.push(R('mta-sts', 'not-assessed', 'no MTA-STS record', 'no TXT record starting v=STSv1 at _mta-sts.' + name + '. This is optional and not rated.'));
  const tr = has(rec.tls_rpt, /^v=TLSRPTv1\s*;/i);
  if (tr.length) out.push(R('tls-rpt', 'ok', 'TLS-RPT record present', 'TXT at _smtp._tls.' + name + ': ' + tr[0].slice(0, 120)));
  else if (mail) out.push(R('tls-rpt', 'not-assessed', 'no TLS-RPT record', 'no TXT record starting v=TLSRPTv1 at _smtp._tls.' + name + '. Optional; not rated.'));
  if (rec.caa && rec.caa.length) out.push(R('caa', 'ok', 'CAA record present', 'CAA: ' + rec.caa.slice(0, 4).map(c => (c.issue ? 'issue ' + c.issue : c.issuewild ? 'issuewild ' + c.issuewild : c.iodef ? 'iodef ' + c.iodef : JSON.stringify(c))).join(', ')));
  else if (fail('caa')) out.push(R('caa', 'not-assessed', 'CAA not assessed', 'CAA query failed: ' + errs.caa));
  else out.push(R('caa', 'not-assessed', 'no CAA record at ' + name, 'CAA is optional and a record can sit at a parent name, which was not queried. Not rated.'));
  if (opts.dkim) out.push(rec.dkim.length ? R('dkim', 'ok', 'DKIM key found at common selector(s): ' + rec.dkim.slice(0, 5).join(', '), 'TXT at ' + rec.dkim.slice(0, 5).map(s => s + '._domainkey.' + name).join(', ') + ' looks like a DKIM record')
    : R('dkim', 'not-assessed', 'no DKIM record at the ' + SELECTORS.length + ' common selectors tried', 'tried: ' + SELECTORS.map(s => s + '._domainkey.' + name).join(', ') + '. Other selectors exist, so this does not show DKIM is unused.'));
  return out;
}
module.exports = { fetch, checks, SELECTORS };
