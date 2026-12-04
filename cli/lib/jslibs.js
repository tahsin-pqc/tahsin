// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// JavaScript libraries seen in script URLs, matched against a short own table of known-vulnerable versions.
// Every advisory in the table was verified on 2026-12-03 by fetching the advisory page (GitHub) and the
// vulnerability description (NVD API). The table is deliberately short; absence of a match says nothing.
// Version numbers come from the URL path only (jquery-3.3.1.min.js, ?ver=1.2.3). A bundled or renamed copy is not seen.
const CHECKED = 'advisory checked 2026-12-03 by fetching the page: ';
const cmp = (a, b) => { const pa = a.split('.').map(Number), pb = b.split('.').map(Number); for (let i = 0; i < 3; i++) { const d = (pa[i] || 0) - (pb[i] || 0); if (d) return d < 0 ? -1 : 1; } return 0; };
const inRange = (v, lo, hi) => (lo == null || cmp(v, lo) >= 0) && (hi == null || cmp(v, hi) < 0);
const TABLE = [
  { name: 'jQuery', re: /jquery[-.]?(\d+\.\d+\.\d+)/i, hits: [
    { lo: '1.12.0', hi: '3.5.0', id: 'CVE-2020-11022', what: 'passing untrusted HTML to DOM methods may execute code (XSS)', url: 'https://github.com/advisories/GHSA-gxr4-xjj5-5px2' },
    { lo: '1.0.3', hi: '3.5.0', id: 'CVE-2020-11023', what: 'untrusted HTML containing <option> elements may execute code (XSS)', url: 'https://github.com/advisories/GHSA-jpcq-cgw6-v4j6' }] },
  { name: 'Lodash', re: /lodash(?:\.min)?[-.]?(\d+\.\d+\.\d+)|lodash[.-](\d+\.\d+\.\d+)/i, hits: [
    { lo: null, hi: '4.17.21', id: 'CVE-2021-23337', what: 'command injection via the template function', url: 'https://github.com/advisories/GHSA-35jh-r3h4-6jhm' }] },
  { name: 'Bootstrap', re: /bootstrap(?:\.min)?[-.]?(\d+\.\d+\.\d+)/i, hits: [
    { lo: null, hi: '3.4.1', id: 'CVE-2019-8331', what: 'XSS in the tooltip or popover data-template attribute', url: 'https://github.com/advisories/GHSA-9v3m-8fp8-mj99' },
    { lo: '4.3.0', hi: '4.3.1', id: 'CVE-2019-8331', what: 'XSS in the tooltip or popover data-template attribute', url: 'https://github.com/advisories/GHSA-9v3m-8fp8-mj99' }] },
  { name: 'Moment.js', re: /moment(?:\.min)?[-.]?(\d+\.\d+\.\d+)/i, hits: [
    { lo: '2.18.0', hi: '2.29.4', id: 'CVE-2022-31129', what: 'inefficient parsing (ReDoS) on string-to-date input', url: 'https://github.com/advisories/GHSA-wc69-rhjr-hc9g' },
    { lo: '1.0.1', hi: '2.29.2', id: 'CVE-2022-24785', what: 'path traversal when a locale is set by name (server-side npm use)', url: 'https://github.com/advisories/GHSA-8hfj-j24r-96c4' }] },
];
function match(url) {
  let best = null;
  for (const t of TABLE) { const r = t.re.exec(url); if (!r) continue; const v = r[1] || r[2]; if (!v) continue;
    const hits = t.hits.filter(h => inRange(v, h.lo, h.hi)); if (hits.length) best = { name: t.name, version: v, hits }; }
  return best;
}
module.exports = { TABLE, match, CHECKED };
