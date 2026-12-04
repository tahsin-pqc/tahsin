// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// Notify-only. Runs only when the operator types "pqcheck update-check". One HTTPS GET to the public GitHub releases API; sends nothing about the machine.
// It never downloads, installs or replaces anything.
const https = require('https');
const REPO = 'tahsin-pqc/tahsin';
const cmp = (a, b) => { const x = String(a).replace(/^v/, '').split('.').map(Number), y = String(b).replace(/^v/, '').split('.').map(Number); for (let i = 0; i < 3; i++) { if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) > (y[i] || 0) ? 1 : -1; } return 0; };
function latest(timeout, host) {
  return new Promise(res => {
    const rq = https.get({ host: host || 'api.github.com', path: '/repos/' + REPO + '/releases/latest', headers: { 'User-Agent': 'pqcheck-update-check', Accept: 'application/vnd.github+json' }, timeout: timeout || 8000 }, r => {
      let b = ''; r.on('data', c => b += c); r.on('end', () => {
        if (r.statusCode === 404) return res({ status: 'none', detail: 'no release has been published yet at github.com/' + REPO + '/releases' });
        if (r.statusCode !== 200) return res({ status: 'error', detail: 'GitHub answered HTTP ' + r.statusCode });
        try { const j = JSON.parse(b); res({ status: 'ok', tag: j.tag_name, url: j.html_url, published: j.published_at }); } catch (e) { res({ status: 'error', detail: 'unreadable answer' }); } }); });
    rq.on('timeout', () => { rq.destroy(); res({ status: 'error', detail: 'timed out' }); }); rq.on('error', e => res({ status: 'error', detail: e.code || e.message }));
  });
}
module.exports = { latest, cmp, REPO };
