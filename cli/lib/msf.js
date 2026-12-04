// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// Metasploit as a data path only. Import reads a "db_export -f xml" file. Export writes a resource script or XML.
// Tahsin never starts a scan from Metasploit and Metasploit never chooses a Tahsin target.
const SAFE = /[^A-Za-z0-9 .:_\/=,+()\-]/g;
const safe = (s, n) => String(s == null ? '' : s).replace(/[\r\n]+/g, ' ').replace(SAFE, '?').slice(0, n || 120);
const dec = v => String(v).replace(/&(lt|gt|quot|apos|amp|#10|#13);/g, (m, n) => ({ lt: '<', gt: '>', quot: '"', apos: "'", amp: '&', '#10': '\n', '#13': '\r' }[n]));
function blocks(xml, tag) { const out = [], re = new RegExp('<' + tag + '(?:\\s[^>]*)?>([\\s\\S]*?)</' + tag + '>', 'g'); let m; while ((m = re.exec(xml))) out.push(m[1]); return out; }
const field = (x, t) => { const m = new RegExp('<' + t + '(?:\\s[^>]*)?>([\\s\\S]*?)</' + t + '>').exec(x); return m ? dec(m[1].replace(/^<!\[CDATA\[|\]\]>$/g, '')).trim() : ''; };
// Returns [{host, port, text}] where text is what the workspace holds about that endpoint.
function readMsfXml(xml) {
  if (/<!\s*(DOCTYPE|ENTITY)/i.test(xml)) throw new Error('XML with a DOCTYPE or ENTITY is refused');
  if (!/<MetasploitV\d|<hosts>/i.test(xml)) throw new Error('not a Metasploit XML export (use: db_export -f xml file.xml)');
  const out = [];
  blocks(xml, 'host').forEach(h => {
    const addr = field(h.replace(/<services>[\s\S]*?<\/services>|<notes>[\s\S]*?<\/notes>|<vulns>[\s\S]*?<\/vulns>/g, ''), 'address');
    if (!addr) return;
    blocks(h, 'service').forEach(s => { const port = field(s, 'port'); const t = [field(s, 'name'), field(s, 'info')].filter(Boolean).join('\n'); if (t) out.push({ host: addr, port, text: t, src: 'service' }); });
    blocks(h, 'note').forEach(n => { const ty = field(n, 'ntype'), data = field(n, 'data'); if (data) out.push({ host: addr, port: '', text: data, src: 'note:' + ty }); });
  });
  return out;
}
// A resource script. Every value is cut to a small safe alphabet, so scan data cannot add a command to it.
function resourceScript(report, workspace) {
  const L = ['# Tahsin PQC readiness findings for Metasploit. Generated; contains data only.', '# Run: msfconsole -q -r this-file.rc'];
  L.push('workspace -a ' + safe(workspace || 'pqcheck', 40).replace(/ /g, '_'));
  const hostRe = /^[A-Za-z0-9.:\-]{1,253}$/, added = new Set();
  (report.findings || []).forEach(f => (f.where || []).forEach(w => {
    let host = String(w).replace(/^\[([^\]]+)\].*/, '$1'); if (host === w) host = w.replace(/:\d+$/, '').split('/')[0];
    if (!hostRe.test(host)) return;
    const port = (/:(\d{1,5})$/.exec(w) || [])[1] || '';
    if (!added.has(host)) { added.add(host); L.push('hosts -a ' + host); }
    L.push('notes -a -t tahsin.pqc -n "' + safe('status=' + f.status + ' priority=' + f.priority + ' asset=' + f.asset + ' type=' + f.type + (port ? ' port=' + port : '')) + '" ' + host);
  }));
  return L.join('\n') + '\n';
}
function xmlExport(report) {
  const x = s => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  const by = new Map();
  (report.findings || []).forEach(f => (f.where || []).forEach(w => { let host = w.replace(/:\d+$/, '').split('/')[0]; if (!/^[A-Za-z0-9.:\-]{1,253}$/.test(host)) return; (by.get(host) || by.set(host, []).get(host)).push(f); }));
  let o = '<?xml version="1.0" encoding="UTF-8"?>\n<MetasploitV5>\n<hosts>\n';
  by.forEach((fs, host) => { o += '<host><address>' + x(host) + '</address><notes>\n'; fs.forEach(f => { o += '<note><ntype>tahsin.pqc</ntype><data>' + x(safe('status=' + f.status + ' priority=' + f.priority + ' asset=' + f.asset + ' type=' + f.type)) + '</data></note>\n'; }); o += '</notes></host>\n'; });
  return o + '</hosts>\n</MetasploitV5>\n';
}
module.exports = { readMsfXml, resourceScript, xmlExport, safe };
