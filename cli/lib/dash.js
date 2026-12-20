// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// Terminal dashboard. frame(model, cols) is a pure function from collected data to text, so what is drawn can be checked without a terminal.
// Rule: a panel shows a number only if it came from that tool's own output in the report being shown. Otherwise it says there is nothing, and why.
const ESC = '\x1b[', C = (on, c, s) => on ? ESC + c + 'm' + s + ESC + '0m' : s;
const strip = s => s.replace(/\x1b\[[0-9;]*m/g, '');
const fit = (s, n) => { const p = strip(s); if (p.length <= n) return s + ' '.repeat(n - p.length); return strip(s).slice(0, Math.max(0, n - 1)) + '~'; };
function wrap(text, n) { const out = []; String(text).split('\n').forEach(par => { let line = ''; par.split(/\s+/).forEach(w => { while (w.length > n) { if (line) { out.push(line); line = ''; } out.push(w.slice(0, n - 1) + '-'); w = w.slice(n - 1); } if (!line) line = w; else if ((line + ' ' + w).length <= n) line += ' ' + w; else { out.push(line); line = w; } }); out.push(line); }); return out; }
function box(title, lines, w, o) {
  const T = o.ascii ? { tl: '+', tr: '+', bl: '+', br: '+', h: '-', v: '|' } : { tl: '┌', tr: '┐', bl: '└', br: '┘', h: '─', v: '│' }, inner = w - 4;
  const t = ' ' + strip(title).slice(0, inner - 2) + ' ', top = T.tl + T.h + C(o.color, '1', t) + T.h.repeat(Math.max(0, w - 3 - t.length)) + T.tr;
  const body = []; lines.forEach(l => { const cm = String(l).match(/^\x1b\[([0-9;]+)m/); wrap(strip(l), inner).forEach(x => body.push(T.v + ' ' + (cm ? C(o.color, cm[1], fit(x, inner)) : fit(x, inner)) + ' ' + T.v)); });
  return [top, ...body, T.bl + T.h.repeat(w - 2) + T.br];
}
// model.panels: [{ id, title, state: 'data'|'empty'|'missing-tool', lines: [..] }]
function panels(m) {
  const P = [];
  const sum = [m.sig.ok ? C(m.color, '32', 'signature verifies (ML-DSA-65)') : C(m.color, '31;1', 'SIGNATURE DID NOT VERIFY'), 'generated ' + m.report.generated_at.slice(0, 16).replace('T', ' ') + 'Z', (m.report.assessment === 'public-view' ? 'PUBLIC VIEW, not an authorised assessment; name: ' : 'scope: ') + (m.report.scope.entries || []).map(e => e.value).join(', ')];
  const c = m.report.summary.counts || {}; sum.push('assets ' + c.total + '  vulnerable ' + c.vulnerable + '  hybrid ' + c.hybrid + '  pqc ' + c.pqc + '  ok ' + c.ok, 'readiness ' + m.report.summary.readiness_percent + '% (internal indicator: migrated / need migration)  risk ' + m.report.summary.risk_level, 'These come from the signed report, not from any one tool.');
  P.push({ id: 'summary', title: 'Summary', lines: sum });
  const TOOLS = [
    { id: 'nmap', title: 'nmap', kinds: ['nmap-xml', 'nmap'], note: 'nmap XML' },
    { id: 'tshark', title: 'tshark / captures', kinds: ['tshark-json', 'pcap'], note: 'tshark JSON or a capture file' },
    { id: 'sslyze', title: 'sslyze', kinds: ['sslyze-json'], note: 'sslyze --json_out' },
    { id: 'testssl.sh', title: 'testssl.sh', kinds: ['testssl-json'], note: 'testssl --jsonfile' },
    { id: 'msfconsole', title: 'Metasploit workspace', kinds: ['msf-xml'], note: 'Metasploit XML export' },
  ];
  TOOLS.forEach(t => {
    const ev = m.report.evidence.filter(e => t.kinds.includes(e.kind)), inst = m.deps.find(d => d.id === t.id), L = [];
    if (ev.length) ev.forEach(e => { L.push(e.label + ': ' + e.assets + ' assets read'); if (e.excluded_out_of_scope) L.push('  dropped, outside scope: ' + e.excluded); if (e.unattributed) L.push('  unattributed: ' + e.unattributed); if (e.sha256) L.push('  sha256 ' + e.sha256.slice(0, 16)); (e.notes || []).slice(0, 2).forEach(n => L.push('  note: ' + n)); });
    else L.push('no ' + t.note + ' in this report. Nothing is shown because nothing was read.');
    L.push(inst ? (inst.found ? 'found on PATH now: ' + (inst.version || inst.path) : 'not found on PATH. It would add: ' + inst.adds) : '');
    P.push({ id: t.id, title: t.title, state: ev.length ? 'data' : 'empty', lines: L.filter(Boolean) });
  });
  const pr = m.report.evidence.filter(e => e.kind === 'tahsin-probe'), pq = m.report.pq_handshake;
  const PL = []; if (pr.length) pr.forEach(e => PL.push(e.assets + ' assets from pqcheck\'s own TLS probe', ...(e.notes || []))); else PL.push('this report has no pqcheck probe evidence');
  if (pq && pq.length) pq.forEach(p => PL.push(p.host + ':' + p.port + ' ' + (p.accepted ? 'ACCEPTS' : 'does NOT accept') + ' a PQ-only offer')); else PL.push('PQ-only handshake test: NOT PERFORMED in this run');
  P.push({ id: 'probe', title: 'pqcheck probe (own)', lines: PL });
  P.push({ id: 'liboqs', title: 'liboqs', lines: [m.liboqs.length ? 'library present: ' + m.liboqs[0] + (m.liboqs.length > 1 ? ' (+' + (m.liboqs.length - 1) + ' more)' : '') : 'liboqs not found on this machine.', 'Tahsin does not call liboqs today; this panel only reports presence. It shows no figure.'] });
  const ch = m.chain; const CL = [];
  if (!ch) CL.push('give two or more signed reports (pqcheck dash A.json B.json ...) to check a chain');
  else { CL.push(ch.ok ? C(m.color, '32', 'CHAIN OK, ' + ch.order.length + ' reports') : C(m.color, '31;1', 'CHAIN BROKEN'), ...ch.order.map((x, i) => (i + 1) + '. ' + x.at.slice(0, 10) + ' sig ' + (x.ok ? 'ok' : 'FAILED') + ' ' + x.fp.slice(0, 10)), ...ch.problems.slice(0, 3).map(p => '! ' + p)); }
  if (!ch && m.report.supersedes) CL.push('this report supersedes ' + m.report.supersedes.slice(0, 12) + '..., which was not supplied');
  P.push({ id: 'chain', title: 'Attestation chain', lines: CL });
  return P;
}
function frame(m, cols, o) {
  o = Object.assign({ color: m.color, ascii: false }, o || {}); cols = Math.max(40, cols | 0); const P = panels(m), out = [];
  const head = 'pqcheck dash  ' + (m.file || ''); out.push(C(o.color, '1', fit(head, cols).trimEnd()));
  const two = cols >= 80, w = two ? Math.floor(cols / 2) : cols;
  if (!two) P.forEach(p => out.push(...box(p.title, p.lines, w, o)));
  else { out.push(...box(P[0].title, P[0].lines, cols, o)); const rest = P.slice(1); for (let i = 0; i < rest.length; i += 2) { const a = box(rest[i].title, rest[i].lines, w, o), b = rest[i + 1] ? box(rest[i + 1].title, rest[i + 1].lines, cols - w, o) : [], n = Math.max(a.length, b.length), wa = w, wb = cols - w; for (let k = 0; k < n; k++) out.push((a[k] || ' '.repeat(wa)) + (b[k] || ' '.repeat(wb))); } }
  out.push(fit('q quit  r reread  ' + cols + ' cols', cols).trimEnd()); return out.join('\n');
}
module.exports = { frame, panels, strip };
