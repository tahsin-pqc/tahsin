#!/usr/bin/env node
// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// The same result, for a person: one self-contained page with no script, no font and no image loaded from
// anywhere, so it opens offline and from a file:// path. The JSON is the record; this is the reading.
//
//   node lab/render.js RESULT.json --out page.html
//   node lab/render.js RESULT.json --text
const fs = require('fs');
const R = require('./result');

const esc = s => String(s === undefined || s === null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const n = v => (typeof v === 'number' ? (Number.isInteger(v) ? String(v) : String(v)) : esc(v));

function histogram(samples, buckets) {
  const s = (samples || []).slice().sort((a, b) => a - b);
  if (!s.length) return null;
  const min = s[0], max = s[s.length - 1], width = (max - min) / buckets || 1;
  const counts = new Array(buckets).fill(0);
  s.forEach(v => { counts[Math.min(buckets - 1, Math.floor((v - min) / width))]++; });
  return { min, max, width, counts, peak: Math.max.apply(null, counts) };
}

function bars(samples, unit) {
  const h = histogram(samples, 24);
  if (!h) return '';
  const W = 720, H = 130, gap = 2, bw = (W - gap * (h.counts.length - 1)) / h.counts.length;
  const rects = h.counts.map((c, i) => {
    const bh = Math.max(1, Math.round((c / h.peak) * (H - 34)));
    return '<rect x="' + Math.round(i * (bw + gap)) + '" y="' + (H - 20 - bh) + '" width="' + Math.max(1, Math.round(bw)) + '" height="' + bh + '" fill="#1f6feb"></rect>' +
      '<text x="' + Math.round(i * (bw + gap) + bw / 2) + '" y="' + (H - 7) + '" font-size="9" fill="#6a737d" text-anchor="middle">' + (c || '') + '</text>';
  }).join('');
  return '<svg role="img" aria-label="Distribution of ' + h.counts.length + ' buckets from ' + n(h.min) + ' to ' + n(h.max) + ' ' + esc(unit) + '" viewBox="0 0 ' + W + ' ' + H + '" width="100%" height="130">' + rects +
    '<text x="0" y="10" font-size="10" fill="#24292f">' + n(h.min) + ' ' + esc(unit) + '</text>' +
    '<text x="' + W + '" y="10" font-size="10" fill="#24292f" text-anchor="end">' + n(h.max) + ' ' + esc(unit) + '</text>' +
    '<text x="' + W / 2 + '" y="10" font-size="10" fill="#6a737d" text-anchor="middle">' + h.counts.length + ' buckets, count above each</text></svg>';
}

const row = (k, v) => '<tr><th scope="row">' + esc(k) + '</th><td>' + v + '</td></tr>';
// Configuration details are read, not parsed: one key per line, not a JSON blob.
const detailList = d => Object.keys(d || {}).map(k => '<code>' + esc(k) + '</code> ' + esc(String(d[k]))).join('<br>');

function renderHtml(r) {
  const op = r.operation || {}, t = r.timing, e = r.environment || {}, b = r.build || {};
  const bench = op.kind === 'benchmark';
  const dist = t ? [
    row('samples', n(t.count)), row('min', n(t.min) + ' ' + esc(t.unit)), row('p50', n(t.p50) + ' ' + esc(t.unit)),
    row('p90', n(t.p90) + ' ' + esc(t.unit)), row('p95', n(t.p95) + ' ' + esc(t.unit)), row('p99', n(t.p99) + ' ' + esc(t.unit)),
    row('max', n(t.max) + ' ' + esc(t.unit)), row('mean', n(t.mean) + ' ' + esc(t.unit)), row('stdev', n(t.stdev) + ' ' + esc(t.unit))
  ].join('') : '';
  const obsRows = (r.observations || []).map(o => '<tr><td>' + n(o.iteration) + '</td><td>' + (o.ok ? 'yes' : 'no') + '</td><td>' +
    (bench ? n(o.duration_us) : esc(o.expected) + ' / ' + esc(o.observed)) + '</td><td>' + esc(o.detail || '') + '</td></tr>').join('');
  const files = (b.files || []).map(f => '<tr><td><code>' + esc(f.path) + '</code></td><td><code>' + esc(f.sha256) + '</code></td><td>' + n(f.bytes) + '</td><td>' + esc(f.note || '') + '</td></tr>').join('');
  const versions = (b.versions || []).map(v => '<tr><td>' + esc(v.name) + '</td><td><code>' + esc(v.version) + '</code></td></tr>').join('');
  const cmds = (r.commands || []).map(c => '<code>' + esc((c.argv || []).join(' ')) + '</code>').join('<br>');
  const skipped = (r.not_tested || []).map(x => '<li>' + esc(x) + '</li>').join('');
  const notes = (r.notes || []).length ? '<h2>Notes</h2><ul>' + r.notes.map(x => '<li>' + esc(x) + '</li>').join('') + '</ul>' : '';
  const ext = r.extensions && Object.keys(r.extensions).length ? '<h2>Extensions recorded by the producer</h2><pre>' + esc(JSON.stringify(r.extensions, null, 2)) + '</pre>' : '';
  const verdict = bench
    ? n(r.repeat.count) + ' measured iterations of the same operation, ' + n(r.repeat.warmup) + ' warmup iterations not recorded'
    : (r.observations || []).filter(o => o.ok).length + ' of ' + (r.observations || []).length + ' attempts matched what was expected';

  return '<!doctype html>\n<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">' +
    '<title>' + esc(op.name || 'Lab result') + ' - ' + esc(r.run_id || '') + '</title><style>' +
    ':root{color-scheme:light dark}body{font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;max-width:62rem;margin:2rem auto;padding:0 1.2rem;color:#24292f;background:#fff}' +
    'h1{font-size:1.5rem;margin:0 0 .2rem}h2{font-size:1.05rem;margin:2rem 0 .5rem;border-bottom:1px solid #d0d7de;padding-bottom:.25rem}' +
    '.sub{color:#57606a;margin:0 0 1.2rem}.badge{display:inline-block;font-size:.75rem;padding:.1rem .5rem;border:1px solid #d0d7de;border-radius:1rem;margin-right:.5rem}' +
    'table{border-collapse:collapse;width:100%;font-size:.9rem}th,td{text-align:left;padding:.3rem .5rem;border-bottom:1px solid #eaeef2;vertical-align:top}th{font-weight:600;color:#57606a;white-space:nowrap}' +
    'code{font:12px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace;word-break:break-all}.hash{background:#f6f8fa;padding:.6rem;border-radius:6px;word-break:break-all}' +
    'ul{margin:.3rem 0 .3rem 1.2rem;padding:0}li{margin:.15rem 0}.scroll{max-height:22rem;overflow:auto;border:1px solid #eaeef2;border-radius:6px}pre{background:#f6f8fa;padding:.6rem;border-radius:6px;overflow:auto;font-size:12px}' +
    'footer{margin-top:2.5rem;color:#57606a;font-size:.85rem}@media(prefers-color-scheme:dark){body{background:#0d1117;color:#c9d1d9}h2,th{border-color:#30363d;color:#8b949e}.hash,pre{background:#161b22}td{border-color:#21262d}}</style></head><body>' +
    '<h1>' + esc(op.name || 'Lab result') + '</h1>' +
    '<p class="sub"><span class="badge">' + esc(op.kind || '') + '</span>' + esc(r.run_id || '') + ' &middot; ' + esc(r.generated_at || '') + ' &middot; written by ' + esc((r.tool || {}).name || '') + ' ' + esc((r.tool || {}).version || '') + (r.tool && r.tool.commit ? ' at ' + esc(r.tool.commit) + (r.tool.dirty ? ' with uncommitted changes' : '') : '') + '</p>' +
    '<h2>What was tested</h2><p>' + esc(op.description || '') + '</p><table><tbody>' +
    Object.keys(op.subject || {}).map(k => row(k, esc(String(op.subject[k])))).join('') + '</tbody></table>' +
    '<h2>Source and target configuration</h2><table><thead><tr><th></th><th>source</th><th>target</th></tr></thead><tbody><tr><th scope="row">label</th><td>' + esc(((r.config || {}).source || {}).label) + '</td><td>' + esc(((r.config || {}).target || {}).label) + '</td></tr>' +
    '<tr><th scope="row">details</th><td>' + detailList(((r.config || {}).source || {}).details) + '</td><td>' + detailList(((r.config || {}).target || {}).details) + '</td></tr></tbody></table>' +
    '<h2>How it ran</h2><p>' + esc(verdict) + '.</p><p>' + cmds + '</p><table><tbody>' + row('started', esc(r.started_at)) + row('finished', esc(r.finished_at)) + '</tbody></table>' +
    '<h2>Where it ran</h2><table><tbody>' + row('os', esc([(e.os || {}).platform, (e.os || {}).release, (e.os || {}).arch].join(' '))) +
    row('cpu', esc((e.cpu || {}).model) + ' (' + n((e.cpu || {}).logical_cores) + ' logical core' + ((e.cpu || {}).logical_cores === 1 ? '' : 's') + ' visible)') +
    row('memory', n(e.memory_bytes) + ' bytes') + row('runtime', 'node ' + esc((e.runtime || {}).node) + ', openssl ' + esc((e.runtime || {}).openssl)) + '</tbody></table>' +
    '<h2>The pinned build</h2><table><thead><tr><th>file</th><th>sha256</th><th>bytes</th><th>why</th></tr></thead><tbody>' + files + '</tbody></table>' +
    '<h3>Library and tool versions</h3><table><tbody>' + versions + '</tbody></table>' +
    (bench ? '<h2>What it measured</h2><table><tbody>' + dist + '</tbody></table><p class="sub">Percentiles use nearest rank over the raw samples: the number shown is a sample that was actually measured, not an interpolation. Standard deviation is the sample form (n-1).</p>' + bars(t.samples, t.unit) +
      '<h3>Raw observations (' + n((r.observations || []).length) + ')</h3><div class="scroll"><table><thead><tr><th>iteration</th><th>completed</th><th>' + esc(t.unit) + '</th><th>detail</th></tr></thead><tbody>' + obsRows + '</tbody></table></div>'
      : '<h2>What it observed (' + n((r.observations || []).length) + ' attempts)</h2><div class="scroll"><table><thead><tr><th>attempt</th><th>matched</th><th>expected / observed</th><th>detail</th></tr></thead><tbody>' + obsRows + '</tbody></table></div>') +
    '<h2>What was not tested</h2><ul>' + skipped + '</ul>' + notes + ext +
    '<h2>The hash</h2><p class="hash"><code>' + esc((r.hash || {}).value || '') + '</code></p>' +
    '<p>SHA-256 over the format line and the canonical JSON (sorted keys, no whitespace) of this whole file except the hash object. Recompute it with <code>node lab/verify.js ' + esc((r.run_id || 'RESULT') + '.json') + '</code> (or whatever this file is called), which also checks that the repeat count, the raw observations and the timing summary agree with each other.</p>' +
    '<footer>It shows the file has not been edited since it was sealed. It does not show the measurement is true, that the operation was the right one, or that the machine was representative. Part of Tahsin, MIT.</footer>' +
    '</body></html>\n';
}

function renderText(r) {
  const op = r.operation || {}, t = r.timing, e = r.environment || {};
  const out = [];
  out.push((r.run_id || 'no run id') + '  ' + (op.name || '') + '  (' + (op.kind || '') + ')');
  out.push('  ' + (op.description || ''));
  out.push('  ran ' + (r.started_at || '') + ' on ' + ((e.cpu || {}).model || 'unknown cpu') + ' / ' + ((e.os || {}).platform || '') + ' ' + ((e.os || {}).arch || '') + ' / node ' + ((e.runtime || {}).node || '') + ' / openssl ' + ((e.runtime || {}).openssl || ''));
  out.push('  source: ' + (((r.config || {}).source || {}).label || '') + '   ->   target: ' + (((r.config || {}).target || {}).label || ''));
  out.push('  repeat: ' + r.repeat.count + ' measured, ' + r.repeat.warmup + ' warmup');
  if (t) out.push('  ' + t.unit + ' (nearest rank, ' + t.count + ' samples): min ' + t.min + '  p50 ' + t.p50 + '  p90 ' + t.p90 + '  p95 ' + t.p95 + '  p99 ' + t.p99 + '  max ' + t.max + '  mean ' + t.mean + '  stdev ' + t.stdev);
  else out.push('  ' + (r.observations || []).map(o => (o.expected === o.observed ? 'ok' : 'MISMATCH') + ':' + o.observed).join(', '));
  out.push('  build:');
  ((r.build || {}).files || []).forEach(f => out.push('    ' + f.path + '  sha256 ' + f.sha256 + '  ' + f.bytes + ' bytes'));
  out.push('  not tested:');
  (r.not_tested || []).forEach(x => out.push('    - ' + x));
  out.push('  hash sha256 ' + ((r.hash || {}).value || ''));
  out.push('  verify: node lab/verify.js <file>');
  return out.join('\n') + '\n';
}

module.exports = { renderHtml, renderText };

if (require.main === module) {
  const a = process.argv.slice(2), file = a.find(x => !x.startsWith('--')), out = a.indexOf('--out') >= 0 ? a[a.indexOf('--out') + 1] : null;
  if (!file) { console.error('usage: node lab/render.js RESULT.json [--out page.html] [--text]'); process.exit(2); }
  let r; try { r = JSON.parse(fs.readFileSync(file, 'utf8')); } catch (e) { console.error('tahsin-lab: cannot read ' + file + ': ' + e.message); process.exit(2); }
  if (a.includes('--text')) process.stdout.write(renderText(r));
  else if (out) { fs.writeFileSync(out, renderHtml(r)); console.log('wrote ' + out); }
  else process.stdout.write(renderHtml(r));
}
