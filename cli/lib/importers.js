// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// Reads the output files of tools the operator already ran. Each reader returns { kind, items, notes }.
// Items are the findings model the website uses: { text, type, where }. Nothing here runs a program or opens a socket.
const fs = require('fs');
const { M } = require('./engine');
const { fromTestssl } = require('./testssl');
const { analyzeCapture } = require('./pcap'), { fromTsharkJson } = require('./tshark'), { fromSslyze } = require('./sslyze'), msf = require('./msf');
const LIMIT = 512 * 1024 * 1024;
function detect(buf) {
  const m = buf.length >= 4 ? buf.readUInt32BE(0) : 0;
  if ([0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1, 0x0a0d0d0a].includes(m)) return 'pcap';
  const head = buf.subarray(0, 4096).toString('utf8').trimStart();
  if (/<MetasploitV\d|<hosts>[\s\S]*<host>/i.test(buf.subarray(0, 20000).toString('utf8')) && /Metasploit/i.test(head + buf.subarray(0, 20000).toString('utf8'))) return 'msf-xml';
  if (/^(<\?xml|<!DOCTYPE\s+nmaprun|<nmaprun)/i.test(head)) return 'nmap-xml';
  if (/^[\[{]/.test(head)) {
    if (/"server_scan_results"/.test(buf.subarray(0, 200000).toString('utf8'))) return 'sslyze-json';
    if (/"_source"\s*:\s*\{\s*"layers"/.test(buf.subarray(0, 200000).toString('utf8'))) return 'tshark-json';
    if (/^\s*\[\s*\{\s*"id"/.test(head) || /"scanResult"/.test(buf.subarray(0, 4000).toString('utf8'))) return 'testssl-json';
    return 'json';
  }
  return 'text';
}
function viaParser(text, kind) {
  // A FILE is not pasted text: the paste cap (2 MB) does not apply to it. Without this, a CBOM over
  // 2 MB came back as "too-large", the run then looked like a network scan with no scope declared, and
  // the operator was told to declare a host for a document that needs none. Files keep the documented
  // 32 MB cap for JSON/XML (LIMITS.maxFileText).
  const ps = M.parsers.parseSource(text, { maxBytes: M.parsers.LIMITS.maxFileText });
  // A parser that drops entries has to say how many, in the note itself: a CBOM that yields 23 of 56
  // components and stays silent about the other 33 reads as a complete result. The page renders the count
  // from the same field; this is the CLI half, and cli/main.js repeats it on the summary line.
  const skipped = ps.items && ps.items.skipped;
  const notes = ps.warnings.map(w => 'parser warning: ' + w + (w === 'key-material-skipped' && skipped ? ' (' + skipped + ' entries)' : '')).concat(ps.errors.map(e => 'parser error: ' + e));
  // A CBOM in a dialect this reader refuses is still a CBOM: it is read as a document, so the run needs no
  // host declaration and the reader gets the sentence that names what is wrong with it instead of a scope
  // complaint.
  const k = ps.mode === 'error' && (ps.errors || []).some(e => /^cbom-1\.0-/.test(e)) ? 'cbom' : (ps.mode && ps.mode !== 'list' ? ps.mode : kind);
  return { kind: k, items: ps.items || [], notes, failed: ps.mode === 'error' };
}
function readFile(file, o) {
  const st = fs.statSync(file); if (!st.isFile()) throw new Error(file + ' is not a file'); if (st.size > LIMIT) throw new Error(file + ' is larger than 512 MB');
  const buf = fs.readFileSync(file), kind = (o && o.kind) || detect(buf);
  let r;
  if (kind === 'pcap') { r = analyzeCapture(buf); r.kind = 'pcap'; }
  else if (kind === 'sslyze-json') { r = fromSslyze(buf.toString('utf8')); r.kind = 'sslyze-json'; }
  else if (kind === 'testssl-json') { r = fromTestssl(buf.toString('utf8')); r.kind = 'testssl-json'; }
  else if (kind === 'tshark-json') { r = fromTsharkJson(buf.toString('utf8')); r.kind = 'tshark-json'; }
  else if (kind === 'msf-xml') {
    const rows = msf.readMsfXml(buf.toString('utf8')), items = [], notes = [];
    rows.forEach(x => { const ps = M.parsers.parseSource(x.text); ps.items.forEach(i => items.push(Object.assign({}, i, { where: x.host + (x.port ? ':' + x.port : '') }))); });
    notes.push('Metasploit workspace: ' + rows.length + ' service/note records read; only algorithm names found in them become findings');
    if (!items.length) notes.push('no cryptographic algorithm names were found in this workspace export. Import nmap with ssl-enum-ciphers or sslscan output into the workspace first');
    r = { kind: 'msf-xml', items, notes };
  }
  else { r = viaParser(buf.toString('utf8'), kind); if (/testssl/i.test(buf.subarray(0, 3000).toString('utf8'))) r.notes.push('testssl TEXT output is read by a loose line scanner and can mislabel lines; run testssl.sh with --jsonfile for an exact import'); }
  r.bytes = buf.length; r.buf = buf; return r;
}
module.exports = { readFile, detect };
