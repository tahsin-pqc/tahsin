'use strict';
// External programs Tahsin can read from or call. None is bundled, linked or copied. A missing one is reported, never fatal.
const { execFile } = require('child_process'), fs = require('fs'), path = require('path');
const TOOLS = [
  { id: 'nmap', bins: ['nmap'], args: ['--version'], adds: 'host and port discovery; its XML (-oX) is read by "pqcheck import"', license: 'Nmap Public Source License (NPSL), based on GPLv2 with extra terms', phase: 1 },
  { id: 'tshark', bins: ['tshark'], args: ['--version'], adds: 'what a host really negotiates on the wire (capture files and tshark -T json are read by "pqcheck import")', license: 'GPL-2.0 (Wireshark COPYING)', phase: 1 },
  { id: 'sslyze', bins: ['sslyze'], args: ['--help'], adds: 'TLS posture; its --json_out file is read by "pqcheck import"', license: 'AGPL-3.0', phase: 1 },
  { id: 'testssl.sh', bins: ['testssl.sh', 'testssl'], args: ['--version'], adds: 'TLS posture; its --jsonfile or text output is read by "pqcheck import"', license: 'GPL-2.0', phase: 1 },
  { id: 'msfconsole', bins: ['msfconsole'], args: ['-v'], adds: 'reading a Metasploit workspace directly (--workspace); file-based import and export need no Metasploit install', license: 'BSD-3-Clause (Metasploit Framework)', phase: 1 },
];
function which(bin) { const ext = process.platform === 'win32' ? (process.env.PATHEXT || '.EXE;.CMD;.BAT').split(';') : ['']; for (const d of (process.env.PATH || '').split(path.delimiter)) for (const e of ext) { const p = path.join(d, bin + e); try { if (fs.statSync(p).isFile()) { fs.accessSync(p, fs.constants.X_OK); return p; } } catch (x) {} } return null; }
function check() {
  return Promise.all(TOOLS.map(t => new Promise(res => {
    let p = null, b = null; for (const x of t.bins) { p = which(x); if (p) { b = x; break; } }
    if (!p) return res(Object.assign({}, t, { found: false, path: null, version: null }));
    execFile(p, t.args, { timeout: 8000, maxBuffer: 1 << 20 }, (e, so, se) => { const o = String(so || se || '').split('\n').find(l => l.trim()) || ''; res(Object.assign({}, t, { found: true, path: p, bin: b, version: o.trim().slice(0, 120) })); });
  })));
}
module.exports = { TOOLS, which, check };
