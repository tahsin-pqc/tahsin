// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// Defaults for flags. Lookup: --config FILE, then ./pqcheck.config.json, then ~/.config/pqcheck/config.json. A flag on the command line always wins.
// Scope is not a setting: "own" is refused here so a config file can never widen what Tahsin is allowed to touch.
const fs = require('fs'), os = require('os'), path = require('path');
const KEYS = { ports: 'ports to probe, e.g. 443,8443', timeout: 'probe timeout in ms', by: 'operator name recorded in reports', org: 'organisation name', 'secrecy-years': 'X in the exposure window', 'migration-years': 'Y in the exposure window', 'hours-per-site': 'repo effort assumption (hours per code call site)', team: 'planning assumption: engineers on the migration team (default 2)', 'days-per-month': 'planning assumption: productive days per month per engineer (default 18)', 'max-hosts': 'cap on hosts per scan', 'expiry-warn-days': 'warn when a certificate expires within N days (default 7)', 'max-chain': 'flag servers presenting more than N certificates (default 4)', key: 'signing key path', scope: 'scope file path' };
const userFile = () => path.join(process.env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config'), 'pqcheck', 'config.json');
function locate(explicit) { for (const f of [explicit, 'pqcheck.config.json', userFile()]) if (f && fs.existsSync(f)) return f; return null; }
function load(explicit) {
  const f = locate(explicit); if (!f) return { file: null, values: {} };
  let d; try { d = JSON.parse(fs.readFileSync(f, 'utf8')); } catch (e) { throw new Error(f + ' is not valid JSON: ' + e.message); }
  if (d.format !== 'pqcheck-config/1' || typeof d.values !== 'object' || !d.values) throw new Error(f + ' is not a pqcheck config (expected format pqcheck-config/1 and a values object)');
  Object.keys(d.values).forEach(k => { if (k === 'own') throw new Error(f + ': "own" is not allowed in a config file. Declare scope with "pqcheck scope add" so it is a deliberate act.'); if (!(k in KEYS)) throw new Error(f + ': unknown setting "' + k + '". Known: ' + Object.keys(KEYS).join(', ')); });
  return { file: f, values: d.values };
}
function save(file, values) { fs.mkdirSync(path.dirname(path.resolve(file)), { recursive: true }); fs.writeFileSync(file, JSON.stringify({ format: 'pqcheck-config/1', values }, null, 2) + '\n'); }
module.exports = { KEYS, load, save, userFile };
