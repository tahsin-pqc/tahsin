// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// The one list of options the command line accepts, and whether each one takes a value. The parser reads
// it, so a flag that is not here is refused with exit 2 and named, instead of being swallowed as a switch
// and leaving its value to be read as a target: `pqcheck scan --prot 443 example.org` used to answer
// "443 is not inside your declared scope".
//
// The list is global because one parser serves every command and several options are shared (--out, --key,
// --timeout, --json). Each command's usage line names the subset it takes; that is the documentation, and
// tests/cli-flags.test.js holds this table to it in both directions: every flag the code reads and every
// flag the help text or a usage line documents must be here, and anything here must be reachable.
const FLAGS = {
  // take a value
  person: 'value', email: 'value', note: 'value', width: 'value', config: 'value', 'hours-per-site': 'value',
  out: 'value', scope: 'value', own: 'value', ports: 'value', host: 'value', by: 'value', org: 'value',
  'max-hosts': 'value', key: 'value', previous: 'value', to: 'value', from: 'value', format: 'value',
  workspace: 'value', import: 'value', kind: 'value', 'trust-key-id': 'value', inputs: 'value', timeout: 'value',
  lang: 'value', 'secrecy-years': 'value', 'migration-years': 'value', 'max-pages': 'value', 'delay-ms': 'value',
  'expiry-warn-days': 'value', 'max-chain': 'value', port: 'value', type: 'value', ca: 'value',
  team: 'value', 'days-per-month': 'value',
  // switches
  http: 'bool', probe: 'bool', 'ignore-robots': 'bool', 'check-ports': 'bool', ascii: 'bool', version: 'bool',
  user: 'bool', open: 'bool', once: 'bool', 'no-paths': 'bool', md: 'bool', list: 'bool', json: 'bool',
  'include-vendored': 'bool', help: 'bool', h: 'bool', color: 'bool',
};
module.exports = FLAGS;
