// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// Which options each command actually reads. cli/lib/flags.js is the list the parser accepts; this is the
// narrower list a command uses. Before this, `pqcheck version --lang ar` and `pqcheck version --port 8791`
// printed the version and exited 0: the flag was accepted, nothing read it, and the caller was told the run
// succeeded. A flag outside the command's set is now a usage error that names the commands which do take it.
//
// COMMON is what the shared helpers read on behalf of every command (a report path, the signing key, the
// operator's name, the scope file, the CA file, the exposure windows). A command's own list adds the rest.
const COMMON = ['out', 'key', 'by', 'org', 'previous', 'host', 'json', 'scope', 'own', 'config', 'user',
  'color', 'timeout', 'ca', 'secrecy-years', 'migration-years', 'help', 'h'];

const OWN = {
  version: [],
  help: [],
  keygen: [],
  doctor: [],
  'update-check': [],
  selftest: [],
  chain: [],
  diff: [],
  look: [],
  dash: ['once', 'width', 'ascii'],
  report: ['md'],
  repo: ['hours-per-site', 'list', 'include-vendored'],
  verify: ['inputs'],
  export: ['to', 'format'],
  import: ['from', 'workspace', 'kind', 'trust-key-id'],
  scope: ['type', 'person', 'email', 'note'],
  config: [],
  serve: ['port', 'open', 'lang'],
  osint: ['probe'],
  web: ['ports', 'http', 'max-pages', 'delay-ms', 'ignore-robots', 'no-paths', 'check-ports', 'md'],
  host: ['ports', 'check-ports'],
  scan: ['ports', 'max-hosts', 'import', 'kind', 'trust-key-id', 'http'],
};

// A value option that may be given more than once and is meant to be: everything else is single.
const LIST = new Set(['own', 'inputs']);

const SUBSET = {};
for (const cmd of Object.keys(OWN)) SUBSET[cmd] = new Set(COMMON.concat(OWN[cmd]));

// The commands that take a flag, for the hint. Empty when no command takes it.
function takers(flag) {
  return Object.keys(SUBSET).filter(c => SUBSET[c].has(flag)).sort();
}

module.exports = { SUBSET, LIST, COMMON, takers };
