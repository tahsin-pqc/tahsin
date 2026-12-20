// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Writes docs/CLI.md from cli/main.js: every command the CLI dispatches and every flag it reads.
//
// A hand-written flag list goes stale the moment a flag is added, and a reader then believes the
// list is the interface. So the list is read out of the source: the commands from the ALIASES line
// and the help text, the flags from every a.has()/a.one()/a.all() call and every --flag in a usage
// string, and whether a flag takes a value from the VAL set. This script fails, rather than writing
// a shorter list, when a flag exists in the source with no description here, or a description here
// names a flag the source does not read.
//
// Run: node scripts/gen-cli-doc.mjs          write docs/CLI.md
//      node scripts/gen-cli-doc.mjs --check  exit 1 if docs/CLI.md is not what the source says
import fs from 'node:fs';
import path from 'node:path';

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const SRC = fs.readFileSync(path.join(ROOT, 'cli', 'main.js'), 'utf8');
const OUT = path.join(ROOT, 'docs', 'CLI.md');

// cli/lib/flags.js is the one table the parser reads: which options exist and which take a value.
// When it is present it is the list; the VAL regex below stays only so this generator still runs on a
// tree older than that table. A flag the table does not hold is refused by the CLI with exit 2, so a
// reference that omitted it would describe an interface that does not exist.
const { createRequire } = await import('node:module');
const req = createRequire(import.meta.url);
let FLAG_TABLE = null;
try { FLAG_TABLE = req(path.join(ROOT, 'cli', 'lib', 'flags.js')); } catch { FLAG_TABLE = null; }
const valSet = FLAG_TABLE
  ? new Set(Object.keys(FLAG_TABLE).filter(k => FLAG_TABLE[k] === 'value'))
  : new Set((/const VAL = new Set\(\[([\s\S]*?)\]\);/.exec(SRC) || [, ''])[1]
    .split(',').map(s => s.trim().replace(/^'|'$/g, '')).filter(Boolean));

const aliases = (/const ALIASES = '([^']+)'\.split\(' '\)/.exec(SRC) || [, ''])[1].split(/\s+/).filter(Boolean);

// Every flag the argument parser is asked about, plus every flag that appears in a usage string.
const readFlags = new Set([...SRC.matchAll(/a\.(?:has|one|all)\('([a-z0-9-]+)'\)/g)].map(m => m[1]));
const usageFlags = new Set([...SRC.matchAll(/--([a-z0-9-]+)/g)].map(m => m[1]));
const tableFlags = FLAG_TABLE ? Object.keys(FLAG_TABLE) : [];
const allFlags = [...new Set([...tableFlags, ...readFlags, ...usageFlags])].sort();
const unexplained = [...usageFlags].filter(f => !readFlags.has(f));

// What each flag does, in the CLI's own terms. Every flag the source reads must have a line here.
const FLAG = {
  'ascii': 'dash: draw the dashboard with plain ASCII box characters instead of Unicode lines.',
  'by': 'Record this name as the operator in the scope declaration and in the signed report.',
  'lang': "'serve': the local page's language, en or ar. The page reads ?lang= from its own URL; the command line takes the option on serve and no other command reads it.",
  'ca': 'Trust one extra CA certificate file for the requests that read a response, so a host behind a private CA can still be checked with certificate verification on.',
  'check-ports': 'web: one TCP connect to each of 26 well-known ports and flag reachable admin and database ports.',
  'color': 'dash: force ANSI colour even when output is not a terminal.',
  'config': 'config: read or write this config file instead of ./pqcheck.config.json.',
  'delay-ms': 'web: milliseconds to wait between requests (default 500).',
  'email': 'scope consent: the email address of the person who agreed. Required when not a terminal.',
  'expiry-warn-days': 'host: warn this many days before a certificate expires (default 7, a default, not a standard).',
  'format': 'export: rc or xml. report: md is accepted as an alias of --md.',
  'from': 'import: read this source format (msf for a Metasploit XML export).',
  'h': 'Print the help text, same as --help.',
  'help': 'Print the help text and exit 0.',
  'host': 'import: attribute every finding in the file to this declared host, for files that name no host.',
  'hours-per-site': 'repo: your own effort assumption in hours per site; without it effort is "cost unknown".',
  'http': 'web: crawl http:// on port 80 instead of https:// on 443.',
  'ignore-robots': 'web: ignore robots.txt. Refused without a declaration; the choice is recorded in the report.',
  'import': 'scan: read these files as evidence instead of probing, then sign the report.',
  'include-vendored': 'repo: also count vendored and generated directories (skipped by default).',
  'inputs': 'verify: evidence files whose SHA-256 the signed report claims, checked as well as the signature.',
  'json': 'diff: also write the machine-readable diff to a file (default pqcheck-diff.json, or --out FILE).',
  'key': 'Use this ML-DSA-65 signing key file. Without it the default key location is used.',
  'kind': 'import: force the file kind instead of detecting it from the content.',
  'list': 'repo: print every match as file:line with its category, not just the counts.',
  'max-chain': 'host: longest certificate chain treated as valid (default 4, a default, not a standard).',
  'max-hosts': 'scan: stop after this many hosts (default 256).',
  'max-pages': 'web: stop after this many pages (default 50).',
  'md': 'report: write Markdown instead of the self-contained HTML page.',
  'migration-years': 'Mosca Y: years you need to migrate. Printed as an assumption when not given.',
  team: 'Planning assumption: engineers on the migration team (default 2). Turns person-days into months and weeks; the number is printed as an assumption, never as a measurement.',
  'days-per-month': 'Planning assumption: productive days per month per engineer (default 18). Turns person-days into months; printed as an assumption on the effort line.',
  'no-paths': 'web: skip the short list of sensitive paths (.git/HEAD, .env and 15 more).',
  'note': 'scope consent: free-text note stored with the consent record.',
  'once': 'dash: print one frame and exit (also what happens when output is not a terminal).',
  'open': 'serve: open the local page in a browser after the server starts.',
  'org': 'Record this organisation name in the signed report.',
  'out': 'Write the command output to this file instead of the default name.',
  'own': 'Declare these entries (comma separated) for this run only. Recorded in the report; carries no consent.',
  'person': 'scope consent: the name of the person who agreed. Required when not a terminal.',
  'port': 'serve: port to listen on, 0-65535 (0 picks a free port).',
  'ports': 'scan, host: ports to probe, comma separated (default 443).',
  'previous': 'Chain this report to an earlier signed report (supersedes fingerprint).',
  'probe': 'osint: also probe the names found in Certificate Transparency.',
  'scope': 'Use this declaration file instead of ./pqcheck-scope.json.',
  'secrecy-years': 'Mosca X: years your data must stay secret. Printed as an assumption when not given.',
  'timeout': 'Per-connection timeout in milliseconds.',
  'to': 'export: the target format. Only msf is implemented.',
  'trust-key-id': 'verify: also require this exact key id, not just a valid signature.',
  'type': 'scope consent: owner (default) or observer. An observer consent covers only what anyone outside can see.',
  'user': 'config: use ~/.config/pqcheck/config.json instead of the file in the current directory.',
  'version': 'Print the version line and exit 0.',
  'width': 'dash: draw at this many columns instead of the terminal width.',
  'workspace': 'import --from msf: read this live Metasploit workspace by name.',
};

// Command one-liners: the first line of each command's entry in the help text.
const HELP = (/const HELP = `([\s\S]*?)`;/.exec(SRC) || [, ''])[1];
const summaries = {};
for (const line of HELP.split('\n')) {
  const m = /^ {2}([a-z][a-z-]*)(.*)$/.exec(line);
  if (!m || !aliases.includes(m[1])) continue;
  // The line is "  name  usage-fragment   summary", with two or more spaces before the summary.
  // Taking the last run keeps commands whose usage fragment contains single spaces (diff OLD NEW).
  const parts = m[2].split(/ {2,}/).map(s => s.trim()).filter(Boolean);
  if (parts.length) summaries[m[1]] = parts[parts.length - 1];
}

// Which commands name a flag in their own usage line, so the table can say where it applies.
const usageLines = [...SRC.matchAll(/usage: pqcheck ([a-z-]+)[^'\n]*/g)].map(m => ({ cmd: m[1], text: m[0] }));
for (const line of HELP.split('\n')) {
  const m = /^  ([a-z][a-z-]*)(.*)$/.exec(line);
  if (m && aliases.includes(m[1])) usageLines.push({ cmd: m[1], text: line });
}
const applies = f => {
  if (['help', 'h', 'version'].includes(f)) return 'all commands';
  const cmds = [...new Set(usageLines.filter(l => new RegExp('--' + f + '\\b').test(l.text)).map(l => l.cmd))];
  // No usage line names it: the description says which command it belongs to. A guess here would be
  // worse than a dash.
  return cmds.length ? cmds.join(', ') : '—';
};

// Fail instead of writing a shorter document: a flag with no description, or a description with no flag.
const missing = allFlags.filter(f => !FLAG[f]);
const extra = Object.keys(FLAG).filter(f => !allFlags.includes(f));
const missingCmd = aliases.filter(c => !summaries[c] && c !== 'version' && c !== 'help');
if (missing.length || extra.length || missingCmd.length || unexplained.length) {
  if (missing.length) console.error('flags in cli/main.js with no description in this generator: ' + missing.join(', '));
  if (extra.length) console.error('descriptions for flags cli/main.js does not read: ' + extra.join(', '));
  if (missingCmd.length) console.error('commands in ALIASES with no line in the help text: ' + missingCmd.join(', '));
  if (unexplained.length) console.error('flags named in a usage string but never read by the parser: ' + unexplained.join(', '));
  process.exit(1);
}

const rows = allFlags.map(f => '| `--' + f + '` | ' + (valSet.has(f) ? 'value' : 'on/off') + ' | ' +
  FLAG[f].replace(/\|/g, '\\|') + ' | ' + applies(f) + ' |');
const cmdRows = [...new Set([...aliases, 'version', 'help'])].sort().map(c => {
  const s = c === 'version' ? 'Print the version line and exit 0.' : c === 'help' ? 'Print the help text and exit 0.' : summaries[c];
  return '| `pqcheck ' + c + '` | ' + s.replace(/\|/g, '\\|') + ' |';
});

const doc = `# pqcheck command reference

<!-- Generated by scripts/gen-cli-doc.mjs from cli/main.js. Do not edit this file by hand:
     a flag added to the CLI appears here on the next run, and the generator fails when a flag has
     no description. npm run docs:cli rewrites it; npm run verify checks it. -->

Every command and every flag this build of \`pqcheck\` accepts. \`pqcheck --help\` prints the short
form; this page is the complete list, including the flags the short help does not name.

Run it with Node 18 or newer: \`node pqcheck.js <command> [flags]\`, or as \`pqcheck <command>\`
after \`sh install.sh\` or the \`.deb\`. Nothing here needs a server, an account or a network
connection, except \`look\`, \`osint\`, \`scan\`, \`host\`, \`web\`, \`serve\` and \`update-check\`,
which contact the hosts and services named in the command.

## Commands

| Command | What it does |
|---|---|
${cmdRows.join('\n')}

## Flags

\`value\` means the flag takes the next argument (or \`--flag=value\`); \`on/off\` means its presence
is the whole setting. A dash in the last column means no printed usage line names the flag; the
description says which command it belongs to.

| Flag | Takes | What it does | Where it applies |
|---|---|---|---|
${rows.join('\n')}

## Exit codes

| Code | Meaning |
|---|---|
| 0 | The command ran. For \`host\`, \`scan\` and \`import\`, no P0 finding was written to the report. |
| 1 | The signed report contains at least one P0 finding: something broken or deprecated today. |
| 2 | Usage or scope error: an unknown flag, a missing argument, or a target outside your declaration. Nothing was scanned or written. |
| 3 | Verification failed: a report's signature, a chained link, or an evidence hash did not check out. |

## Files a command writes

| File | Written by | What it is |
|---|---|---|
| \`pqcheck-scope.json\` | \`scope add\`, \`scope consent\` | Your declaration and consent records. Never a default you can set with \`config\`. |
| \`pqcheck-report-<date>.json\` | \`host\`, \`scan\`, \`import\` | The signed report: findings, evidence hashes, the declaration, and the ML-DSA-65 signature. |
| \`pqcheck.config.json\` | \`config set\` | Defaults. A flag on the command line always wins. |
| \`<report>.html\`, \`<report>.md\` | \`report\` | A self-contained page or a Markdown rendering of a signed report. |
| \`pqcheck-diff.json\` | \`diff --json\` | Findings added, removed or changed between two signed reports. |

No command writes outside the current directory except \`config --user\`
(\`~/.config/pqcheck/config.json\`), the \`.deb\`'s timer (\`/var/lib/pqcheck/reports/\`), and
\`install.sh\` (a prefix you choose). Nothing is uploaded anywhere.
`;

if (process.argv.includes('--check')) {
  const current = fs.existsSync(OUT) ? fs.readFileSync(OUT, 'utf8') : '';
  if (current !== doc) {
    console.error('docs/CLI.md is not what cli/main.js says: run node scripts/gen-cli-doc.mjs');
    process.exit(1);
  }
  console.log('docs/CLI.md matches cli/main.js (' + allFlags.length + ' flags, ' + cmdRows.length + ' commands)');
} else {
  fs.mkdirSync(path.dirname(OUT), { recursive: true });
  fs.writeFileSync(OUT, doc);
  console.log('docs/CLI.md written: ' + allFlags.length + ' flags, ' + cmdRows.length + ' commands');
}
