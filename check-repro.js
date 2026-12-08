// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// CI check: after running build-esm.js, build.js and gen-pages.js, every generated page must equal
// the committed one (ignoring a trailing newline, which the GitHub web editor adds), and the published
// hashes must match the files that actually ship. A hash that does not match is worse than none.
//
// verify.html is on the list because gen-pages.js writes it (verify-page.js and verify-offline.js are
// its generators) and the proof job rebuilds it after signing. It was off the list while its two
// verifier sections lived only in the committed file: a rebuild then deleted them, and nothing here
// said so. A generated page that no check compares is a page that silently loses work.
const fs = require('fs'), cp = require('child_process'), crypto = require('crypto');
const pages = ['index', 'quantum', 'docs', 'api', 'privacy', 'terms', 'copyright', 'checklist', 'developers', 'playbook', 'glossary', 'faq', 'trust', '404', 'verify'].map(x => x + '.html');
let bad = 0;
// This compares generated files with a regeneration, not with HEAD. A tree that carries an
// uncommitted patch cannot be compared with the commit: every file the patch touched would report
// as "not reproducible" although the generators produce it exactly. So the generators are run in a
// throwaway copy of the tree and their output must equal the working tree byte for byte. That is
// the property this check exists for (the generated files are what the generators produce from
// these sources), and it holds whether or not the tree has been committed.
const os = require('os'), pathm = require('path');
function regenerate() {
  const tmp = fs.mkdtempSync(pathm.join(os.tmpdir(), 'tahsin-repro-'));
  cp.execFileSync('bash', ['-c', 'tar -cf - --exclude=.git --exclude=node_modules --exclude=dist --exclude=verify-bundle.json --exclude=classify.wasm . | tar -xf - -C ' + JSON.stringify(tmp)], { stdio: ['ignore', 'ignore', 'inherit'] });
  for (const g of ['build-esm.js', 'build.js', 'gen-pages.js', 'attestation-build.js']) {
    cp.execFileSync('node', [g], { cwd: tmp, stdio: ['ignore', 'ignore', 'inherit'] });
  }
  return { tmp, done: () => fs.rmSync(tmp, { recursive: true, force: true }) };
}
const regen = regenerate();
for (const f of pages.concat(['tahsin.mjs'])) {
  const here = fs.readFileSync(f, 'utf8').trimEnd(), there = fs.readFileSync(pathm.join(regen.tmp, f), 'utf8').trimEnd();
  if (here !== there) { console.error('NOT reproducible from generators: ' + f); bad++; }
}
regen.done();
// Integrity: every page pins the only local file it loads, the home page prints the hash of the
// module that ships, and the manifest matches the files it lists.
const sha256 = b => crypto.createHash('sha256').update(b).digest('hex');
const sri = 'sha384-' + crypto.createHash('sha384').update(fs.readFileSync('fonts/fonts.css')).digest('base64');
const pin = 'href="fonts/fonts.css" integrity="' + sri + '"';
for (const f of pages) {
  if (!fs.readFileSync(f, 'utf8').includes(pin)) { console.error('fonts.css is not pinned with its hash in ' + f); bad++; }
}
const mod = sha256(fs.readFileSync('tahsin.mjs'));
if (!fs.readFileSync('index.html', 'utf8').includes('<code dir="ltr">' + mod + '</code>')) { console.error('index.html does not print the module hash'); bad++; }
const meta = JSON.parse(fs.readFileSync('data/module-hash.json', 'utf8'));
if (meta.sha256 !== mod) { console.error('data/module-hash.json does not match tahsin.mjs'); bad++; }
const sums = fs.readFileSync('SHA256SUMS.txt', 'utf8').split('\n').filter(l => l && !l.startsWith('#'));
if (sums.length < 16) { console.error('SHA256SUMS.txt lists only ' + sums.length + ' files'); bad++; }
for (const line of sums) {
  const parts = line.split(/\s+/), f = parts[1];
  if (!fs.existsSync(f) || sha256(fs.readFileSync(f)) !== parts[0]) { console.error('stale hash in SHA256SUMS.txt for ' + f); bad++; }
}
// The English sentence lives in the language file now; the page carries its key and the Arabic.
const trustText = fs.readFileSync('trust.html', 'utf8') + '\n' + Object.values(JSON.parse(fs.readFileSync('i18n/en.json', 'utf8')).strings).join('\n');
if (!trustText.includes('does not prevent it')) { console.error('the trust page lost the statement of what the hashes do not do'); bad++; }
if (bad) process.exit(1);
console.log('all ' + pages.length + ' pages reproducible, fonts.css pinned, ' + sums.length + ' published hashes verified');
