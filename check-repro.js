// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// CI check: after running build-esm.js, build.js and gen-pages.js, every generated page must equal
// the committed one (ignoring a trailing newline, which the GitHub web editor adds), and the published
// hashes must match the files that actually ship. A hash that does not match is worse than none.
const fs = require('fs'), cp = require('child_process'), crypto = require('crypto');
const pages = ['index', 'quantum', 'docs', 'api', 'privacy', 'terms', 'copyright', 'checklist', 'developers', 'playbook', 'glossary', 'faq', 'trust', '404'].map(x => x + '.html');
let bad = 0;
// This compares generated files with the committed ones, so it needs the commit: a git clone, not a source
// ZIP. From a ZIP there is nothing to compare against, and saying so is better than failing with ENOENT.
function gitHead(file) {
  try {
    return cp.execFileSync('git', ['show', 'HEAD:' + file], { encoding: 'utf8', maxBuffer: 1 << 26, stdio: ['ignore', 'pipe', 'ignore'] });
  } catch (e) {
    if (e && (e.code === 'ENOENT' || /not a git repository/i.test(String(e.stderr || e.message || '')))) {
      console.error('check-repro compares generated files with the commit and needs a git clone.');
      console.error('From a source ZIP, verify the manifest instead: node scripts/proof.mjs verify');
      process.exit(2);
    }
    throw e;
  }
}
for (const f of pages) {
  const committed = gitHead(f);
  if (committed.trimEnd() !== fs.readFileSync(f, 'utf8').trimEnd()) { console.error('NOT reproducible from generators: ' + f); bad++; }
}
// The ES module is generated too: build-esm.js must produce exactly the committed file.
try {
  const committed = gitHead('tahsin.mjs');
  if (committed.trimEnd() !== fs.readFileSync('tahsin.mjs', 'utf8').trimEnd()) { console.error('NOT reproducible from generators: tahsin.mjs'); bad++; }
} catch (e) { console.error('tahsin.mjs missing from HEAD'); bad++; }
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
