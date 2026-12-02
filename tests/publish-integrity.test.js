// Integrity tests: the published pages pin the only local file they load, and the published
// hashes match the files that actually ship. A hash that does not match is worse than none.
const fs = require('fs'), crypto = require('crypto'), path = require('path');
const assert = require('assert');
let n = 0; const t = (name, fn) => { fn(); n++; console.log('ok', name); };
const root = path.join(__dirname, '..');
const read = f => fs.readFileSync(path.join(root, f));
const sha256 = b => crypto.createHash('sha256').update(b).digest('hex');
const PAGES = ['index.html', 'docs.html', 'trust.html', 'developers.html', 'api.html', 'quantum.html',
  'checklist.html', 'playbook.html', 'glossary.html', 'faq.html', 'privacy.html', 'terms.html',
  'copyright.html', '404.html'];

t('every page pins fonts/fonts.css with its real sha384', () => {
  const want = 'sha384-' + crypto.createHash('sha384').update(read('fonts/fonts.css')).digest('base64');
  for (const f of PAGES) {
    const html = read(f).toString('utf8');
    assert.ok(html.includes('href="fonts/fonts.css" integrity="' + want + '"'), f + ' does not pin fonts.css');
  }
});

t('the footer prints the sha256 of the module that ships', () => {
  const mod = sha256(read('tahsin.mjs'));
  const html = read('index.html').toString('utf8');
  assert.ok(html.includes('<code dir="ltr">' + mod + '</code>'), 'index.html does not print the module hash');
  const meta = JSON.parse(read('data/module-hash.json').toString('utf8'));
  assert.strictEqual(meta.sha256, mod, 'data/module-hash.json does not match tahsin.mjs');
});

t('SHA256SUMS.txt lists every published file with its real hash', () => {
  const lines = read('SHA256SUMS.txt').toString('utf8').split('\n').filter(l => l && !l.startsWith('#'));
  const seen = new Set();
  for (const line of lines) {
    const [hash, file] = line.split(/\s+/);
    assert.strictEqual(hash, sha256(read(file)), 'stale hash for ' + file);
    seen.add(file);
  }
  for (const f of PAGES.concat(['tahsin.mjs'])) assert.ok(seen.has(f), f + ' missing from SHA256SUMS.txt');
});

t('the trust page states what the hashes do and do not do', () => {
  const html = read('trust.html').toString('utf8');
  assert.ok(html.includes('does not prevent it'), 'trust page does not state the limit');
  assert.ok(html.includes('subresource integrity'), 'trust page does not name the control');
});

console.log(n + ' integrity tests passed');
