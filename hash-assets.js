// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The published hash manifest: SHA-256 of every file a release ships, in sha256sum format.
// The list is collected, not written by hand: every page at the repository root (except the page
// template), every script and stylesheet those pages load, the fonts and images those stylesheets
// name, the two ES modules, the sitemap, and everything under vendor/. A page or a script added later
// is therefore in the manifest without anyone remembering to add it, and the tests in
// tests/security.test.js fail if a published page, a loaded script, a vendored file or a root script
// is missing from it.
// Run after the generators (node build-esm.js && npm run build && node gen-pages.js).
//   node hash-assets.js          write SHA256SUMS.txt
//   node hash-assets.js --check  fail if the committed SHA256SUMS.txt is stale (CI runs this)
const fs = require('fs'), crypto = require('crypto'), path = require('path');
const version = require('./package.json').version;
// The ?v=<hash> cache-buster and any fragment are not part of the file a browser requests.
const local = ref => String(ref).split('?')[0].split('#')[0];

// Every page hands a social card to chat apps and search engines as an absolute URL on this site's own
// origin, and the filter at the end of publishedFiles drops absolute URLs because they are not files
// this repository serves. That was true of every one of them except og.png: it is a file in this tree
// that the site serves, that 46 pages point at, and that nothing in the signed set covered, so a
// swapped card would have changed what every share of this site looks like without failing any check.
// Mapping our own origin back to the repository path keeps it inside the set.
const SITE_ORIGIN = 'https://tahsin-pqc.github.io/tahsin/';
const toLocal = ref => {
  const r = local(ref).trim();
  return r.startsWith(SITE_ORIGIN) ? r.slice(SITE_ORIGIN.length) : r;
};

// Files that only JavaScript loads at runtime. A file named in a fetch(), an import() or a new Worker()
// appears in no tag, so the collector below cannot see it, and inferring it from the code would be a
// guess: the code can build a path at runtime. So the ones this repository publishes are declared here
// by hand, each with the reason it is published. The developer module and its pinned predecessors are
// on this list because other sites import them at runtime from the URLs developers.html hands out, not
// because a page of this site loads them.
// Add a line whenever a page starts loading a file from JavaScript. tests/security.test.js fails when a
// file under vendor/ or a script at the repository root is in neither this list nor EXCLUDED below, so
// the next runtime-loaded file cannot slip in unnamed.
// Every version-pinned module at the repository root, read from disk rather than kept by hand: a pinned
// URL an earlier release published keeps serving, so it stays in the manifest. A hand-kept list missed
// one — v1.24.0's module went unsigned the moment v1.24.1 added its own line — and the security test
// caught it only after the tag was cut, which is too late.
const PINNED_MODULES = fs.readdirSync(__dirname).filter(f => /^tahsin-\d[^/]*\.mjs$/.test(f)).sort();
const RUNTIME_LOADED = [
  ['tahsin.mjs', 'developer module: imported at runtime by other sites from this URL, which moves with each release'],
  ...PINNED_MODULES.map(f => [f, f === 'tahsin-' + version + '.mjs'
    ? 'version-pinned developer module: the URL developers.html tells people to import'
    : 'version-pinned developer module: an import URL published in an earlier release and still served']),
  ['sql-worker.js', 'the SQL console starts it with new Worker(): it runs sql.js off the page thread and no tag names it'],
  ['i18n/languages.json', 'the language runtime fetches it at load: the list of languages the switch offers'],
  ['i18n/ar.json', 'the language runtime fetches it when Arabic is chosen: the Arabic strings'],
  ['i18n/en.json', 'the language runtime fetches it when English is chosen: the English strings, and the fallback for any other language'],
  ['sample-cbom.json', 'the readiness map fetches it on a first visit: the sample CBOM that ships with the tool so the map has a shape before a visitor loads their own document'],
];

// Scripts at the repository root that are not in the manifest, each with the reason it is not. They are
// Node build tools: a maintainer or CI runs them, and no page loads them, so their bytes never reach a
// visitor's browser. Signing them would put the build tooling in the artifact list and force a new
// signature over a set of bytes no visitor receives every time a tool is edited.
// A new root script that is neither signed nor listed here fails the build, which is the point: someone
// has to decide what it is before the release can be signed.
const EXCLUDED = {
  'gulf-page.js': 'generator: writes measurement.html from data/gulf-2026-12-04.csv at build time',
  'attestation-build.js': 'generator: writes attestation/index.html from attestation/page.html',
  'attestation-core.js': 'build library: the attestation signing and verification core, inlined into attestation/index.html at build time',
  'board.js': 'build library: computes the dashboard sample tables at build time, inlined into dashboard.html',
  'build-esm.js': 'build tool: generates the developer module from src/',
  'build.js': 'build tool: assembles the engine bundle the pages inline',
  'check-repro.js': 'build check: fails when a published page differs from its generator',
  'cli.js': 'command-line entry point: run by a maintainer or CI, never loaded by a page',
  'commit-build.js': 'generator: writes commitment.html and disclosure.html',
  'commit-core.js': 'build library: the commitment page logic, inlined at build time',
  'commit-page.js': 'build library: the commitment page script, inlined at build time',
  'commit-ui.js': 'build library: used by commit-build.js at build time',
  'csp.js': 'build library: builds the CSP hash lists',
  'dashboard-page.js': 'build library: the dashboard script, inlined into dashboard.html at build time',
  'dev-page.js': 'generator: writes developers.html',
  'disclosure-page.js': 'generator: writes disclosure.html',
  'eslint.config.mjs': 'lint configuration: read by ESLint, not loaded by a page',
  'gen-pages.js': 'generator: writes the static pages',
  'edge-page.js': 'generator module: the optional handshake panel and its script, read by gen-pages.js and never loaded by a page',
  'hash-assets.js': 'this script: writes the manifest',
  'i18n-lib.js': 'build library: the language pass every page goes through at build time',
  'i18n-page.js': 'build library: the text of i18n.html, inlined into it at build time',
  'i18n-runtime.js': 'build library: the language runtime, inlined into every page at build time',
  'integrity.js': 'build library: SRI hashes for the pages',
  'learn-pages.js': 'generator: writes docs.html, trust.html and the other learning pages',
  'nav.js': 'build library: the shared menu and footer',
  'pqsign.js': 'build library: ML-DSA-65 signing, inlined into the signing pages at build time',
  'domain-build.js': 'generator: writes domain.html',
  'domain-core.js': 'build library: the domain check core, inlined into domain.html at build time',
  'domain-ui.js': 'build library: the domain check page script, inlined into domain.html at build time',
  'witness-build.js': 'generator: writes witness.html',
  'witness-core.js': 'build library: the witness document core, inlined into witness.html at build time',
  'witness-ui.js': 'build library: the witness page script, inlined into witness.html at build time',
  'present-core.js': 'build library: the presenter dashboard core, inlined into presenter.html at build time',
  'present-ui.js': 'build library: the presenter dashboard page script, inlined into presenter.html at build time',
  'presenter-build.js': 'generator: writes presenter.html',
  'sql-page.js': 'build library: the SQL console page script, inlined into sql.html at build time',
  'verify-offline.js': 'build library: the offline verifier, inlined into verify.html at build time',
  'verify-page.js': 'build tool: builds the inline bundle verify.html carries',
};

// Everything under vendor/ is code this repository publishes, and the bundle built from it is the code a
// visitor's browser runs to check a signature: sign all of it, not only the file a tag happens to name.
// Collected by walking the directory, so a vendored file added later is signed without anyone
// remembering to add it. A file that should not be published belongs outside vendor/, not in an
// exception here.
function vendorFiles() {
  const out = [];
  const walk = dir => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      const p = path.posix.join(dir, e.name);
      if (e.isDirectory()) walk(p);
      else if (e.isFile()) out.push(p);
    }
  };
  if (fs.existsSync('vendor')) walk('vendor');
  return out.sort();
}

function publishedFiles() {
  const pages = fs.readdirSync('.').filter(f => f.endsWith('.html') && f !== 'tpl-main.html' && !f.startsWith('.')).sort();
  // A page in its own directory (faest/index.html) is published by Pages like any other page, so it is
  // signed like any other page: it goes in the list whether or not something links to it yet.
  const subPages = fs.readdirSync('.', { withFileTypes: true })
    .filter(e => e.isDirectory() && !['vendor', 'node_modules', '.git', 'tests', 'scripts', 'src', 'proof', 'docs', 'examples', 'fonts', 'i18n', 'brand', 'core', 'cpp', 'python', 'scanner', 'data'].includes(e.name))
    .map(e => e.name + '/index.html').filter(f => fs.existsSync(f));
  pages.push(...subPages);
  const refs = new Set();
  for (const p of pages) {
    const html = fs.readFileSync(p, 'utf8');
    for (const m of html.matchAll(/<script\b[^>]*\ssrc="([^"]+)"/gi)) refs.add(local(m[1]));
    // Every local file a page points a browser at, not only its stylesheets: the icons and the
    // apple-touch-icon are fetched by the browser too, and a file the page loads that the list does
    // not name is a file the signature does not cover. Absolute URLs (canonical, og:image) are
    // dropped by the filter below, since they are not files this repository serves.
    for (const m of html.matchAll(/<link\b[^>]*\bhref="([^"]+)"[^>]*>/gi)) refs.add(local(m[1]));
    // The social card, in either attribute order: a page that names one is served with it.
    for (const m of html.matchAll(/<meta\b[^>]*\b(?:property|name)="(?:og:image|twitter:image)"[^>]*\bcontent="([^"]+)"/gi)) refs.add(toLocal(m[1]));
    for (const m of html.matchAll(/<meta\b[^>]*\bcontent="([^"]+)"[^>]*\b(?:property|name)="(?:og:image|twitter:image)"/gi)) refs.add(toLocal(m[1]));
  }
  // The proof files are not here, and must not be: signing rewrites them, so a manifest that listed
  // them would be stale the moment it was signed and the signing job could never pass its own check.
  // What covers them is the signature chain itself, and verify.html says they are outside the set.
  // The CLI checksum list is published as a site file so the site signature covers it: a reader who
  // verifies the site has verified the identity of every CLI asset it names.
  // The release manifest declares the set, so it is generated first and is listed here: a release that
  // says what it contains belongs inside the signature that says it. Its own generator runs before this
  // script, and main() below refuses to write a list that leaves it out.
  const fixed = ['sitemap.xml', 'SHA256SUMS-cli.txt', 'RELEASE-MANIFEST.json'];
  // verify.html prints the manifest, so it cannot be a file the manifest lists: its own bytes would
  // change the root it is showing. It is therefore the one page outside the signed set, and it says
  // so on the page. Its scripts and stylesheets are still collected above and stay in the set.
  // A stylesheet is not the end of the chain: fonts/fonts.css names the woff2 files the pages render in, so
  // those bytes ship too and belong in the list. Follow url() and @import inside every stylesheet collected here,
  // once each, keeping only local files that exist. A page that loads a font is then covered by the same list as
  // the page itself, and a swapped font fails the check instead of silently changing what the page draws.
  const seenCss = new Set();
  const queue = [...refs].filter(r => /\.css$/i.test(r));
  while (queue.length) {
    const css = queue.shift();
    if (seenCss.has(css) || !fs.existsSync(css)) continue;
    seenCss.add(css);
    const text = fs.readFileSync(css, 'utf8'), dir = path.dirname(css);
    const add = ref => {
      const r = local(ref).trim();
      if (!r || /^(https?:)?\/\//i.test(r) || /^data:/i.test(r) || r.startsWith('#')) return;
      const rel = path.normalize(path.join(dir, r)).replace(/^\.\//, '');
      if (!fs.existsSync(rel) || fs.statSync(rel).isDirectory()) return;
      if (!refs.has(rel)) { refs.add(rel); if (/\.css$/i.test(rel)) queue.push(rel); }
    };
    for (const m of text.matchAll(/url\(\s*['"]?([^'")]+)['"]?\s*\)/gi)) add(m[1]);
    for (const m of text.matchAll(/@import\s+(?:url\()?['"]?([^'")\s;]+)/gi)) add(m[1]);
  }
  // Deduplicate after mapping, not before: a canonical URL and the page it names are two entries that
  // become one path, and a Set built before the map would keep both and list the page twice.
  return [...new Set([...pages, ...refs, ...fixed, ...RUNTIME_LOADED.map(e => e[0]), ...vendorFiles()].map(toLocal))]
    .filter(f => f && f !== 'verify.html' && !/^(https?:)?\/\//i.test(f) && fs.existsSync(f))
    .sort();
}

function main() {
  const files = publishedFiles();
  if (!files.includes('RELEASE-MANIFEST.json')) {
    console.error('RELEASE-MANIFEST.json is missing: run node scripts/make-release-manifest.mjs first, so the release declares its own set');
    process.exit(1);
  }
  const rows = files.map(f => crypto.createHash('sha256').update(fs.readFileSync(f)).digest('hex') + '  ' + f);
  const body = '# Tahsin ' + version + ' published files, SHA-256 (sha256sum format)\n' +
  '# Generated by hash-assets.js after the generators. CI fails if this file is stale.\n' +
  rows.join('\n') + '\n';
  if (process.argv.includes('--check')) {
  const have = fs.existsSync('SHA256SUMS.txt') ? fs.readFileSync('SHA256SUMS.txt', 'utf8') : '';
  if (have.trimEnd() !== body.trimEnd()) { console.error('SHA256SUMS.txt is stale: run node hash-assets.js'); process.exit(1); }
  console.log('SHA256SUMS.txt matches the published files (' + rows.length + ')');
  } else {
  fs.writeFileSync('SHA256SUMS.txt', body);
  console.log(body);
  }
}

if (require.main === module) main();

module.exports = { publishedFiles, vendorFiles, RUNTIME_LOADED, EXCLUDED };
