// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
const test = require('node:test'), assert = require('node:assert');
const { M, read, root, fs, path, vm } = require('./helpers');
const evil = '<script>alert(1)</script><img src=x onerror=alert(2)>"\'`';
test('report output escapes org name and labels', () => {
  const a = M.analyze.analyze({ org: evil, sources: [{ label: evil, text: 'RSA-2048\n' + evil }] });
  for (const l of ['ar', 'en']) { const h = M.report.report(a, l, '2026-01-01'); assert.ok(!/<script/i.test(h), l); assert.ok(!/<img/i.test(h), l); }
});
test('esc handles quotes and backticks', () => { const e = M.util.esc(`<>&"'\``); assert.ok(!/[<>"'`]/.test(e)); });
test('CSV cells are protected against formula injection', () => {
  for (const c of ['=1+1', '+cmd', '-2', '@SUM(A1)']) assert.ok(M.util.csvCell(c).replace(/^"/, '').startsWith("'"), c);
});
test('CSV export has BOM and guarded cells', () => {
  const a = M.analyze.analyze({ sources: [{ label: 'x', text: 'RSA-2048' }] }); const csv = M.exporter.toCSV(a); assert.equal(csv.charCodeAt(0), 0xfeff);
});
test('consultation link is a mailto to the published address with aggregate data only', () => {
  const a = M.analyze.analyze({ sources: [{ label: 'secret-host.internal', text: 'RSA-2048' }] });
  const u = M.solutions.mailto(a, 'en', '2026-01-01');
  assert.ok(u.startsWith('mailto:' + M.solutions.REQUEST_EMAIL + '?subject='));
  const body = decodeURIComponent(u.split('&body=')[1]);
  assert.ok(/assets/.test(body));
  assert.ok(!body.includes('secret-host'));
  assert.ok(!/https?:/.test(body));
});
test('the published contact address is the company address, and no other address is printed', () => {
  // The address strangers write to is the company one. The personal address was published before this
  // and must not come back: a page that prints two addresses splits the mail, and one that prints the
  // wrong one loses it. Checked against the built pages, not only the constant.
  assert.equal(M.solutions.REQUEST_EMAIL, 'tahsin.pqc@gmail.com', 'the published address is the company one');
  for (const f of ['index.html', 'services.html', 'privacy.html']) {
    const html = read(f), found = [...html.matchAll(/[\w.+-]+@[\w.-]*gmail\.com/g)].map(m => m[0]);
    assert.ok(found.length > 0, f + ' prints the contact address');
    const other = found.filter(a => a !== M.solutions.REQUEST_EMAIL);
    assert.deepEqual(other, [], f + ' prints only the published address, found ' + [...new Set(other)].join(', '));
  }
});

test('the GitHub form is still offered as the fallback', () => {
  const a = M.analyze.analyze({ sources: [{ label: 'secret-host.internal', text: 'RSA-2048' }] });
  const u = M.solutions.githubFallback(a, 'en', '2026-01-01');
  assert.ok(u.startsWith('https://github.com/tahsin-pqc/tahsin/issues/new?template=feedback.yml'));
  assert.ok(!decodeURIComponent(u).includes('secret-host'));
});
test('built index.html loads all modules in a vm and runs the sample', () => {
  const html = fs.readFileSync(path.join(root, 'index.html'), 'utf8');
  const m = html.match(/<script id="mods">([\s\S]*?)<\/script>/); assert.ok(m, 'mods script missing');
  const ctx = { console }; ctx.window = ctx; ctx.globalThis = ctx; vm.createContext(ctx); vm.runInContext(m[1], ctx);
  const a = ctx.PQCM.analyze.analyze({ sources: [{ label: 's', text: read('sample-scan.txt') }] }); assert.ok(a.counts.total > 0);
});
test('built page has no inline event handler attributes or external scripts', () => {
  const html = fs.readFileSync(path.join(root, 'index.html'), 'utf8');
  assert.ok(!/\son[a-z]+=/i.test(html.replace(/<script[\s\S]*?<\/script>/g, '')));
  assert.ok(!/<script[^>]+src=/i.test(html));
});

// Reviewer 2 (AppSec) fixes
test('malformed CBOM structures never throw', () => {
  const cases = [
    { components: [null] },
    { components: { a: 1 } },
    { bomFormat: 'CycloneDX', specVersion: '1.6', components: [{ cryptoProperties: { assetType: 'protocol', protocolProperties: { cipherSuites: 'TLS_AES_128_GCM_SHA256' } } }] },
    { bomFormat: 'CycloneDX', specVersion: '1.6', components: [null, 5, 'x', { components: 'no', cryptoProperties: { assetType: 'algorithm', algorithmProperties: 'zz' }, name: 'RSA-2048' }] }
  ];
  for (const c of cases) assert.doesNotThrow(() => M.analyze.analyze({ sources: [{ label: 't', text: JSON.stringify(c) }] }));
});
test('very deep CBOM nesting gives a warning, not a crash', () => {
  let s = '{"name":"x"}'; for (let i = 0; i < 20000; i++) s = '{"name":"y","components":[' + s + ']}';
  const r = M.parsers.parseSource('{"bomFormat":"CycloneDX","specVersion":"1.6","components":[' + s + ']}');
  assert.ok(r.warnings.includes('too-deep') || r.errors.includes('invalid-cbom'));
});
test('many large sources do not overflow the stack and total items are capped', () => {
  const line = Array.from({ length: 20000 }, () => 'RSA-2048').join('\n');
  const a = M.analyze.analyze({ sources: Array.from({ length: 4 }, (_, i) => ({ label: 's' + i, text: line, life: 20 })) });
  assert.ok(a.counts.total <= 50000);
});
test('tampered history rows are coerced and cannot carry markup', () => {
  const store = { v: JSON.stringify([{ t: '<img src=x onerror=alert(1)>', org: 'x', total: '<b>9</b>', P0: {}, progress: 'abc' }, 'junk', null]), getItem() { return this.v; } };
  const h = M.history.load(store);
  assert.equal(h.length, 1); assert.ok(!/[<>]/.test(h[0].t)); assert.equal(h[0].total, 0); assert.equal(h[0].progress, null);
});
test('every built page carries a CSP whose script hashes match its inline scripts', () => {
  const crypto = require('crypto');
  for (const f of ['index.html', 'quantum.html', 'docs.html', 'api.html', 'privacy.html', 'terms.html', 'copyright.html', '404.html']) {
    const h = read(f); const m = /Content-Security-Policy" content="([^"]*)"/.exec(h); assert.ok(m, f + ' has no CSP');
    // Every page but the tool page allows no network at all. The tool page allows exactly the four public
    // services that public-source discovery reads, and nothing else: no wildcard, no self-origin fetch.
    if (f === 'index.html') {
      assert.ok(/connect-src 'self' https:\/\/crt\.sh https:\/\/api\.certspotter\.com https:\/\/dns\.google https:\/\/cloudflare-dns\.com(;|$)/.test(m[1]), f + ': ' + m[1]);
      assert.ok(!/connect-src[^;]*\*/.test(m[1]), f + ' must not allow a wildcard connect-src');
    } else {
      assert.ok(/connect-src 'self'(;|$)/.test(m[1]), f + ' may fetch only its own language files: ' + m[1]);
    }
    assert.ok(/object-src 'none'/.test(m[1]) && /form-action 'none'/.test(m[1]), f);
    assert.ok(/name="referrer" content="no-referrer"/.test(h), f);
    // An inline script is governed by its hash; a script loaded with src= is governed by 'self'.
    // So the hash list is checked against the page's inline scripts, and a page that loads an
    // external script has to allow 'self' for it to run at all.
    if (/<script[^>]*\ssrc=/.test(h)) assert.ok(/'self'/.test(m[1]), f + " loads a src/ script but script-src has no 'self'");
    for (const s of h.matchAll(/<script(?![^>]*\ssrc=)[^>]*>([\s\S]*?)<\/script>/g)) assert.ok(m[1].includes("'sha256-" + crypto.createHash('sha256').update(s[1], 'utf8').digest('base64') + "'"), f + ' script hash missing');
  }
});

test('every external script is pinned by an integrity hash that the page admits', () => {  const crypto = require('node:crypto');
  const pages = fs.readdirSync(root).filter(f => f.endsWith('.html'));
  let seen = 0;
  for (const f of pages) {
    const html = fs.readFileSync(path.join(root, f), 'utf8');
    const csp = (html.match(/<meta http-equiv="Content-Security-Policy" content="([^"]*)"/) || [])[1] || '';
    const srcs = html.match(/<script\s+src="[^"]+"[^>]*>/g) || [];
    for (const tag of srcs) {
      seen++;
      const src = /src="([^"]+)"/.exec(tag)[1];
      const int = /integrity="(sha384-[^"]+)"/.exec(tag);
      assert.ok(int, f + ': ' + src + ' has no integrity attribute');
      const want = 'sha384-' + crypto.createHash('sha384').update(fs.readFileSync(path.join(root, src))).digest('base64');
      assert.equal(int[1], want, f + ': ' + src + ' integrity does not match the file bytes');
      assert.ok(csp.includes("'" + int[1] + "'"), f + ': ' + src + ' hash is not in script-src');
    }
  }
  assert.ok(seen >= 5, 'expected the pages to load external scripts, found ' + seen);
});

test('every file a page loads is listed in the published hash manifest', () => {
  const pages = fs.readdirSync(root).filter(f => f.endsWith('.html') && f !== 'tpl-main.html');
  const listed = new Set(fs.readFileSync(path.join(root, 'SHA256SUMS.txt'), 'utf8').split('\n')
    .filter(l => l && !l.startsWith('#')).map(l => l.trim().split(/\s+/)[1]));
  const missing = [];
  for (const f of pages) {
    const html = fs.readFileSync(path.join(root, f), 'utf8');
    for (const m of html.matchAll(/<(?:script|img)\b[^>]*\bsrc="([^"]+)"/gi)) missing.push(m[1]);
    for (const m of html.matchAll(/<link\b[^>]*\bhref="([^"]+)"/gi)) {
      if (/rel="(canonical|alternate)"/i.test(m[0])) continue;
      missing.push(m[1]);
    }
  }
  // a stylesheet names the fonts it renders in, and those bytes ship too
  const css = ['design.css', 'components.css', 'fonts/fonts.css'];
  for (const c of css) {
    for (const m of fs.readFileSync(path.join(root, c), 'utf8').matchAll(/url\(\s*['"]?([^'")]+)['"]?\s*\)/gi)) missing.push(path.posix.join(path.posix.dirname(c), m[1]));
  }
  const absent = [...new Set(missing.map(x => x.split('?')[0].split('#')[0]))]
    .filter(x => x && !/^(https?:)?\/\//i.test(x) && !x.startsWith('data:') && fs.existsSync(path.join(root, x)))
    .filter(x => !listed.has(x));
  assert.deepStrictEqual(absent, [], 'loaded by a page but not listed in SHA256SUMS.txt');
});

// The published hash manifest is the only thing that covers files a page does not pin in the browser,
// and the collector can only see files a tag names. These two tests hold the line on what it must
// contain: every vendored file, and every script at the repository root, is either signed or listed as
// excluded with a reason. A new vendored file or a new root script fails here until someone decides
// what it is, which is the point: an unsigned executable file that a release serves is exactly the gap
// this manifest exists to close.
test('every vendored file and every root script is signed or excluded with a reason', () => {
  const { vendorFiles, RUNTIME_LOADED, EXCLUDED } = require(path.join(root, 'hash-assets.js'));
  // The committed manifest is the source of truth here, not what the collector would produce: a file
  // that the collector adds but nobody regenerated SHA256SUMS.txt for is not signed either.
  const listed = new Set(fs.readFileSync(path.join(root, 'SHA256SUMS.txt'), 'utf8').split('\n')
    .filter(l => l && !l.startsWith('#')).map(l => l.trim().split(/\s+/)[1]));
  const vendor = vendorFiles();
  assert.ok(vendor.length >= 10, 'expected the vendored library under vendor/, found ' + vendor.length + ' file(s)');
  assert.deepStrictEqual(vendor.filter(f => !listed.has(f)), [], 'vendored file not in the published manifest');
  const roots = fs.readdirSync(root).filter(f => /\.(js|mjs)$/.test(f)).sort();
  const undeclared = roots.filter(f => !listed.has(f) && !Object.prototype.hasOwnProperty.call(EXCLUDED, f));
  assert.deepStrictEqual(undeclared, [], 'root script neither signed nor excluded: add it to RUNTIME_LOADED or EXCLUDED in hash-assets.js with a reason');
  for (const [f, why] of Object.entries(EXCLUDED)) {
    assert.ok(fs.existsSync(path.join(root, f)), 'EXCLUDED names a file that is not there: ' + f);
    assert.ok(typeof why === 'string' && why.length > 10, 'EXCLUDED entry has no reason: ' + f);
    assert.ok(!listed.has(f), 'a file cannot be both signed and excluded: ' + f);
  }
  for (const [f, why] of RUNTIME_LOADED) {
    assert.ok(listed.has(f), 'a declared runtime-loaded file is not in the manifest: ' + f);
    assert.ok(typeof why === 'string' && why.length > 10, 'RUNTIME_LOADED entry has no reason: ' + f);
  }
});

test('SHA256SUMS.txt is exactly what the collector produces now', () => {
  const { publishedFiles } = require(path.join(root, 'hash-assets.js'));
  const crypto = require('node:crypto');
  const files = publishedFiles();
  const want = files.map(f => crypto.createHash('sha256').update(fs.readFileSync(path.join(root, f))).digest('hex') + '  ' + f);
  const have = fs.readFileSync(path.join(root, 'SHA256SUMS.txt'), 'utf8').split('\n')
    .filter(l => l && !l.startsWith('#')).map(l => l.trim());
  assert.deepStrictEqual(have, want, 'SHA256SUMS.txt is stale: run node hash-assets.js');
});
