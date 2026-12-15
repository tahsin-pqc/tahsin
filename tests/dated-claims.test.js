// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// A date that closes a claim is read on a phone, and an ISO date breaks at its hyphens: "2026-"
// ends one line and "12-10)" starts the next. v1.29.60 fixed the stamps claims.js writes and left
// three hand-written ones broken, which this file exists to stop happening again: a guard that only
// watches the page you last fixed is not a guard. It checks the invariant in the source (every dated
// claim, Arabic page and English string, carries the non-breaking span) and, where a Chrome binary
// exists, renders every page that carries one at phone width in both languages and fails if a date
// occupies more than one client rect.
const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const cp = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const DATE = '20\\d\\d-\\d\\d-\\d\\d';
const STAMP = new RegExp('(?:آخر تحقق[^<]{0,24}|last true on |last checked )(' + DATE + ')', 'g');
const WRAPPED = new RegExp('<span dir="ltr" style="white-space:nowrap">' + DATE + '</span>', 'g');

function pages() {
  return cp.execFileSync('git', ['ls-files', '*.html'], { cwd: ROOT, encoding: 'utf8' })
    .trim().split('\n').filter(Boolean);
}

test('every dated claim in a page carries the non-breaking span', () => {
  const bad = [];
  for (const f of pages()) {
    const text = fs.readFileSync(path.join(ROOT, f), 'utf8');
    for (const m of text.matchAll(STAMP)) {
      if (!m[0].includes('<span dir="ltr" style="white-space:nowrap">')) bad.push(f + ': ' + m[1]);
    }
  }
  assert.deepEqual(bad, [], 'a dated claim would break at its hyphens: ' + bad.join('; '));
});

test('every dated claim in the English strings carries the non-breaking span', () => {
  const en = JSON.parse(fs.readFileSync(path.join(ROOT, 'i18n', 'en.json'), 'utf8')).strings;
  const bad = [];
  for (const [k, v] of Object.entries(en)) {
    if (typeof v !== 'string') continue;
    for (const m of v.matchAll(STAMP)) {
      if (!m[0].includes('<span dir="ltr" style="white-space:nowrap">')) bad.push(k + ': ' + m[1]);
    }
  }
  assert.deepEqual(bad, [], 'a dated claim would break at its hyphens: ' + bad.join('; '));
});

// The Arabic strings are the ones a phone actually shows, and three of them carried the stamp without
// the span until v1.29.61: the guard watched English only, so a fix that reached en.json could miss the
// language most visitors read. Same invariant, both files.
test('every dated claim in the Arabic strings carries the non-breaking span', () => {
  const ar = JSON.parse(fs.readFileSync(path.join(ROOT, 'i18n', 'ar.json'), 'utf8')).strings;
  const bad = [];
  for (const [k, v] of Object.entries(ar)) {
    if (typeof v !== 'string') continue;
    for (const m of v.matchAll(STAMP)) {
      if (!m[0].includes('<span dir="ltr" style="white-space:nowrap">')) bad.push(k + ': ' + m[1]);
    }
  }
  assert.deepEqual(bad, [], 'a dated claim would break at its hyphens: ' + bad.join('; '));
});

function chrome() {
  for (const c of ['google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser']) {
    try { cp.execFileSync('which', [c], { stdio: 'pipe' }); return c; } catch { /* next */ }
  }
  return null;
}

test('no dated claim renders in more than one rect at phone width, in both languages', (t) => {
  const bin = chrome();
  // A render test that skips where it matters is not a net. This suite runs in CI as the release
  // verification (proof.yml runs `npm test`, and Actions sets CI=true), so a missing browser there is
  // a failure, not a skip: the run would otherwise go green having measured nothing. Locally, where a
  // developer may have no browser, it skips and the source invariants above still hold.
  if (!bin) {
    const release = process.env.CI === 'true' || process.env.GITHUB_ACTIONS === 'true';
    if (release) assert.fail('no Chrome binary in a release verification run: this test measures the render and must not skip here');
    t.skip('no Chrome binary (local run): the source invariants above still hold');
    return;
  }
  const srv = cp.spawn('python3', ['-m', 'http.server', '8791', '--bind', '127.0.0.1'], { cwd: ROOT, stdio: 'ignore' });
  const probe = (lang, page) => {
    const src = fs.readFileSync(path.join(ROOT, page), 'utf8')
      .replace(/<meta http-equiv="Content-Security-Policy"[^>]*>/, '')
      .replace('<head>', '<head><script>try{localStorage.setItem("tahsin.lang","' + lang + '")}catch(e){}</script>');
    const js = '<script>window.addEventListener("load",function(){setTimeout(function(){var r=[],w=document.createTreeWalker(document.body,NodeFilter.SHOW_TEXT),n;' +
      'while((n=w.nextNode())){var t=n.nodeValue;var m=t.match(/(آخر تحقق[^0-9]{0,24}|last true on |last checked )(20\\d\\d-\\d\\d-\\d\\d)/);' +
      'if(m){var i=m.index+m[1].length;var g=document.createRange();g.setStart(n,i);g.setEnd(n,i+10);' +
      'r.push({d:m[2],n:g.getClientRects().length});}}document.body.setAttribute("data-probe",btoa(unescape(encodeURIComponent(JSON.stringify(r)))));},700);});</script>';
    // The probe name carries the process id so two suites running at once (a local run beside CI) cannot
    // write the same path, and nothing else in the suite may enumerate a .probe-* file.
    const name = path.join(ROOT, '.probe-' + process.pid + '-' + lang + '-' + page.replace(/[\/]/g, '_'));
    const at = src.lastIndexOf('</body>');
    fs.writeFileSync(name, at < 0 ? src + js : src.slice(0, at) + js + src.slice(at));
    // The copy lives at the repository root, because the page has to load its own stylesheets and
    // scripts for the measurement to mean anything. A Chrome that times out throws out of
    // execFileSync, and the copy then stayed in the tree for every suite that enumerates the pages
    // published here. It is removed in a finally so a failed render leaves nothing behind.
    let out;
    try {
      out = cp.execFileSync(bin, ['--headless=new', '--disable-gpu', '--no-sandbox', '--window-size=390,900',
        '--virtual-time-budget=25000', '--dump-dom', 'http://127.0.0.1:8791/' + path.relative(ROOT, name)],
        { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 90000 });
    } finally {
      fs.rmSync(name, { force: true });
    }
    const m = out.match(/data-probe="([A-Za-z0-9+\/=]+)"/);
    if (!m) return null;
    try { return JSON.parse(Buffer.from(m[1], 'base64').toString('utf8')); } catch { return null; }
  };
  const bad = [];
  try {
    const started = Date.now();
    while (Date.now() - started < 3000) { try { cp.execFileSync('curl', ['-sf', '-o', '/dev/null', 'http://127.0.0.1:8791/index.html'], { stdio: 'pipe' }); break; } catch { cp.execFileSync('sleep', ['0.2']); } }
    for (const f of pages()) {
      const text = fs.readFileSync(path.join(ROOT, f), 'utf8');
      if (!new RegExp('آخر تحقق|last true on |last checked ').test(text)) continue;
      for (const lang of ['ar', 'en']) {
        const rects = probe(lang, f);
        if (!rects) { bad.push(f + ' (' + lang + '): no measurement'); continue; }
        for (const r of rects) if (r.n > 1) bad.push(f + ' (' + lang + '): ' + r.d + ' in ' + r.n + ' rects');
      }
    }
  } finally {
    srv.kill();
  }
  assert.deepEqual(bad, [], 'a date breaks across lines at phone width: ' + bad.join('; '));
});
