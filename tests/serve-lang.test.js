// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// `--lang` is a real option: it is the language the local page opens in. It used to be listed in the option
// table and accepted by the parser while nothing read it, so `pqcheck serve --lang ar` was accepted and had
// no effect. These tests hold it to an effect: two languages, two served outcomes, an invalid value refused
// with exit 2, and the printed URL carrying the language it will serve.
// No outside network: the served outcomes here are the form page and the error page, both local.
const test = require('node:test'), assert = require('node:assert');
const fs = require('fs'), os = require('os'), path = require('path'), { spawn, spawnSync } = require('child_process');
const root = path.join(__dirname, '..'), main = path.join(root, 'cli/main.js');
const SV = require('../cli/lib/serve');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'serve-lang-'));
const env = Object.assign({}, process.env, { PQCHECK_KEY: path.join(tmp, 'key.json'), NO_COLOR: '1' });
const get = async (url) => (await fetch(url)).text();
const scanUrl = s => 'http://127.0.0.1:' + s.port + '/' + s.token + '/scan';
const post = (s, fields) => fetch(scanUrl(s), { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(fields).toString() });

test('serve: --lang ar and --lang en serve two different pages, and the printed URL carries the language', async () => {
  const ar = await SV.start({ port: 0, lang: 'ar' });
  const arUrl = ar.url;
  const arHtml = await (async () => { try { return await get(arUrl); } finally { await ar.close(); } })();
  const en = await SV.start({ port: 0, lang: 'en' });
  const enUrl = en.url;
  const enHtml = await (async () => { try { return await get(enUrl); } finally { await en.close(); } })();
  assert.match(arUrl, /\?lang=ar$/, 'the printed URL does not carry the language: ' + arUrl);
  assert.match(enUrl, /\?lang=en$/, 'the printed URL does not carry the language: ' + enUrl);
  assert.notEqual(arUrl, enUrl);
  assert.match(arHtml, /<html lang="ar" dir="rtl">/);
  assert.match(enHtml, /<html lang="en" dir="ltr">/);
  assert.notEqual(arHtml, enHtml, 'the two languages served the same bytes');
  assert.ok(arHtml.includes('English') && enHtml.includes('العربية'), 'the page no longer offers the switch to the other language');
});

test('serve: without --lang the printed URL and the page are the ones it printed before', async () => {
  const s = await SV.start({ port: 0 });
  const url = s.url;
  const html = await (async () => { try { return await get(url); } finally { await s.close(); } })();
  assert.match(url, /^http:\/\/127\.0\.0\.1:\d+\/[0-9a-f]{32}\/$/, 'the default URL changed shape: ' + url);
  assert.match(html, /<html lang="en" dir="ltr">/);
});

test('serve: the language set by --lang reaches the scan request, not only the first page', async () => {
  // A scan with no domain fails before any network, so the error page is the served outcome: it is in the
  // language the server opened in, even when the form field is missing.
  const ar = await SV.start({ port: 0, lang: 'ar' });
  const en = await SV.start({ port: 0, lang: 'en' });
  try {
    const a = await post(ar, { domain: '', declare: 'on' });
    const e = await post(en, { domain: '', declare: 'on' });
    const aText = await a.text(), eText = await e.text();
    assert.equal(a.status, 400); assert.equal(e.status, 400);
    assert.match(aText, /<html lang="ar" dir="rtl">/);
    assert.match(eText, /<html lang="en" dir="ltr">/);
    assert.notEqual(aText, eText, 'the scan path answered in one language for both servers');
    // And the language the form carries wins over the server's default, the way the switch on the page works.
    const switched = await (await post(ar, { lang: 'en', domain: '', declare: 'on' })).text();
    assert.match(switched, /<html lang="en" dir="ltr">/);
  } finally { await ar.close(); await en.close(); }
});

test('serve: an invalid --lang is refused with exit 2, and the real command prints and serves the language', async () => {
  for (const bad of [['serve', '--lang', 'fr'], ['serve', '--lang', 'AR'], ['serve', '--lang', 'ar ', '--port', '0']]) {
    const r = spawnSync(process.execPath, [main, ...bad], { cwd: tmp, env, encoding: 'utf8', timeout: 20000 });
    assert.equal(r.status, 2, bad.join(' ') + ' exited ' + r.status + ' instead of 2: ' + r.stderr);
    assert.match(r.stderr, /--lang/, bad.join(' ') + ' did not name the option: ' + r.stderr);
  }
  const missing = spawnSync(process.execPath, [main, 'serve', '--lang'], { cwd: tmp, env, encoding: 'utf8', timeout: 20000 });
  assert.equal(missing.status, 2, 'serve --lang with no value exited ' + missing.status);
  assert.match(missing.stderr, /--lang needs a value/);

  const child = spawn(process.execPath, [main, 'serve', '--lang', 'ar', '--port', '0'], { cwd: tmp, env });
  let out = '';
  const url = await new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error('no URL printed in 15s; stdout so far: ' + out)), 15000);
    child.stdout.on('data', d => { out += d; const m = out.match(/deep scan page: (\S+)/); if (m) { clearTimeout(t); resolve(m[1]); } });
    child.on('exit', c => { clearTimeout(t); reject(new Error('serve exited ' + c + ': ' + out)); });
  });
  try {
    assert.match(url, /\?lang=ar$/, 'the command printed ' + url);
    assert.match(await get(url), /<html lang="ar" dir="rtl">/);
  } finally { child.kill('SIGKILL'); }
});
