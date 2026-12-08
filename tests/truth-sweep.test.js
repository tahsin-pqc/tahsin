// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Truth sweep: every control a published page puts in front of a visitor has to be declared in
// data/actions.json, and every declaration has to name the code that handles it. The point is not
// tidiness: a button that renders and does nothing reads as a feature that works, and the user's rule
// is that no declared function may show success it did not perform. A control added without an entry
// fails here, so the list cannot silently fall behind the pages.
const test = require('node:test'), assert = require('node:assert');
const fs = require('fs'), path = require('path');
const ROOT = path.join(__dirname, '..');
const { PAGES } = require('../scripts/check-pages.js');

const read = f => fs.readFileSync(path.join(ROOT, f), 'utf8');
const manifest = JSON.parse(read('data/actions.json'));
const controls = manifest.controls;
const pageCode = f => {
  const html = read(f);
  let code = (html.match(/<script(?![^>]*src=)[^>]*>[\s\S]*?<\/script>/g) || []).join('\n');
  for (const m of html.matchAll(/<script[^>]*src="([^"]+)"/g)) {
    const p = path.join(ROOT, m[1]);
    if (fs.existsSync(p)) code += '\n' + fs.readFileSync(p, 'utf8');
  }
  return code;
};
// The menu button is on every page and is bound by one inline handler the pages share. It is listed
// once rather than 46 times, and the sweep proves the handler is still there on every page.
const SHARED = ['mbtn'];

const buttonIds = f => [...read(f).matchAll(/<button[^>]*\sid="([^"]+)"/g)].map(m => m[1]).filter(id => !SHARED.includes(id));

test('every control on every published page is declared in data/actions.json', () => {
  const declared = new Set(controls.map(c => c.page + '|' + c.id));
  const undeclared = [];
  for (const f of PAGES) for (const id of buttonIds(f)) if (!declared.has(f + '|' + id)) undeclared.push(f + ' #' + id);
  assert.deepEqual(undeclared, [], 'controls a page exposes with no entry in data/actions.json: ' + undeclared.join(', '));
});

test('no declaration names a control that is not on the page any more', () => {
  const stale = [];
  for (const c of controls) {
    if (!PAGES.includes(c.page)) { stale.push(c.page + ' is not a published page'); continue; }
    if (!buttonIds(c.page).includes(c.id)) stale.push(c.page + ' has no button #' + c.id);
  }
  assert.deepEqual(stale, [], 'stale entries in data/actions.json: ' + stale.join(', '));
});

test('every declaration names the code that handles its control, and that code is still there', () => {
  const bad = [];
  for (const c of controls) {
    const p = c.proof || {};
    const code = p.id_ref ? read(p.id_ref)
      : p.computed ? read(p.computed)
      : p.delegated ? read(p.delegated) : null;
    if (!code) { bad.push(c.page + ' #' + c.id + ': no proof'); continue; }
    if (p.id_ref && !new RegExp('[\'"]' + c.id.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '[\'"]').test(code)) bad.push(c.page + ' #' + c.id + ': ' + p.id_ref + ' no longer names it');
    if (p.computed && !new RegExp('[\'"]' + p.prefix.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '[\'"]\\s*\\+').test(code)) bad.push(c.page + ' #' + c.id + ': ' + p.computed + ' no longer builds the id from ' + p.prefix);
    if (p.delegated && !code.includes(p.selector)) bad.push(c.page + ' #' + c.id + ': ' + p.delegated + ' no longer queries ' + p.selector);
    if (!c.label) bad.push(c.page + ' #' + c.id + ': no label, so the entry does not say what the control is');
  }
  assert.deepEqual(bad, [], 'declarations whose handler is gone: ' + bad.join(' | '));
});

test('the shared menu button is bound on every page that carries the menu', () => {
  // island.html is deliberately standalone: it ships without the site menu, so it has no menu button
  // to bind. Every page that does carry the menu must still bind it.
  const missing = PAGES.filter(f => {
    const html = read(f);
    if (!/id="mbtn"/.test(html)) return false;
    return !/getElementById\('mbtn'\)/.test(html);
  });
  assert.deepEqual(missing, [], 'pages whose menu button is not bound: ' + missing.join(', '));
});

test('every declaration carries a handler expression a reviewer can read', () => {
  const empty = controls.filter(c => !c.handler || c.handler.length < 4).map(c => c.page + ' #' + c.id);
  assert.deepEqual(empty, [], 'entries with no readable handler: ' + empty.join(', '));
});
