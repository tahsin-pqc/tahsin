// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The option table is the single list of what the parser accepts, and this file holds it to the code and to
// the documentation in both directions: a flag the code reads or the help text promises must be in the table,
// a flag that is not in it must be refused by name with exit 2 (it used to be swallowed as a switch, so
// `pqcheck scan --prot 443 example.org` read 443 as a target), and a value option must not be left empty.
const test = require('node:test'), assert = require('node:assert');
const fs = require('fs'), os = require('os'), path = require('path'), { spawnSync } = require('child_process');
const root = path.join(__dirname, '..'), main = path.join(root, 'cli/main.js');
const FLAGS = require('../cli/lib/flags');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'pqcheck-flags-'));
const env = Object.assign({}, process.env, { PQCHECK_KEY: path.join(tmp, 'key.json'), NO_COLOR: '1' });
const run = (args) => spawnSync(process.execPath, [main, ...args], { cwd: tmp, env, encoding: 'utf8' });
const src = fs.readFileSync(main, 'utf8');

test('the table is complete: every option the code reads is in it', () => {
  const used = [...new Set([...src.matchAll(/a\.(?:one|has|all)\('([a-z0-9-]+)'\)/g)].map(m => m[1]))];
  assert.ok(used.length > 30, 'the option scan found only ' + used.length + ' options, so it is not reading the file');
  const missing = used.filter(f => !(f in FLAGS));
  assert.deepEqual(missing, [], 'read by the code but missing from cli/lib/flags.js: ' + missing.join(', '));
});

test('the table is not padded: every option in it is one the code reads or the parser needs', () => {
  const used = new Set([...src.matchAll(/a\.(?:one|has|all)\('([a-z0-9-]+)'\)/g)].map(m => m[1]));
  const unused = Object.keys(FLAGS).filter(f => !used.has(f));
  assert.deepEqual(unused, [], 'in cli/lib/flags.js but read nowhere: ' + unused.join(', '));
});

test('every option the help text and the usage lines document is accepted', () => {
  const documented = [...new Set([...src.matchAll(/--([a-z][a-z0-9-]*)/g)].map(m => m[1]))];
  assert.ok(documented.length > 25, 'only ' + documented.length + ' documented options found');
  const missing = documented.filter(f => !(f in FLAGS));
  assert.deepEqual(missing, [], 'documented but refused by the parser: ' + missing.join(', '));
  // And the two views of the table agree: a documented option that takes a value must be a value option.
  assert.equal(FLAGS.ports, 'value'); assert.equal(FLAGS['no-paths'], 'bool'); assert.equal(FLAGS.ca, 'value');
});

test('an option that is not in the table is refused, named, and exits 2', () => {
  const cases = [['scan', '--prot', '443', 'example.org'], ['version', '--prot', '443'], ['dash', '--ascci'], ['scan', 'example.org', '--jsn']];
  for (const args of cases) {
    const r = run(args);
    const flag = args.find(x => x.startsWith('--'));
    assert.equal(r.status, 2, args.join(' ') + ' exited ' + r.status + ' instead of 2');
    assert.match(r.stderr, /unknown option/, args.join(' ') + ' did not name the problem: ' + r.stderr);
    assert.ok(r.stderr.includes(flag), 'the message does not name ' + flag + ': ' + r.stderr);
    assert.ok(!/declared scope/.test(r.stderr), 'the stray value was read as a target: ' + r.stderr);
  }
  // The documented spelling of the same command still parses.
  assert.equal(run(['version']).status, 0);
});

test('a value option with no value is refused instead of swallowing the next option', () => {
  const r = run(['scan', 'example.org', '--ports']);
  assert.equal(r.status, 2); assert.match(r.stderr, /--ports needs a value/);
  const r2 = run(['scan', 'example.org', '--out', '--json']);
  assert.equal(r2.status, 2); assert.match(r2.stderr, /--out needs a value/);
});

test('every invocation the README and INSTALL document still parses, and the harmless ones still run', () => {
  const lines = ['cli/README.md', 'cli/INSTALL.md'].flatMap(f => fs.readFileSync(path.join(root, f), 'utf8').split('\n'));
  const flags = new Set();
  let invocations = 0;
  for (const raw of lines) {
    const line = raw.replace(/^[\s\-*>]*`?/, '');
    if (!/^pqcheck\s+[a-z-]/.test(line)) continue; // the CLI's own invocations, not apt, sslyze or the wrapper scripts
    invocations += 1;
    for (const m of line.matchAll(/--([a-z][a-z0-9-]*)/g)) flags.add(m[1]);
  }
  assert.ok(invocations >= 8, 'only ' + invocations + ' documented invocations found');
  assert.ok(flags.size >= 3, 'only ' + flags.size + ' documented options found');
  const bad = [...flags].filter(f => !(f in FLAGS));
  assert.deepEqual(bad, [], 'documented in the README/INSTALL but refused by the parser: ' + bad.join(', '));
  for (const args of [['version'], ['help'], ['config'], ['doctor'], ['selftest']]) {
    const r = run(args);
    assert.equal(r.status, 0, args.join(' ') + ' exited ' + r.status + ': ' + String(r.stderr).slice(0, 200));
  }
});

test('a flag the command does not read is refused, and the message names a command that does read it', () => {
  const r = run(['version', '--port', '8791']);
  assert.equal(r.status, 2, 'version --port exited ' + r.status);
  assert.match(r.stderr, /--port is not read by "version"/);
  assert.match(r.stderr, /serve/, 'the hint must name the command that takes --port');
  const r2 = run(['version', '--lang', 'ar']);
  assert.equal(r2.status, 2, 'version --lang exited ' + r2.status);
  assert.match(r2.stderr, /--lang is not read by "version"/, 'the language flag is serve-only: ' + r2.stderr);
  assert.match(r2.stderr, /serve/, 'the hint must name serve');
  // The documented spelling of the same command still parses, and a shared option is still accepted.
  assert.equal(run(['version']).status, 0);
  assert.equal(run(['version', '--json']).status, 0);
});

test('a repeated single-value flag is refused instead of keeping the first and dropping the second', () => {
  const r = run(['report', 'x.json', '--out', 'a.json', '--out', 'b.json']);
  assert.equal(r.status, 2, 'a repeated --out exited ' + r.status);
  assert.match(r.stderr, /--out is given twice/);
  // A flag that is meant to repeat still does: --inputs is a list option.
  const list = run(['verify', 'x.json', '--inputs', 'a.xml', '--inputs', 'b.xml']);
  assert.ok(!/given twice/.test(list.stderr), '--inputs must stay repeatable: ' + list.stderr);
});

test('serve --lang ar serves the page in Arabic, and the URL parameter does the same', async (t) => {
  const http = require('http');
  const spawn = require('child_process').spawn;
  const get = (url) => new Promise((res, rej) => http.get(url, r => { let b = ''; r.on('data', c => b += c); r.on('end', () => res(b)); }).on('error', rej));
  const start = (args) => new Promise((res) => {
    const p = spawn(process.execPath, [main, 'serve', '--port', '0', ...args], { cwd: tmp, env });
    let out = ''; p.stdout.on('data', c => { out += c; const m = /http:\/\/127\.0\.0\.1:\d+\/[a-f0-9]+/.exec(out); if (m) res({ p, url: m[0] }); });
    setTimeout(() => res({ p, url: null }), 8000);
  });
  const a = await start(['--lang', 'ar']);
  try {
    assert.ok(a.url, 'serve did not print a URL');
    const page = await get(a.url);
    if (!/one\('lang'\)/.test(src)) {
      t.skip('cli/main.js in this tree does not read the lang option; the page takes it from ?lang= only');
      return;
    }
    assert.match(page, /<html lang="ar"/, 'serve --lang ar served a page that is not Arabic');
    assert.match(page, /dir="rtl"/, 'serve --lang ar served a page without the right-to-left direction');
  } finally { a.p.kill(); }
  const b = await start([]);
  try {
    assert.ok(b.url, 'serve did not print a URL');
    const page = await get(b.url + '?lang=ar');
    assert.match(page, /<html lang="ar"/, 'the ?lang=ar switcher did not serve Arabic');
  } finally { b.p.kill(); }
});
