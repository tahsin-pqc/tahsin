// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The SQL console is a page a stranger will paste a hostile query into. These tests hold the three
// promises it makes: the tables are engine output, the refusal is real and explains itself in both
// languages, and the page cannot write.
const test = require('node:test'), assert = require('node:assert');
const fs = require('fs'), path = require('path'), vm = require('vm');
const root = path.join(__dirname, '..');
const { i18nFragment } = require('../i18n-lib.js');
const { boards } = require(path.join(root, 'board.js'));
const SQL = require(path.join(root, 'sql-page.js'));
const screenQuery = SQL.screenQuery;
const html = fs.readFileSync(path.join(root, 'sql.html'), 'utf8');

const allowed = ['select 1', 'select * from assets', 'with x as (select 1) select * from x',
  "select * from assets where name = 'a; drop table assets'",
  // A read that happens to contain a word from the write list is still a read. These three were refused
  // until 19 December 2026, with a message telling the reader their SELECT changed something.
  "select replace(name, 'a', 'b') as fixed from assets limit 3",
  'select count(*) as release from assets',
  'select * from assets where status = \'released\''];
const refused = ['delete from assets', 'insert into assets values (1)', 'update assets set priority = 1',
  'drop table assets', 'create table t (x)', 'attach database \'x\' as y', 'pragma query_only = 0',
  'select 1; select 2', 'select 1; drop table assets', 'vacuum', '  ', ''];

for (const sql of allowed) test('allows: ' + sql.slice(0, 40), () => assert.strictEqual(screenQuery(sql), null));
for (const sql of refused) test('refuses: ' + JSON.stringify(sql.slice(0, 40)), () => {
  const why = screenQuery(sql);
  assert.ok(why, 'this statement should be refused: ' + sql);
  assert.ok(why.ar && why.ar.length > 10, 'the refusal needs an Arabic sentence');
  assert.ok(why.en && why.en.length > 10, 'the refusal needs an English sentence');
});

test('the page body and script are what the engine output renders to', () => {
  const b = boards();
  assert.ok(html.includes(i18nFragment(SQL.bodyHtml(b), { write: false })), 'sql.html body does not match bodyHtml(boards())');
  assert.ok(html.includes(SQL.pageScript(b)), 'sql.html script does not match pageScript(boards())');
});

test('the tables are the engine report, not a second copy of the numbers', () => {
  const b = boards();
  const t = SQL.tables(b);
  assert.strictEqual(t.length, 2);
  for (let i = 0; i < t.length; i++) {
    const byName = Object.fromEntries(t[i].tables.map(x => [x.name, x]));
    assert.deepStrictEqual(Object.keys(byName), ['assets', 'plan', 'mosca', 'summary']);
    assert.strictEqual(byName.assets.rows.length, b[i].rows.length, 'assets rows must be the engine rows');
    assert.strictEqual(byName.plan.rows.length, b[i].plan.length);
    assert.strictEqual(byName.mosca.rows.length, b[i].mosca.scenarios.length);
    const s = byName.summary.rows[0];
    assert.strictEqual(s[1], b[i].counts.total);
    // the column named exposed is the number the Exposed card prints; the central-case flag has its own column
    assert.strictEqual(byName.summary.columns[3].name, 'exposed');
    assert.strictEqual(s[3], b[i].counts.atRisk);
    assert.strictEqual(byName.summary.columns[4].name, 'mosca_flag');
    assert.strictEqual(s[4], b[i].mosca.exposed ? 1 : 0);
    assert.strictEqual(s[8], b[i].days);
    assert.strictEqual(s[10], b[i].level);
  }
});

test('the page ships the same screen the tests exercise', () => {
  assert.ok(SQL.pageScript(boards()).includes(SQL.screenQuery.toString()), 'the page must ship screenQuery itself');
});

test('the worker parses and makes the database read-only in the engine', () => {
  const src = fs.readFileSync(path.join(root, 'sql-worker.js'), 'utf8');
  assert.doesNotThrow(() => new vm.Script(src), 'sql-worker.js does not parse');
  assert.ok(/PRAGMA query_only = 1/.test(src), 'the worker must open the database read-only');
  // The flag is not the guard: "pragma query_only = 0" is a statement the engine accepts, so the screen has
  // to run where the engine is. Held here as source plus behaviour: the worker imports sql-screen.js and
  // refuses with its reason before db.exec is reached.
  assert.ok(/importScripts\('vendor\/sqljs\/sql-wasm\.js', 'sql-page\.js'\)/.test(src), 'the worker loads the one copy of the screen');
  const runAt = src.indexOf("m.type === 'run'");
  const screenAt = src.indexOf('const why = screenQuery(m.sql);', runAt);
  const execAt = src.indexOf('db.exec(m.sql)', runAt);
  assert.ok(screenAt > runAt && screenAt < execAt, 'the worker screens the statement before it reaches the engine');
  assert.ok(/type: 'refused'/.test(src), 'the worker answers a refusal with its reason, not with a crash');
});

test('the screen refuses a write that hides behind a CTE, outside the parentheses', () => {
  for (const sql of ['with x as (select 1) insert into t select * from x',
    'with x as (select 1) delete from t',
    'with x as (select 1) update t set a = 1',
    'with x as (select replace(a, \'1\', \'2\') from t) insert into t select * from x']) {
    assert.ok(screenQuery(sql), 'this writes and must be refused: ' + sql);
  }
  assert.strictEqual(screenQuery('with x as (select replace(a, \'1\', \'2\') from t) select * from x'), null,
    'a read whose CTE uses replace() is a read');
});

test('only the console page widens script-src, and every page keeps connect-src to its own origin', () => {
  assert.ok(/script-src [^;]*'wasm-unsafe-eval'/.test(html), 'sql.html needs wasm-unsafe-eval to compile sql.js');
  assert.ok(/worker-src 'self'/.test(html), 'sql.html needs worker-src self for its worker');
  assert.ok(/connect-src 'self'(;|$)/.test(html), 'the console may fetch only its own language files');
  const dash = fs.readFileSync(path.join(root, 'dashboard.html'), 'utf8');
  assert.ok(!/wasm-unsafe-eval/.test(dash), 'the dashboard must not carry the console\'s wider policy');
  assert.ok(!/worker-src/.test(dash), 'the dashboard must not carry the console\'s wider policy');
});
