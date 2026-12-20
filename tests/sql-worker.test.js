// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The worker is the boundary: the database connection lives in it, and PRAGMA query_only is a flag on that
// connection which a statement can turn off ("pragma query_only = 0" is accepted by the engine). So the
// screen has to run inside the worker, and this test runs the real sql-worker.js with the real engine under
// it, in Node, where the vendored sql.js also runs. It holds both halves of the promise: a write never
// reaches the engine, and a read that happens to contain a word from the write list still runs.
const test = require('node:test'), assert = require('node:assert'), fs = require('fs'), path = require('path'), vm = require('vm');
const root = path.join(__dirname, '..');

function worker() {
  const ctx = {
    console, performance, WebAssembly, TextDecoder, TextEncoder, URL, setTimeout, clearTimeout,
    require, process, Buffer, __dirname: root, __filename: path.join(root, 'sql-wasm.js'),
    module: { exports: {} }, exports: {},
  };
  ctx.globalThis = ctx; ctx.global = ctx; ctx.self = ctx;
  ctx._inbox = [];
  ctx.postMessage = m => { ctx._inbox.push(m); };
  ctx.importScripts = (...files) => files.forEach(f =>
    vm.runInContext(fs.readFileSync(path.join(root, f), 'utf8'), ctx, { filename: f }));
  vm.createContext(ctx);
  vm.runInContext(fs.readFileSync(path.join(root, 'sql-worker.js'), 'utf8'), ctx, { filename: 'sql-worker.js' });
  return ctx;
}

const wait = (ms, fn) => new Promise(res => {
  const t0 = Date.now();
  (function poll() {
    const m = fn();
    if (m) return res(m);
    if (Date.now() - t0 > ms) return res({ type: 'TIMEOUT' });
    setTimeout(poll, 50);
  })();
});
const take = (ctx, types, ms = 8000) => wait(ms, () => {
  const i = ctx._inbox.findIndex(m => types.includes(m.type));
  return i >= 0 ? ctx._inbox.splice(i, 1)[0] : null;
});

async function ready() {
  process.chdir(root); // sql-wasm.js resolves its .wasm relative to the working directory in Node
  const ctx = worker();
  ctx.onmessage({ data: { type: 'init', tables: [{ name: 't', columns: [{ name: 'a', type: 'TEXT' }], rows: [['abc'], ['abd']] }] } });
  const r = await take(ctx, ['ready', 'fatal'], 20000);
  assert.strictEqual(r.type, 'ready', 'the engine must load: ' + JSON.stringify(r));
  return ctx;
}

async function run(ctx, sql) {
  ctx.onmessage({ data: { type: 'run', id: 1, sql } });
  return take(ctx, ['result', 'refused', 'error'], 8000);
}

test('sql-worker: a statement that turns the read-only flag off never reaches the engine', async () => {
  const ctx = await ready();
  const m = await run(ctx, 'pragma query_only = 0');
  assert.strictEqual(m.type, 'refused', 'the worker itself refuses it, not the engine: ' + JSON.stringify(m));
  assert.ok(m.ar && m.ar.length > 10 && m.en && m.en.length > 10, 'the refusal carries both languages');
});

test('sql-worker: writes are refused before the engine, in every shape the screen knows', async () => {
  const ctx = await ready();
  for (const sql of ['insert into t values (\'x\')', 'delete from t', 'drop table t',
    "with x as (select 'q') insert into t select * from x", 'select 1; select 2', 'attach database \'x\' as y']) {
    const m = await run(ctx, sql);
    assert.strictEqual(m.type, 'refused', 'must be refused: ' + sql + ' -> ' + JSON.stringify(m).slice(0, 120));
  }
});

test('sql-worker: a read is not refused for containing a word from the write list', async () => {
  const ctx = await ready();
  const a = await run(ctx, "select replace(a,'b','z') as r from t");
  assert.strictEqual(a.type, 'result', 'replace() is a read: ' + JSON.stringify(a).slice(0, 120));
  assert.strictEqual(JSON.stringify(a.results[0].values), '[["azc"],["azd"]]');
  const b = await run(ctx, 'select count(*) as release from t');
  assert.strictEqual(b.type, 'result', 'an alias called release is a read');
  assert.strictEqual(JSON.stringify(b.results[0].values), '[[2]]');
});
