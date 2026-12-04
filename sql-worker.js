// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The SQL console's engine. sql.js runs here, in a worker, and not on the page, for one reason:
// a query that never returns must be interruptible. A timeout on the main thread around a blocking
// call cannot interrupt anything, it can only notice afterwards. Here the page can call terminate()
// and start a fresh worker, which really does stop the query.
importScripts('vendor/sqljs/sql-wasm.js');

let db = null;

function build(SQL, tables) {
  const d = new SQL.Database();
  for (const t of tables) {
    const cols = t.columns.map(c => '"' + c.name + '" ' + c.type).join(', ');
    d.run('CREATE TABLE "' + t.name + '" (' + cols + ')');
    const ins = d.prepare('INSERT INTO "' + t.name + '" VALUES (' + t.columns.map(() => '?').join(',') + ')');
    for (const row of t.rows) ins.run(row);
    ins.free();
  }
  // The engine, not the page, makes the database read-only: SQLite refuses every write from here on,
  // whatever arrives, with SQLITE_READONLY. The page's statement screen is a courtesy on top of this.
  d.run('PRAGMA query_only = 1');
  return d;
}

self.onmessage = function (e) {
  const m = e.data || {};
  if (m.type === 'init') {
    initSqlJs({ locateFile: f => 'vendor/sqljs/' + f }).then(SQL => {
      db = build(SQL, m.tables);
      self.postMessage({ type: 'ready', tables: m.tables.map(t => ({ name: t.name, rows: t.rows.length })) });
    }).catch(err => self.postMessage({ type: 'fatal', message: String((err && err.message) || err) }));
    return;
  }
  if (m.type === 'run') {
    if (!db) { self.postMessage({ type: 'error', id: m.id, message: 'the database is not loaded yet' }); return; }
    const t0 = (typeof performance !== 'undefined' ? performance.now() : Date.now());
    try {
      const results = db.exec(m.sql);
      self.postMessage({ type: 'result', id: m.id, ms: Math.round((typeof performance !== 'undefined' ? performance.now() : Date.now()) - t0), results });
    } catch (err) {
      self.postMessage({ type: 'error', id: m.id, ms: Math.round((typeof performance !== 'undefined' ? performance.now() : Date.now()) - t0), message: String((err && err.message) || err) });
    }
  }
};
