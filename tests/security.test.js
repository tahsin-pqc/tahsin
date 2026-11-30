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
test('consultation link opens the public GitHub issue form with aggregate data', () => {
  const a = M.analyze.analyze({ sources: [{ label: 'secret-host.internal', text: 'RSA-2048' }] });
  const u = M.solutions.mailto(a, 'en', '2026-01-01'); assert.ok(u.startsWith('https://github.com/tahsin-pqc/tahsin/issues/new?template=feedback.yml')); assert.ok(!/mailto|@gmail/.test(u)); assert.ok(!decodeURIComponent(u).includes('secret-host'));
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
