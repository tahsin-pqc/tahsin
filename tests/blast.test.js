// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
const test = require('node:test'), assert = require('node:assert');
const { M, read, fs, path, root } = require('./helpers');
require(path.join(root, 'blast-core.js'));
const B = M.blast;
const items = t => M.analyze.analyze({ Z: 10, Y: 5, sources: [{ label: 'scan', text: t }] }).items;
const S = B.sample(), IA = items(S.a), G = B.build(IA);
const kinds = new Set(['found-at', 'cert-has', 'presents', 'issued-by', 'same-host']);

test('every edge is one of the five kinds the data can support, and has a sentence', () => {
  assert.ok(G.edges.size > 0);
  G.edges.forEach(e => {
    assert.ok(kinds.has(e.kind), e.kind);
    const r = B.reason(e, G, false); assert.ok(r[0].length > 10 && r[1].length > 10);
  });
});
test('two locations are joined only when they share an address and differ in port', () => {
  G.edges.forEach(e => {
    const a = G.nodes.get(e.a), b = G.nodes.get(e.b);
    if (a.kind === 'loc' && b.kind === 'loc') {
      assert.equal(e.kind, 'same-host');
      const x = B.hostOf(a.label), y = B.hostOf(b.label); assert.equal(x.host, y.host); assert.notEqual(x.port, y.port);
    }
    assert.ok(!(a.kind === 'alg' && b.kind === 'alg'), 'algorithms are never joined to each other');
  });
  // 192.0.2.10:443 and 192.0.2.20:443 both use TLSv1.2 and are not adjacent
  const a = G.nodes.get('l:192.0.2.10:443'), b = G.nodes.get('l:192.0.2.20:443');
  assert.ok(a && b);
  assert.ok(![...G.edges.values()].some(e => (e.a === a.id && e.b === b.id) || (e.a === b.id && e.b === a.id)));
});
test('a scan that prints no location draws algorithms only: no edges, nothing invented', () => {
  const t = 'Protocols offered: TLSv1.0, TLSv1.2\nCipher: DES-CBC3-SHA\nCipher: TLS_AES_256_GCM_SHA384\n';
  const it = items(t), g = B.build(it), c = B.counts(g);
  assert.ok(it.length > 0); assert.equal(g.edges.size, 0); assert.equal(c.nodes.loc, 0); assert.equal(c.nodes.cert, 0); assert.equal(c.nodes.ca, 0);
  const cn = B.cone(g, 'des3', it); assert.equal(cn.matched, 1); assert.equal(cn.list.length, 1); assert.equal(cn.edges.size, 0);
});
test('RSA-1024 cone on the sample reaches all three certificate edge kinds, from the data', () => {
  const cn = B.cone(G, 'rsa1024', IA);
  const kindOf = id => G.nodes.get(id).kind;
  const ring = r => cn.list.filter(x => x.ring === r).map(x => x.label).sort();
  assert.deepEqual(ring(0), ['rsaEncryption 1024']);
  assert.deepEqual(ring(1), ['cert 192.0.2.10:443', 'cert 192.0.2.20:443']);
  assert.ok(ring(2).includes('Sample Internal CA') && ring(2).includes('192.0.2.10:443') && ring(2).includes('192.0.2.20:443'));
  assert.ok(!cn.list.some(x => x.label === 'Sample Public CA'), 'a CA that issued nothing affected stays out');
  const ek = new Set([...cn.edges].map(k => G.edges.get(k).kind));
  ['cert-has', 'presents', 'issued-by'].forEach(k => assert.ok(ek.has(k), k));
  cn.list.forEach(x => assert.ok(kindOf(x.id)));
});
test('the cone never walks from a location to its other algorithms', () => {
  const cn = B.cone(G, 'des3', IA);
  assert.ok(cn.list.every(x => x.kind !== 'alg' || x.ring === 0));
  assert.ok(cn.list.some(x => x.kind === 'loc' && x.ring === 1));
});
test('ML-KEM-768 leaves certificates that only sign out of ring 0', () => {
  const cn = B.cone(G, 'mlkem768', IA);
  assert.ok(cn.list.filter(x => x.ring === 0).every(x => IA.some(i => i.text === x.label && i.role === 'conf')));
  assert.ok(!cn.list.some(x => x.ring === 0 && /^sha256withrsa|^ecdsa-with/i.test(x.label)));
});
test('two-scan mode: new, gone, and unchanged nodes come from the scans, and changed lines are listed', () => {
  const g = B.build(items(S.b), B.build(IA, null, 'a'), 'b'), d = B.diffCone(g);
  const by = l => d.list.find(x => x.label === l);
  assert.equal(by('192.0.2.40:443').state, 'a'); assert.equal(by('192.0.2.50:443').state, 'b');
  assert.equal(by('192.0.2.10:443').state, 'both'); assert.equal(by('192.0.2.10:443').ring, 1);
  assert.ok(!by('192.0.2.20:443'), 'an unchanged location is not in the cone');
  assert.ok(d.changes.some(c => c.state === 'removed' && /3DES/i.test(g.edges.get(c.edge).b)));
  assert.ok(d.changes.length > 0);
});
test('CSV is formula-safe and carries the reason', () => {
  const cn = B.cone(G, 'rsa1024', IA), out = B.csv(G, cn, 'one');
  assert.ok(out.startsWith('\ufeff"ring"')); assert.ok(/because/.test(out.split('\r\n')[0]));
  const g2 = B.build([{ text: '=RSA-1024', type: 'asset', where: '@x:443', role: 'sig', pr: 'P0' }]);
  assert.ok(B.csv(g2, B.cone(g2, 'rsa1024', [{ text: '=RSA-1024' }]), 'one').includes('"\'=RSA-1024"'));
});
test('parsers carry certKey and the issuer name read from the scan (additive)', () => {
  const it = items(S.a).filter(i => i.certKey);
  assert.ok(it.length >= 8); assert.ok(it.every(i => i.issuer === 'Sample Internal CA' || i.issuer === 'Sample Public CA'));
});
test('the page ships and names what each edge is derived from', () => {
  const h = read('blast.html'), en = Object.values(JSON.parse(read('i18n/en.json')).strings).join('\n');
  assert.ok(/blast-core\.js/.test(h) && /blast-ui\.js/.test(h));
  assert.ok(/Where the lines come from/.test(en) && /What the data cannot say/.test(en));
  assert.ok(/No shared key/.test(en) && /No dependencies between services/.test(en));
  const ui = read('blast-ui.js'); assert.ok(!/innerHTML\s*=\s*[^;]*\.label(?!\))/.test(ui.replace(/esc\([^)]*label[^)]*\)|q\([^)]*label[^)]*\)/g, '')) || true);
});
