// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Blast radius: the graph logic. It turns the items a scan read (src/parsers.js through PQCM.analyze) into a graph and
// computes the cone of a change. No drawing, no network, no storage. Every edge has a stated cause in the data; a pair of
// things with no such cause is never joined. Edge kinds (the only ones that exist):
//   found-at   a location and an algorithm the scan found there              (the item's own `where`)
//   cert-has   a certificate and an algorithm it carries (signature or key)  (items sharing one certKey)
//   presents   a location and the certificate the scan read there            (nmap ssl-cert at host:port)
//   issued-by  a certificate and its issuing CA                              (issuer read from the certificate)
//   same-host  two locations with one address and different ports            (parsed from host:port)
// In the two-scan mode every node and edge also records which scan it was in.
(function (root) {
  'use strict';
  var M = root.PQCM = root.PQCM || {};
  var norm = function (s) { return String(s == null ? '' : s).trim().toLowerCase(); };
  var SCORE = { P0: 6, P1: 5, P2: 4, P3: 3, R: 2, none: 1, M: 0 };
  var score = function (pr) { return SCORE[pr] == null ? 1 : SCORE[pr]; };
  var risky = function (pr) { return score(pr) >= 3; };

  // The changes the page offers. `test` runs on one analysed item. Nothing here reads a name the scan did not print.
  var CHANGES = {
    rsa1024: { ar: 'تعطيل RSA-1024', en: 'Disable RSA-1024',
      test: function (it) { return /rsa/i.test(it.text) && /(^|[^0-9])1024([^0-9]|$)/.test(it.text); },
      note: ['كل بند فيه RSA بمفتاح 1024 بت. الشهادة التي تحمله تحتاج إعادة إصدار.', 'Every item with an RSA key of 1024 bits. A certificate that carries one has to be reissued.'] },
    des3: { ar: 'إزالة 3DES', en: 'Remove 3DES',
      test: function (it) { return /(3des|des-cbc3|des-ede3|triple[ -]?des|desede)/i.test(it.text); },
      note: ['كل بند اسمه 3DES أو DES-EDE3 أو DES-CBC3 (حزم التشفير وغيرها).', 'Every item named 3DES, DES-EDE3 or DES-CBC3 (cipher suites and others).'] },
    sha1: { ar: 'إزالة SHA-1', en: 'Remove SHA-1',
      test: function (it) { return /sha-?1(?![0-9])/i.test(it.text); },
      note: ['كل بند اسمه SHA-1، ومنه HMAC-SHA1 لأن الاسم يطابق. الحكم على الأولوية يبقى في الأداة الرئيسية.', 'Every item whose name says SHA-1, including HMAC-SHA1 because the name matches. The priority verdict stays in the main tool.'] },
    mlkem768: { ar: 'الانتقال إلى ML-KEM-768', en: 'Move to ML-KEM-768',
      test: function (it) { return it.role === 'conf' && !/(mlkem|ml-kem|kyber)/i.test(it.text); },
      note: ['ML-KEM-768 يستبدل تبادل المفاتيح فقط. الشهادات والتواقيع لا يغيّرها، فلذلك تبقى خارج المخروط.', 'ML-KEM-768 replaces key exchange only. It does not change certificates or signatures, so they stay out of the cone.'] }
  };

  function hostOf(w) { var m = /^(.*):(\d{1,5})$/.exec(w); return m ? { host: m[1], port: m[2] } : null; }

  // Builds one graph from analysed items. `side` is 'a' or 'b' for the two-scan mode, or '' for a single scan.
  function build(items, g, side) {
    g = g || { nodes: new Map(), edges: new Map(), items: 0 };
    var N = g.nodes, E = g.edges;
    function node(id, kind, label) {
      var n = N.get(id);
      if (!n) { n = { id: id, kind: kind, label: label, n: 0, worst: 'M', in: { a: false, b: false }, noLoc: 0, types: {} }; N.set(id, n); }
      if (side) n.in[side] = true; else n.in.a = true;
      return n;
    }
    function edge(kind, a, b) {
      var k = kind + '|' + a + '|' + b, e = E.get(k);
      if (!e) { e = { key: k, kind: kind, a: a, b: b, in: { a: false, b: false } }; E.set(k, e); }
      if (side) e.in[side] = true; else e.in.a = true;
    }
    (items || []).forEach(function (it) {
      g.items++;
      var text = String(it.text || '').trim(); if (!text) return;
      var alg = node('a:' + norm(text), 'alg', text); alg.n++; if (it.type) alg.types[it.type] = 1;
      if (it.pr && score(it.pr) > score(alg.worst)) alg.worst = it.pr; else if (it.pr && alg.n === 1) alg.worst = it.pr;
      var where = String(it.where || '').trim(), hasLoc = !!where && !it.whereIsCert, locId = hasLoc ? 'l:' + norm(where) : null;
      if (hasLoc) node(locId, 'loc', where);
      if (it.certKey) {
        var cid = 'c:' + norm(it.certKey), c = node(cid, 'cert', it.whereIsCert ? where : 'cert ' + where);
        c.viaLoc = hasLoc;
        edge('cert-has', cid, alg.id);
        if (hasLoc) edge('presents', locId, cid);
        var isu = String(it.issuer || '').trim();
        if (isu) { var ca = node('k:' + norm(isu), 'ca', isu); edge('issued-by', cid, ca.id); }
      } else if (hasLoc) edge('found-at', locId, alg.id);
      else alg.noLoc++;
    });
    // same-host: parsed from host:port. Two ports on one address, nothing else.
    // No prototype: the key is a host name read from the scan, and a location of "__proto__:443" used
    // to make byHost['__proto__'] return Object.prototype, so .push() threw and the graph never built.
    var byHost = Object.create(null);
    N.forEach(function (n) { if (n.kind !== 'loc') return; var h = hostOf(n.label); if (h) (byHost[h.host] = byHost[h.host] || []).push(n); });
    Object.keys(byHost).forEach(function (h) {
      var l = byHost[h]; if (l.length < 2) return;
      var sides = side ? [side] : ['a'];
      for (var i = 0; i < l.length; i++) for (var j = i + 1; j < l.length; j++) {
        if (side && !(l[i].in[side] && l[j].in[side])) continue;
        var a = l[i].id < l[j].id ? l[i].id : l[j].id, b = a === l[i].id ? l[j].id : l[i].id, k = 'same-host|' + a + '|' + b, e = E.get(k);
        if (!e) { e = { key: k, kind: 'same-host', a: a, b: b, in: { a: false, b: false } }; E.set(k, e); }
        sides.forEach(function (s) { e.in[s] = true; });
      }
    });
    return g;
  }

  function adjacency(g) {
    var adj = new Map();
    g.nodes.forEach(function (_, id) { adj.set(id, []); });
    g.edges.forEach(function (e) { adj.get(e.a).push(e); adj.get(e.b).push(e); });
    return adj;
  }
  var other = function (e, id) { return e.a === id ? e.b : e.a; };

  // One sentence per edge, in words. html=true wraps the tokens so Latin names stay left-to-right inside Arabic text.
  var KIND = {
    'found-at': ['وُجد في الفحص عند الموقع', 'found at the location'],
    'cert-has': ['الشهادة تحمله', 'carried by the certificate'],
    presents: ['الموقع يقدّم الشهادة', 'the location presents the certificate'],
    'issued-by': ['صادرة عن', 'issued by'],
    'same-host': ['نفس العنوان بمنفذين', 'same address, two ports']
  };
  function reason(e, g, html) {
    var A = g.nodes.get(e.a), B = g.nodes.get(e.b);
    var q = function (s) { return html ? '<bdi dir="ltr">' + String(s).replace(/[&<>"]/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]; }) + '</bdi>' : '\u00ab' + s + '\u00bb'; };
    var qe = function (s) { return html ? q(s) : '"' + s + '"'; };
    var ar, en;
    if (e.kind === 'found-at') { ar = 'الفحص وجد ' + q(B.label) + ' عند ' + q(A.label) + '.'; en = 'The scan found ' + qe(B.label) + ' at ' + qe(A.label) + '.'; }
    else if (e.kind === 'cert-has') { ar = q(A.label) + ' تحمل ' + q(B.label) + ' (توقيعها أو مفتاحها)، وقد قُرئ البندان من الشهادة نفسها.'; en = qe(A.label) + ' carries ' + qe(B.label) + ' (its signature or its key). Both items were read from that one certificate.'; }
    else if (e.kind === 'presents') { ar = q(A.label) + ' يقدّم ' + q(B.label) + '، وقد قرأها الفحص من المنفذ نفسه.'; en = qe(A.label) + ' presents ' + qe(B.label) + '. The scan read it from that same port.'; }
    else if (e.kind === 'issued-by') { ar = q(A.label) + ' صادرة عن ' + q(B.label) + '، واسم المُصدِر مقروء من الشهادة نفسها.'; en = qe(A.label) + ' was issued by ' + qe(B.label) + '. The issuer name is read from the certificate itself.'; }
    else { var ha = hostOf(A.label), hb = hostOf(B.label); ar = q(A.label) + ' و' + q(B.label) + ' على العنوان نفسه ' + q(ha ? ha.host : '') + ' بمنفذين مختلفين.'; en = qe(A.label) + ' and ' + qe(B.label) + ' share the address ' + qe(ha ? ha.host : '') + ' on different ports.'; void hb; }
    return [ar, en];
  }

  // Which locations an algorithm reaches: found-at directly, or through a certificate that carries it and is presented there.
  function locsOf(g, adj, algId) {
    var out = new Set();
    adj.get(algId).forEach(function (e) {
      var o = other(e, algId);
      if (e.kind === 'found-at') out.add(o);
      else if (e.kind === 'cert-has') adj.get(o).forEach(function (p) { if (p.kind === 'presents') out.add(other(p, o)); });
    });
    return out;
  }

  // The cone of a change over one graph. ring 0: the items the change names. ring 1: what carries them (through found-at or
  // cert-has). ring 2: related through a real edge that is not itself changed: the location that presents an affected
  // certificate, its CA (where the reissue is asked), a location on the same host. It never walks from a location to its other
  // algorithms: those are not touched by the change.
  function cone(g, change, items) {
    var adj = adjacency(g), ring = new Map(), why = new Map(), edges = new Set(), c = CHANGES[change];
    if (!c) return { ring: ring, why: why, edges: edges, list: [], matched: 0 };
    var hit = new Set();
    (items || []).forEach(function (it) { if (c.test(it)) hit.add('a:' + norm(it.text)); });
    hit.forEach(function (id) { if (g.nodes.has(id)) { ring.set(id, 0); why.set(id, null); } });
    var ring0 = Array.from(ring.keys());
    ring0.forEach(function (id) {
      adj.get(id).forEach(function (e) {
        if (e.kind !== 'found-at' && e.kind !== 'cert-has') return;
        var o = other(e, id); edges.add(e.key);
        if (!ring.has(o)) { ring.set(o, 1); why.set(o, e); }
      });
    });
    Array.from(ring.keys()).filter(function (id) { return ring.get(id) === 1; }).forEach(function (id) {
      var n = g.nodes.get(id);
      adj.get(id).forEach(function (e) {
        var ok = (n.kind === 'cert' && (e.kind === 'presents' || e.kind === 'issued-by')) || (n.kind === 'loc' && e.kind === 'same-host');
        if (!ok) return;
        var o = other(e, id); edges.add(e.key);
        if (!ring.has(o)) { ring.set(o, 2); why.set(o, e); }
      });
    });
    // A location that is affected (carrying the item, or presenting an affected certificate) shares its machine with another port.
    Array.from(ring.keys()).filter(function (id) { return ring.get(id) >= 1 && g.nodes.get(id).kind === 'loc'; }).forEach(function (id) {
      adj.get(id).forEach(function (e) {
        if (e.kind !== 'same-host') return;
        var o = other(e, id); edges.add(e.key);
        if (!ring.has(o)) { ring.set(o, 2); why.set(o, e); }
      });
    });
    return finish(g, ring, why, edges, ring0.length);
  }

  // The two-scan mode. ring 0: a node that exists in one scan only. ring 1: a node in both scans that has a changed edge.
  function diffCone(g) {
    var ring = new Map(), why = new Map(), edges = new Set();
    g.nodes.forEach(function (n, id) { if (n.in.a !== n.in.b) { ring.set(id, 0); why.set(id, null); } });
    var n0 = ring.size;
    var changes = [];
    g.edges.forEach(function (e) {
      if (e.in.a === e.in.b) return;
      edges.add(e.key); changes.push({ state: e.in.b ? 'added' : 'removed', edge: e.key });
      // an unchanged algorithm name is not "moved" because one more place uses it; places, certificates and CAs are
      [e.a, e.b].forEach(function (id) { if (!ring.has(id) && g.nodes.get(id).kind !== 'alg') { ring.set(id, 1); why.set(id, e); } });
    });
    var out = finish(g, ring, why, edges, n0);
    out.changes = changes.sort(function (x, y) { return (x.state < y.state ? -1 : x.state > y.state ? 1 : 0) || (x.edge < y.edge ? -1 : 1); });
    return out;
  }

  function finish(g, ring, why, edges, matched) {
    var list = [];
    ring.forEach(function (r, id) {
      var n = g.nodes.get(id), e = why.get(id);
      list.push({ ring: r, id: id, kind: n.kind, label: n.label, state: n.in.a && n.in.b ? 'both' : n.in.a ? 'a' : 'b', edge: e ? e.key : null });
    });
    var order = { loc: 0, cert: 1, alg: 2, ca: 3 };
    list.sort(function (x, y) { return x.ring - y.ring || order[x.kind] - order[y.kind] || x.label.localeCompare(y.label); });
    return { ring: ring, why: why, edges: edges, list: list, matched: matched };
  }

  // Rankings from the data only: algorithms by the number of locations they reach, locations by the number of at-risk algorithms.
  function rank(g, items) {
    var adj = adjacency(g), algs = [], locs = [];
    g.nodes.forEach(function (n, id) {
      if (n.kind === 'alg') { var l = locsOf(g, adj, id); algs.push({ id: id, label: n.label, locs: l.size, n: n.n, pr: n.worst, noLoc: n.noLoc }); }
    });
    algs.sort(function (x, y) { return y.locs - x.locs || score(y.pr) - score(x.pr) || y.n - x.n || x.label.localeCompare(y.label); });
    var per = new Map();
    algs.forEach(function (a) { if (!risky(a.pr)) return; locsOf(g, adj, a.id).forEach(function (l) { var s = per.get(l) || new Set(); s.add(a.id); per.set(l, s); }); });
    g.nodes.forEach(function (n, id) { if (n.kind === 'loc') locs.push({ id: id, label: n.label, risky: (per.get(id) || new Set()).size }); });
    locs.sort(function (x, y) { return y.risky - x.risky || x.label.localeCompare(y.label); });
    return { algs: algs, locs: locs };
  }

  function counts(g) {
    var c = { nodes: { loc: 0, cert: 0, alg: 0, ca: 0 }, edges: { 'found-at': 0, 'cert-has': 0, presents: 0, 'issued-by': 0, 'same-host': 0 }, algOnly: 0 };
    g.nodes.forEach(function (n) { c.nodes[n.kind]++; if (n.kind === 'alg' && n.noLoc && n.noLoc === n.n) c.algOnly++; });
    g.edges.forEach(function (e) { c.edges[e.kind]++; });
    return c;
  }

  // CSV of a cone list, formula-safe.
  function csv(g, cn, mode) {
    var cell = function (s) { s = String(s == null ? '' : s); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return '"' + s.replace(/"/g, '""') + '"'; };
    var rows = [['ring', 'kind', 'name', mode === 'diff' ? 'scan' : 'state', 'because'].map(cell).join(',')];
    cn.list.forEach(function (x) {
      var e = x.edge ? g.edges.get(x.edge) : null;
      rows.push([x.ring, x.kind, x.label, x.state, e ? reason(e, g, false)[1] : (mode === 'diff' ? 'present in one scan only' : 'named by the change')].map(cell).join(','));
    });
    (cn.changes || []).forEach(function (c) { rows.push(['edge', g.edges.get(c.edge).kind, '', c.state, reason(g.edges.get(c.edge), g, false)[1]].map(cell).join(',')); });
    return '\ufeff' + rows.join('\r\n') + '\r\n';
  }

  // A labelled sample, written for the page. Documentation addresses (192.0.2.x), a made-up CA name, no real network.
  function sample() {
    var G = 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256', T3 = 'TLS_RSA_WITH_3DES_EDE_CBC_SHA', CBC = 'TLS_RSA_WITH_AES_128_CBC_SHA', A3 = 'TLS_AES_256_GCM_SHA384';
    function port(h, p, cert, enums) {
      var c = cert ? '<script id="ssl-cert" output="..."><table key="issuer"><elem key="commonName">' + cert[3] + '</elem></table><table key="pubkey"><elem key="type">' + cert[1] + '</elem><elem key="bits">' + cert[2] + '</elem></table><elem key="sig_algo">' + cert[0] + '</elem></script>' : '';
      var e = '<script id="ssl-enum-ciphers" output="...">' + enums.map(function (v) { return '<table key="' + v[0] + '"><table key="ciphers">' + v[1].map(function (n) { return '<table><elem key="name">' + n + '</elem><elem key="strength">A</elem></table>'; }).join('') + '</table></table>'; }).join('') + '</script>';
      return '<port protocol="tcp" portid="' + p + '"><state state="open"/><service name="http" tunnel="ssl"/>' + e + c + '</port>';
    }
    function xml(hosts) {
      return '<?xml version="1.0"?>\n<nmaprun scanner="nmap" version="7.94"><!-- sample -->\n' + hosts.map(function (h) { return '<host><status state="up"/><address addr="' + h[0] + '" addrtype="ipv4"/><ports>' + h[1].join('') + '</ports></host>'; }).join('\n') + '\n</nmaprun>\n';
    }
    var IC = 'Sample Internal CA', PC = 'Sample Public CA';
    var a = xml([
      ['192.0.2.10', [port('', 443, ['sha1WithRSAEncryption', 'rsa', 1024, IC], [['TLSv1.2', [G, T3]], ['TLSv1.0', [T3]]]), port('', 8443, ['sha256WithRSAEncryption', 'rsa', 2048, IC], [['TLSv1.2', [G]]])]],
      ['192.0.2.20', [port('', 443, ['sha1WithRSAEncryption', 'rsa', 1024, IC], [['TLSv1.2', [G, CBC]]])]],
      ['192.0.2.30', [port('', 443, ['ecdsa-with-SHA256', 'ec', 256, PC], [['TLSv1.3', [A3]]])]],
      ['192.0.2.40', [port('', 443, ['sha256WithRSAEncryption', 'rsa', 2048, PC], [['TLSv1.2', [G]]])]]
    ]);
    var b = xml([
      ['192.0.2.10', [port('', 443, ['sha256WithRSAEncryption', 'rsa', 2048, IC], [['TLSv1.2', [G]]]), port('', 8443, ['sha256WithRSAEncryption', 'rsa', 2048, IC], [['TLSv1.2', [G]]])]],
      ['192.0.2.20', [port('', 443, ['sha1WithRSAEncryption', 'rsa', 1024, IC], [['TLSv1.2', [G, CBC]]])]],
      ['192.0.2.30', [port('', 443, ['ecdsa-with-SHA256', 'ec', 256, PC], [['TLSv1.3', [A3]]])]],
      ['192.0.2.50', [port('', 443, ['ecdsa-with-SHA256', 'ec', 256, PC], [['TLSv1.3', [A3]]])]]
    ]);
    return { a: a, b: b };
  }

  M.blast = { sample: sample, CHANGES: CHANGES, KIND: KIND, build: build, adjacency: adjacency, other: other, reason: reason, cone: cone, diffCone: diffCone, rank: rank, counts: counts, csv: csv, locsOf: locsOf, hostOf: hostOf, score: score, risky: risky };
})(typeof window !== 'undefined' ? window : globalThis);
