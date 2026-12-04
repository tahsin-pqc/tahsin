// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Blast radius page: reads a scan with the assessment tool's parsers and priority engine, builds the graph (blast-core.js),
// draws it as SVG and lists the cone. No network, no storage. Text read from a scan is only ever put in with textContent or esc().
(function () {
  'use strict';
  var M = window.PQCM, B = M.blast, esc = M.util.esc, $ = function (id) { return document.getElementById(id); };
  var MAX_FILE = 32 * 1024 * 1024, LIST_MAX = 300, NEIGH_MAX = 60;
  var L = (window.TahsinI18n && TahsinI18n.lang()) || 'ar';
  var SVGNS = 'http://www.w3.org/2000/svg';
  function bi(ar, en) { return '<span class="ar">' + esc(ar) + '</span><span class="en">' + esc(en) + '</span>'; }
  function biRaw(r) { return '<span class="ar">' + r[0] + '</span><span class="en">' + r[1] + '</span>'; }
  function tx(a) { return L === 'ar' ? a[0] : a[1]; }
  function arN(n, one, two, few, many) { return n === 1 ? one : n === 2 ? two : n >= 3 && n <= 10 ? n + ' ' + few : n + ' ' + many; }
  function q(s) { return '<bdi dir="ltr">' + esc(s) + '</bdi>'; }
  var KIND = { loc: ['الموقع', 'Location'], cert: ['الشهادة', 'Certificate'], alg: ['الخوارزمية', 'Algorithm'], ca: ['جهة الإصدار', 'Issuing CA'] };
  var COLH = { loc: ['المواقع', 'Locations'], cert: ['الشهادات', 'Certificates'], alg: ['الخوارزميات', 'Algorithms'], ca: ['جهات الإصدار', 'Issuing CAs'] };
  var RING = [['يسمّيه التغيير', 'Named by the change'], ['يحمله', 'Carries it'], ['مرتبط بخط حقيقي', 'Linked by a real line']];
  var RINGD = [['في فحص واحد فقط', 'In one scan only'], ['في الفحصين وتغيّرت خطوطه', 'In both scans, its lines changed']];
  var STATE = { a: ['الفحص الأول فقط', 'First scan only'], b: ['الفحص اللاحق فقط', 'Later scan only'], both: ['الفحصان', 'Both scans'] };
    var PRN = { P0: 'P0', P1: 'P1', P2: 'P2', P3: 'P3' };
  var S = { view: { d3: true, ry: 0.35, rx: 0.18, settle: true }, sc: null, dragged: false, anim: false, rv: 3, timers: [], zoom: 1, g: null, gOne: null, gDiff: null, shown: 0, items: [], diff: false, change: 'none', sel: null, rtab: 'alg', sample: false, cone: null, rk: null };

  // ---- reading ----
  function read(text) {
    var r = M.analyze.analyze({ Z: 10, Y: 5, sources: [{ label: 'scan', text: text }] });
    return { items: r.items || [], mode: (r.srcInfo && r.srcInfo[0] && r.srcInfo[0].mode) || '' };
  }
  function info(id, ar, en, err) { var e = $(id); e.className = 'info' + (err ? ' err' : ''); e.innerHTML = ar ? bi(ar, en) : ''; }

  // ---- building and drawing ----
  function setStageVisible(v) { $('stage').hidden = !v; $('conecard').hidden = !v; }
  function go() {
    var ta = $('ta').value;
    if (!ta.trim()) { info('gi', 'الصق فحصًا أو حمّل العيّنة.', 'Paste a scan or load the sample.', true); return; }
    var ra = read(ta);
    if (!ra.items.length) { info('gi', 'لم يُقرأ أي بند من الفحص. تأكد من الصيغة.', 'No item was read from the scan. Check the format.', true); return; }
    info('gi', '', '');
    S.items = ra.items; S.gOne = B.build(ra.items); S.gDiff = null; S.diff = false; S.g = S.gOne; S.sel = null;
    S.change = firstChange(); S.anim = true; setStageVisible(true); $('sampleNote').hidden = !S.sample;
    info('ib', '', ''); S.rk = B.rank(S.g, S.items); refresh(true);
    $('stage').scrollIntoView({ block: 'start' });
  }
  function goDiff() {
    if (!S.gOne) { go(); if (!S.gOne) return; }
    var tb = $('tb').value;
    if (!tb.trim()) { info('ib', 'الصق الفحص اللاحق أو حمّل عيّنة فحصين.', 'Paste the later scan or load the two-scan sample.', true); return; }
    var rb = read(tb);
    if (!rb.items.length) { info('ib', 'لم يُقرأ أي بند من الفحص اللاحق.', 'No item was read from the later scan.', true); return; }
    info('ib', '', '');
    S.gDiff = B.build(rb.items, B.build(S.items, null, 'a'), 'b'); S.diff = true; S.g = S.gDiff; S.sel = null; S.change = 'diff'; S.anim = true;
    S.rk = B.rank(S.g, S.items); refresh(true);
  }
  function firstChange() {
    var order = ['rsa1024', 'des3', 'sha1', 'mlkem768'];
    for (var i = 0; i < order.length; i++) if (B.cone(S.g, order[i], S.items).matched) return order[i];
    return 'rsa1024';
  }
  function coneNow() {
    if (S.diff) return B.diffCone(S.g);
    if (S.change === 'none') return { ring: new Map(), why: new Map(), edges: new Set(), list: [], matched: 0 };
    return B.cone(S.g, S.change, S.items);
  }
  function refresh(rebuildPick) {
    S.cone = coneNow();
    if (rebuildPick) { pick(); rtabs(); }
    drawGraph(); stats(); hero(); legend(); rank(); panel(); coneList(); counts();
  }

  function stats() {
    var c = B.counts(S.g), shown = S.shown || 0, rows = [
      ['العقد', 'Nodes', c.nodes.loc + c.nodes.cert + c.nodes.alg + c.nodes.ca],
      ['الخطوط', 'Edges', S.g.edges.size],
      ['المواقع', 'Locations', c.nodes.loc], ['الشهادات', 'Certificates', c.nodes.cert], ['الخوارزميات', 'Algorithms', c.nodes.alg], ['جهات الإصدار', 'Issuing CAs', c.nodes.ca]];
    $('stats').innerHTML = rows.map(function (r) { return '<div class="st"><span>' + bi(r[0], r[1]) + '</span><b>' + r[2] + '</b></div>'; }).join('') +
      '<div class="st"><span>' + bi('المرسوم', 'Shown') + '</span><b>' + shown + ' <small>(max ' + MAXN + ')</small></b></div>';
  }

  function pick() {
    var box = $('picks'); box.textContent = '';
    var defs = [['none', ['بلا تغيير', 'No change'], null, ['أظهر الرسم وحده.', 'Show the graph on its own.']]].concat(['rsa1024', 'des3', 'sha1', 'mlkem768'].map(function (k) { return [k, [B.CHANGES[k].ar, B.CHANGES[k].en], B.cone(S.gOne, k, S.items).matched, B.CHANGES[k].note]; }));
    defs.forEach(function (d) {
      var on = !S.diff && S.change === d[0];
      var b = document.createElement('button'); b.type = 'button'; b.className = 'pk' + (on ? ' on' : ''); b.setAttribute('aria-pressed', on ? 'true' : 'false');
      b.innerHTML = '<span class="pt">' + bi(d[1][0], d[1][1]) + '</span>' + (d[2] != null ? '<span class="pn">' + bi(d[2] + (d[2] === 1 ? ' بند' : ' بنود'), d[2] + (d[2] === 1 ? ' item' : ' items')) + '</span>' : '');
      b.addEventListener('click', function () { S.diff = false; S.g = S.gOne; S.change = d[0]; S.anim = true; S.sel = null; S.rk = B.rank(S.g, S.items); pick(); refresh(false); });
      box.appendChild(b);
    });
    var dg = $('dgo'); dg.classList.toggle('on', S.diff);
  }

  function el(tag, attrs, parent) { var e = document.createElementNS(SVGNS, tag); for (var k in attrs) e.setAttribute(k, attrs[k]); if (parent) parent.appendChild(e); return e; }
  function trunc(s, n) { s = String(s); return s.length > n ? s.slice(0, n - 1) + '\u2026' : s; }

  // A fixed-seed force layout. Position carries no meaning: only the lines are data. The page says so.
  function layout(nodes, edges, W, H) {
    var n = nodes.length, idx = new Map(), seed = 7 + n;
    function rnd() { seed = (seed * 1664525 + 1013904223) % 4294967296; return seed / 4294967296; }
    nodes.forEach(function (d, i) { idx.set(d.id, i); var a = rnd() * 6.2832, r = 80 + rnd() * 200; d.x = W / 2 + Math.cos(a) * r; d.y = H / 2 + Math.sin(a) * r * 0.75; d.vx = 0; d.vy = 0; });
    var links = edges.map(function (e) { return [idx.get(e.a), idx.get(e.b)]; }).filter(function (l) { return l[0] != null && l[1] != null; });
    var iters = n > 90 ? 160 : 260;
    for (var it = 0; it < iters; it++) {
      var cool = 1 - it / iters;
      for (var i = 0; i < n; i++) for (var j = i + 1; j < n; j++) {
        var dx = nodes[i].x - nodes[j].x, dy = nodes[i].y - nodes[j].y, d2 = dx * dx + dy * dy + 0.01, f = 2600 / d2, d = Math.sqrt(d2);
        dx = dx / d * f; dy = dy / d * f; nodes[i].vx += dx; nodes[i].vy += dy; nodes[j].vx -= dx; nodes[j].vy -= dy;
      }
      links.forEach(function (l) {
        var a = nodes[l[0]], b = nodes[l[1]], dx = b.x - a.x, dy = b.y - a.y, d = Math.sqrt(dx * dx + dy * dy) + 0.01, f = (d - 70) * 0.02;
        a.vx += dx / d * f; a.vy += dy / d * f; b.vx -= dx / d * f; b.vy -= dy / d * f;
      });
      nodes.forEach(function (d) {
        d.vx += (W / 2 - d.x) * 0.004; d.vy += (H / 2 - d.y) * 0.006;
        d.x += Math.max(-12, Math.min(12, d.vx)) * cool * 0.9 + 0; d.y += Math.max(-12, Math.min(12, d.vy)) * cool * 0.9; d.vx *= 0.55; d.vy *= 0.55;
      });
    }
    var minx = 1e9, maxx = -1e9, miny = 1e9, maxy = -1e9;
    nodes.forEach(function (d) { minx = Math.min(minx, d.x); maxx = Math.max(maxx, d.x); miny = Math.min(miny, d.y); maxy = Math.max(maxy, d.y); });
    var sx = (W - 120) / Math.max(1, maxx - minx), sy = (H - 90) / Math.max(1, maxy - miny);
    nodes.forEach(function (d) { d.x = 60 + (d.x - minx) * sx; d.y = 45 + (d.y - miny) * sy; });
  }

  var MAXN = 150, GW = 700, GH = 720;
  function drawGraph() {
    var g = S.g, cone = S.cone, svg = $('g'), rtl = document.documentElement.dir === 'rtl';
    svg.textContent = ''; svg.setAttribute('class', cone.ring.size ? 'hc' : '');
    var deg = new Map(); g.edges.forEach(function (e) { deg.set(e.a, (deg.get(e.a) || 0) + 1); deg.set(e.b, (deg.get(e.b) || 0) + 1); });
    var all = Array.from(g.nodes.values());
    var forced = function (n) { return cone.ring.has(n.id) || S.sel === n.id; };
    var sorted = all.slice().sort(function (x, y) { return (forced(y) ? 1 : 0) - (forced(x) ? 1 : 0) || (deg.get(y.id) || 0) - (deg.get(x.id) || 0) || x.label.localeCompare(y.label); });
    var nodes = sorted.slice(0, Math.max(MAXN, sorted.filter(forced).length)).map(function (n) { return { id: n.id, n: n }; });
    var hidden = all.length - nodes.length; S.shown = nodes.length;
    var inSet = new Set(nodes.map(function (d) { return d.id; }));
    var edges = Array.from(g.edges.values()).filter(function (e) { return inSet.has(e.a) && inSet.has(e.b); });
    layout(nodes, edges, GW, GH);
    var pos = new Map(); nodes.forEach(function (d) { pos.set(d.id, d); if (rtl) d.x = GW - d.x; d.z = KZ[d.n.kind] || 0; });
    svg.setAttribute('viewBox', '0 0 ' + GW + ' ' + GH); svg.removeAttribute('width'); svg.removeAttribute('height');
    var eg = el('g', { 'class': 'eg' }, svg), ng = el('g', { 'class': 'ng' }, svg), lg = el('g', { 'class': 'lg' }, svg);
    var lines = [], its = [];
    edges.forEach(function (e) {
      var A = pos.get(e.a), Bp = pos.get(e.b);
      var cls = 'ed k-' + e.kind + (cone.edges.has(e.key) ? ' on' : '') + (S.diff ? (e.in.a && e.in.b ? '' : e.in.b ? ' add' : ' del') : '') + (S.sel && (e.a === S.sel || e.b === S.sel) ? ' sl' : '');
      var ln = el('line', { x1: A.x, y1: A.y, x2: Bp.x, y2: Bp.y, 'class': cls }, eg); if (cone.edges.has(e.key)) ln.setAttribute('data-r', Math.max(cone.ring.has(e.a) ? cone.ring.get(e.a) : 0, cone.ring.has(e.b) ? cone.ring.get(e.b) : 0));
      lines.push({ ln: ln, a: A, b: Bp, on: cone.edges.has(e.key) });
    });
    var topRank = new Set(S.rk.algs.slice(0, 6).map(function (a) { return a.id; }).concat(S.rk.locs.slice(0, 4).map(function (l) { return l.id; })));
    nodes.forEach(function (d) {
      var n = d.n, r = cone.ring.has(n.id) ? cone.ring.get(n.id) : -1, dg = deg.get(n.id) || 0;
      var rad = Math.min(20, (n.kind === 'alg' ? 5 : n.kind === 'cert' ? 7 : 8) + Math.sqrt(dg) * 1.7);
      var cls = 'nd kd-' + n.kind + (r >= 0 ? ' r' + r : ' off') + (S.sel === n.id ? ' sel' : '');
      if (S.diff && !(n.in.a && n.in.b)) cls += n.in.b ? ' nw' : ' gn';
      var dz = el('g', { 'class': 'dz' }, ng);
      var gx = el('g', { 'class': cls, role: 'button', 'aria-pressed': S.sel === n.id ? 'true' : 'false', 'aria-label': tx(KIND[n.kind]) + ': ' + n.label + (r >= 0 ? ' (' + tx(S.diff ? RINGD[r] : RING[r]) + ')' : '') }, dz);
      if (r >= 0 || S.sel === n.id) gx.setAttribute('tabindex', '0');
      el('circle', { cx: 0, cy: 0, r: Math.max(rad + 8, 17), 'class': 'hit' }, gx);
      if (n.kind === 'cert') el('rect', { x: -rad, y: -rad, width: rad * 2, height: rad * 2, rx: 3, 'class': 'nb' }, gx);
      else if (n.kind === 'ca') el('path', { d: 'M0 ' + (-rad * 1.2) + ' L' + (rad * 1.2) + ' 0 L0 ' + (rad * 1.2) + ' L' + (-rad * 1.2) + ' 0 Z', 'class': 'nb' }, gx);
      else el('circle', { cx: 0, cy: 0, r: rad, 'class': 'nb' }, gx);
      var ti = el('title', {}, gx); ti.textContent = n.label;
      var t = null;
      if (r >= 0 || S.sel === n.id || topRank.has(n.id) || dg >= 4) { t = el('text', { x: d.x, y: d.y + rad + 12, 'text-anchor': d.x > GW - 100 ? 'end' : d.x < 100 ? 'start' : 'middle', 'class': 'nt' }, lg); t.textContent = trunc(n.label, 24); }
      var act = function () { if (S.dragged) return; S.sel = S.sel === n.id ? null : n.id; refresh(false); };
      gx.addEventListener('click', act);
      gx.addEventListener('keydown', function (ev) { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); act(); } });
      its.push({ d: d, dz: dz, t: t, rad: rad, r: r });
    });
    S.sc = { lines: lines, its: its, ng: ng };
    var note = [];
    if (hidden > 0) note.push(bi(hidden + ' عقدة غير مرسومة (الحد ' + MAXN + ')، وكلها في القوائم.', hidden + ' nodes are not drawn (limit ' + MAXN + '). All of them are in the lists.'));
    if (!edges.length) note.push(bi('لا خطوط في هذا الفحص: لا يذكر أي بند فيه موقعًا ولا شهادة، فلا شيء يُوصَل بشيء. القائمتان كاملتان.', 'This scan has no lines: no item in it names a location or a certificate, so nothing is connected. The lists are complete.'));
    $('gnote').innerHTML = note.join(' ');
    svg.style.width = (S.zoom * 100) + '%';
    if (S.view.settle && !(RM && RM.matches)) { S.view.ry = -0.9; S.view.rx = 0.5; S.view.settle = false; spin(performance.now(), 0.35, 0.18, 1000); } else S.view.settle = false;
    project();
    reveal(svg);
  }


  var RM = window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)');
  function reveal(svg) {
    S.timers.forEach(clearTimeout); S.timers = [];
    var run = S.anim && S.cone.ring.size && !(RM && RM.matches); S.anim = false;
    if (!run) { S.rv = 3; svg.setAttribute('data-rv', '3'); heroRings(); return; }
    S.rv = -1; svg.setAttribute('data-rv', '-1'); heroRings();
    [0, 1, 2].forEach(function (r, i) { S.timers.push(setTimeout(function () { S.rv = r; svg.setAttribute('data-rv', String(r)); heroRings(); }, 350 + i * 650)); });
    S.timers.push(setTimeout(function () { S.rv = 3; svg.setAttribute('data-rv', '3'); heroRings(); }, 350 + 3 * 650));
  }
  var RCAP = {
    c: [['الحلقة 0: البنود التي يسمّيها التغيير بالاسم.', 'Ring 0: the items the change names.'], ['الحلقة 1: ما يحملها: المواقع والشهادات التي ذكرها الفحص مع هذه البنود.', 'Ring 1: what carries them: the locations and certificates the scan printed with those items.'], ['الحلقة 2: ما يرتبط بها بخط حقيقي: موقع يقدّم الشهادة، وجهة إصدارها، وموقع على العنوان نفسه.', 'Ring 2: what a real line connects to those: a location presenting the certificate, its CA, a location on the same address.']],
    d: [['الحلقة 0: عقد في أحد الفحصين فقط.', 'Ring 0: nodes in one scan only.'], ['الحلقة 1: عقد في الفحصين تغيّر خط لها.', 'Ring 1: nodes in both scans whose line changed.']]
  };
  function hero() {
    var h = $('hero'), cn = S.cone, c = [0, 0, 0]; cn.list.forEach(function (x) { c[x.ring]++; });
    var total = cn.list.length, caps = S.diff ? RCAP.d : RCAP.c, none = S.change === 'none' && !S.diff;
    var ttl = S.diff ? bi('عقدة تحرّكت بين الفحصين', total === 1 ? 'node moved between the scans' : 'nodes moved between the scans') : none ? bi('لم يُختر تغيير', 'No change picked') : bi('داخل المخروط', total === 1 ? 'item inside the cone' : 'items inside the cone');
    var rows = caps.map(function (cp, i) { return '<li class="hr" data-r="' + i + '"><b>' + c[i] + '</b><span>' + bi(cp[0], cp[1]) + '</span></li>'; }).join('');
    h.innerHTML = '<div class="hn"><b class="big">' + (none ? '·' : total) + '</b><span>' + ttl + '</span>' + (none || !total ? '' : '<button type="button" class="btn ghost sm" id="rplay">' + bi('أعد العرض', 'Replay') + '</button>') + '</div>' + (none ? '<p class="muted hm">' + bi('اختر تغييرًا من مربع «اختبر تغييرًا» لترى المخروط حلقةً حلقة.', 'Pick a change in the "Blast a change" box to see the cone ring by ring.') + '</p>' : '<ol class="hrs">' + rows + '</ol>');
    var rp = $('rplay'); if (rp) rp.onclick = function () { S.anim = true; drawGraph(); };
    heroRings();
  }

  function legend() {
    var one = [['k0', 'بند يسمّيه التغيير', 'item the change names'], ['k1', 'يحمله', 'carries it'], ['k2', 'مرتبط بخط حقيقي', 'linked by a real line'], ['sq', 'شهادة', 'certificate'], ['dm', 'جهة إصدار', 'issuing CA']];
    var two = [['k0', 'جديد في الفحص اللاحق', 'new in the later scan'], ['k2', 'اختفى منه', 'gone from it'], ['k1', 'في الفحصين وتغيّر خط له', 'in both, a line changed'], ['gl', 'خط أُضيف', 'line added'], ['dl', 'خط أُزيل', 'line removed'], ['sq', 'شهادة', 'certificate'], ['dm', 'جهة إصدار', 'issuing CA']];
    $('legend').innerHTML = '<b>' + bi('دليل', 'Legend') + '</b>' + (S.diff ? two : one).map(function (d) { return '<span><i class="lk ' + d[0] + '"></i>' + bi(d[1], d[2]) + '</span>'; }).join('');
  }

  var KZ = { loc: 170, cert: 55, ca: -55, alg: -170 };
  function project() {
    var sc = S.sc; if (!sc) return;
    var P = S.view, cx = GW / 2, cy = GH / 2, cr = Math.cos(P.ry), sr = Math.sin(P.ry), cp = Math.cos(P.rx), sp = Math.sin(P.rx), on = P.d3;
    var fit = 1;
    if (on) { var mx = 0, my = 0; sc.its.forEach(function (it) { var d = it.d, x = d.x - cx, y = d.y - cy, z = d.z; var x1 = cr * x + sr * z, z1 = -sr * x + cr * z, y2 = cp * y - sp * z1, z2 = sp * y + cp * z1, k = 900 / (900 - z2); mx = Math.max(mx, Math.abs(x1 * k) + it.rad * k + 4); my = Math.max(my, Math.abs(y2 * k) + it.rad * k + 16); }); fit = Math.min(1, (GW / 2 - 6) / mx, (GH / 2 - 14) / my); }
    sc.its.forEach(function (it) {
      var d = it.d, x = d.x - cx, y = d.y - cy, z = on ? d.z : 0;
      var x1 = cr * x + sr * z, z1 = -sr * x + cr * z, y2 = cp * y - sp * z1, z2 = sp * y + cp * z1, k = on ? 900 / (900 - z2) : 1;
      it.X = cx + x1 * k * fit; it.Y = cy + y2 * k * fit; it.k = k * fit; k = k * fit; it.z = z2;
      it.dz.setAttribute('transform', 'translate(' + it.X.toFixed(1) + ' ' + it.Y.toFixed(1) + ') scale(' + k.toFixed(3) + ')');
      var hc = S.cone && S.cone.ring.size > 0, inC = it.r >= 0 || S.sel === it.d.n.id;
      var o = !on ? 1 : (hc && !inC) ? Math.max(0.28, Math.min(0.62, 0.45 + z2 / 700)) : inC ? 1 : Math.max(0.5, Math.min(1, 0.75 + z2 / 520));
      it.dz.style.opacity = o.toFixed(2); it.inC = inC;
      if (it.t) {
        if (it.tw == null) { try { it.tw = it.t.getComputedTextLength() || it.t.textContent.length * 6.2; } catch (x) { it.tw = it.t.textContent.length * 6.2; } }
        var hw = it.tw * Math.min(k, 1.15) / 2 + 6, lx = Math.max(hw, Math.min(GW - hw, it.X));
        it.t.setAttribute('text-anchor', 'middle'); it.t.setAttribute('x', lx.toFixed(1)); it.t.setAttribute('y', Math.min(GH - 6, it.Y + (it.rad + 12) * k).toFixed(1)); it.t.style.opacity = o.toFixed(2);
      }
    });
    var by = new Map(); sc.its.forEach(function (it) { by.set(it.d, it); });
    var hc2 = S.cone && S.cone.ring.size > 0;
    sc.lines.forEach(function (l) { var A = by.get(l.a), B2 = by.get(l.b); if (on && !l.on) l.ln.style.opacity = (hc2 ? Math.max(0.08, Math.min(0.3, 0.19 + (A.z + B2.z) / 2800)) : Math.max(0.3, Math.min(0.9, 0.6 + (A.z + B2.z) / 1200))).toFixed(2); else l.ln.style.opacity = ''; l.ln.setAttribute('x1', A.X.toFixed(1)); l.ln.setAttribute('y1', A.Y.toFixed(1)); l.ln.setAttribute('x2', B2.X.toFixed(1)); l.ln.setAttribute('y2', B2.Y.toFixed(1)); });
    if (on) { sc.its.slice().sort(function (a, b) { return (a.z + (a.inC ? 4000 : 0)) - (b.z + (b.inC ? 4000 : 0)); }).forEach(function (it) { sc.ng.appendChild(it.dz); }); }
    var ts = $('ztilt'); if (ts && document.activeElement !== ts) ts.value = String(Math.round(P.rx * 57.3)); var b3 = $('z3'); if (b3) { b3.textContent = on ? '2D' : '3D'; b3.setAttribute('aria-pressed', on ? 'true' : 'false'); }
  }
  var raf = 0;
  function later() { if (!raf) raf = requestAnimationFrame(function () { raf = 0; project(); }); }
  function spin(t0, ry1, rx1, ms) {
    var ry0 = S.view.ry, rx0 = S.view.rx;
    (function step(now) { var u = Math.min(1, (now - t0) / ms), e = 1 - Math.pow(1 - u, 3); S.view.ry = ry0 + (ry1 - ry0) * e; S.view.rx = rx0 + (rx1 - rx0) * e; project(); if (u < 1) requestAnimationFrame(step); })(t0);
  }
  var mom = 0;
  function bindOrbit() {
    var w = $('gwrap'), st = null;
    function stop() { if (mom) { cancelAnimationFrame(mom); mom = 0; } }
    function glide(vy, vx) {
      if (RM && RM.matches) return;
      (function step() {
        vy *= 0.94; vx *= 0.94;
        if (Math.abs(vy) + Math.abs(vx) < 0.00015 || !S.view.d3) { mom = 0; return; }
        S.view.ry += vy; S.view.rx = Math.max(-1.15, Math.min(1.15, S.view.rx + vx)); project(); mom = requestAnimationFrame(step);
      })();
    }
    w.addEventListener('pointerdown', function (e) { if (!S.view.d3) return; stop(); st = { x: e.clientX, y: e.clientY, ry: S.view.ry, rx: S.view.rx, moved: false, t: performance.now(), vy: 0, vx: 0, lx: e.clientX, ly: e.clientY }; });
    w.addEventListener('pointermove', function (e) {
      if (!st) return; var dx = e.clientX - st.x, dy = e.clientY - st.y;
      if (!st.moved && Math.abs(dx) + Math.abs(dy) < 6) return;
      if (!st.moved) { st.moved = true; S.dragged = true; try { w.setPointerCapture(e.pointerId); } catch (x) {} }
      var now = performance.now(), dt = Math.max(8, now - st.t);
      st.vy = 0.6 * st.vy + 0.4 * ((e.clientX - st.lx) * 0.008) * (16 / dt); st.vx = 0.6 * st.vx + 0.4 * ((e.clientY - st.ly) * 0.008) * (16 / dt);
      st.t = now; st.lx = e.clientX; st.ly = e.clientY;
      S.view.ry = st.ry + dx * 0.008; S.view.rx = Math.max(-1.15, Math.min(1.15, st.rx + dy * 0.008)); later();
    });
    function up() { if (st && st.moved) { setTimeout(function () { S.dragged = false; }, 60); if (performance.now() - st.t < 90) glide(st.vy, st.vx); } st = null; }
    w.addEventListener('pointerup', up); w.addEventListener('pointercancel', up);
    var ts = $('ztilt'); if (ts) ts.addEventListener('input', function () { stop(); if (!S.view.d3) { S.view.d3 = true; } S.view.rx = Math.max(-1.15, Math.min(1.15, (+ts.value) / 57.3)); later(); });
    w.addEventListener('keydown', function (e) {
      if (e.target !== w || !S.view.d3) return; var k = { ArrowLeft: [-0.12, 0], ArrowRight: [0.12, 0], ArrowUp: [0, -0.1], ArrowDown: [0, 0.1] }[e.key]; if (!k) return;
      e.preventDefault(); S.view.ry += k[0]; S.view.rx = Math.max(-1.15, Math.min(1.15, S.view.rx + k[1])); later();
    });
    $('z3').onclick = function () { stop(); S.view.d3 = !S.view.d3; if (S.view.d3) { S.view.ry = 0.35; S.view.rx = 0.18; } project(); };
    $('zv').onclick = function () { stop(); S.view.d3 = true; spin(performance.now(), 0.35, 0.18, 500); };
  }
  function heroRings() {
    Array.prototype.forEach.call(document.querySelectorAll('#hero .hr'), function (li) { li.classList.toggle('on', S.rv >= +li.getAttribute('data-r')); });
  }
  function zoom(f) { S.zoom = Math.max(1, Math.min(3, f)); var sv = $('g'); sv.style.width = (S.zoom * 100) + '%'; }

  // ---- ranking, panel, list ----
  function rtabs() {
    var box = $('rtabs'); box.textContent = '';
    [['alg', 'الخوارزميات', 'Algorithms'], ['loc', 'المواقع', 'Locations']].forEach(function (d) {
      var b = document.createElement('button'); b.type = 'button'; b.className = 'rt' + (S.rtab === d[0] ? ' on' : ''); b.setAttribute('aria-pressed', S.rtab === d[0] ? 'true' : 'false'); b.innerHTML = bi(d[1], d[2]);
      b.addEventListener('click', function () { S.rtab = d[0]; rtabs(); rank(); }); box.appendChild(b);
    });
  }
  function rank() {
    var ol = $('rank'); ol.textContent = ''; var a = S.rtab === 'alg' ? S.rk.algs : S.rk.locs, n = 0;
    if (S.rtab === 'loc' && !a.length) { ol.innerHTML = '<li class="muted">' + bi('هذا الفحص بلا مواقع.', 'This scan has no locations.') + '</li>'; $('rnote').innerHTML = bi('المواقع تأتي من nmap وCBOM وPEM فقط.', 'Locations come from nmap, CBOM and PEM only.'); return; }
    var mx = 1; a.slice(0, 8).forEach(function (x) { mx = Math.max(mx, S.rtab === 'alg' ? (x.locs || x.n || 0) : (x.risky || 0)); });
    a.slice(0, 8).forEach(function (x) {
      var li = document.createElement('li'), b = document.createElement('button'); b.type = 'button'; b.className = 'rb' + (S.sel === x.id ? ' on' : '');
      var num = S.rtab === 'alg' ? (x.locs ? bi(arN(x.locs, 'موقع واحد', 'موقعان', 'مواقع', 'موقعًا'), x.locs + (x.locs === 1 ? ' location' : ' locations')) : bi(arN(x.n, 'بند واحد بلا موقع', 'بندان بلا موقع', 'بنود بلا موقع', 'بندًا بلا موقع'), x.n + (x.n === 1 ? ' item, no location' : ' items, no location'))) : bi(arN(x.risky, 'خوارزمية خطرة', 'خوارزميتان خطرتان', 'خوارزميات خطرة', 'خوارزمية خطرة'), x.risky + ' at risk');
      var val = S.rtab === 'alg' ? (x.locs || x.n || 0) : (x.risky || 0);
      b.innerHTML = '<span class="rl">' + q(x.label) + '</span><span class="rn">' + num + '</span><span class="bar" aria-hidden="true"><i style="width:' + Math.max(4, Math.round(val / mx * 100)) + '%"></i></span>';
      b.addEventListener('click', function () { S.sel = S.sel === x.id ? null : x.id; refresh(false); });
      li.appendChild(b); ol.appendChild(li); n++;
    });
    $('rnote').innerHTML = S.rtab === 'alg' ? bi('الترتيب بعدد المواقع التي تصلها الخوارزمية (مباشرة أو عبر شهادة)، ثم بالأولوية.', 'Ranked by the number of locations an algorithm reaches (directly or through a certificate), then by priority.') : bi('الترتيب بعدد الخوارزميات ذات الأولوية P0 إلى P3 عند الموقع.', 'Ranked by the number of P0 to P3 algorithms at the location.');
  }

  function stPill(e) { return S.diff ? '<span class="vd ' + (e.in.a && e.in.b ? 'unchanged' : e.in.b ? 'new' : 'gone') + '">' + (e.in.a && e.in.b ? bi('في الفحصين', 'In both') : e.in.b ? bi('أُضيف', 'Added') : bi('أُزيل', 'Removed')) + '</span> ' : ''; }
  function panel() {
    var g = S.g, p = $('panel'), cone = S.cone, h = '';
    if (!S.sel || !g.nodes.has(S.sel)) {
      var n0 = 0, n1 = 0, n2 = 0; cone.ring.forEach(function (r) { if (r === 0) n0++; else if (r === 1) n1++; else n2++; });
      h += '<h3>' + (S.diff ? bi('ما الذي تحرّك', 'What moved') : S.change === 'none' ? bi('الرسم بلا تغيير', 'The graph, no change picked') : bi(B.CHANGES[S.change].ar, B.CHANGES[S.change].en)) + '</h3>';
      if (S.change === 'none') h += '<p>' + bi('اختر تغييرًا من الأزرار أعلاه، أو اضغط عقدة لترى جيرانها وسبب كل خط.', 'Pick a change above, or click a node to see its neighbours and why each line exists.') + '</p>';
      else if (!cone.ring.size) h += '<p>' + bi('لا بند في هذا الفحص يطابق التغيير، فلا شيء داخل المخروط.', 'No item in this scan matches the change, so nothing is inside the cone.') + '</p>';
      else {
        h += '<p>' + (S.diff ? bi(n0 + ' عقدة في فحص واحد فقط، و' + n1 + ' في الفحصين لكن تغيّرت خطوطها.', n0 + (n0 === 1 ? ' node is' : ' nodes are') + ' in one scan only, and ' + n1 + (n1 === 1 ? ' is' : ' are') + ' in both but ' + (n1 === 1 ? 'its' : 'their') + ' lines changed.') : bi(n0 + ' من البنود يسمّيها التغيير، و' + n1 + ' تحملها، و' + n2 + ' مرتبطة بخط حقيقي.', n0 + (n0 === 1 ? ' item is' : ' items are') + ' named by the change, ' + n1 + ' carry' + (n1 === 1 ? ' it' : ' them') + ', and ' + n2 + ' linked by a real line.')) + '</p>';
        if (!S.diff) h += '<p class="muted">' + biRaw(B.CHANGES[S.change].note.map(esc)) + '</p>';
        h += '<p class="muted">' + (S.diff ? bi('البرتقالي الممتلئ: جديد في الفحص اللاحق. المتقطّع: اختفى منه. المحدّد بالبرتقالي: في الفحصين وتغيّر خط له. الرمادي: لم يتغيّر. الخط الأخضر أُضيف والبرتقالي المتقطّع أُزيل.', 'Solid orange: new in the later scan. Dashed: gone from it. Orange outline: in both and one of its lines changed. Grey: unchanged. A green line was added, a dashed orange line was removed.') : bi('البرتقالي الممتلئ: يسمّيه التغيير. المحدّد بالبرتقالي: يحمله. المتقطّع: مرتبط بخط حقيقي. الرمادي: لا يمسّه التغيير.', 'Solid orange: named by the change. Orange outline: carries it. Dashed: linked by a real line. Grey: the change does not touch it.')) + '</p>';
      }
      p.innerHTML = h; return;
    }
    var n = g.nodes.get(S.sel), adj = B.adjacency(g).get(S.sel), r = cone.ring.has(n.id) ? cone.ring.get(n.id) : -1;
    h += '<p class="kind">' + bi(KIND[n.kind][0], KIND[n.kind][1]) + (n.kind === 'alg' && n.worst && PRN[n.worst] ? ' <span class="pill p1">' + PRN[n.worst] + '</span>' : '') + '</p><h3 class="mono ltr">' + esc(n.label) + '</h3>';
    if (r >= 0) h += '<p><b>' + bi((S.diff ? RINGD : RING)[r][0], (S.diff ? RINGD : RING)[r][1]) + '</b></p>'; else if (S.change !== 'none') h += '<p class="muted">' + bi('خارج المخروط.', 'Outside the cone.') + '</p>';
    if (S.diff) h += '<p class="muted">' + bi(STATE[n.in.a && n.in.b ? 'both' : n.in.a ? 'a' : 'b'][0], STATE[n.in.a && n.in.b ? 'both' : n.in.a ? 'a' : 'b'][1]) + '</p>';
    if (n.kind === 'alg' && n.noLoc && n.noLoc === n.n) h += '<p class="muted">' + bi('هذا الفحص لا يذكر موقعًا لهذه الخوارزمية، فلا جيران لها.', 'This scan names no location for this algorithm, so it has no neighbours.') + '</p>';
    h += '<h4>' + bi('الجيران (' + adj.length + ')', 'Neighbours (' + adj.length + ')') + '</h4>';
    if (!adj.length) h += '<p class="muted">' + bi('لا خط يخرج من هذه العقدة، لأن البيانات لا تربطها بشيء.', 'No line leaves this node, because the data does not connect it to anything.') + '</p>';
    else {
      var kord = { 'issued-by': 0, presents: 1, 'cert-has': 2, 'found-at': 3, 'same-host': 4 };
      adj = adj.slice().sort(function (x, y) { return kord[x.kind] - kord[y.kind] || g.nodes.get(B.other(x, n.id)).label.localeCompare(g.nodes.get(B.other(y, n.id)).label); });
      h += '<ul class="nb2">' + adj.slice(0, NEIGH_MAX).map(function (e) {
        var o = g.nodes.get(B.other(e, n.id));
        return '<li><button type="button" class="nl" data-id="' + esc(o.id) + '">' + q(o.label) + '</button> <span class="muted">' + bi(KIND[o.kind][0], KIND[o.kind][1]) + '</span><div class="why">' + stPill(e) + biRaw(B.reason(e, g, true)) + '</div></li>';
      }).join('') + '</ul>';
      if (adj.length > NEIGH_MAX) h += '<p class="muted">' + bi('و' + (adj.length - NEIGH_MAX) + ' أخرى.', 'and ' + (adj.length - NEIGH_MAX) + ' more.') + '</p>';
    }
    p.innerHTML = h;
    Array.prototype.forEach.call(p.querySelectorAll('.nl'), function (b) { b.addEventListener('click', function () { S.sel = b.getAttribute('data-id'); refresh(false); }); });
    p.scrollTop = 0;
    if (p.scrollHeight > p.clientHeight + 4) { var hn = document.createElement('p'); hn.className = 'muted small scrollnote'; hn.innerHTML = bi('القائمة تتجاوز هذا الإطار: مرّر داخله لترى الباقي.', 'This list is longer than the box: scroll inside it for the rest.'); p.insertBefore(hn, p.firstChild); }
  }

  function whyHtml(x) {
    var e = x.edge ? S.g.edges.get(x.edge) : null;
    if (S.diff) return x.ring === 0 ? bi(x.state === 'a' ? 'موجود في الفحص الأول فقط.' : 'موجود في الفحص اللاحق فقط.', x.state === 'a' ? 'Only in the first scan.' : 'Only in the later scan.') : (e ? stPill(e) + biRaw(B.reason(e, S.g, true)) : '');
    if (x.ring === 0) return bi('يطابق التغيير بالاسم.', 'Matches the change by name.');
    return e ? biRaw(B.reason(e, S.g, true)) : '';
  }
  function coneList() {
    var cn = S.cone, ul = $('conelist'), info = $('coneinfo'); ul.textContent = '';
    if (S.change === 'none' && !S.diff) { info.innerHTML = bi('لم يُختر تغيير. اختر واحدًا من الأزرار فوق الرسم.', 'No change is picked. Choose one with the buttons above the graph.'); $('csv').disabled = $('copy').disabled = true; return; }
    $('csv').disabled = $('copy').disabled = !cn.list.length && !(cn.changes && cn.changes.length);
    if (!cn.list.length) { info.innerHTML = bi('لا بند في هذا الفحص يطابق التغيير، فلا شيء داخل المخروط.', 'No item in this scan matches the change, so nothing falls inside the cone.'); return; }
    var c = [0, 0, 0]; cn.list.forEach(function (x) { c[x.ring]++; });
    info.innerHTML = S.diff ? bi(cn.list.length + ' عقدة تحرّكت بين الفحصين.', cn.list.length + (cn.list.length === 1 ? ' node moved' : ' nodes moved') + ' between the scans.') : bi(cn.list.length + ' داخل المخروط: ' + c[0] + ' يسمّيها التغيير، و' + c[1] + ' تحمله، و' + c[2] + ' مرتبطة بخط حقيقي. ' + '', cn.list.length + ' inside the cone: ' + c[0] + ' named by the change, ' + c[1] + ' carrying them, ' + c[2] + ' linked by a real line.');
    cn.list.slice(0, LIST_MAX).forEach(function (x) {
      var li = document.createElement('li'); li.className = 'rg' + x.ring;
      li.innerHTML = '<span class="rgp r' + x.ring + '">' + bi((S.diff ? RINGD : RING)[x.ring][0], (S.diff ? RINGD : RING)[x.ring][1]) + '</span> <b class="mono ltr">' + esc(x.label) + '</b> <span class="muted">' + bi(KIND[x.kind][0], KIND[x.kind][1]) + '</span><div class="why">' + whyHtml(x) + '</div>';
      ul.appendChild(li);
    });
    if (cn.list.length > LIST_MAX) { var m = document.createElement('li'); m.className = 'muted'; m.innerHTML = bi('و' + (cn.list.length - LIST_MAX) + ' أخرى في ملف CSV.', 'and ' + (cn.list.length - LIST_MAX) + ' more in the CSV.'); ul.appendChild(m); }
    if (S.diff && cn.changes && cn.changes.length) {
      var h = document.createElement('li'); h.className = 'sect'; h.innerHTML = '<b>' + bi('الخطوط التي تغيّرت (' + cn.changes.length + ')', 'Lines that changed (' + cn.changes.length + ')') + '</b>'; ul.appendChild(h);
      cn.changes.slice(0, LIST_MAX).forEach(function (c2) {
        var e = S.g.edges.get(c2.edge), li = document.createElement('li'); li.className = 'rg1';
        li.innerHTML = '<span class="vd ' + (c2.state === 'added' ? 'new' : 'gone') + '">' + (c2.state === 'added' ? bi('أُضيف', 'Added') : bi('أُزيل', 'Removed')) + '</span> <div class="why">' + biRaw(B.reason(e, S.g, true)) + '</div>'; ul.appendChild(li);
      });
    }
  }
  function counts() {
    var c = B.counts(S.g), e = c.edges, n = c.nodes, z = [];
    if (!e['same-host']) z.push(['لم يظهر عنوان بمنفذين، فلا خط «نفس العنوان».', 'No address appears with two ports, so there is no same-address line.']);
    if (!e['issued-by']) z.push(['لم تُقرأ جهة إصدار، فلا خط «صادرة عن».', 'No issuer was read, so there is no issued-by line.']);
    if (!e.presents) z.push(['لم تُقرأ شهادة عند منفذ، فلا خط «يقدّمها».', 'No certificate was read at a port, so there is no presents line.']);
    var ar = 'في هذا الرسم: ' + n.loc + ' مواقع، ' + n.cert + ' شهادات، ' + n.alg + ' خوارزميات، ' + n.ca + ' جهات إصدار. الخطوط: ' + e['found-at'] + ' «وُجد عند»، ' + e['cert-has'] + ' «تحمله الشهادة»، ' + e.presents + ' «يقدّمها»، ' + e['issued-by'] + ' «صادرة عن»، ' + e['same-host'] + ' «نفس العنوان». ' + z.map(function (x) { return x[0]; }).join(' ');
    var en = 'In this graph: ' + n.loc + ' locations, ' + n.cert + ' certificates, ' + n.alg + ' algorithms, ' + n.ca + ' issuing CAs. Lines: ' + e['found-at'] + ' found-at, ' + e['cert-has'] + ' carried-by-certificate, ' + e.presents + ' presents, ' + e['issued-by'] + ' issued-by, ' + e['same-host'] + ' same-address. ' + z.map(function (x) { return x[1]; }).join(' ');
    $('counts').innerHTML = bi(ar, en);
  }

  // ---- export ----
  function listText() {
    var g = S.g, cn = S.cone, rows = [['ring', 'kind', 'name', 'because'].join('\t')];
    cn.list.forEach(function (x) { var e = x.edge ? g.edges.get(x.edge) : null; rows.push([x.ring, x.kind, x.label, e ? B.reason(e, g, false)[1] : (S.diff ? 'present in one scan only' : 'named by the change')].join('\t')); });
    (cn.changes || []).forEach(function (c) { rows.push(['edge', g.edges.get(c.edge).kind, c.state, B.reason(g.edges.get(c.edge), g, false)[1]].join('\t')); });
    return rows.join('\n') + '\n';
  }
  $('csv').onclick = function () {
    if (!S.g) return;
    var blob = new Blob([B.csv(S.g, S.cone, S.diff ? 'diff' : 'one')], { type: 'text/csv;charset=utf-8' }), a = document.createElement('a');
    a.href = URL.createObjectURL(blob); a.download = 'tahsin-blast-radius.csv'; document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000);
  };
  $('copy').onclick = function () {
    var t = listText(), done = function (ok) { $('ci').innerHTML = ok ? bi('نُسخت القائمة.', 'The list was copied.') : bi('تعذّر النسخ. استخدم تنزيل CSV.', 'Copy failed. Use the CSV download.'); };
    if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(t).then(function () { done(true); }, function () { done(false); });
    else { var ta = document.createElement('textarea'); ta.value = t; document.body.appendChild(ta); ta.select(); var ok = false; try { ok = document.execCommand('copy'); } catch (e) {} ta.remove(); done(ok); }
  };

  // ---- inputs ----
  function bindFile(k) {
    $('f' + k).addEventListener('change', function (ev) {
      var f = ev.target.files && ev.target.files[0]; if (!f) return;
      if (f.size > MAX_FILE) { info('i' + k, 'الملف أكبر من 32 ميغابايت.', 'The file is over 32 MB.', true); return; }
      var rd = new FileReader();
      rd.onload = function () { $('t' + k).value = String(rd.result); S.sample = false; info('i' + k, 'قُرئ الملف ' + f.name + ' (' + f.size + ' بايت).', 'Read ' + f.name + ' (' + f.size + ' bytes).'); };
      rd.onerror = function () { info('i' + k, 'تعذّرت قراءة الملف.', 'The file could not be read.', true); };
      rd.readAsText(f);
    });
    $('t' + k).addEventListener('input', function () { S.sample = false; });
  }
  bindFile('a'); bindFile('b');
  S.view.d3 = !(window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches); bindOrbit();
  $('zin').onclick = function () { zoom(S.zoom + 0.5); }; $('zout').onclick = function () { zoom(S.zoom - 0.5); }; $('zrs').onclick = function () { zoom(1); };
  $('go').onclick = go; $('dgo').onclick = goDiff;
  $('demo').onclick = function () { var sm = B.sample(); $('ta').value = sm.a; $('tb').value = ''; S.sample = true; info('ia', 'عيّنة: nmap XML بعناوين التوثيق 192.0.2.x.', 'Sample: nmap XML with documentation addresses 192.0.2.x.'); go(); };
  $('demo2').onclick = function () { var sm = B.sample(); $('ta').value = sm.a; $('tb').value = sm.b; S.sample = true; info('ia', 'عيّنة: الفحص الأول.', 'Sample: the first scan.'); info('ib', 'عيّنة: العنوان 10 أُعيد إصدار شهادته وأُزيل منه 3DES، و40 اختفى، و50 جديد.', 'Sample: host 10 had its certificate reissued and lost 3DES, 40 is gone, 50 is new.'); go(); goDiff(); };
  $('clr').onclick = function () { $('ta').value = ''; $('tb').value = ''; info('ia', '', ''); info('ib', '', ''); info('gi', '', ''); setStageVisible(false); S.g = S.gOne = S.gDiff = null; S.sample = false; };
  window.addEventListener('tahsin:lang', function (e) { L = e.detail.lang; if (S.g) { drawGraph(); } });
})();
