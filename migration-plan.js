// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
/* Tahsin migration plan: orders per-asset assessment results into a dependency-respecting sequence.
   Pure engine (no DOM, no network) + a small UI. Everything runs in the browser. */
(function (root) {
  'use strict';

  var RANK = { P0: 0, P1: 1, P2: 2, P3: 3, R: 3.5 };
  function rankOf(p) { return Object.prototype.hasOwnProperty.call(RANK, p) ? RANK[p] : 3.5; }
  function prOf(r) { return r <= 0 ? 'P0' : r <= 1 ? 'P1' : r <= 2 ? 'P2' : r <= 3 ? 'P3' : 'R'; }

  /* ---------- input ---------- */
  function parseCSV(text) {
    text = String(text || '').replace(/^\uFEFF/, '');
    var rows = [], row = [], cell = '', q = false, i, c;
    for (i = 0; i < text.length; i++) {
      c = text[i];
      if (q) {
        if (c === '"') { if (text[i + 1] === '"') { cell += '"'; i++; } else q = false; } else cell += c;
      } else if (c === '"') q = true;
      else if (c === ',') { row.push(cell); cell = ''; }
      else if (c === '\n' || c === '\r') { if (c === '\r' && text[i + 1] === '\n') i++; row.push(cell); cell = ''; if (row.length > 1 || row[0] !== '') rows.push(row); row = []; }
      else cell += c;
    }
    row.push(cell); if (row.length > 1 || row[0] !== '') rows.push(row);
    rows.unterminated = q;
    return rows;
  }
  function num(v) { var n = parseFloat(v); return isFinite(n) ? n : null; }
  // Names come from files we do not control. Strip bidi overrides/isolates and control characters (they can reorder
  // or hide text in the table, the CSV and the printed plan) and cap the length.
  var BAD_CHARS = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g;
  var MAX_NAME = 300, MAX_ROWS = 50000;
  function cleanName(v) {
    var t = String(v == null ? '' : v).replace(BAD_CHARS, '').replace(/\s+/g, ' ').trim();
    try { t = t.normalize('NFC'); } catch (e) {}
    return t.length > MAX_NAME ? t.slice(0, MAX_NAME) + '\u2026' : t;
  }
  var STATUSES = { vulnerable: 1, weak: 1, review: 1, ok: 1, pqc: 1, hybrid: 1 };
  function normRow(o, warns) {
    var asset = cleanName(pick(o, ['asset', 'name', 'text']));
    if (!asset) { warns.noname++; return null; }
    var why = o.priority_reason;
    if (Array.isArray(why)) why = why[0];
    // The assessment uses P0-P3, R (review), M (hybrid/PQC) and none. Anything else is dropped, not guessed.
    var pr = String(pick(o, ['priority', 'pr']) || '').trim(), prU = pr.toUpperCase();
    if (/^P[0-3]$/.test(prU)) pr = prU;
    else if (/^(R|M|none)$/i.test(pr)) pr = pr.toLowerCase() === 'none' ? 'none' : prU;
    else { if (pr) warns.badpr++; pr = ''; }
    var st = String(o.status == null ? '' : o.status).toLowerCase().trim();
    if (!STATUSES[st]) {
      // No usable status: a priority P0-P3 means the assessment wanted action; anything else is not guessed into a step.
      if (st) warns.badstatus++; else warns.nostatus++;
      st = /^P[0-3]$/.test(pr) ? (pr === 'P0' ? 'weak' : 'vulnerable') : 'ok';
    }
    return {
      asset: asset,
      type: String(o.type || '').toLowerCase().trim(),
      family: String(o.family || '').toLowerCase(),
      status: st,
      role: String(pick(o, ['usage_role', 'role']) || '').toLowerCase().trim(),
      source: cleanName(o.source),
      locations: cleanName(Array.isArray(o.locations) ? o.locations.join(' | ') : o.locations),
      priority: pr,
      days: (function (d) { return d != null && d < 0 ? null : d; })(num(o.effort_person_days)), // a negative effort is not an effort: unknown, not subtracted
      year: num(o.exposure_year),
      why: why ? cleanName(why) : ''
    };
  }
  function pick(o, keys) { for (var i = 0; i < keys.length; i++) if (o[keys[i]] != null && o[keys[i]] !== '') return o[keys[i]]; return ''; }
  // Accepts the assessment's JSON export, or its CSV export. Returns {rows, error, warns}.
  function parseInput(text) {
    text = String(text || '').replace(/^\uFEFF/, '').trim();
    var warns = { noname: 0, badpr: 0, badstatus: 0, nostatus: 0, short: 0, truncated: false, capped: false };
    var res = { rows: [], error: null, warns: warns };
    if (!text) { res.error = 'empty'; return res; }
    var rows = [], raw = [];
    if (text[0] === '{' || text[0] === '[') {
      var j;
      try { j = JSON.parse(text); } catch (e) { res.error = 'json'; return res; }
      if (j && typeof j === 'object' && !Array.isArray(j)) {
        if (j.bomFormat) { res.error = 'cbom'; return res; }
        if (j.tool && /scan diff/i.test(String(j.tool))) { res.error = 'diff'; return res; }
        if (j.tool && /migration plan/i.test(String(j.tool))) { res.error = 'plan'; return res; }
      }
      var arr = Array.isArray(j) ? j : j && (j.assets || j.items);
      if (!Array.isArray(arr)) { res.error = 'shape'; return res; }
      raw = arr.filter(function (o) { return o && typeof o === 'object' && !Array.isArray(o); });
    } else {
      var t = parseCSV(text);
      if (t.unterminated) warns.truncated = true;
      if (t.length < 2) { res.error = 'shape'; return res; }
      var head = t[0].map(function (h) { return h.trim().toLowerCase(); });
      if (head.indexOf('level') >= 0 && head.indexOf('verdict') >= 0) { res.error = 'diff'; return res; }
      // This tool's own export: steps, not assets. Reading it back would invent a plan out of a plan.
      if (head.indexOf('step') >= 0 && head.indexOf('wave') >= 0 && head.indexOf('kind') >= 0) { res.error = 'plan'; return res; }
      var hasAsset = head.indexOf('asset') >= 0 || head.indexOf('text') >= 0;
      if (!hasAsset || (head.indexOf('priority') < 0 && head.indexOf('pr') < 0)) { res.error = 'cols'; return res; }
      t.slice(1).forEach(function (cells) {
        if (cells.length < head.length) warns.short++;
        var o = Object.create(null); head.forEach(function (h, k) { if (h && !(h in o)) o[h] = cells[k]; });
        raw.push(o);
      });
    }
    if (raw.length > MAX_ROWS) { raw = raw.slice(0, MAX_ROWS); warns.capped = true; }
    raw.forEach(function (o) { var r = normRow(o, warns); if (r) rows.push(r); });
    if (!rows.length) { res.error = 'shape'; return res; }
    res.rows = rows;
    return res;
  }

  /* ---------- classification (keyword rules, stated on the page) ---------- */
  var GROUPS = [
    ['ssh', /ssh|ecdh-sha2|curve25519-sha256|diffie-hellman-group/i],
    ['vpn', /ipsec|ikev?2|\bvpn\b|wireguard/i],
    ['jwt', /\bjwt\b|\bjws\b|\bjwe\b|jose/i],
    ['mail', /s\/?mime|\bpgp\b|\bgpg\b|openpgp/i],
    ['codesign', /code.?sign|firmware|authenticode|\bjar\b/i],
    ['tls', /\btls|\bssl|https|ecdhe|dhe-|x25519|x509|x\.509|\bmtls/i]
  ];
  function groupOf(r) {
    var s = r.asset + ' ' + r.locations + ' ' + r.source;
    for (var i = 0; i < GROUPS.length; i++) if (GROUPS[i][1].test(s)) return GROUPS[i][0];
    return '';
  }
  var CA_RE = /(^|[^a-z])(root|intermediate|issuing|sub-?ca|ca)([^a-z]|$)/i;
  function isCA(r) { return /certificate|cert/.test(r.type) && CA_RE.test(r.asset + ' ' + r.locations); }
  function isRoot(r) { return /(^|[^a-z])root([^a-z]|$)/i.test(r.asset + ' ' + r.locations); }
  function kindOf(r) {
    var st = r.status;
    if (st === 'ok' || st === 'pqc' || st === 'hybrid') return 'none';
    if (st === 'weak') return 'fix';
    if (st === 'review') return 'review';
    if (isCA(r)) return 'ca';
    if (r.role === 'sig' || /certificate|cert/.test(r.type)) return 'sig';
    return 'kex'; // key establishment, encryption, and unknown role (treated as key establishment, the conservative reading)
  }

  /* ---------- plan ---------- */
  function ruleKey(s) { return cleanName(s).toLowerCase(); }
  function parseRules(text) {
    var out = [];
    String(text || '').split(/\r?\n/).forEach(function (ln, i) {
      ln = ln.trim(); if (!ln || ln[0] === '#') return;
      var m = ln.split(/\s*>\s*/);
      if (m.length !== 2 || !m[0] || !m[1]) out.push({ line: i + 1, bad: true, text: cleanName(ln) });
      else out.push({ line: i + 1, a: ruleKey(m[0]), b: ruleKey(m[1]), text: cleanName(ln) });
    });
    return out;
  }

  // Binary min-heap on a comparison function (the ready list can hold thousands of steps).
  function Heap(cmp) { this.a = []; this.cmp = cmp; }
  Heap.prototype.push = function (x) {
    var a = this.a, i = a.length, p; a.push(x);
    while (i > 0) { p = (i - 1) >> 1; if (this.cmp(a[i], a[p]) >= 0) break; var t = a[i]; a[i] = a[p]; a[p] = t; i = p; }
  };
  Heap.prototype.pop = function () {
    var a = this.a, top = a[0], last = a.pop(), n = a.length, i = 0;
    if (n) {
      a[0] = last;
      for (;;) {
        var l = 2 * i + 1, r = l + 1, m = i;
        if (l < n && this.cmp(a[l], a[m]) < 0) m = l;
        if (r < n && this.cmp(a[r], a[m]) < 0) m = r;
        if (m === i) break;
        var t = a[i]; a[i] = a[m]; a[m] = t; i = m;
      }
    }
    return top;
  };
  Heap.prototype.size = function () { return this.a.length; };

  var VERSION = '1.2.0';
  // A step's identity: its kind plus the asset name as written (cleaned and lower-cased), or the protocol
  // group for a generic milestone. Stable across rescans, so a completed step stays completed.
  function stepKey(kind, asset, group) { return kind + '|' + (asset ? 'a:' + ruleKey(asset) : group ? 'g:' + group : ''); }

  // Owners are optional. One line each: "certificate = PKI team", "kind: gate = Security programme", "* = Platform".
  // The key is an asset type from the assessment or a step kind; a kind line wins over a type line, and * is the fallback.
  function parseOwners(text) {
    var byType = Object.create(null), byKind = Object.create(null), def = '', bad = [], lines = [];
    String(text || '').split(/\r?\n/).forEach(function (ln, i) {
      var t = ln.trim(); if (!t || t[0] === '#') return;
      // Split on '=' when there is one, so a "kind: gate = Security" line keeps "kind: gate" as its rule name.
      var at = t.indexOf('=');
      if (at < 1 && /^kind\s*:/i.test(t)) { var m = t.slice(5).search(/[=:]/); at = m < 0 ? -1 : m + 5; }
      if (at < 1) at = t.search(/[=:]/);
      if (at < 1) { bad.push({ line: i + 1, text: cleanName(t) }); return; }
      var key = cleanName(t.slice(0, at)).trim().toLowerCase(), owner = cleanName(t.slice(at + 1)).trim();
      if (!key || !owner) { bad.push({ line: i + 1, text: cleanName(t) }); return; }
      if (key === '*') def = owner;
      else if (key.indexOf('kind:') === 0) byKind[key.slice(5).trim()] = owner;
      else byType[key] = owner;
      lines.push({ line: i + 1, key: key, owner: owner });
    });
    return { byType: byType, byKind: byKind, def: def, bad: bad, lines: lines };
  }
  function ownerFor(o, kind, type) {
    if (!o) return '';
    return o.byKind[kind] || o.byType[String(type || '').toLowerCase()] || o.def || '';
  }

  // SHA-256 of a string, in the browser and in node. Resolves {hex} or {hex: null, why} when the platform has no
  // crypto.subtle (a page opened from file:// does not), so the page can say so instead of inventing a fingerprint.
  function sha256Hex(text) {
    var c = typeof globalThis !== 'undefined' ? globalThis.crypto : null;
    if (!c || !c.subtle || !c.subtle.digest || typeof TextEncoder === 'undefined') return Promise.resolve({ hex: null, why: 'no-crypto' });
    var bytes;
    try { bytes = new TextEncoder().encode(String(text)); } catch (e) { return Promise.resolve({ hex: null, why: 'encode' }); }
    return c.subtle.digest('SHA-256', bytes).then(function (buf) {
      var b = new Uint8Array(buf), h = '';
      for (var i = 0; i < b.length; i++) h += (b[i] < 16 ? '0' : '') + b[i].toString(16);
      return { hex: h, why: null };
    }).catch(function () { return { hex: null, why: 'digest' }; });
  }
  // Fingerprint of the plan itself: the step list and the completed keys, so two exports can be compared for identity.
  function planFingerprint(plan) {
    var lines = (plan.steps || []).map(function (s) {
      return [s.step, s.wave, s.kind, s.key, s.effective || s.priority || '', s.owner || '', s.days == null ? '' : s.days].join('|');
    });
    var done = (plan.done || []).map(function (d) { return 'done|' + d.key; }).sort();
    return sha256Hex(lines.concat(done).join('\n'));
  }

  // What changed between two builds: a rescan adds, removes and moves steps, and completed work carries over.
  function labelOf(s) { return s.asset || (KIND_EN[s.kind] || s.kind); }
  function diffPlans(prev, next) {
    var pk = Object.create(null), nk = Object.create(null), pd = Object.create(null), nd = Object.create(null);
    (prev.steps || []).forEach(function (s) { pk[s.key] = s; });
    (next.steps || []).forEach(function (s) { nk[s.key] = s; });
    (prev.done || []).forEach(function (d) { pd[d.key] = 1; });
    (next.done || []).forEach(function (d) { nd[d.key] = 1; });
    var added = [], removed = [], moved = [], completed = [], reopened = [];
    Object.keys(nk).forEach(function (k) { if (!pk[k]) added.push({ key: k, wave: nk[k].wave, label: labelOf(nk[k]) }); });
    Object.keys(pk).forEach(function (k) { if (!nk[k] && !nd[k]) removed.push({ key: k, wave: pk[k].wave, label: labelOf(pk[k]) }); });
    Object.keys(nk).forEach(function (k) { if (pk[k] && pk[k].wave !== nk[k].wave) moved.push({ key: k, label: labelOf(nk[k]), from: pk[k].wave, to: nk[k].wave }); });
    Object.keys(nd).forEach(function (k) { if (!pd[k]) completed.push({ key: k }); });
    Object.keys(pd).forEach(function (k) { if (!nd[k] && nk[k]) reopened.push({ key: k, label: labelOf(nk[k]) }); });
    var changed = added.length + removed.length + moved.length + completed.length + reopened.length;
    return {
      added: added, removed: removed, moved: moved, completed: completed, reopened: reopened,
      waves_before: prev.waves == null ? null : prev.waves, waves_after: next.waves == null ? null : next.waves,
      effort_before: prev.effort ? prev.effort.total : null, effort_after: next.effort ? next.effort.total : null,
      same: changed === 0
    };
  }


  function buildPlan(rows, rulesText, opts) {
    opts = opts || {};
    var owners = opts.owners || { byType: {}, byKind: {}, def: '' };
    var doneSet = Object.create(null);
    (opts.done || []).forEach(function (k) { doneSet[String(k)] = 1; });
    var nodes = [], skipped = [], i;
    function add(n) { n.id = nodes.length; n.deps = []; n.depSet = {}; nodes.push(n); return n; }
    function dep(n, d) { if (d && n !== d && !n.depSet[d.id]) { n.depSet[d.id] = 1; n.deps.push(d.id); } }

    var classified = rows.map(function (r) { return { r: r, kind: kindOf(r), group: groupOf(r) }; });
    var needGate = classified.some(function (c) { return c.kind === 'ca' || c.kind === 'kex' || c.kind === 'sig'; });
    var gate = needGate ? add({ kind: 'gate', rank: null }) : null;

    var cas = [], kexs = [], sigs = [];
    classified.forEach(function (c) {
      if (c.kind === 'none') { skipped.push(c.r); return; }
      var n = add({ kind: c.kind, r: c.r, group: c.group, rank: rankOf(c.r.priority), year: c.r.year });
      if (c.kind === 'ca') cas.push(n); else if (c.kind === 'kex') kexs.push(n); else if (c.kind === 'sig') sigs.push(n);
    });
    function isCert(n) { return /certificate|cert/.test(n.r.type); }
    var certSigs = sigs.filter(isCert), synthCA = null;
    if (!cas.length && certSigs.length) synthCA = add({ kind: 'caq', rank: null });
    var caSet = synthCA ? [synthCA] : cas;
    var trust = (certSigs.length && caSet.length) ? add({ kind: 'trust', rank: null }) : null;

    caSet.forEach(function (c) { dep(c, gate); });
    var roots = cas.filter(function (c) { return isRoot(c.r); });
    cas.forEach(function (c) { if (!isRoot(c.r)) roots.forEach(function (rt) { dep(c, rt); }); });
    if (trust) caSet.forEach(function (c) { dep(trust, c); });
    kexs.forEach(function (k) { dep(k, gate); });
    // One hidden milestone per protocol group stands for "all key establishment in this group is done", so a
    // signature depends on one node instead of on every key-establishment step (keeps the graph linear in size).
    var ms = Object.create(null);
    kexs.forEach(function (k) {
      if (!k.group) return;
      if (!ms[k.group]) ms[k.group] = add({ kind: 'kexdone', hidden: true, group: k.group, rank: null });
      dep(ms[k.group], k);
    });
    sigs.forEach(function (sg) {
      if (isCert(sg)) dep(sg, trust); else dep(sg, gate);
      if (sg.group && ms[sg.group]) { dep(sg, ms[sg.group]); sg.viaGroup = sg.group; }
    });

    // Every node gets its stable key here, once the graph is complete, and remembers whether it is done.
    nodes.forEach(function (n) { n.key = stepKey(n.kind, n.r ? n.r.asset : '', n.group || ''); n.done = !!doneSet[n.key]; });

    // user rules
    var warn = [], rules = parseRules(rulesText), customTo = {};
    // No prototype: every key here is an asset name from the plan the user loaded, and a name of
    // "__proto__" used to make byName['__proto__'] return Object.prototype, so .push() threw and the
    // page died on a file it should have read.
    var byName = Object.create(null);
    nodes.forEach(function (n) { if (n.r) { var k = ruleKey(n.r.asset); (byName[k] = byName[k] || []).push(n); } });
    rules.forEach(function (ru) {
      if (ru.bad) { warn.push({ type: 'syntax', line: ru.line, text: ru.text }); return; }
      if (ru.a === ru.b) { warn.push({ type: 'self', line: ru.line, text: ru.text }); return; }
      var A = byName[ru.a] || [], B = byName[ru.b] || [];
      if (!A.length || !B.length) { warn.push({ type: 'unknown', line: ru.line, text: ru.text }); return; }
      A.forEach(function (a) { B.forEach(function (b) { dep(b, a); customTo[b.id] = 1; }); });
    });
    var dupNames = 0; Object.keys(byName).forEach(function (k) { if (byName[k].length > 1) dupNames++; });

    // topological layers; cycle check
    var N = nodes.length, outs = nodes.map(function () { return []; }), indeg = nodes.map(function (n) { return n.deps.length; });
    nodes.forEach(function (n) { n.deps.forEach(function (d) { outs[d].push(n.id); }); });
    var depth = nodes.map(function () { return 0; }), q = [], tmp = indeg.slice(), order0 = [], h0 = 0;
    nodes.forEach(function (n) { if (!tmp[n.id]) q.push(n.id); });
    while (h0 < q.length) {
      var u = q[h0++]; order0.push(u);
      outs[u].forEach(function (v) { if (depth[u] + 1 > depth[v]) depth[v] = depth[u] + 1; if (--tmp[v] === 0) q.push(v); });
    }
    if (order0.length < N) {
      // Report the loop itself, not everything that waits behind it: walk dependencies among the stuck nodes until one repeats.
      var stuck = {}; nodes.forEach(function (n) { if (tmp[n.id] > 0) stuck[n.id] = 1; });
      var cur = Object.keys(stuck)[0] | 0, seenAt = {}, path = [];
      while (seenAt[cur] === undefined) {
        seenAt[cur] = path.length; path.push(cur);
        var nx = nodes[cur].deps.filter(function (d) { return stuck[d]; })[0];
        if (nx === undefined) break; cur = nx;
      }
      var loop = path.slice(seenAt[cur] || 0).filter(function (id) { return nodes[id].r; }).map(function (id) { return nodes[id].r.asset; });
      return { error: 'cycle', cycle: loop.slice(0, 8), warn: warn };
    }

    // effective priority: a prerequisite inherits the earliest priority among everything that needs it
    var eff = nodes.map(function (n) { return n.rank == null ? 99 : n.rank; }), why = nodes.map(function () { return -1; });
    for (i = order0.length - 1; i >= 0; i--) {
      var id = order0[i];
      outs[id].forEach(function (v) { if (eff[v] < eff[id]) { eff[id] = eff[v]; why[id] = v; } });
    }
    function visibleOf(id) { var g = 0; while (id >= 0 && nodes[id].hidden && g++ < 10) id = why[id]; return id; }

    // Depth over the steps that are left: a completed step no longer holds its dependants back.
    var wdepth = nodes.map(function () { return 0; });
    order0.forEach(function (id) {
      if (nodes[id].done) return;
      nodes[id].deps.forEach(function (d) { if (!nodes[d].done && wdepth[d] + 1 > wdepth[id]) wdepth[id] = wdepth[d] + 1; });
    });

    // ordered: best ready step (effective priority, depth, exposure year, name) first
    function key(a, b) {
      var A = nodes[a], B = nodes[b];
      if (eff[a] !== eff[b]) return eff[a] - eff[b];
      if (wdepth[a] !== wdepth[b]) return wdepth[a] - wdepth[b];
      var ya = A.year == null ? 9999 : A.year, yb = B.year == null ? 9999 : B.year;
      if (ya !== yb) return ya - yb;
      var na = A.r ? A.r.asset : A.kind, nb = B.r ? B.r.asset : B.kind;
      return na < nb ? -1 : na > nb ? 1 : a - b;
    }
    var heap = new Heap(key), seq = [];
    var d2 = nodes.map(function (n) { return n.deps.filter(function (d) { return !nodes[d].done; }).length; });
    nodes.forEach(function (n) { if (!n.done && !d2[n.id]) heap.push(n.id); });
    while (heap.size()) {
      var pk = heap.pop(); seq.push(pk);
      outs[pk].forEach(function (v) { if (--d2[v] === 0 && !nodes[v].done) heap.push(v); });
    }
    var internal = {}; seq.forEach(function (id, k) { internal[id] = k; });
    var internalBad = 0;
    nodes.forEach(function (n) { if (n.done) return; n.deps.forEach(function (d) { if (!nodes[d].done && !(internal[d] < internal[n.id])) internalBad++; }); });

    var pos = {}, vis = seq.filter(function (id) { return !nodes[id].hidden; });
    vis.forEach(function (id, k) { pos[id] = k + 1; });
    var steps = vis.map(function (id) {
      var n = nodes[id], direct = [], groups = [];
      n.deps.forEach(function (d) {
        if (nodes[d].done) return;
        if (nodes[d].hidden) groups.push(nodes[d].group); else direct.push(pos[d]);
      });
      direct.sort(function (x, y) { return x - y; });
      var pv = n.rank != null && eff[id] < n.rank ? visibleOf(why[id]) : -1;
      var pulledBy = (pv >= 0 && pos[pv] != null) ? pos[pv] : null;
      return {
        step: pos[id], wave: wdepth[id] + 1, kind: n.kind, key: n.key,
        asset: n.r ? n.r.asset : '', type: n.r ? n.r.type : '', group: n.group || '',
        owner: ownerFor(owners, n.kind, n.r ? n.r.type : ''),
        priority: n.rank == null ? '' : n.r.priority, effective: eff[id] >= 99 ? '' : prOf(eff[id]),
        pulledForward: pulledBy != null, pulledBy: pulledBy,
        prereq: direct, prereqGroups: groups,
        days: n.r ? n.r.days : null, year: n.r ? n.r.year : null,
        custom: !!customTo[id], sameGroupKex: !!n.viaGroup,
        why: n.r ? n.r.why : ''
      };
    });
    var doneSteps = nodes.filter(function (n) { return n.done && !n.hidden; }).map(function (n) {
      return { key: n.key, kind: n.kind, asset: n.r ? n.r.asset : '', type: n.r ? n.r.type : '', group: n.group || '',
        owner: ownerFor(owners, n.kind, n.r ? n.r.type : ''), days: n.r ? n.r.days : null };
    });
    var seenKey = {}; nodes.forEach(function (n) { seenKey[n.key] = 1; });
    var doneStale = (opts.done || []).filter(function (k) { return !seenKey[k]; });
    var usedTypes = {}, usedKinds = {};
    nodes.forEach(function (n) { if (n.r) usedTypes[String(n.r.type || '').toLowerCase()] = 1; usedKinds[n.kind] = 1; });
    var ownerUnused = Object.keys(owners.byType).filter(function (k) { return !usedTypes[k]; })
      .concat(Object.keys(owners.byKind).filter(function (k) { return !usedKinds[k]; }).map(function (k) { return 'kind: ' + k; }));

    var effort = { total: 0, known: 0, unknown: 0, byOwner: {}, byWave: {}, unassigned: 0 };
    steps.forEach(function (st) {
      if (st.days == null) effort.unknown++; else { effort.known++; effort.total += st.days; }
      var o = st.owner || '';
      if (!o) effort.unassigned++;
      effort.byOwner[o] = (effort.byOwner[o] || 0) + (st.days || 0);
      effort.byWave[st.wave] = (effort.byWave[st.wave] || 0) + (st.days || 0);
    });
    effort.total = Math.round(effort.total * 100) / 100;
    Object.keys(effort.byOwner).forEach(function (k) { effort.byOwner[k] = Math.round(effort.byOwner[k] * 100) / 100; });
    Object.keys(effort.byWave).forEach(function (k) { effort.byWave[k] = Math.round(effort.byWave[k] * 100) / 100; });

    // Critical path: the longest chain of person-days through the remaining steps, prerequisites first. Steps
    // without an effort count as zero here, so this is a floor, not a schedule.
    var cp = {}, cpFrom = {}, groupMax = {}, bestStep = null;
    steps.forEach(function (st) {
      var best = 0, from = null;
      st.prereq.forEach(function (p) { if (cp[p] != null && cp[p] > best) { best = cp[p]; from = p; } });
      (st.prereqGroups || []).forEach(function (g) { if (groupMax[g] && groupMax[g].days > best) { best = groupMax[g].days; from = groupMax[g].step; } });
      cp[st.step] = Math.round((best + (st.days || 0)) * 100) / 100; cpFrom[st.step] = from;
      if (st.kind === 'kex' && st.group) { var cur = groupMax[st.group]; if (!cur || cp[st.step] > cur.days) groupMax[st.group] = { days: cp[st.step], step: st.step }; }
      if (bestStep == null || cp[st.step] > cp[bestStep]) bestStep = st.step;
    });
    var chain = [];
    for (var cur2 = bestStep; cur2 != null; cur2 = cpFrom[cur2]) chain.unshift(cur2);
    var criticalPath = { days: bestStep == null ? 0 : cp[bestStep], steps: chain,
      assets: chain.map(function (n2) { var s2 = steps[n2 - 1]; return s2 ? labelOf(s2) : ''; }) };

    var res = { steps: steps, done: doneSteps, doneStale: doneStale, skipped: skipped, warn: warn, dupNames: dupNames, error: null,
      owners: owners, ownerUnused: ownerUnused, effort: effort, criticalPath: criticalPath };
    res.waves = steps.reduce(function (m, st) { return Math.max(m, st.wave); }, 0);
    res.links = nodes.reduce(function (m, n) { return n.done ? m : m + n.deps.filter(function (d) { return !nodes[d].done; }).length; }, 0);
    res.violations = verify(steps);
    for (i = 0; i < internalBad; i++) res.violations.push(['hidden', 0]);
    res.days = steps.reduce(function (a2, st) { return a2 + (st.days || 0); }, 0);
    res.daysKnown = steps.some(function (st) { return st.days != null; });
    res.diff = opts.previous ? diffPlans(opts.previous, res) : null;
    return res;
  }
  // Independent re-check of the finished order from the output alone: every prerequisite has a smaller step number and a
  // smaller wave, and a step that waits on a protocol group comes after every key-establishment step in that group.
  function verify(steps) {
    var by = {}, bad = [], lastKex = {};
    steps.forEach(function (st) { by[st.step] = st; if (st.kind === 'kex' && st.group) lastKex[st.group] = Math.max(lastKex[st.group] || 0, st.step); });
    steps.forEach(function (st) {
      st.prereq.forEach(function (p) { if (!(p < st.step) || !by[p] || !(by[p].wave < st.wave)) bad.push([p, st.step]); });
      (st.prereqGroups || []).forEach(function (g) { if (!(lastKex[g] < st.step)) bad.push([g, st.step]); });
    });
    return bad;
  }

  /* ---------- export ---------- */
  function csvCell(v) {
    var s = v == null ? '' : String(v);
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    return /[",\r\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
  }
  var KIND_EN = { gate: 'Confirm support', caq: 'Find the CA', ca: 'Trust anchor', trust: 'Distribute trust', kex: 'Key establishment', sig: 'Signature / certificate', review: 'Confirm use', fix: 'Replace now' };
  var KIND_AR = { gate: 'تأكيد الدعم', caq: 'تحديد الـCA', ca: 'مرساة ثقة', trust: 'توزيع الثقة', kex: 'تأسيس المفاتيح', sig: 'توقيع / شهادة', review: 'تأكيد الاستخدام', fix: 'استبدال الآن' };
  function toCSV(plan, sample) {
    var head = ['state', 'step', 'wave', 'kind', 'key', 'asset', 'type', 'protocol_group', 'owner', 'priority', 'effective_priority', 'prerequisite_steps', 'effort_person_days', 'reason_en', 'reason_ar'];
    var out = [head.join(',')];
    plan.steps.forEach(function (s) {
      var rs = reasonText(s);
      out.push(['planned', s.step, s.wave, KIND_EN[s.kind], s.key, s.asset || actionName(s).en, s.type, s.group, s.owner || '', s.priority, s.effective,
        s.prereq.concat((s.prereqGroups || []).map(function (g) { return 'all key establishment (' + g + ')'; })).join(' '),
        s.days == null ? '' : s.days, rs.en, rs.ar].map(csvCell).join(','));
    });
    (plan.done || []).forEach(function (d) {
      out.push(['done', '', '', KIND_EN[d.kind] || d.kind, d.key, d.asset || '', d.type || '', d.group || '', d.owner || '', '', '', '', d.days == null ? '' : d.days, '', ''].map(csvCell).join(','));
    });
    return '\ufeff' + out.join('\r\n');
  }
  function toJSON(plan, sample, date, rulesText, meta) {
    var m = meta || {};
    return JSON.stringify({
      tool: 'Tahsin migration plan', version: VERSION, generated: date, generated_at: m.generatedAt || null, sample_data: !!sample,
      note: 'Ordering aid built from the per-asset results you loaded and the stated rules. Not a schedule, an audit or a compliance finding.',
      input: m.input || null,
      plan_fingerprint: m.fingerprint || null,
      assumptions: ASSUMPTIONS.map(function (x) { return x[1]; }),
      custom_rules: String(rulesText || '').split(/\r?\n/).map(function (x) { return x.trim(); }).filter(Boolean),
      owners: m.owners || null,
      waves: plan.waves, dependency_links: plan.links, order_check_violations: plan.violations.length,
      effort: plan.effort ? { total_person_days: plan.effort.total, steps_with_effort: plan.effort.known, steps_without_effort: plan.effort.unknown, unassigned_steps: plan.effort.unassigned, by_owner: plan.effort.byOwner, by_wave: plan.effort.byWave } : null,
      critical_path: plan.criticalPath ? { person_days: plan.criticalPath.days, steps: plan.criticalPath.steps, assets: plan.criticalPath.assets } : null,
      completed: (plan.done || []).map(function (d) { return { key: d.key, kind: d.kind, asset: d.asset || null, owner: d.owner || null, effort_person_days: d.days }; }),
      completed_not_in_this_plan: plan.doneStale || [],
      changes_since_previous: plan.diff || null,
      steps: plan.steps.map(function (s) {
        var rs = reasonText(s);
        return { step: s.step, wave: s.wave, kind: s.kind, key: s.key, action: actionName(s).en, asset: s.asset || null, type: s.type || null, protocol_group: s.group || null, owner: s.owner || null, priority: s.priority || null, effective_priority: s.effective || null, prerequisite_steps: s.prereq, prerequisite_groups: s.prereqGroups || [], effort_person_days: s.days, reason_en: rs.en, reason_ar: rs.ar };
      }),
      no_action: plan.skipped.map(function (r) { return { asset: r.asset, status: r.status }; })
    }, null, 2);
  }

  /* ---------- wording ---------- */
  function actionName(s) {
    var a = s.asset;
    switch (s.kind) {
      case 'gate': return { en: 'Confirm library, HSM and client support for ML-KEM and ML-DSA', ar: 'تأكيد دعم المكتبات وHSM والعملاء لخوارزميتي \u2066ML-KEM\u2069 و \u2066ML-DSA\u2069' };
      case 'caq': return { en: 'Identify the CA that issues these certificates', ar: 'تحديد جهة الإصدار (CA) لهذه الشهادات' };
      case 'trust': return { en: 'Distribute the new trust anchors to relying parties', ar: 'توزيع مراسي الثقة الجديدة على الأطراف المعتمِدة' };
      case 'ca': return { en: 'Prepare trust anchor: ' + a, ar: 'تجهيز مرساة الثقة: ' + a };
      case 'kex': return { en: 'Move key establishment: ' + a, ar: 'نقل تأسيس المفاتيح: ' + a };
      case 'sig': return { en: 'Migrate signature or certificate: ' + a, ar: 'ترحيل التوقيع أو الشهادة: ' + a };
      case 'review': return { en: 'Confirm how it is used: ' + a, ar: 'تأكيد طريقة الاستخدام: ' + a };
      default: return { en: 'Replace now: ' + a, ar: 'الاستبدال الآن: ' + a };
    }
  }
  function reasonText(s) {
    var en = '', ar = '';
    switch (s.kind) {
      case 'gate':
        en = 'Every post-quantum step below needs software that can do it. The assessment cannot see your library, firmware or client versions, so this is a check you carry out, not a finding.';
        ar = 'كل خطوة بعده تحتاج برمجيات تدعمها. التقييم لا يرى إصدارات مكتباتك أو برامجها الثابتة أو عملائك، فهذه فحص تجريه أنت وليست نتيجة.'; break;
      case 'caq':
        en = 'No CA or root appears in the input, so the order cannot tell where trust starts. Find it before any new certificate is issued.';
        ar = 'لا تظهر أي جهة إصدار أو جذر في المدخلات، فلا يستطيع الترتيب معرفة أين تبدأ الثقة. حدّدها قبل إصدار أي شهادة جديدة.'; break;
      case 'trust':
        en = 'A certificate from a new CA fails on any client that does not trust it yet. Trust stores are updated before the leaves are re-issued.';
        ar = 'الشهادة الصادرة من جهة جديدة تفشل عند أي عميل لا يثق بها بعد. لذلك تُحدَّث مخازن الثقة قبل إعادة إصدار الشهادات الطرفية.'; break;
      case 'ca':
        en = 'Certificates are trusted only if the CA above them is. Roots and intermediates move before the certificates they sign.';
        ar = 'الشهادة لا يُوثق بها إلا إذا وُثق بالجهة التي فوقها. الجذور والوسيطة تتحرك قبل الشهادات التي توقّعها.'; break;
      case 'kex':
        en = 'Traffic recorded today can be read later, so key establishment is the exposure that starts first. A hybrid key exchange does not need new certificates, so it can go ahead of signatures.';
        ar = 'الحركة المسجّلة اليوم يمكن قراءتها لاحقًا، فتأسيس المفاتيح هو التعرّض الذي يبدأ أولًا. التبادل الهجين لا يحتاج شهادات جديدة، فيسبق التواقيع.'; break;
      case 'sig':
        en = 'Comes after the trust anchors are in place' + (s.sameGroupKex ? ' and after key establishment on the same protocol (' + s.group + ')' : '') + '. ' + (/certificate|cert/.test(s.type) ? '' : '') + 'A new signature is only useful once clients can verify it.';
        ar = 'يأتي بعد جاهزية مراسي الثقة' + (s.sameGroupKex ? ' وبعد تأسيس المفاتيح على البروتوكول نفسه (' + s.group + ')' : '') + '. التوقيع الجديد لا يفيد قبل أن يستطيع العملاء التحقق منه.'; break;
      case 'review':
        en = 'Its use is not clear from the input, so it cannot be placed in the order yet. Confirm what it protects; nothing waits on this step.';
        ar = 'استخدامه غير واضح من المدخلات، فلا يمكن وضعه في الترتيب بعد. تأكّد مما يحميه؛ لا شيء ينتظر هذه الخطوة.'; break;
      default:
        en = 'Weak today, not only in a quantum future. A classical replacement needs no post-quantum prerequisite, so it is not held behind the other steps.';
        ar = 'ضعيف اليوم، لا في مستقبل كمّي فقط. استبداله بخوارزمية كلاسيكية لا يحتاج متطلبًا كموميًا، فلا يُحجز خلف بقية الخطوات.';
    }
    if (s.pulledForward) {
      en += ' Moved earlier than its own priority (' + s.priority + ') because step ' + s.pulledBy + ' (' + s.effective + ') depends on it.';
      ar += ' قُدِّم على أولويته (' + s.priority + ') لأن الخطوة ' + s.pulledBy + ' (' + s.effective + ') تعتمد عليه.';
    }
    if (s.custom) { en += ' Also ordered by a rule you added.'; ar += ' ورُتّب أيضًا بقاعدة أضفتها.'; }
    return { en: en, ar: ar };
  }
  var ASSUMPTIONS = [
    ['افتراض: الترتيب مبني على الأولوية التي أعطاها التقييم لكل أصل، لا على تقدير جديد للمخاطر. أصل بلا أولوية يُعامل كأقل أولوية.', 'The order starts from the priority the assessment gave each asset. It does not re-estimate risk. An asset with no priority is treated as the lowest.'],
    ['افتراض: الأصل الذي حالته «ضعيف» يُستبدل بخوارزمية كلاسيكية الآن ولا ينتظر شيئًا. الأصول بحالة «سليم» أو «PQC» أو «هجين» لا خطوات لها.', 'An asset marked weak is replaced with a classical fix now and waits for nothing. Assets marked ok, PQC or hybrid get no step.'],
    ['افتراض: الجذر والوسيط يُعرفان من الاسم أو المواقع (كلمات مثل root وintermediate وCA). إن لم يظهر أي منها تضيف الأداة خطوة «حدّد الـCA» بدل التخمين.', 'Root and intermediate certificates are recognised by keywords in the name or locations (root, intermediate, CA). If none appears, the tool adds a "find the CA" step instead of guessing.'],
    ['افتراض: التوقيع يلي تأسيس المفاتيح فقط داخل البروتوكول نفسه، ويُعرف البروتوكول من كلمات في الاسم (TLS وSSH وVPN وJWT وغيرها). توقيع بلا بروتوكول معروف لا يُربط بتأسيس مفاتيح. أصحاب الدور المجهول يُعاملون كتأسيس مفاتيح.', 'A signature follows key establishment only within the same protocol, detected from keywords in the name (TLS, SSH, VPN, JWT and others). A signature with no recognised protocol is not tied to a key-establishment step. An unknown role is treated as key establishment.'],
    ['افتراض: خطوة «تأكيد الدعم» والتوزيع على الأطراف المعتمِدة خطوتان عامتان تضيفهما الأداة. هما فحص تجريه أنت، والأداة لا تراهما في المدخلات.', 'The "confirm support" and "distribute trust" steps are generic gates the tool adds. They are checks you carry out; the tool cannot see them in the input.'],
    ['افتراض: المرحلة (wave) تعني فقط أن الخطوات لا تعتمد على بعضها. لا تعني أن لديك الفريق أو الوقت لتنفيذها معًا، ولا تحمل تواريخ.', 'A wave only means the steps in it do not depend on each other. It does not mean you have the people or time to run them together, and it carries no dates.'],
    ['افتراض: المالك يُؤخذ من قواعد الملكية التي تكتبها أنت (نوع الأصل أو نوع الخطوة أو * للجميع). الأداة لا تعرف فرقك ولا تُخمّن مالكًا؛ الخطوة بلا قاعدة تظهر «بلا مالك» ولا تُنسب لأحد.', 'Owners come only from the ownership rules you type (by asset type, by step kind, or * for everything). The tool does not know your teams and never guesses an owner: a step with no matching rule shows as unassigned.'],
    ['افتراض: قائمة «تم» تُقارَن بالخطوات عبر مفتاح ثابت لكل خطوة (النوع + الأصل + البروتوكول) لا عبر رقم الخطوة، فتبقى صحيحة بعد إعادة الترتيب. الخطوة التي تختفي من المسح التالي لا تُحذف من القائمة؛ تُعرض كـ«منجزة وخارج الخطة».', 'The done list is matched to steps by a stable per-step key (kind + asset + protocol), not by step number, so it survives re-ordering. A step that disappears from the next scan is not dropped from the list; it is shown as completed and outside the current plan.'],
    ['افتراض: «المسار الحرج» هو أطول سلسلة تبعيات بمجموع أيام العمل المقدّرة، وهو حد أدنى وليس جدولًا زمنيًا: لا يعرف عدد العاملين ولا التوازي ولا الانتظار. الخطوات بلا تقدير أيام لا تدخل في المجموع.', 'The critical path is the longest dependency chain by summed effort estimates. It is a floor, not a schedule: it knows nothing about headcount, parallel capacity or waiting. Steps with no effort estimate do not add to it.'],
    ['حد: «بصمة الخطة» بصمة تعريف لا توقيع. تغيّر أي خطوة أو أي خطوة منجزة يغيّر البصمة، فتفيد في مقارنة نسختين، ولا تثبت من أنتجها ولا تمنع التعديل.', 'The plan fingerprint is an identity check, not a signature. Any change to a step or to the done list changes it, which makes two copies comparable; it does not prove who produced a copy and does not stop edits.'],
    ['حد: الأداة لا تعرف تبعيات تطبيقاتك أو مورّديك أو فترات التغيير. أضف ما تعرفه في قواعدك الخاصة. هذه أداة ترتيب مساعدة، وليست جدولًا زمنيًا ولا تدقيقًا ولا حكمًا بالامتثال.', 'The tool does not know your applications, vendors or change windows. Add what you know as your own rules. This is an ordering aid, not a schedule, an audit or a compliance finding.']
  ];

  var api = { VERSION: VERSION, parseInput: parseInput, parseCSV: parseCSV, buildPlan: buildPlan, verify: verify, toCSV: toCSV, toJSON: toJSON, csvCell: csvCell, reasonText: reasonText, actionName: actionName, kindOf: kindOf, groupOf: groupOf, parseOwners: parseOwners, ownerFor: ownerFor, stepKey: stepKey, sha256Hex: sha256Hex, planFingerprint: planFingerprint, diffPlans: diffPlans, ASSUMPTIONS: ASSUMPTIONS, KIND_EN: KIND_EN, KIND_AR: KIND_AR };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.TahsinMigrationPlan = api;
})(typeof window !== 'undefined' ? window : globalThis);
