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
    return rows;
  }
  function num(v) { var n = parseFloat(v); return isFinite(n) ? n : null; }
  function normRow(o) {
    var asset = String(o.asset == null ? '' : o.asset).trim();
    if (!asset) return null;
    var why = o.priority_reason;
    if (Array.isArray(why)) why = why[0];
    return {
      asset: asset,
      type: String(o.type || '').toLowerCase(),
      family: String(o.family || '').toLowerCase(),
      status: String(o.status || '').toLowerCase(),
      role: String(o.usage_role || o.role || '').toLowerCase(),
      source: String(o.source || ''),
      locations: Array.isArray(o.locations) ? o.locations.join(' | ') : String(o.locations || ''),
      priority: String(o.priority || '').toUpperCase().trim(),
      days: num(o.effort_person_days),
      year: num(o.exposure_year),
      why: why ? String(why) : ''
    };
  }
  // Accepts the assessment's JSON export, or its CSV export. Returns {rows, error}.
  function parseInput(text) {
    text = String(text || '').trim();
    if (!text) return { rows: [], error: 'empty' };
    var rows = [];
    if (text[0] === '{' || text[0] === '[') {
      var j;
      try { j = JSON.parse(text); } catch (e) { return { rows: [], error: 'json' }; }
      var arr = Array.isArray(j) ? j : j && j.assets;
      if (!Array.isArray(arr)) return { rows: [], error: 'shape' };
      arr.forEach(function (o) { if (o && typeof o === 'object') { var r = normRow(o); if (r) rows.push(r); } });
    } else {
      var t = parseCSV(text);
      if (t.length < 2) return { rows: [], error: 'shape' };
      var head = t[0].map(function (h) { return h.trim().toLowerCase(); });
      if (head.indexOf('asset') < 0 || head.indexOf('priority') < 0) return { rows: [], error: 'cols' };
      t.slice(1).forEach(function (cells) {
        var o = {}; head.forEach(function (h, k) { o[h] = cells[k]; });
        var r = normRow(o); if (r) rows.push(r);
      });
    }
    if (!rows.length) return { rows: [], error: 'shape' };
    return { rows: rows, error: null };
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
  function ruleKey(s) { return String(s).trim().toLowerCase(); }
  function parseRules(text) {
    var out = [];
    String(text || '').split(/\r?\n/).forEach(function (ln, i) {
      ln = ln.trim(); if (!ln || ln[0] === '#') return;
      var m = ln.split(/\s*>\s*/);
      if (m.length !== 2 || !m[0] || !m[1]) out.push({ line: i + 1, bad: true, text: ln });
      else out.push({ line: i + 1, a: ruleKey(m[0]), b: ruleKey(m[1]), text: ln });
    });
    return out;
  }

  function buildPlan(rows, rulesText) {
    var nodes = [], skipped = [], i;
    function add(n) { n.id = nodes.length; n.deps = []; nodes.push(n); return n; }

    var classified = rows.map(function (r) { return { r: r, kind: kindOf(r), group: groupOf(r) }; });
    var pq = classified.filter(function (c) { return c.kind === 'ca' || c.kind === 'kex' || c.kind === 'sig'; });
    var needGate = pq.length > 0;
    var gate = needGate ? add({ kind: 'gate', rank: null, label: 'G0' }) : null;

    var cas = [], kexs = [], sigs = [], others = [];
    classified.forEach(function (c) {
      if (c.kind === 'none') { skipped.push(c.r); return; }
      var n = add({ kind: c.kind, r: c.r, group: c.group, rank: rankOf(c.r.priority), own: rankOf(c.r.priority), year: c.r.year });
      if (c.kind === 'ca') cas.push(n); else if (c.kind === 'kex') kexs.push(n); else if (c.kind === 'sig') sigs.push(n); else others.push(n);
    });

    var synthCA = null;
    function isCert(n) { return /certificate|cert/.test(n.r.type); }
    var certSigs = sigs.filter(isCert);
    if (!cas.length && certSigs.length) synthCA = add({ kind: 'caq', rank: null });
    var caSet = synthCA ? [synthCA] : cas;
    var trust = (certSigs.length && caSet.length) ? add({ kind: 'trust', rank: null }) : null;

    function dep(n, d) { if (d && n.deps.indexOf(d.id) < 0) n.deps.push(d.id); }
    caSet.forEach(function (c) { dep(c, gate); });
    // roots before the intermediates under them (only when the input shows both)
    var roots = cas.filter(function (c) { return isRoot(c.r); });
    cas.forEach(function (c) { if (!isRoot(c.r)) roots.forEach(function (rt) { dep(c, rt); }); });
    if (trust) caSet.forEach(function (c) { dep(trust, c); });
    kexs.forEach(function (k) { dep(k, gate); });
    sigs.forEach(function (s) {
      if (isCert(s)) dep(s, trust); else dep(s, gate);
      if (s.group) kexs.forEach(function (k) { if (k.group === s.group) dep(s, k); });
    });

    // user rules
    var warn = [], rules = parseRules(rulesText), customEdges = [];
    rules.forEach(function (ru) {
      if (ru.bad) { warn.push({ type: 'syntax', line: ru.line, text: ru.text }); return; }
      var A = nodes.filter(function (n) { return n.r && ruleKey(n.r.asset) === ru.a; });
      var B = nodes.filter(function (n) { return n.r && ruleKey(n.r.asset) === ru.b; });
      if (!A.length || !B.length) { warn.push({ type: 'unknown', line: ru.line, text: ru.text }); return; }
      A.forEach(function (a) { B.forEach(function (b) { if (a !== b) { dep(b, a); customEdges.push([a.id, b.id]); } }); });
    });

    // topological layers; cycle check
    var N = nodes.length, indeg = nodes.map(function (n) { return n.deps.length; }), outs = nodes.map(function () { return []; });
    nodes.forEach(function (n) { n.deps.forEach(function (d) { outs[d].push(n.id); }); });
    var depth = nodes.map(function () { return 0; }), q = [], seen = 0, tmp = indeg.slice();
    nodes.forEach(function (n) { if (!tmp[n.id]) q.push(n.id); });
    while (q.length) {
      var u = q.shift(); seen++;
      outs[u].forEach(function (v) { depth[v] = Math.max(depth[v], depth[u] + 1); if (--tmp[v] === 0) q.push(v); });
    }
    if (seen < N) {
      var stuck = nodes.filter(function (n) { return tmp[n.id] > 0 && n.r; }).map(function (n) { return n.r.asset; });
      return { error: 'cycle', cycle: stuck.slice(0, 8), warn: warn };
    }

    // effective priority: a prerequisite inherits the earliest priority among everything that needs it
    var order0 = [], t2 = indeg.slice(), qq = [];
    nodes.forEach(function (n) { if (!t2[n.id]) qq.push(n.id); });
    while (qq.length) { var x = qq.shift(); order0.push(x); outs[x].forEach(function (v) { if (--t2[v] === 0) qq.push(v); }); }
    var eff = nodes.map(function (n) { return n.rank == null ? 99 : n.rank; }), why = nodes.map(function () { return -1; });
    for (i = order0.length - 1; i >= 0; i--) {
      var id = order0[i];
      outs[id].forEach(function (v) { if (eff[v] < eff[id]) { eff[id] = eff[v]; why[id] = v; } });
    }
    nodes.forEach(function (n) { n.eff = eff[n.id]; n.pulledBy = (n.rank != null && eff[n.id] < n.rank) || n.rank == null ? why[n.id] : -1; });

    // ordered: best available (effective priority, exposure year, name) first
    var avail = [], d2 = indeg.slice(), seq = [];
    nodes.forEach(function (n) { if (!d2[n.id]) avail.push(n.id); });
    function key(a, b) {
      var A = nodes[a], B = nodes[b];
      if (A.eff !== B.eff) return A.eff - B.eff;
      if (depth[a] !== depth[b]) return depth[a] - depth[b];
      var ya = A.year == null ? 9999 : A.year, yb = B.year == null ? 9999 : B.year;
      if (ya !== yb) return ya - yb;
      return (A.r ? A.r.asset : A.kind).localeCompare(B.r ? B.r.asset : B.kind);
    }
    while (avail.length) {
      avail.sort(key);
      var pick = avail.shift(); seq.push(pick);
      outs[pick].forEach(function (v) { if (--d2[v] === 0) avail.push(v); });
    }
    var pos = {}; seq.forEach(function (id, k) { pos[id] = k + 1; });
    var steps = seq.map(function (id) {
      var n = nodes[id];
      return {
        step: pos[id], wave: depth[id] + 1, kind: n.kind, asset: n.r ? n.r.asset : '', type: n.r ? n.r.type : '', group: n.group || '',
        priority: n.rank == null ? '' : n.r.priority || prOf(n.rank), effective: n.eff >= 99 ? '' : prOf(n.eff),
        pulledForward: n.rank != null && n.eff < n.rank, pulledBy: n.pulledBy >= 0 ? pos[n.pulledBy] : null,
        prereq: n.deps.map(function (d) { return pos[d]; }).sort(function (a, b) { return a - b; }),
        days: n.r ? n.r.days : null, year: n.r ? n.r.year : null,
        custom: customEdges.some(function (e) { return e[1] === id; }),
        sameGroupKex: n.kind === 'sig' ? n.deps.some(function (d) { return nodes[d].kind === 'kex'; }) : false,
        why: n.r ? n.r.why : ''
      };
    });
    var res = { steps: steps, skipped: skipped, warn: warn, waves: steps.reduce(function (m, s) { return Math.max(m, s.wave); }, 0), links: steps.reduce(function (m, s) { return m + s.prereq.length; }, 0), error: null };
    res.violations = verify(steps);
    res.days = steps.reduce(function (a, s) { return a + (s.days || 0); }, 0);
    res.daysKnown = steps.some(function (s) { return s.days != null; });
    return res;
  }
  // Independent re-check of the finished order: every prerequisite has a smaller step number and a smaller wave.
  function verify(steps) {
    var by = {}, bad = [];
    steps.forEach(function (s) { by[s.step] = s; });
    steps.forEach(function (s) { s.prereq.forEach(function (p) { if (!(p < s.step) || !by[p] || !(by[p].wave < s.wave)) bad.push([p, s.step]); }); });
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
    var head = ['step', 'wave', 'kind', 'asset', 'type', 'protocol_group', 'priority', 'effective_priority', 'prerequisite_steps', 'reason_en', 'reason_ar', 'effort_person_days'];
    var out = [head.join(',')];
    plan.steps.forEach(function (s) {
      var rs = reasonText(s);
      out.push([s.step, s.wave, KIND_EN[s.kind], s.asset || actionName(s).en, s.type, s.group, s.priority, s.effective, s.prereq.join(' '), rs.en, rs.ar, s.days == null ? '' : s.days].map(csvCell).join(','));
    });
    return '\ufeff' + out.join('\r\n');
  }
  function toJSON(plan, sample, date, rulesText) {
    return JSON.stringify({
      tool: 'Tahsin migration plan', generated: date, sample_data: !!sample,
      note: 'Ordering aid built from the per-asset results you loaded and the stated rules. Not a schedule, an audit or a compliance finding.',
      assumptions: ASSUMPTIONS.map(function (a) { return a[1]; }),
      custom_rules: String(rulesText || '').split(/\r?\n/).map(function (x) { return x.trim(); }).filter(Boolean),
      waves: plan.waves, dependency_links: plan.links, order_check_violations: plan.violations.length,
      total_effort_person_days: plan.daysKnown ? plan.days : null,
      steps: plan.steps.map(function (s) {
        var rs = reasonText(s);
        return { step: s.step, wave: s.wave, kind: s.kind, action: actionName(s).en, asset: s.asset || null, type: s.type || null, protocol_group: s.group || null, priority: s.priority || null, effective_priority: s.effective || null, prerequisite_steps: s.prereq, effort_person_days: s.days, reason_en: rs.en, reason_ar: rs.ar };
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
      case 'sig': {
        var cert = /certificate|cert/.test(s.type), kx = s.sameGroupKex;
        en = 'Comes after ' + (cert ? 'the trust anchors are in place' : 'the support check') + (kx ? (cert ? ' and' : ' and') + ' after key establishment on the same protocol (' + s.group + ')' : '') + '. A new signature is only useful once the other side can verify it.';
        ar = 'يأتي بعد ' + (cert ? 'جاهزية مراسي الثقة' : 'فحص الدعم') + (kx ? ' وبعد تأسيس المفاتيح على البروتوكول نفسه (' + s.group + ')' : '') + '. التوقيع الجديد لا يفيد قبل أن يستطيع الطرف الآخر التحقق منه.'; break;
      }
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
    ['حد: الأداة لا تعرف تبعيات تطبيقاتك أو مورّديك أو فترات التغيير. أضف ما تعرفه في قواعدك الخاصة. هذه أداة ترتيب مساعدة، وليست جدولًا زمنيًا ولا تدقيقًا ولا حكمًا بالامتثال.', 'The tool does not know your applications, vendors or change windows. Add what you know as your own rules. This is an ordering aid, not a schedule, an audit or a compliance finding.']
  ];

  var api = { parseInput: parseInput, parseCSV: parseCSV, buildPlan: buildPlan, verify: verify, toCSV: toCSV, toJSON: toJSON, csvCell: csvCell, reasonText: reasonText, actionName: actionName, kindOf: kindOf, groupOf: groupOf, ASSUMPTIONS: ASSUMPTIONS, KIND_EN: KIND_EN, KIND_AR: KIND_AR };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.TahsinMigrationPlan = api;
})(typeof window !== 'undefined' ? window : globalThis);
