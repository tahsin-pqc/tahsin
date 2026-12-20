// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Scan diff: compares two scans in the browser. It reuses the assessment tool's parsers and priority
// engine (src/*.js, PQCM.analyze.analyze) and adds only the comparison. No network, no storage.
(function () {
  'use strict';
  var M = window.PQCM, esc = M.util.esc, $ = function (id) { return document.getElementById(id); };
  var MAX_FILE = 32 * 1024 * 1024, ROWS = 500;
  // The language layer owns the switch, the stored choice, <html lang/dir> and the title. This page
  // only follows it: L is the active code, and a change re-renders what this page draws itself.
  var L = (window.TahsinI18n && TahsinI18n.lang()) || 'ar';
  // The option labels live here, not in attributes: the language layer rewrote the old data-ar/data-en pair
  // into tooltip keys, which left every option empty.
  var VF = { changed: ['كل ما تغيّر', 'Everything that changed'], '': ['الكل', 'All'], improved: ['تحسّن', 'Improved'], regressed: ['تراجع', 'Regressed'], new: ['جديد', 'New'], gone: ['اختفى', 'Gone'], unchanged: ['بلا تغيير', 'Unchanged'] };
  function setLang(x) {
    L = x;
    Array.prototype.forEach.call(document.querySelectorAll('#vf option'), function (o) { var t = VF[o.value]; o.textContent = t ? t[x === 'ar' ? 0 : 1] : o.textContent; });
  }
  setLang(L);
  window.addEventListener('tahsin:lang', function (e) { setLang(e.detail.lang); if (D) render(); });

  function bi(ar, en) { return '<span class="ar">' + esc(ar) + '</span><span class="en">' + esc(en) + '</span>'; }
  var SCORE = { P0: 6, P1: 5, P2: 4, P3: 3, R: 2, none: 1, M: 0 };
  var PRNAME = { P0: ['P0', 'P0'], P1: ['P1', 'P1'], P2: ['P2', 'P2'], P3: ['P3', 'P3'], R: ['للمراجعة', 'Review'], none: ['سليم', 'Fine'], M: ['هجين/مقاوم', 'PQC/hybrid'] };
  var PCLS = { P0: 'p1', P1: 'p1', P2: 'p2', P3: 'p3', R: 'p4', none: 'p4', M: 'p4' };
  var risk = function (pr) { return SCORE[pr] >= 3 ? SCORE[pr] : 0; };
  var sc = function (pr) { return SCORE[pr] == null ? 1 : SCORE[pr]; };
  function prPill(pr) { var n = PRNAME[pr] || [pr, pr]; return '<span class="pill ' + (PCLS[pr] || 'p4') + '">' + (pr[0] === 'P' ? esc(pr) : bi(n[0], n[1])) + '</span>'; }
  var VD = { improved: ['تحسّن', 'Improved'], regressed: ['تراجع', 'Regressed'], new: ['جديد', 'New'], gone: ['اختفى', 'Gone'], unchanged: ['بلا تغيير', 'Unchanged'] };
  function vdPill(v) { return '<span class="vd ' + v + '">' + bi(VD[v][0], VD[v][1]) + '</span>'; }

  // ---- reading one side ----
  function run(text) {
    // This page holds its own fixed assumptions for both sides of the comparison, so a change in
    // priority comes from the data and not from the settings. They are this page's choice, not the
    // tool's editable default (src/core.js DEFAULTS), and the page says so under Assumptions.
    var r = M.analyze.analyze({ Z: 10, Y: 5, sources: [{ label: 'scan', text: text }] });
    var assets = new Map(), algos = new Map();
    r.items.forEach(function (it) {
      var w = String(it.where || '').trim(), key = w ? 'w:' + w.toLowerCase() : 'i:' + String(it.text).toLowerCase();
      var a = assets.get(key); if (!a) { a = { name: w || it.text, entries: new Map() }; assets.set(key, a); }
      var ek = String(it.text).toLowerCase();
      if (!a.entries.has(ek)) a.entries.set(ek, { text: it.text, pr: it.pr, status: it.status });
      var rules = (it.rules && it.rules.length) ? it.rules.map(function (x) { return x.name || x.id; }) : ['\u0000other'];
      rules.forEach(function (n) {
        var g = algos.get(n); if (!g) { g = new Map(); algos.set(n, g); }
        g.set(key + '|' + ek, it.pr);
      });
    });
    assets.forEach(function (a) {
      var worst = 'M', riskSum = 0, first = true;
      a.entries.forEach(function (e) { if (first || sc(e.pr) > sc(worst)) worst = e.pr; first = false; riskSum += risk(e.pr); });
      a.worst = worst; a.riskSum = riskSum;
    });
    // Count what was read against what the input held. A scan cut at the parser cap must not be
    // compared as if it were complete: the hosts that fell off would show as new or gone.
    var codes = (r.issues || []).map(function (i) { return i.code; });
    var cut = codes.indexOf('truncated') >= 0 || codes.indexOf('total-truncated') >= 0;
    var lines = String(text).split('\n').filter(function (l) { return l.trim(); }).length;
    return { r: r, assets: assets, algos: algos, mode: (r.srcInfo[0] && r.srcInfo[0].mode) || '', n: r.items.length, codes: codes, cut: cut, lines: lines };
  }

  // ---- the comparison ----
  function diff(A, B) {
    var rows = [], cnt = { improved: 0, regressed: 0, new: 0, gone: 0, unchanged: 0 }, newRisky = 0;
    var keys = new Set(); A.assets.forEach(function (_, k) { keys.add(k); }); B.assets.forEach(function (_, k) { keys.add(k); });
    keys.forEach(function (k) {
      var a = A.assets.get(k), b = B.assets.get(k), row = { name: (b || a).name, from: a ? a.worst : null, to: b ? b.worst : null, changes: [] };
      if (!a) { row.v = 'new'; if (b.riskSum) newRisky++; }
      else if (!b) row.v = 'gone';
      else if (sc(b.worst) !== sc(a.worst)) row.v = sc(b.worst) < sc(a.worst) ? 'improved' : 'regressed';
      else if (b.riskSum !== a.riskSum) row.v = b.riskSum < a.riskSum ? 'improved' : 'regressed';
      else row.v = 'unchanged';
      var ea = a ? a.entries : new Map(), eb = b ? b.entries : new Map();
      ea.forEach(function (e, ek) { var o = eb.get(ek); if (!o) row.changes.push(['-', e.text, e.pr, '']); else if (o.pr !== e.pr) row.changes.push(['~', e.text, e.pr, o.pr]); });
      eb.forEach(function (e, ek) { if (!ea.has(ek)) row.changes.push(['+', e.text, '', e.pr]); });
      if (row.v === 'unchanged' && row.changes.length) row.note = true;
      cnt[row.v]++; rows.push(row);
    });
    var ord = { regressed: 0, new: 1, improved: 2, gone: 3, unchanged: 4 };
    rows.sort(function (x, y) { return ord[x.v] - ord[y.v] || (sc(y.to == null ? y.from : y.to) - sc(x.to == null ? x.from : x.to)) || String(x.name).localeCompare(String(y.name)); });
    // per algorithm
    var names = new Set(); A.algos.forEach(function (_, n) { names.add(n); }); B.algos.forEach(function (_, n) { names.add(n); });
    var grows = [];
    names.forEach(function (n) {
      var ga = A.algos.get(n) || new Map(), gb = B.algos.get(n) || new Map(), ra = 0, rb = 0, na = 0, nb = 0, wa = null, wb = null;
      ga.forEach(function (pr) { ra += risk(pr); if (risk(pr)) { na++; if (wa == null || sc(pr) > sc(wa)) wa = pr; } });
      gb.forEach(function (pr) { rb += risk(pr); if (risk(pr)) { nb++; if (wb == null || sc(pr) > sc(wb)) wb = pr; } });
      grows.push({ name: n, ea: ga.size, eb: gb.size, na: na, nb: nb, wa: wa, wb: wb, v: rb < ra ? 'improved' : rb > ra ? 'regressed' : (!ga.size ? 'new' : !gb.size ? 'gone' : 'unchanged'), ra: ra, rb: rb });
    });
    grows.sort(function (x, y) { return Math.abs(y.rb - y.ra) - Math.abs(x.rb - x.ra) || (y.rb + y.ra) - (x.rb + x.ra) || x.name.localeCompare(y.name); });
    var rsA = 0, rsB = 0; A.assets.forEach(function (a) { a.entries.forEach(function (e) { if (risk(e.pr)) rsA++; }); }); B.assets.forEach(function (a) { a.entries.forEach(function (e) { if (risk(e.pr)) rsB++; }); });
    return { rows: rows, grows: grows, cnt: cnt, newRisky: newRisky, riskA: rsA, riskB: rsB, nA: A.assets.size, nB: B.assets.size };
  }

  // ---- rendering ----
  var D = null, SA = null, SB = null, sampleMode = false;
  // Parser notes in words. A code this page does not know is shown as the code itself, not guessed at.
  var NOTE = {
    'truncated': ['اقتُطع عند الحد الأقصى للمحلل (20,000 بند).', 'Cut at the parser limit (20,000 entries).'],
    'total-truncated': ['اقتُطع لأن مجموع البنود بلغ الحد الأقصى.', 'Cut because the total entry count hit the limit.'],
    'plain-lines-merged': ['سطور قائمة عادية دُمجت مع قراءة مخرجات الماسح حتى لا يسقط أصل.', 'Plain list lines were merged with the scanner reading so no asset is dropped.'],
    'unrecognised-lines-ignored': ['سطور لا تسمّي خوارزمية معروفة تُركت خارج الحساب.', 'Lines naming no recognised algorithm were left out.'],
    'bidi-stripped': ['أُزيلت محارف تحكّم بالاتجاه أو محارف غير مرئية من الأسماء والمواقع.', 'Direction-control or invisible characters were removed from names and locations.'],
    'no-recognised-algorithm': ['لم يُعرف أي اسم خوارزمية في هذا المصدر.', 'No algorithm name was recognised in this source.'],
    'binary-input': ['المدخل يبدو بيانات ثنائية لا نصًا مقروءًا.', 'The input looks like binary data, not readable text.'],
    'line-too-long': ['سطر واحد أطول من الحد (16 ميغابايت).', 'One line is longer than the limit (16 MB).'],
    'too-large': ['النص أكبر من حد القراءة.', 'The text is over the read limit.'],
    'invalid-json': ['JSON غير صالح.', 'Invalid JSON.'],
    'not-cyclonedx': ['JSON ليس ملف CycloneDX.', 'The JSON is not a CycloneDX file.'],
    'xml-doctype': ['XML فيه DOCTYPE أو ENTITY، ورُفض للأمان.', 'The XML carries DOCTYPE or ENTITY and was refused for safety.'],
    'no-assets': ['لا أصول تشفير في هذا المصدر.', 'No cryptographic assets in this source.'],
    'spec-version': ['إصدار CycloneDX غير مختبر؛ قُرئ بأفضل جهد.', 'Untested CycloneDX version, read on a best-effort basis.']
  };
  function noteText(c) { var k = String(c).split(':')[0], t = NOTE[k]; return t ? (L === 'ar' ? t[0] : t[1]) : String(c); }
  var algoLabel = function (n) { return n === '\u0000other' ? bi('بلا قاعدة مطابقة', 'No rule matched') : '<span dir="ltr">' + esc(n) + '</span>'; };
  // 'none' and 'M' are the engine's codes, not words: a reader gets the label.
  var PRLBL = { P0: ['P0', 'P0'], P1: ['P1', 'P1'], P2: ['P2', 'P2'], P3: ['P3', 'P3'], R: ['للمراجعة', 'Review'], none: ['سليم', 'OK'], M: ['هجين أو مقاوم', 'PQC or hybrid'] };
  function prText(pr, lang) { var n = PRLBL[pr]; return n ? n[lang === 'ar' ? 0 : 1] : String(pr == null ? '' : pr); }
  function chgHtml(ch) {
    if (!ch.length) return '<span class="muted">—</span>';
    var out = ch.slice(0, 6).map(function (c) {
      if (c[0] === '+') return '<li class="p">+ ' + esc(c[1]) + ' · ' + esc(prText(c[3], L)) + '</li>';
      if (c[0] === '-') return '<li class="m">− ' + esc(c[1]) + ' · ' + esc(prText(c[2], L)) + '</li>';
      return '<li class="t">~ ' + esc(c[1]) + ' · ' + esc(prText(c[2], L)) + ' → ' + esc(prText(c[3], L)) + '</li>';
    }).join('');
    if (ch.length > 6) out += '<li class="t">… +' + (ch.length - 6) + '</li>';
    return '<ul class="chg">' + out + '</ul>';
  }
  function kpi(cls, ar, en, n, uAr, uEn) { return '<div class="kpi ' + cls + '"><span class="k">' + bi(ar, en) + '</span><b>' + n + '</b><span class="u">' + bi(uAr, uEn) + '</span></div>'; }
  function renderAssets() {
    var f = $('vf').value, rows = D.rows.filter(function (r) { return !f || (f === 'changed' ? r.v !== 'unchanged' : r.v === f); });
    var shown = rows.slice(0, ROWS);
    $('arows').innerHTML = shown.length ? shown.map(function (r) {
      var pr = r.from && r.to ? (r.from === r.to ? prPill(r.to) : prPill(r.from) + ' <span class="arrow">→</span> ' + prPill(r.to)) : prPill(r.to || r.from);
      return '<tr><td class="tx" data-l="' + (L === 'ar' ? 'الأصل' : 'Asset') + '"><span dir="ltr">' + esc(r.name) + '</span></td><td data-l="' + (L === 'ar' ? 'الحكم' : 'Verdict') + '">' + vdPill(r.v) + '</td><td class="pc" data-l="' + (L === 'ar' ? 'الأولوية' : 'Priority') + '">' + pr + '</td><td class="ch2" data-l="' + (L === 'ar' ? 'ما تغيّر' : 'What changed') + '">' + chgHtml(r.changes) + (r.note ? '<div class="muted">' + bi('نفس الأسوأ ونفس عدد البنود الخطرة، مع اختلاف في البنود.', 'Same worst priority and same risky count, but the entries differ.') + '</div>' : '') + '</td></tr>';
    }).join('') : '<tr><td colspan="4" class="empty">' + bi('لا أصول بهذا الحكم.', 'No assets with this verdict.') + '</td></tr>';
    $('acount').innerHTML = bi('يُعرض ' + shown.length + ' من ' + rows.length + (rows.length > ROWS ? ' (الحد الأقصى للعرض ' + ROWS + '، والتنزيل CSV يحوي الكل)' : ''), 'Showing ' + shown.length + ' of ' + rows.length + (rows.length > ROWS ? ' (display capped at ' + ROWS + '; the CSV has all)' : ''));
  }
  function render() {
    var c = D.cnt;
    $('kpis').innerHTML =
      kpi('good', 'تحسّنت', 'Improved', c.improved, 'أصول أقل خطرًا', 'assets with less risk') +
      kpi(c.regressed ? 'hot' : '', 'تراجعت', 'Regressed', c.regressed, 'أصول أكثر خطرًا', 'assets with more risk') +
      kpi(D.newRisky ? 'hot' : '', 'جديدة', 'New', c.new, D.newRisky + ' منها فيها بنود خطرة', D.newRisky + ' with risky entries') +
      kpi('', 'اختفت', 'Gone', c.gone, 'لم يعد الماسح يذكرها', 'no longer reported') +
      kpi('', 'بلا تغيير', 'Unchanged', c.unchanged, D.nA + ' أصلًا قبل، ' + D.nB + ' بعد', 'of ' + D.nA + ' before, ' + D.nB + ' after') +
      kpi(D.riskB > D.riskA ? 'hot' : D.riskB < D.riskA ? 'good' : '', 'بنود تحتاج إجراء', 'Entries needing action', '<span class="arrow">' + D.riskA + ' → ' + D.riskB + '</span>', 'P0–P3، قبل ثم بعد', 'P0–P3, before then after');
    $('sumNote').innerHTML = bi('الفحص القديم: ' + SA.n + ' بندًا من ' + SA.lines + ' سطرًا (' + modeAr(SA.mode) + '). الفحص الجديد: ' + SB.n + ' بندًا من ' + SB.lines + ' سطرًا (' + modeAr(SB.mode) + ').', 'Earlier scan: ' + SA.n + ' entries from ' + SA.lines + ' lines (' + SA.mode + '). Later scan: ' + SB.n + ' entries from ' + SB.lines + ' lines (' + SB.mode + ').');
    var w = [];
    [['أ', 'Earlier', SA], ['ب', 'Later', SB]].forEach(function (p) {
      var iss = p[2].r.issues || [];
      var side = p[0] === 'أ' ? ['القديم', 'earlier'] : ['الجديد', 'later'];
      if (p[2].cut) w.push('<div class="warn"><b>' + bi('الفحص ' + side[0] + ': اقتُطع عند حد المحلل', side[1] + ' scan: cut at the parser limit') + '</b>' + bi('قُرئ ' + p[2].n + ' بندًا من ' + p[2].lines + ' سطرًا فقط، لأن الملف بلغ الحد الأقصى (20,000 بند). ما بعد الحد ليس في هذه المقارنة، فالمضيفات التي سقطت ستظهر جديدة أو مختفية بلا سبب. قسّم الملف وقارن على دفعات.', 'Only ' + p[2].n + ' entries were read from ' + p[2].lines + ' lines, because the file hit the parser cap (20,000 entries). What is past the cap is not in this comparison, so hosts that fell off will look new or gone. Split the file and compare it in parts.') + '</div>');
      else if (p[2].mode === 'scan' && p[2].lines > p[2].n + 20) w.push('<div class="warn"><b>' + bi('الفحص ' + side[0] + ': سطور بلا بند', side[1] + ' scan: lines with no entry') + '</b>' + bi('من ' + p[2].lines + ' سطرًا غير فارغ قُرئ ' + p[2].n + ' بندًا. بقية السطور لا تسمّي خوارزمية معروفة، فلا تدخل المقارنة ولا تُخمَّن.', p[2].lines + ' non-empty lines gave ' + p[2].n + ' entries. The rest name no recognised algorithm, so they are not compared and nothing is guessed.') + '</div>');
      if (iss.length) w.push('<div class="warn"><b>' + bi('الفحص ' + (p[0] === 'أ' ? 'القديم' : 'الجديد') + ': ملاحظات من المحلل', p[1] + ' scan: notes from the parser') + '</b><ul class="pn">' + iss.map(function (i) { return '<li>' + esc(noteText(i.code)) + '</li>'; }).join('') + '</ul></div>');
    });
    if (SA.mode === SB.mode && SA.lines > 0 && SB.lines * 5 < SA.lines * 3) w.push('<div class="warn"><b>' + bi('الفحص الجديد أقصر بكثير', 'The later scan is much shorter') + '</b>' + bi('الفحص الجديد فيه ' + SB.lines + ' سطرًا مقابل ' + SA.lines + ' في القديم. إن كان الملف مقطوعًا أو ناقصًا، فالمضيفات التي سقطت ستظهر مختفية، وأي عودة لها ستظهر جديدة. تحقّق من الملف قبل الاعتماد على صفوف «اختفت».', 'The later scan has ' + SB.lines + ' lines against ' + SA.lines + ' earlier. If the file was cut or is incomplete, hosts that fell off show as gone and any return shows as new. Check the file before relying on the "gone" rows.') + '</div>');
    if (SA.mode !== SB.mode) w.push('<div class="warn"><b>' + bi('صيغتان مختلفتان', 'Different formats') + '</b>' + bi('الفحصان بصيغتين مختلفتين، فقد تختلف أسماء المواقع وتظهر أصول كثيرة جديدة ومختفية بلا سبب حقيقي.', 'The two scans are in different formats, so location names may differ and many assets can show as new and gone for no real reason.') + '</div>');
    $('warns').innerHTML = w.join('');
    $('sampleNote').hidden = !sampleMode;
    renderAssets();
    $('grows').innerHTML = D.grows.length ? D.grows.map(function (g) {
      var lab = function (k) { return L === 'ar' ? k[0] : k[1]; };
      return '<tr><td data-l="' + lab(['الخوارزمية', 'Algorithm']) + '">' + algoLabel(g.name) + '</td><td data-l="' + lab(['البنود', 'Entries']) + '"><span class="arrow">' + g.ea + ' → ' + g.eb + '</span></td><td data-l="' + lab(['تحتاج إجراء', 'Needing action']) + '"><span class="arrow">' + g.na + ' → ' + g.nb + '</span></td><td data-l="' + lab(['الأسوأ', 'Worst']) + '">' + (g.wa || g.wb ? (g.wa ? prPill(g.wa) : '—') + ' <span class="arrow">→</span> ' + (g.wb ? prPill(g.wb) : '—') : '—') + '</td><td data-l="' + lab(['الحكم', 'Verdict']) + '">' + vdPill(g.v) + '</td></tr>';
    }).join('') : '<tr><td colspan="5" class="empty">' + bi('لا بنود.', 'No entries.') + '</td></tr>';
    ['summary', 'assets', 'algos'].forEach(function (id) { $(id).hidden = false; });
  }
  function modeAr(m) { return { 'nmap-xml': 'nmap XML', 'x509-pem': 'X.509 PEM', cbom: 'CBOM', scan: 'نص' }[m] || m; }

  // ---- inputs ----
  // A chosen file is read into the textarea and nothing else: there is no separate file parser, and the same
  // run() reads the textarea whichever way the text arrived. So the file route is the paste route, with the
  // same escaping and the same limits, and a change here that parsed files on its own would create a second,
  // unshared path. Checked 2026-12-20 by driving the input with a hostile CycloneDX file: the page read it,
  // the compare ran, and the payload arrived as text only.
  function setInfo(k, ar, en, err) { var e = $('i' + k); e.className = 'info' + (err ? ' err' : ''); e.innerHTML = bi(ar, en); }
  ['a', 'b'].forEach(function (k) {
    $('f' + k).addEventListener('change', function (ev) {
      var f = ev.target.files && ev.target.files[0]; if (!f) return;
      if (f.size > MAX_FILE) { setInfo(k, 'الملف أكبر من ' + Math.round(MAX_FILE / 1048576) + ' ميغابايت.', 'The file is larger than ' + Math.round(MAX_FILE / 1048576) + ' MB.', true); return; }
      var rd = new FileReader();
      rd.onload = function () { $('t' + k).value = String(rd.result); sampleMode = false; setInfo(k, 'قُرئ الملف ' + f.name + ' (' + f.size + ' بايت).', 'Read ' + f.name + ' (' + f.size + ' bytes).'); };
      rd.onerror = function () { setInfo(k, 'تعذّرت قراءة الملف.', 'Could not read the file.', true); };
      rd.readAsText(f); ev.target.value = '';
    });
    $('x' + k).onclick = function () { $('t' + k).value = ''; $('i' + k).textContent = ''; sampleMode = false; };
    $('t' + k).addEventListener('input', function () { sampleMode = false; });
  });
  function goInfo(ar, en) { $('gi').className = 'info err'; $('gi').innerHTML = bi(ar, en); }
  function compare() {
    var ta = $('ta').value, tb = $('tb').value; $('gi').textContent = ''; $('gi').className = 'info';
    if (!ta.trim() || !tb.trim()) { goInfo('الصق الفحصين أو اختر ملفين أولًا.', 'Paste both scans or pick two files first.'); return; }
    try { SA = run(ta); SB = run(tb); } catch (e) { goInfo('تعذّرت قراءة أحد الفحصين.', 'One of the scans could not be read.'); return; }
    if (!SA.n || !SB.n) { goInfo('لم يجد المحلل أي بند تشفير في ' + (!SA.n ? 'الفحص القديم' : 'الفحص الجديد') + '. تأكد من الصيغة.', 'The parser found no cryptographic entries in the ' + (!SA.n ? 'earlier' : 'later') + ' scan. Check the format.'); $('summary').hidden = $('assets').hidden = $('algos').hidden = true; return; }
    D = diff(SA, SB); render();
    $('summary').scrollIntoView({ behavior: 'smooth', block: 'start' });
  }
  $('go').onclick = compare;
  $('vf').addEventListener('change', function () { if (D) renderAssets(); });
  Array.prototype.forEach.call(document.querySelectorAll('.lang button'), function (b) { b.addEventListener('click', function () { if (D) render(); }); });

  // ---- sample pair (labelled as a sample; documentation addresses 192.0.2.x) ----
  function nm(hosts) {
    return '<?xml version="1.0"?>\n<nmaprun scanner="nmap" version="7.94"><!-- sample -->\n' + hosts.map(function (h) {
      return '<host><status state="up"/><address addr="' + h[0] + '" addrtype="ipv4"/><ports><port protocol="tcp" portid="443"><state state="open"/><service name="http" tunnel="ssl"/><script id="ssl-enum-ciphers" output="...">\n' +
        h[1].map(function (p) { return '<table key="' + p[0] + '"><table key="ciphers">' + p[1].map(function (n) { return '<table><elem key="name">' + n + '</elem><elem key="strength">A</elem></table>'; }).join('') + '</table></table>'; }).join('\n') + '\n</script></port></ports></host>';
    }).join('\n') + '\n</nmaprun>\n';
  }
  var G = 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256', T3 = 'TLS_RSA_WITH_3DES_EDE_CBC_SHA', CBC = 'TLS_RSA_WITH_AES_128_CBC_SHA', ES = 'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384', A3 = 'TLS_AES_256_GCM_SHA384';
  $('demo').onclick = function () {
    $('ta').value = nm([['192.0.2.10', [['TLSv1.2', [G, T3]], ['TLSv1.0', [T3]]]], ['192.0.2.20', [['TLSv1.2', [G, CBC]]]], ['192.0.2.30', [['TLSv1.3', [A3]]]], ['192.0.2.50', [['TLSv1.2', [G]]]]]);
    $('tb').value = nm([['192.0.2.10', [['TLSv1.2', [G]]]], ['192.0.2.20', [['TLSv1.2', [G, CBC]], ['TLSv1.0', [T3]]]], ['192.0.2.30', [['TLSv1.3', [A3]]]], ['192.0.2.40', [['TLSv1.2', [ES]]]]]);
    setInfo('a', 'عيّنة نموذجية: nmap XML بعناوين التوثيق 192.0.2.x.', 'Sample: nmap XML with documentation addresses 192.0.2.x.');
    setInfo('b', 'عيّنة نموذجية: المضيف 10 أُصلح، والمضيف 20 تراجع، و40 جديد، و50 اختفى.', 'Sample: host 10 was fixed, host 20 regressed, 40 is new, 50 is gone.');
    sampleMode = true; compare();
  };

  // ---- CSV (all rows, formula-safe) ----
  function cell(s) { s = String(s == null ? '' : s); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return '"' + s.replace(/"/g, '""') + '"'; }
  $('csv').onclick = function () {
    if (!D) return;
    var lines = [['level', 'name', 'verdict', 'priority_before', 'priority_after', 'changes'].map(cell).join(',')];
    D.rows.forEach(function (r) { lines.push(['asset', r.name, r.v, prText(r.from, 'en'), prText(r.to, 'en'), r.changes.map(function (c) { return c[0] === '+' ? 'added ' + c[1] + ' (' + (prText(c[3], 'en') || '-') + ')' : c[0] === '-' ? 'removed ' + c[1] + ' (' + (prText(c[2], 'en') || '-') + ')' : 'changed ' + c[1] + ' (' + (prText(c[2], 'en') || '-') + ' to ' + (prText(c[3], 'en') || '-') + ')'; }).join(' | ')].map(cell).join(',')); });
    D.grows.forEach(function (g) { lines.push(['algorithm', g.name === '\u0000other' ? 'no rule matched' : g.name, g.v, g.wa || '', g.wb || '', 'entries ' + g.ea + '>' + g.eb + '; needing action ' + g.na + '>' + g.nb].map(cell).join(',')); });
    var blob = new Blob(['\ufeff' + lines.join('\r\n') + '\r\n'], { type: 'text/csv;charset=utf-8' }), a = document.createElement('a');
    a.href = URL.createObjectURL(blob); a.download = 'tahsin-scan-diff.csv'; document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000);
  };
  window.__scanDiff = { run: run, diff: diff };
})();
