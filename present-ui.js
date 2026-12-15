// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Presenter dashboard: the page logic. It opens a sealed set (or plain signed reports), verifies each
// signature with present-core.js, and draws what the report says. Every string that comes out of a
// report is escaped before it reaches the page: a report is data, never markup.
var $ = function (id) { return document.getElementById(id); };
function esc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); }
function B(ar, en) { return '<span class="ar">' + esc(ar) + '</span><span class="en">' + esc(en) + '</span>'; }
function setMsg(el, kind, ar, en) { el.className = 'msg ' + kind; el.innerHTML = B(ar, en); el.hidden = false; }
function dl(name, text, mime) {
  var a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([text], { type: mime || 'application/json' }));
  a.download = name; document.body.appendChild(a); a.click(); a.remove(); setTimeout(function () { URL.revokeObjectURL(a.href); }, 4000);
}
function readText(file, cb) {
  var r = new FileReader();
  r.onload = function () { cb(String(r.result)); };
  r.onerror = function () { cb(null); };
  r.readAsText(file);
}
var P = window.TahsinPresent;
var S = { items: [], cur: 0, base: 0, cmp: 1, filter: 'all', pass: '', consent: [] };

function num(n, d) { return (typeof n === 'number' && isFinite(n)) ? (d != null ? n.toFixed(d) : String(n)) : '—'; }
function pct(n) { return typeof n === 'number' && isFinite(n) ? n + '%' : '—'; }
function short(fp) { return fp ? fp.slice(0, 12) + '…' : '—'; }
function host(item) { return (item.sum.entries && item.sum.entries[0]) || '—'; }
function day(iso) { return iso ? String(iso).slice(0, 10) : '—'; }

// ---------------- opening ----------------
async function ingest(docs) {
  var out = [];
  for (var i = 0; i < docs.length; i++) {
    var p = P.parse(JSON.stringify(docs[i]));
    if (!p.ok) return { error: p.error };
    out.push({ doc: p.doc, ver: p.version, verNote: p.version_note, v: await P.verify(p.doc), sum: P.summarize(p.doc.report), fp: await P.fingerprint(p.doc.report) });
  }
  return { items: out };
}
async function openSealed(text, pass) {
  var d;
  try { d = JSON.parse(text); } catch (e) { throw new Error('json'); }
  if (!d || d.format !== P.SEAL) throw new Error('not-sealed');
  var payload = await P.open(d, pass); // throws on a wrong passphrase or an edited blob
  if (!payload || !Array.isArray(payload.reports) || !payload.reports.length) throw new Error('empty-set');
  return payload;
}
function applySet(payload, pass) {
  S.pass = pass || '';
  S.consent = Array.isArray(payload.consent) ? payload.consent.slice(0, 200) : [];
  S.filter = 'all';
  renderConsent();
  show();
}
function setItems(items) {
  S.items = items;
  var hosts = {};
  for (var i = 0; i < items.length; i++) { var h = host(items[i]); if (hosts[h] == null) hosts[h] = i; }
  S.cur = 0;
  var hs = Object.keys(hosts);
  S.base = hosts[hs[0]] != null ? hosts[hs[0]] : 0;
  S.cmp = S.base;
  // base/compare default to the two most recent reports of the first host, so the diff opens on
  // something rather than on an empty pair
  var same = items.map(function (x, j) { return { x: x, j: j }; }).filter(function (o) { return host(o.x) === hs[0]; });
  same.sort(function (a, b) { return a.x.doc.report.generated_at < b.x.doc.report.generated_at ? -1 : 1; });
  if (same.length > 1) { S.base = same[same.length - 2].j; S.cmp = same[same.length - 1].j; S.cur = S.cmp; }
}
function show() {
  $('gate').hidden = true;
  $('dash').hidden = false;
  renderAll();
}

// ---------------- rendering ----------------
function item() { return S.items[S.cur] || S.items[0]; }
function renderAll() {
  var it = item();
  if (!it) return;
  renderPick(); renderKpis(it); renderSev(it); renderExp(it); renderFind(it);
  renderWeb(it); renderChain(it); renderDiff(); renderSig(it); renderPrint(it);
  $('dash').setAttribute('data-report', host(it));
}
function renderPick() {
  var sel = $('pick'), html = '';
  for (var i = 0; i < S.items.length; i++) {
    var it = S.items[i];
    html += '<option value="' + i + '"' + (i === S.cur ? ' selected' : '') + '>' + esc(host(it)) + ' · ' + esc(day(it.sum.generated_at)) + ' · ' + esc(short(it.fp)) + ' · ' + esc(it.sum.tier === 'public-view' ? 'public view' : 'declared scope') + '</option>';
  }
  sel.innerHTML = html;
}
function kpi(labelAr, labelEn, value, note, cls) {
  // note is built by the caller with B() (already escaped) or is plain digits
  return '<div class="p-kpi ' + (cls || '') + '"><span class="p-k">' + B(labelAr, labelEn) + '</span><b>' + esc(value) + '</b>' + (note ? '<span class="p-n">' + note + '</span>' : '') + '</div>';
}
function renderKpis(it) {
  var c = it.sum.counts || {}, w = it.sum.bySev || {};
  var bad = it.v.state !== 'verified';
  var html = '';
  html += kpi('الأصول', 'Assets', num(c.total), esc(num(c.raw) + ' rows'), '');
  html += kpi('معرّضة الآن', 'At risk now', num(c.atRisk), B('حسب نافذة Mosca', 'by the Mosca window'), '');
  html += kpi('مكسورة اليوم', 'Broken today', num(c.brokenNow), B('ضعيفة بالفعل', 'already weak'), '');
  html += kpi('جاهزية PQC', 'PQC readiness', pct(it.sum.readiness_percent == null ? it.doc.report.summary.readiness_percent : it.sum.readiness_percent), B('مؤشر داخلي، ليس معيارًا', 'internal indicator, not a standard'), '');
  html += kpi('أولوية P0+P1', 'Priority P0+P1', num((it.sum.byPri.P0 || 0) + (it.sum.byPri.P1 || 0)), B('من قائمة النتائج', 'from the findings list'), ((it.sum.byPri.P0 || 0) ? 'p-bad' : ''));
  html += kpi('خطورة عالية (ويب)', 'High severity (web)', num(w.high || 0), B('من فحص الصفحات', 'from the page checks'), ((w.high || 0) ? 'p-bad' : ''));
  $('kpis').innerHTML = html;
  var tier = it.sum.tier === 'public-view';
  $('tierbar').innerHTML = '<span class="p-badge ' + (bad ? 'p-bad' : 'p-ok') + '">' + B(bad ? 'التوقيع غير محقَّق' : 'التوقيع محقَّق', bad ? 'signature not verified' : 'signature verified') + '</span>' +
    '<span class="p-badge ' + (tier ? 'p-warn' : '') + '">' + B(tier ? 'عرض عام: صاحب النطاق لم يصرّح به' : 'نطاق مصرّح به', tier ? 'public view: the scope owner did not declare it' : 'declared scope') + '</span>' +
    '<span class="p-badge">' + esc(it.sum.tool || 'pqcheck') + '</span>';
}
function bars(obj, order, labelAr, labelEn, max) {
  var top = max || Math.max.apply(null, order.map(function (k) { return obj[k] || 0; }).concat([1]));
  var html = '';
  for (var i = 0; i < order.length; i++) {
    var v = obj[order[i]] || 0;
    html += '<div class="p-bar"><span class="p-bl">' + esc(order[i]) + '</span><span class="p-bt"><i style="width:' + Math.round(100 * v / top) + '%"></i></span><b>' + esc(String(v)) + '</b></div>';
  }
  return html;
}
function renderSev(it) {
  var s = it.sum;
  $('sev').innerHTML = '<div class="p-cols"><div><b class="p-h">' + B('الأولوية (من التحليل)', 'Priority (from the analysis)') + '</b>' + bars(s.byPri, ['P0', 'P1', 'P2', 'P3'], '', '') +
    '</div><div><b class="p-h">' + B('الخطورة (فحص الصفحات)', 'Severity (page checks)') + '</b>' + bars(s.bySev, ['high', 'medium', 'low', 'info'], '', '') +
    '</div><div><b class="p-h">' + B('فحوص المخاطر', 'Risk checks') + '</b>' + bars(s.rc, ['ok', 'finding', 'not-assessed'], '', '') + '</div></div>';
}
function renderExp(it) {
  var hosts = it.sum.exposure || [];
  if (!hosts.length) { $('exp').innerHTML = '<p class="muted">' + B('لا يوجد قسم تعرّض في هذا التقرير.', 'This report carries no exposure section.') + '</p>'; return; }
  var html = '';
  for (var i = 0; i < hosts.length; i++) {
    var h = hosts[i];
    var maxZ = 0;
    for (var k = 0; k < h.scenarios.length; k++) if (typeof h.scenarios[k].Z === 'number') maxZ = Math.max(maxZ, h.scenarios[k].Z);
    var span = Math.max(h.X || 0, maxZ, 1) * 1.08;
    var anyBad = h.scenarios.some(function (x) { return x.exposed; });
    html += '<div class="p-exp"><div class="p-exh"><b dir="ltr">' + esc(h.host) + '</b>' +
      '<span class="p-badge ' + (anyBad ? 'p-bad' : 'p-ok') + '">' +
      B(anyBad ? 'معرّضة في سيناريو واحد على الأقل' : 'غير معرّضة في السيناريوهات الثلاثة',
        anyBad ? 'exposed in at least one scenario' : 'not exposed in the three scenarios') + '</span></div>';
    for (var j = 0; j < h.scenarios.length; j++) {
      var sc = h.scenarios[j], zAt = typeof sc.Z === 'number' ? 100 * sc.Z / span : null;
      html += '<div class="p-scrow"><span class="p-scn-name">' + esc(sc.id) + '</span>' +
        '<span class="p-track2">' +
        (typeof h.Y === 'number' ? '<i class="p-yy" style="left:' + Math.min(100, 100 * h.Y / span) + '%"><u>Y=' + esc(num(h.Y)) + '</u></i>' : '') +
        (zAt != null ? '<i class="p-zz ' + (sc.exposed ? 'p-bad' : 'p-ok') + '" style="left:' + Math.min(100, zAt) + '%"><u>Z=' + esc(num(sc.Z)) + '</u></i>' : '') +
        '<i class="p-xx" style="left:' + Math.min(100, 100 * (h.X || 0) / span) + '%"><u>X=' + esc(num(h.X)) + '</u></i>' +
        '</span>' +
        '<span class="p-sc-flag ' + (sc.exposed ? 'p-bad' : 'p-ok') + '">' + B(sc.exposed ? 'تنكشف' : 'لا تنكشف', sc.exposed ? 'breaks' : 'holds') + '</span></div>' +
        (sc.arithmetic ? '<div class="p-sc-arith" dir="ltr">' + esc(sc.arithmetic) + '</div>' : '');
    }
    html += (h.statement ? '<p class="p-note">' + esc(h.statement) + '</p>' : '') +
      '<p class="p-note">' + B('المحور: سنوات من الآن حتى X. X = أطول عمر للبيانات، Y = سنة التهديد، Z = متى تنكشف. الأرقام من التقرير، ولا تُحسب هنا.', 'Axis: years from now to X. X = the longest data lifetime, Y = the threat year, Z = the year it breaks. The numbers come from the report and are not recomputed here.') + '</p></div>';
  }
  $('exp').innerHTML = html;
}
function renderFind(it) {
  var f = it.sum.findings || [];
  var chips = ['all', 'P0', 'P1', 'P2', 'P3'].map(function (k) {
    var n = k === 'all' ? f.length : f.filter(function (x) { return x.priority === k; }).length;
    return '<button type="button" class="p-chip' + (S.filter === k ? ' on' : '') + '" data-f="' + k + '">' + esc(k === 'all' ? 'ALL' : k) + ' <b>' + esc(String(n)) + '</b></button>';
  }).join('');
  var rows = f.filter(function (x) { return S.filter === 'all' || x.priority === S.filter; });
  var body = rows.map(function (x, i) {
    return '<tr data-i="' + i + '" tabindex="0"><td><span class="p-pri ' + (x.priority === 'P0' || x.priority === 'P1' ? 'p-bad' : '') + '">' + esc(x.priority) + '</span></td><td dir="ltr">' + esc(x.asset) + '</td><td dir="ltr">' + esc(x.type) + '</td><td>' + esc(x.status) + '</td><td>' + esc(x.cls) + '</td><td>' + esc(String(x.count)) + '</td></tr>';
  }).join('');
  $('find').innerHTML = '<div class="p-chips">' + chips + '</div>' +
    '<div class="p-tblwrap"><table class="p-tbl"><thead><tr><th>' + B('الأولوية', 'Priority') + '</th><th>' + B('الأصل', 'Asset') + '</th><th>' + B('النوع', 'Type') + '</th><th>' + B('الحالة', 'Status') + '</th><th>' + B('العائلة', 'Class') + '</th><th>' + B('مرات', 'Seen') + '</th></tr></thead><tbody>' + (body || '<tr><td colspan="6">' + B('لا شيء بهذه الأولوية.', 'Nothing at this priority.') + '</td></tr>') + '</tbody></table></div>' +
    '<div id="fdet" class="p-det" hidden></div>';
  var trs = $('find').querySelectorAll('tbody tr[data-i]');
  for (var i = 0; i < trs.length; i++) {
    trs[i].addEventListener('click', function () { detail(rows[+this.getAttribute('data-i')]); });
    trs[i].addEventListener('keydown', function (e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); detail(rows[+this.getAttribute('data-i')]); } });
  }
  var cs = $('find').querySelectorAll('.p-chip');
  for (var j = 0; j < cs.length; j++) cs[j].addEventListener('click', function () { S.filter = this.getAttribute('data-f'); renderFind(it); });
}
function detail(x) {
  var d = $('fdet');
  if (!x) { d.hidden = true; return; }
  d.innerHTML = '<b dir="ltr">' + esc(x.asset) + '</b> <span class="p-pri">' + esc(x.priority) + '</span>' +
    '<div class="p-kv"><span>' + B('النوع', 'Type') + '</span><b dir="ltr">' + esc(x.type) + '</b></div>' +
    '<div class="p-kv"><span>' + B('الحالة', 'Status') + '</span><b>' + esc(x.status) + '</b></div>' +
    '<div class="p-kv"><span>' + B('العائلة', 'Class') + '</span><b dir="ltr">' + esc(x.cls) + ' / ' + esc(x.family) + '</b></div>' +
    '<div class="p-kv"><span>' + B('مرات الظهور', 'Seen') + '</span><b>' + esc(String(x.count)) + '</b></div>' +
    '<b class="p-h">' + B('أين ظهر', 'Where it appeared') + '</b><ul class="p-where">' + x.where.map(function (w) { return '<li dir="ltr">' + esc(w) + '</li>'; }).join('') + '</ul>';
  d.hidden = false;
}
function renderWeb(it) {
  var w = it.sum.webFindings || [], r = it.sum.risks || [];
  var html = '<div><b class="p-h">' + B('نتائج فحص الصفحات', 'Page-check findings') + '</b>';
  if (!w.length) html += '<p class="muted">' + B('لا نتائج في هذا القسم.', 'Nothing in this section.') + '</p>';
  for (var i = 0; i < w.length; i++) {
    var x = w[i];
    html += '<details class="p-gd"><summary><span class="p-sev p-' + esc(x.severity) + '">' + esc(x.severity) + '</span> ' + esc(x.title) + ' <b>×' + esc(String(x.count || 1)) + '</b></summary>' +
      (x.reference ? '<p class="p-note" dir="ltr">' + esc(x.reference) + '</p>' : '') +
      x.instances.map(function (n) { return '<div class="p-inst"><code dir="ltr">' + esc(n.url) + '</code>' + (n.evidence ? '<span dir="ltr">' + esc(n.evidence) + '</span>' : '') + '</div>'; }).join('') +
      '</details>';
  }
  html += '</div><div style="margin-top:16px"><b class="p-h">' + B('فحوص المخاطر', 'Risk checks') + '</b>';
  for (var j = 0; j < r.length; j++) {
    var k = r[j];
    html += '<div class="p-rc p-' + esc(k.status) + '"><span class="p-st">' + esc(k.status) + '</span><div><b dir="ltr">' + esc(k.id) + '</b><p>' + esc(k.line) + '</p>' + (k.evidence ? '<p class="p-note" dir="ltr">' + esc(k.evidence) + '</p>' : '') + '</div></div>';
  }
  html += '</div></div>';
  $('web').innerHTML = html;
}
function renderChain(it) {
  var h = host(it), mine = [];
  for (var i = 0; i < S.items.length; i++) if (host(S.items[i]) === h) mine.push(S.items[i]);
  P.chain(mine).then(function (rows) {
    var html = '<div class="p-chain">';
    for (var j = 0; j < rows.length; j++) {
      var r = rows[j], x = r.item;
      html += '<div class="p-link ' + (r.link === 'intact' || r.link === 'first' ? 'p-ok' : 'p-warn') + '" data-fp="' + esc(r.fp) + '">' +
        '<b>' + esc(day(x.sum.generated_at)) + '</b>' +
        '<span dir="ltr" class="p-mono">' + esc(short(r.fp)) + '</span>' +
        '<span class="p-lk">' + esc(r.link) + '</span>' +
        '<span>' + B('جاهزية', 'readiness') + ' ' + esc(pct(x.doc.report.summary.readiness_percent)) + '</span>' +
        '<span>' + esc(x.doc.report.summary.risk_level || '') + '</span></div>';
    }
    html += '</div><p class="p-note">' + B('الرابط سليم عندما يحمل التقرير الأحدث بصمة التقرير الذي يسبقه. البصمة = SHA-256 لصيغة JSON القانونية للتقرير.', 'A link is intact when the newer report carries the fingerprint of the one before it. Fingerprint = SHA-256 of the canonical JSON of the report.') + '</p>';
    $('chain').innerHTML = html;
  });
}
function renderDiff() {
  if (S.items.length < 2) { $('diff').innerHTML = '<p class="muted">' + B('تحتاج تقريرين على الأقل.', 'Two reports at least.') + '</p>'; return; }
  var opts = S.items.map(function (x, i) { return '<option value="' + i + '"' + (i === S.base ? ' selected' : '') + '>' + esc(host(x)) + ' · ' + esc(day(x.sum.generated_at)) + '</option>'; }).join('');
  var opts2 = S.items.map(function (x, i) { return '<option value="' + i + '"' + (i === S.cmp ? ' selected' : '') + '>' + esc(host(x)) + ' · ' + esc(day(x.sum.generated_at)) + '</option>'; }).join('');
  var d = P.diff(S.items[S.base].sum, S.items[S.cmp].sum);
  var line = function (x, tag) { return '<li>' + (tag ? '<span class="p-tag">' + esc(tag) + '</span> ' : '') + '<span class="p-pri">' + esc(x.priority) + '</span> <span dir="ltr">' + esc(x.asset) + '</span> <span class="muted">' + esc(x.status) + '</span></li>'; };
  var html = '<div class="p-cols2"><div><label class="fl" for="base">' + B('الأساس', 'Base') + '</label><select id="base" class="in">' + opts + '</select></div>' +
    '<div><label class="fl" for="cmp">' + B('المقارنة', 'Compare') + '</label><select id="cmp" class="in">' + opts2 + '</select></div></div>' +
    '<div class="p-cols"><div><b class="p-h">' + B('ظهر', 'Appeared') + ' (' + d.added.length + ')</b><ul class="p-list">' + d.added.map(function (x) { return line(x, 'new'); }).join('') + '</ul></div>' +
    '<div><b class="p-h">' + B('اختفى', 'Gone') + ' (' + d.removed.length + ')</b><ul class="p-list">' + d.removed.map(function (x) { return line(x, 'gone'); }).join('') + '</ul></div>' +
    '<div><b class="p-h">' + B('تغيّرت أولويته', 'Rank changed') + ' (' + d.changed.length + ')</b><ul class="p-list">' + d.changed.map(function (c) { return line(c.to, c.from.priority + '→' + c.to.priority); }).join('') + '</ul></div></div>' +
    (d.added.length + d.removed.length + d.changed.length === 0 ? '<p class="p-note">' + B('لا تغيير في قائمة النتائج بين هذين التقريرين.', 'No change in the findings list between these two reports.') + '</p>' : '');
  $('diff').innerHTML = html;
  $('base').addEventListener('change', function () { S.base = +this.value; renderDiff(); });
  $('cmp').addEventListener('change', function () { S.cmp = +this.value; renderDiff(); });
}
function renderSig(it) {
  var v = it.v, s = it.doc.signature || {};
  var state = { verified: ['محقَّق', 'verified', 'p-ok'], invalid: ['غير صالح', 'invalid', 'p-bad'], unsigned: ['بلا توقيع', 'unsigned', 'p-warn'], unsupported: ['غير مدعوم هنا', 'unsupported here', 'p-warn'] }[v.state] || ['؟', '?', ''];
  $('sig').innerHTML = '<div class="p-badge ' + state[2] + '">' + B(state[0], state[1]) + '</div>' +
    '<div class="p-kv"><span>' + B('البصمة', 'Fingerprint') + '</span><b class="p-mono" dir="ltr">' + esc(it.fp) + '</b></div>' +
    '<div class="p-kv"><span>' + B('معرّف المفتاح', 'Key ID') + '</span><b class="p-mono" dir="ltr">' + esc(v.key_id || s.key_id || '—') + '</b></div>' +
    '<div class="p-kv"><span>' + B('الخوارزمية', 'Algorithm') + '</span><b dir="ltr">' + esc(s.alg || '—') + ' · ' + esc(s.standard || '') + '</b></div>' +
    // Which report version this is. A reader told the report carries a version has to be able to see
    // which one they are reading; a v1 report is read and verified, and says what it does not carry.
    '<div class="p-kv"><span>' + B('صيغة التقرير', 'Report format') + '</span><b dir="ltr">' + esc(it.ver || '—') + '</b>' +
      (it.verNote ? '<div class="p-note">' + B(esc(it.verNote), esc(it.verNote)) + '</div>' : '') + '</div>' +
    '<div class="p-kv"><span>' + B('وُقّع على', 'Signed over') + '</span><b dir="ltr">' + esc(s.signed_over || '—') + '</b></div>' +
    '<div class="p-kv"><span>' + B('التاريخ في الملف', 'Date in the file') + '</span><b dir="ltr">' + esc(it.sum.generated_at || '—') + '</b></div>' +
    '<div class="p-kv"><span>' + B('المشغّل', 'Operator') + '</span><b>' + esc(it.sum.operator || '—') + '</b></div>' +
    '<div class="p-kv"><span>' + B('الأمر', 'Command') + '</span><b dir="ltr">' + esc(it.sum.command || '—') + '</b></div>' +
    '<p class="p-note">' + B('المفتاح العام يسافر داخل الملف. "محقَّق" تعني أن الملف يطابق هذا المفتاح وحده، ولا تعني أن أحدًا يضمن الأرقام أو أنه يملك النطاق.', 'The public key travels inside the file. "Verified" means the file matches that key and nothing else: it does not mean anyone vouches for the numbers or owns the scope.') + '</p>';
}
function renderConsent() {
  var html = S.consent.map(function (c, i) {
    return '<li><b>' + esc(c.person) + '</b> <span dir="ltr">' + esc(c.email) + '</span> <span class="muted" dir="ltr">' + esc(c.recorded_at || '') + '</span> <button type="button" class="p-x" data-i="' + i + '" aria-label="remove">×</button></li>';
  }).join('');
  $('clist').innerHTML = html || '<li class="muted">' + B('لا سجلات بعد.', 'No records yet.') + '</li>';
  var xs = $('clist').querySelectorAll('.p-x');
  for (var i = 0; i < xs.length; i++) xs[i].addEventListener('click', function () { S.consent.splice(+this.getAttribute('data-i'), 1); renderConsent(); });
}
function renderPrint(it) {
  var c = it.sum.counts || {};
  var rows = (it.sum.findings || []).slice(0, 24).map(function (x) {
    return '<tr><td>' + esc(x.priority) + '</td><td>' + esc(x.asset) + '</td><td>' + esc(x.type) + '</td><td>' + esc(x.status) + '</td><td>' + esc(String(x.count)) + '</td></tr>';
  }).join('');
  $('printsheet').innerHTML = '<h1>Tahsin · تحصين — ' + esc(host(it)) + '</h1>' +
    '<p class="p-note">' + esc(it.sum.generated_at) + ' · ' + esc(it.sum.tool) + ' · fingerprint ' + esc(it.fp) + '</p>' +
    '<p class="p-note">' + B('طُبع من لوحة العرض. الأرقام من التقرير الموقّع، ولم تُعد حسبتها الصفحة.', 'Printed from the presenter dashboard. The numbers are the signed report\'s own; the page did not recompute them.') + '</p>' +
    '<table class="p-tbl"><tr><th>' + B('الأصول', 'Assets') + '</th><th>' + B('معرّضة الآن', 'At risk now') + '</th><th>' + B('مكسورة', 'Broken') + '</th><th>' + B('جاهزية', 'Readiness') + '</th><th>P0</th><th>P1</th></tr>' +
    '<tr><td>' + esc(num(c.total)) + '</td><td>' + esc(num(c.atRisk)) + '</td><td>' + esc(num(c.brokenNow)) + '</td><td>' + esc(pct(it.doc.report.summary.readiness_percent)) + '</td><td>' + esc(num(c.P0)) + '</td><td>' + esc(num(c.P1)) + '</td></tr></table>' +
    '<h2>' + B('النتائج', 'Findings') + '</h2><table class="p-tbl"><thead><tr><th>' + B('الأولوية', 'Priority') + '</th><th>' + B('الأصل', 'Asset') + '</th><th>' + B('النوع', 'Type') + '</th><th>' + B('الحالة', 'Status') + '</th><th>' + B('مرات', 'Seen') + '</th></tr></thead><tbody>' + rows + '</tbody></table>' +
    '<h2>' + B('التعرّض', 'Exposure') + '</h2><table class="p-tbl"><thead><tr><th>' + B('المضيف', 'Host') + '</th><th>X</th><th>Y</th><th>' + B('السيناريو', 'Scenario') + '</th><th>Z</th><th>' + B('تنكشف؟', 'Breaks?') + '</th></tr></thead><tbody>' +
    (it.sum.exposure || []).map(function (h) { return h.scenarios.map(function (sc) { return '<tr><td>' + esc(h.host) + '</td><td>' + esc(num(h.X)) + '</td><td>' + esc(num(h.Y)) + '</td><td>' + esc(sc.id) + '</td><td>' + esc(num(sc.Z)) + '</td><td>' + esc(sc.exposed ? 'yes' : 'no') + '</td></tr>'; }).join(''); }).join('') + '</tbody></table>' +
    '<h2>' + B('ما لا يغطيه', 'Not covered') + '</h2><ul>' + (it.sum.notCovered || []).slice(0, 8).map(function (x) { return '<li dir="auto">' + esc(x) + '</li>'; }).join('') + '</ul>' +
    '<p class="p-note">' + B('أُعدّ بواسطة أسامة محمد.', 'Prepared by Osama Mohamed.') + ' · ' + esc(new Date().toISOString().slice(0, 10)) + '</p>';
}

// ---------------- wiring ----------------
function gateMsg(kind, ar, en) { setMsg($('gmsg'), kind, ar, en); }
async function openPlain(files) {
  var docs = [];
  for (var i = 0; i < files.length; i++) {
    var text = await new Promise(function (res) { readText(files[i], res); });
    if (text == null) { gateMsg('err', 'تعذّرت قراءة الملف.', 'The file could not be read.'); return; }
    var d; try { d = JSON.parse(text); } catch (e) { gateMsg('err', 'ملف ليس JSON.', 'Not a JSON file.'); return; }
    docs.push(d);
  }
  var r = await ingest(docs);
  if (r.error) { gateMsg('err', 'صيغة غير معروفة: ' + r.error, 'Unknown format: ' + r.error); return; }
  S.items = r.items; S.pass = '';
  setItems(r.items); S.consent = []; renderConsent(); show();
  var vers = [];
  for (var j = 0; j < r.items.length; j++) if (r.items[j].ver && vers.indexOf(r.items[j].ver) < 0) vers.push(r.items[j].ver);
  gateMsg('ok', 'فُتح ' + r.items.length + ' تقريرًا · الصيغة ' + vers.join(', ') + '.', r.items.length + ' report(s) opened · format ' + vers.join(', ') + '.');
}
$('openbtn').addEventListener('click', async function () {
  var f = $('blob').files && $('blob').files[0];
  if (!f) { gateMsg('warn', 'اختر ملف المجموعة أولًا.', 'Choose the set file first.'); return; }
  var pass = $('pass').value;
  if (!pass) { gateMsg('warn', 'اكتب عبارة المرور.', 'Type the passphrase.'); return; }
  var text = await new Promise(function (res) { readText(f, res); });
  try {
    var payload = await openSealed(text, pass);
    var r = await ingest(payload.reports);
    if (r.error) { gateMsg('err', 'داخل المجموعة: ' + r.error, 'Inside the set: ' + r.error); return; }
    S.items = r.items; setItems(r.items); applySet(payload, pass);
    gateMsg('ok', 'فُتحت المجموعة: ' + r.items.length + ' تقارير.', 'Set opened: ' + r.items.length + ' report(s).');
  } catch (e) {
    var why = String(e.message || e);
    gateMsg('err', why === 'wrong-passphrase-or-edited' ? 'عبارة المرور خطأ، أو الملف تغيّر بعد ختمه.' : 'تعذّر الفتح: ' + why,
      why === 'wrong-passphrase-or-edited' ? 'Wrong passphrase, or the file changed after it was sealed.' : 'Could not open: ' + why);
  }
});
$('plainbtn').addEventListener('click', function () { var f = $('plain').files; if (f && f.length) openPlain(f); });
$('demobtn').addEventListener('click', async function () {
  var pass = $('pass').value;
  if (!pass || pass.length < P.MIN_PASS) { gateMsg('warn', 'اكتب عبارة مرور من ' + P.MIN_PASS + ' حرفًا على الأقل لهذه المجموعة.', 'Type a passphrase of at least ' + P.MIN_PASS + ' characters for this set.'); return; }
  try {
    var demo = JSON.parse($('present-demo').textContent);
    var sealed = await P.seal({ format: 'tahsin-present-set/1', sealed_at: new Date().toISOString(), reports: demo.reports, consent: [] }, pass);
    var opened = await openSealed(JSON.stringify(sealed), pass);
    var r = await ingest(opened.reports);
    if (r.error) { gateMsg('err', 'بيانات العرض: ' + r.error, 'Demo data: ' + r.error); return; }
    S.items = r.items; setItems(r.items); applySet(opened, pass);
    gateMsg('ok', 'فُتحت بيانات العرض، مختومة بعبارة المرور التي كتبتها. يمكنك تنزيلها من اللوحة.', 'Demo data opened, sealed with the passphrase you typed. You can download it from the dashboard.');
  } catch (e) { gateMsg('err', 'تعذّر الفتح: ' + e.message, 'Could not open: ' + e.message); }
});
$('pick').addEventListener('change', function () { S.cur = +this.value; S.filter = 'all'; renderAll(); });
$('reset').addEventListener('click', function () { S = { items: [], cur: 0, base: 0, cmp: 1, filter: 'all', pass: '', consent: [] }; $('dash').hidden = true; $('gate').hidden = false; gateMsg('ok', 'أُغلق العرض. لا شيء بقي في الذاكرة.', 'Dashboard closed. Nothing is left in memory.'); });
$('printbtn').addEventListener('click', function () { window.print(); });
$('sealbtn').addEventListener('click', async function () {
  var p1 = $('spass').value, p2 = $('spass2').value;
  if (p1.length < P.MIN_PASS) { setMsg($('smsg'), 'warn', 'عبارة المرور قصيرة: ' + P.MIN_PASS + ' حرفًا على الأقل.', 'Passphrase too short: ' + P.MIN_PASS + ' characters at least.'); return; }
  if (p1 !== p2) { setMsg($('smsg'), 'err', 'العبارتان غير متطابقتين.', 'The two passphrases do not match.'); return; }
  try {
    var blob = await P.seal({ format: 'tahsin-present-set/1', sealed_at: new Date().toISOString(), reports: S.items.map(function (x) { return x.doc; }), consent: S.consent }, p1);
    dl('presenter-set.tahsin-sealed.json', JSON.stringify(blob, null, 1));
    S.pass = p1;
    setMsg($('smsg'), 'ok', 'خُتمت المجموعة ونُزّلت. لا تُحفظ العبارة هنا: إن نسيتها لا تُفتح.', 'The set was sealed and downloaded. The passphrase is not stored here: lose it and the file does not open.');
  } catch (e) { setMsg($('smsg'), 'err', 'تعذّر الختم: ' + e.message, 'Could not seal: ' + e.message); }
});
$('cadd').addEventListener('click', function () {
  var name = $('cname').value.trim(), email = $('cemail').value.trim();
  if (name.length < 2) { setMsg($('cmsg'), 'warn', 'اكتب اسم الشخص.', 'Type the person\'s name.'); return; }
  if (!P.validEmail(email)) { setMsg($('cmsg'), 'warn', 'اكتب بريدًا صحيحًا.', 'Type a valid email address.'); return; }
  S.consent.push({ entry: host(item()), person: name, email: email, recorded_at: new Date().toISOString(), note: 'typed in the presenter dashboard; kept only in the sealed file' });
  $('cname').value = ''; $('cemail').value = '';
  renderConsent();
  setMsg($('cmsg'), 'ok', 'أُضيف السجل. التاريخ تلقائي. لن يُرسل إلى أحد.', 'Record added. The date is automatic. It is not sent anywhere.');
});
renderConsent();
if (!window.crypto || !window.crypto.subtle) setMsg($('gmsg'), 'err', 'هذا المتصفح لا يعطي WebCrypto على هذه الصفحة (تحتاج https أو localhost).', 'This browser does not expose WebCrypto on this page (it needs https or localhost).');
