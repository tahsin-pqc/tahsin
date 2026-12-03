/* Tahsin migration plan page: wiring only. All processing is local; the page makes no network requests. */
(function () {
  'use strict';
  var l = 'ar';
  try { var v = localStorage.getItem('tahsin.lang'); l = (v === 'ar' || v === 'en') ? v : (/^ar/i.test((navigator.languages && navigator.languages[0]) || navigator.language || '') ? 'ar' : 'en'); } catch (e) {}
  function setLang(x, s) {
    document.documentElement.lang = x; document.documentElement.dir = x === 'ar' ? 'rtl' : 'ltr'; document.body.dataset.lang = x;
    document.title = document.body.getAttribute('data-t-' + x);
    if (s) try { localStorage.setItem('tahsin.lang', x); } catch (e) {}
  }
  setLang(l, false);
  [].forEach.call(document.querySelectorAll('.lang button'), function (b) { b.onclick = function () { setLang(b.dataset.l, true); }; });

  var P = window.TahsinMigrationPlan;
  var $ = function (id) { return document.getElementById(id); };
  function esc(s) { return String(s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); }
  function S(ar, en) { return '<span class="ar">' + esc(ar) + '</span><span class="en">' + esc(en) + '</span>'; }
  function T(ar, en) { return document.body.dataset.lang === 'en' ? en : ar; }
  function num(x) { return x == null ? '-' : String(Math.round(x * 100) / 100); }
  // "1 step" / "3 steps" in both languages, so no message reads like a placeholder.
  function cntS(n, a1, aN, e1, eN) { return S(n + ' ' + (n === 1 ? a1 : aN), n + ' ' + (n === 1 ? e1 : eN)); }

  // SAMPLE: invented assets for a fictional bank, written into this file. Not a scan of anyone's network.
  var SAMPLE = [
    { asset: 'Root CA RSA-4096 (offline root)', type: 'certificate', status: 'vulnerable', usage_role: 'sig', priority: 'P1', exposure_year: 2027, effort_person_days: 20, locations: ['pki/root-ca'] },
    { asset: 'Issuing CA ECDSA-P384 (intermediate)', type: 'certificate', status: 'vulnerable', usage_role: 'sig', priority: 'P2', exposure_year: 2028, effort_person_days: 14, locations: ['pki/issuing-ca'] },
    { asset: 'TLS certificate RSA-2048: swift-gw-01', type: 'certificate', status: 'vulnerable', usage_role: 'sig', priority: 'P1', exposure_year: 2026, effort_person_days: 3, locations: ['swift-gw-01.bank.internal'] },
    { asset: 'TLS certificate ECDSA-P256: openbanking-mtls-01', type: 'certificate', status: 'vulnerable', usage_role: 'sig', priority: 'P2', exposure_year: 2028, effort_person_days: 2, locations: ['openbanking-mtls-01.bank.internal'] },
    { asset: 'TLS certificate RSA-2048: treasury-portal', type: 'certificate', status: 'vulnerable', usage_role: 'sig', priority: 'P3', exposure_year: 2029, effort_person_days: 2, locations: ['treasury-portal.bank.internal'] },
    { asset: 'TLS key exchange ECDHE-P256: fx-settlement-api', type: 'protocol', status: 'vulnerable', usage_role: 'kex', priority: 'P2', exposure_year: 2027, effort_person_days: 4, locations: ['fx-settlement-api.bank.internal'] },
    { asset: 'TLS key exchange ECDHE-P256: openbanking-mtls-01', type: 'protocol', status: 'vulnerable', usage_role: 'kex', priority: 'P2', exposure_year: 2028, effort_person_days: 4, locations: ['openbanking-mtls-01.bank.internal'] },
    { asset: 'TLS key exchange ECDHE-P256: atm-switch-gw', type: 'protocol', status: 'vulnerable', usage_role: 'kex', priority: 'P3', exposure_year: 2028, effort_person_days: 3, locations: ['atm-switch-gw.bank.internal'] },
    { asset: 'SSH key exchange ecdh-sha2-nistp256: core-ledger-ssh-01', type: 'protocol', status: 'vulnerable', usage_role: 'kex', priority: 'P2', exposure_year: 2027, effort_person_days: 2, locations: ['core-ledger-ssh-01.bank.internal'] },
    { asset: 'SSH host key ssh-rsa: core-ledger-ssh-01', type: 'key', status: 'vulnerable', usage_role: 'sig', priority: 'P2', exposure_year: 2027, effort_person_days: 1, locations: ['core-ledger-ssh-01.bank.internal'] },
    { asset: 'JWT signing key RS256: card-auth', type: 'key', status: 'vulnerable', usage_role: 'sig', priority: 'P1', exposure_year: 2027, effort_person_days: 6, locations: ['card-auth/jwt'] },
    { asset: 'Code signing RSA-2048: mobile-app release', type: 'key', status: 'vulnerable', usage_role: 'sig', priority: 'P2', exposure_year: 2028, effort_person_days: 5, locations: ['mobile-app/signing'] },
    { asset: 'SHA-1 certificate signature: legacy-vpn', type: 'certificate', status: 'weak', usage_role: 'sig', priority: 'P0', exposure_year: 2026, effort_person_days: 1, locations: ['legacy/vpn.conf'] },
    { asset: 'RSA-1024 key: legacy-vpn', type: 'key', status: 'weak', usage_role: 'kex', priority: 'P0', exposure_year: 2026, effort_person_days: 1, locations: ['legacy/vpn.conf'] },
    { asset: 'Unclassified key: hsm-slot-7', type: 'key', status: 'review', usage_role: 'unknown', priority: 'P2', effort_person_days: 1, locations: ['hsm-01'] },
    { asset: 'AES-256-GCM: storage tier', type: 'algorithm', status: 'ok', usage_role: 'unknown', priority: '' },
    { asset: 'X25519MLKEM768: edge-cdn', type: 'protocol', status: 'hybrid', usage_role: 'kex', priority: '' },
    { asset: 'ML-DSA-65: release pipeline', type: 'algorithm', status: 'pqc', usage_role: 'sig', priority: '' }
  ];
  var SAMPLE_RULES = '# one rule per line: the asset on the left goes first\nTLS key exchange ECDHE-P256: atm-switch-gw > TLS key exchange ECDHE-P256: openbanking-mtls-01';

  var isSample = false, plan = null, lastPlan = null, lastText = null, lastDiff = null;
  var compareWith = null, compareLabel = '', inputName = '', inputHash = null, buildSeq = 0;

  function showOut(b) { $('out').hidden = !b; $('plan').hidden = !b; }
  function showErr(ar, en, list) {
    var e = $('err'); if (!ar) { e.hidden = true; e.innerHTML = ''; return; }
    e.hidden = false; e.innerHTML = '<b>' + S(ar, en) + '</b>' + (list || '');
  }
  function today() { var d = new Date(); return d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0'); }
  function doneKeys() { return $('done').value.split(/\r?\n/).map(function (t) { return t.trim(); }).filter(Boolean); }
  function setDone(list) {
    var seen = {}, out = [];
    list.forEach(function (k) { if (k && !seen[k]) { seen[k] = 1; out.push(k); } });
    $('done').value = out.join('\n');
  }

  function build(noScroll) {
    showErr();
    var text = $('src').value;
    var parsed = P.parseInput(text);
    if (parsed.error) {
      showOut(false); plan = null;
      var m = {
        empty: ['لا توجد مدخلات. حمّل ملفًا أو الصق محتواه أو جرّب العيّنة.', 'Nothing to read. Load a file, paste its contents, or try the sample.'],
        json: ['ملف JSON غير صالح.', 'That is not valid JSON.'],
        cols: ['ملف CSV يحتاج عمودي asset وpriority على الأقل (هذا ما يخرجه تصدير CSV في الأداة).', 'The CSV needs at least the asset and priority columns (the assessment tool\'s CSV export has them).'],
        cbom: ['هذا ملف CBOM خام وليس تصدير التقييم. مرّره أولًا على أداة التقييم ثم صدّر JSON أو CSV منها.', 'This is a raw CBOM, not an assessment export. Run it through the assessment tool first, then export JSON or CSV from there.'],
        diff: ['هذا تصدير «مقارنة الفحص». خطة الترحيل تحتاج تصدير التقييم لأنه وحده يحمل نوع كل أصل ودوره وحالته.', 'This is a scan-diff export. The migration plan needs the assessment export, because only that carries each asset\'s type, role and status.'],
        shape: ['لم أجد قائمة أصول. المطلوب تصدير JSON أو CSV من التقييم.', 'No asset list found. Use the JSON or CSV export from the assessment.'],
        plan: ['يبدو أن هذا ملف خطة ترحيل صدّرته هذه الأداة. لبناء خطة من الصفر استخدم تصدير التقييم لكل أصل، وللمقارنة بين خطتين افتح «قارن بتصدير سابق» في قسم الخطة.', 'This looks like a migration plan exported from this tool. To build a plan from scratch, load the per-asset assessment export; to compare two plans, open "Compare with an earlier export" in the plan section.']
      }[parsed.error];
      showErr(m[0], m[1]); return;
    }
    var seq = ++buildSeq;
    P.sha256Hex(text).then(function (h) {
    if (seq !== buildSeq) return;
    inputHash = h.hex;
    var owners = P.parseOwners($('owners').value);
    var changed = lastText !== null && text !== lastText;
    var previous = compareWith || (changed ? lastPlan : null);
    var res = P.buildPlan(parsed.rows, $('rules').value, { owners: owners, done: doneKeys(), previous: previous });
    if (seq !== buildSeq) return;
    res.inWarns = parsed.warns;
    res.ownersBad = owners.bad;
    if (res.error === 'cycle') {
      showOut(false); plan = null;
      showErr('قواعدك تُكوّن حلقة: كل أصل فيها ينتظر الآخر، فلا ترتيب ممكن.', 'Your rules form a loop: each asset in it waits for another, so no order exists.', '<p class="small" dir="ltr">' + res.cycle.map(esc).join(' · ') + '</p>');
      return;
    }
    plan = res;
    lastDiff = (changed || compareWith) ? res.diff : lastDiff;
    lastText = text; lastPlan = res;
    render(res, parsed.rows.length, noScroll);
    updateFp(res);
    });
  }

  function pill(p) { return p ? '<span class="pill ' + (p === 'P0' || p === 'P1' ? 'p1' : p === 'P2' ? 'p2' : 'p3') + '">' + esc(p) + '</span>' : '<span class="muted">-</span>'; }

  function warnList(res) {
    var w = res.inWarns || {}, out = [];
    res.warn.forEach(function (x) {
      out.push(x.type === 'syntax' ? S('السطر ' + x.line + ': الصيغة «أصل > أصل».', 'Line ' + x.line + ': use "asset > asset".') : x.type === 'self' ? S('السطر ' + x.line + ': القاعدة تشير إلى الأصل نفسه، فتجاهلتها.', 'Line ' + x.line + ': the rule names the same asset on both sides, so it was ignored.') : S('السطر ' + x.line + ': اسم غير موجود بين الأصول، فتجاهلته.', 'Line ' + x.line + ': a name is not among the assets, so it was ignored.'), ' <code dir="ltr">' + esc(x.text) + '</code>');
    });
    (res.ownersBad || []).forEach(function (b) {
      out.push(S('قاعدة ملكية سطر ' + b.line + ': تحتاج «مفتاح = مالك».', 'Ownership rule line ' + b.line + ': it needs "key = owner".'), ' <code dir="ltr">' + esc(b.text) + '</code>');
    });
    if (w.truncated) out.push(S('الملف ينتهي داخل نص مقتبس، فقد يكون مقطوعًا. راجع آخر الصفوف.', 'The file ends inside a quoted value, so it may be truncated. Check the last rows.'));
    if (w.short) out.push(S(w.short + ' صفًا أقصر من الترويسة، فقد يكون الملف مقطوعًا. الحقول الناقصة تُعامل كفارغة.', w.short + (w.short === 1 ? ' row is shorter' : ' rows are shorter') + ' than the header, so the file may be truncated. Missing fields are treated as empty.'));
    if (w.nostatus || w.badstatus) { var ns = w.nostatus + w.badstatus; out.push(S(ns + ' صفًا بلا حالة معروفة: من له أولوية P0-P3 يُعامل كحاجة لإجراء، والباقي لا خطوة له.', ns + (ns === 1 ? ' row has' : ' rows have') + ' no recognised status: those with priority P0-P3 are treated as needing action, the rest get no step.')); }
    if (w.badpr) out.push(S(w.badpr + ' صفًا بأولوية غير معروفة عُوملت كبلا أولوية.', w.badpr + (w.badpr === 1 ? ' row had an unknown priority and was treated as having none.' : ' rows had an unknown priority and were treated as having none.')));
    if (w.noname) out.push(S(w.noname + ' صفًا بلا اسم أصل تم تجاهله.', w.noname + (w.noname === 1 ? ' row without an asset name was ignored.' : ' rows without an asset name were ignored.')));
    if (w.capped) out.push(S('قُرئ أول 50,000 صف فقط.', 'Only the first 50,000 rows were read.'));
    if (res.dupNames) out.push(S(res.dupNames + ' اسمًا مكررًا بين الأصول. كل صف خطوة مستقلة، وقاعدة بذلك الاسم تسري على كل نسخه.', res.dupNames + (res.dupNames === 1 ? ' asset name appears' : ' asset names appear') + ' more than once. Each row is its own step, and a rule using that name applies to every copy.'));
    if (res.ownerUnused.length) out.push(S('قواعد ملكية لم تُستخدم: ' + res.ownerUnused.join(' · ') + '. لا أصل أو خطوة بهذا المفتاح في هذا المدخل.', 'Ownership rules that matched nothing: ' + res.ownerUnused.join(' · ') + '. No asset type or step kind in this input has that key.'));
    return out;
  }

  function render(res, nIn, noScroll) {
    var out = warnList(res);
    $('rwarn').innerHTML = out.length ? '<div class="alert"><ul><li>' + out.join('</li><li>') + '</li></ul></div>' : '';
    $('samplebar').hidden = !isSample;
    var steps = res.steps, nFix = steps.filter(function (s) { return s.kind === 'fix'; }).length;
    var bad = res.violations.length, eff = res.effort, cp = res.criticalPath, nd = res.done.length;
    $('kpis').innerHTML =
      '<div class="kpi hot"><span class="k">' + S('الخطوات الباقية', 'Steps left') + '</span><b>' + steps.length + '</b><span class="u">' + S('من ' + nIn + ' أصلًا في المدخلات' + (nd ? ' · ' + nd + ' منجزة' : ''), 'from ' + nIn + ' assets in the input' + (nd ? ' · ' + nd + ' done' : '')) + '</span></div>' +
      '<div class="kpi"><span class="k">' + S('المراحل', 'Waves') + '</span><b>' + res.waves + '</b><span class="u">' + S('خطوات المرحلة الواحدة لا تعتمد على بعضها', 'steps in one wave do not depend on each other') + '</span></div>' +
      '<div class="kpi"><span class="k">' + S('استبدال الآن', 'Replace now') + '</span><b>' + nFix + '</b><span class="u">' + S('ضعيفة اليوم، بلا متطلبات', 'weak today, no prerequisites') + '</span></div>' +
      '<div class="kpi"><span class="k">' + S('الجهد الباقي', 'Effort left') + '</span><b>' + num(eff.total) + '</b><span class="u">' + S('يوم عمل للفرد' + (eff.unknown ? ' · ' + eff.unknown + ' خطوة بلا تقدير' : ''), 'person-days' + (eff.unknown ? ' · ' + eff.unknown + (eff.unknown === 1 ? ' step without an estimate' : ' steps without an estimate') : '')) + '</span></div>' +
      '<div class="kpi"><span class="k">' + S('المسار الحرج', 'Critical path') + '</span><b>' + num(cp.days) + '</b><span class="u">' + S('أطول سلسلة اعتماد، حد أدنى لا جدول', 'longest dependency chain, a floor not a schedule') + '</span></div>' +
      '';
    $('check').className = 'alert ' + (bad ? 'err' : 'ok');
    $('check').innerHTML = bad
      ? S('فشل فحص الترتيب: ' + bad + ' خطوة تسبق متطلبها. هذا خطأ في الأداة، لا تعتمد هذه الخطة.', 'Order check failed: ' + bad + (bad === 1 ? ' step comes' : ' steps come') + ' before a prerequisite. That is a bug in the tool; do not rely on this plan.')
      : S('فحص الترتيب: كل خطوة تأتي بعد كل متطلباتها (' + res.links + ' رابط اعتماد، 0 مخالفة). الفحص يغطي القواعد المذكورة أدناه فقط.', 'Order check: every step comes after all of its prerequisites (' + res.links + ' dependency links, 0 violations). The check covers only the rules listed below.');
    if (res.skipped.length) $('check').innerHTML += '<div class="muted" style="margin-top:6px">' + S(res.skipped.length + ' أصلًا بلا خطوات: سليمة أو هجينة أو مقاومة كموميًا، والقائمة أدناه.', res.skipped.length + (res.skipped.length === 1 ? ' asset needs' : ' assets need') + ' no step: ok, hybrid or post-quantum. They are listed below.') + '</div>';

    var CAP = 1000, shown = steps.slice(0, CAP);
    var rows = shown.map(function (s) {
      var a = P.actionName(s), r = P.reasonText(s);
      var pr = s.pulledForward ? pill(s.priority) + ' <span class="pillarrow" aria-hidden="true">' + S('←', '→') + '</span> ' + pill(s.effective) : pill(s.kind === 'gate' || s.kind === 'trust' || s.kind === 'caq' ? s.effective : s.priority);
      var pshow = s.prereq.slice(0, 8).join(', ') + (s.prereq.length > 8 ? ' \u2026 +' + (s.prereq.length - 8) : '');
      var grp = (s.prereqGroups || []).map(function (g) { return '<div class="muted">' + S('كل تأسيس المفاتيح (' + g + ')', 'all key establishment (' + g + ')') + '</div>'; }).join('');
      var pre = (s.prereq.length ? '<span dir="ltr">' + pshow + '</span>' : '') + grp;
      if (!pre) pre = '<span class="muted">' + S('لا شيء', 'none') + '</span>';
      var act = s.asset ? '<bdi dir="ltr">' + esc(s.asset) + '</bdi>' : '<span class="ar">' + esc(a.ar) + '</span><span class="en">' + esc(a.en) + '</span>';
      var crit = cp.steps.indexOf(s.step) >= 0;
      return '<tr id="step-' + s.step + '"' + (crit ? ' class="crit"' : '') + '><td data-la="الخطوة" data-en="Step" class="sn"><b dir="ltr">' + s.step + '</b><span class="wv" dir="ltr">W' + s.wave + '</span>' + (crit ? '<span class="cpb">' + S('مسار حرج', 'critical') + '</span>' : '') + '</td>' +
        '<td data-la="العمل" data-en="Action" class="ac"><span class="kind">' + S(P.KIND_AR[s.kind], P.KIND_EN[s.kind]) + '</span><div class="act">' + act + '</div><div class="why"><span class="ar">' + esc(r.ar) + '</span><span class="en">' + esc(r.en) + '</span></div></td>' +
        '<td data-la="المالك والجهد" data-en="Owner · effort" class="ow"><div class="own">' + (s.owner ? esc(s.owner) : '<span class="muted">' + S('بلا مالك', 'unassigned') + '</span>') + '</div><div class="efd">' + (s.days == null ? '<span class="muted" title="' + esc(T('لا تقدير في المدخل', 'no estimate in the input')) + '">-</span>' : esc(s.days) + '<span class="muted">' + S(' يوم', 'd') + '</span>') + '</div></td>' +
        '<td data-la="الأولوية" data-en="Priority" class="pr">' + pr + '</td>' +
        '<td data-la="بعد الخطوات" data-en="After steps" class="af">' + pre + '</td>' +
        '<td data-la="منجزة" data-en="Done" class="dn"><label class="ckl"><input type="checkbox" class="ck" data-key="' + esc(s.key) + '" aria-label="' + esc('منجزة / Done') + ' ' + s.step + '"></label></td></tr>';
    }).join('');
    if (!steps.length) rows = '<tr><td colspan="6" class="muted">' + S('لا خطوات باقية: إما أن كل أصل سليم أو هجين أو مقاوم كموميًا، أو أنك أنجزت كل الخطوات.', 'No steps left: either every asset is ok, hybrid or post-quantum, or you have completed every step.') + '</td></tr>';
    if (steps.length > CAP) rows += '<tr><td colspan="6" class="muted">' + S('يُعرض أول ' + CAP + ' خطوة من ' + steps.length + '. التصدير يحوي الكل.', 'Showing the first ' + CAP + ' of ' + steps.length + ' steps. The exports have all of them.') + '</td></tr>';
    $('rows').innerHTML = rows;

    // completed section
    var dl = res.done.map(function (d) {
      var nm = d.asset ? '<bdi dir="ltr">' + esc(d.asset) + '</bdi>' : S(P.KIND_AR[d.kind] || d.kind, P.KIND_EN[d.kind] || d.kind);
      var meta = (d.asset ? S(P.KIND_AR[d.kind] || d.kind, P.KIND_EN[d.kind] || d.kind) : '') + (d.owner ? ' · ' + esc(d.owner) : '') + (d.days == null ? '' : ' · ' + esc(d.days) + S(' يوم', 'd'));
      return '<li>' + nm + (meta ? ' <span class="muted">' + meta + '</span>' : '') + ' <code dir="ltr">' + esc(d.key) + '</code></li>';
    }).join('');
    var stale = res.doneStale.length ? '<p class="muted">' + S('مسجَّلة كمنجزة ولم تعد في هذه الخطة (اختفى الأصل من المسح): ', 'Marked done but no longer in this plan (the asset is gone from this scan): ') + '<span dir="ltr">' + res.doneStale.map(esc).join(' · ') + '</span> ' + S('أزل السطر من «الخطوات المنجزة» إن لم يعد ذا معنى.', 'Remove the line from "Completed steps" if it no longer applies.') + '</p>' : '';
    var dbox = (nd || res.doneStale.length) ? '<details id="donebox" open><summary>' + S('الخطوات المنجزة (' + nd + ')', 'Completed steps (' + nd + ')') + '</summary><ul class="donelist">' + (dl || '<li class="muted">' + S('لا شيء بعد.', 'Nothing yet.') + '</li>') + '</ul>' + stale + '</details>' : '';
    $('doneboxwrap').innerHTML = dbox;

    // skipped
    var sk = res.skipped.length ? '<summary>' + S('أصول بلا خطوات (' + res.skipped.length + ')', 'Assets with no step (' + res.skipped.length + ')') + '</summary><ul>' + res.skipped.map(function (r) { return '<li dir="ltr">' + esc(r.asset) + ' <span class="muted">(' + esc(r.status) + ')</span></li>'; }).join('') + '</ul>' : '';
    $('skipped').innerHTML = sk; $('skipped').hidden = !sk;

    renderDiff();
    showOut(true);
    if (!noScroll) $('out').scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  function renderDiff() {
    var d = lastDiff, el = $('diff');
    if (!d) { el.hidden = true; el.innerHTML = ''; return; }
    var label = compareWith ? compareLabel : T('المدخل السابق', 'the previous input');
    var line = function (n, a1, aN, e1, eN) { return n ? '<li>' + cntS(n, a1, aN, e1, eN) + '</li>' : ''; };
    var body = d.same
      ? '<p>' + S('لا فرق: نفس الخطوات ونفس المراحل. البصمة أدناه مطابقة لما بنيته قبل التعديل.', 'No difference: same steps, same waves. The fingerprint below matches the earlier build.') + '</p>'
      : '<ul>' + line(d.added.length, 'خطوة جديدة', 'خطوات جديدة', 'step added', 'steps added') + line(d.removed.length, 'خطوة اختفت', 'خطوات اختفت', 'step no longer needed', 'steps no longer needed') + line(d.moved.length, 'خطوة انتقلت بين المراحل', 'خطوات انتقلت بين المراحل', 'step moved between waves', 'steps moved between waves') + line(d.completed.length, 'خطوة أُنجزت منذ ذلك التصدير', 'خطوات أُنجزت منذ ذلك التصدير', 'step completed since that export', 'steps completed since that export') + line(d.reopened.length, 'خطوة أُعيد فتحها', 'خطوات أُعيد فتحها', 'step reopened', 'steps reopened') +
        '<li>' + S('المراحل: ' + d.waves_before + ' ← ' + d.waves_after, 'Waves: ' + d.waves_before + ' → ' + d.waves_after) + '</li>' +
        (d.effort_before == null ? '' : '<li>' + S('الجهد: ' + num(d.effort_before) + ' ← ' + num(d.effort_after) + ' يوم عمل', 'Effort: ' + num(d.effort_before) + ' → ' + num(d.effort_after) + ' person-days') + '</li>') + '</ul>';
    var list = function (arr) { return arr.length ? '<p class="small" dir="ltr">' + arr.slice(0, 20).map(function (x) { return esc(x.label || x.key); }).join(' · ') + (arr.length > 20 ? ' … +' + (arr.length - 20) : '') + '</p>' : ''; };
    el.innerHTML = '<b>' + S('ما تغيّر مقارنة بـ', 'What changed since ') + esc(label) + '</b>' + body +
      (d.same ? '' : list(d.added) + list(d.removed) + list(d.moved)) +
      '<p class="muted">' + S('المقارنة تعتمد على مفتاح ثابت لكل خطوة (النوع + الأصل + البروتوكول)، لا على رقم الخطوة.', 'The comparison uses each step\'s stable key (kind + asset + protocol), not its step number.') + '</p>';
    el.hidden = false;
  }

  function updateFp(res) {
    var el = $('fp');
    el.innerHTML = '<span class="muted">' + S('جارٍ حساب البصمة…', 'Computing the fingerprint…') + '</span>';
    P.planFingerprint(res).then(function (f) {
      lastFp = f.hex;
      var inName = isSample ? S('عيّنة', 'sample') : (inputName ? esc(inputName) : S('لصق مباشر', 'pasted text'));
      var parts = [];
      parts.push('<div><span class="k">' + S('بصمة الخطة', 'Plan fingerprint') + '</span> ' + (f.hex ? '<code dir="ltr">' + esc(f.hex) + '</code>' : '<span class="muted">' + S('غير متاحة في هذا السياق: sha256 يحتاج https أو localhost. التصدير يحمل null بدل قيمة مختلقة.', 'Not available here: sha256 needs https or localhost. The export carries null rather than an invented value.') + '</span>') + '</div>');
      parts.push('<div><span class="k">' + S('المدخل', 'Input') + '</span> <bdi dir="ltr">' + inName + '</bdi> ' + (inputHash ? '<code dir="ltr">' + esc(inputHash) + '</code>' : '') + '</div>');
      parts.push('<div class="muted">' + S('البصمة تعريف لا توقيع: تغيّر أي خطوة أو أي خطوة منجزة يغيّرها، فتفيد في مقارنة نسختين، ولا تثبت من أنتجها.', 'The fingerprint is an identity check, not a signature: any change to a step or to the done list changes it, so two copies can be compared; it does not prove who produced one.') + '</div>');
      el.innerHTML = parts.join('');
    });
  }

  function save(name, text, mime) {
    var b = new Blob([text], { type: mime }), u = URL.createObjectURL(b), a = document.createElement('a');
    a.href = u; a.download = name; document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(u); }, 2000);
  }
  function copyText(t) {
    var st = $('copyst'), ok = false;
    try {
      var ta = document.createElement('textarea');
      ta.value = t; ta.setAttribute('readonly', ''); ta.style.position = 'fixed'; ta.style.top = '-1000px';
      document.body.appendChild(ta); ta.select(); ta.setSelectionRange(0, t.length);
      ok = document.execCommand('copy'); ta.remove();
    } catch (e) { ok = false; }
    if (ok) { st.innerHTML = S('نُسخ إلى الحافظة.', 'Copied to the clipboard.'); $('copypan').hidden = true; return; }
    // No clipboard: show the text selected so it can be copied by hand. Never claim it was copied.
    var p = $('copypan'); p.value = t; p.hidden = false; p.focus(); p.select();
    st.innerHTML = S('لم أستطع النسخ إلى الحافظة. النص محدد في المربع أدناه: اضغط Ctrl+C (أو ⌘C).', 'Could not reach the clipboard. The text is selected in the box below: press Ctrl+C (or ⌘C).');
  }
  function summaryText(res) {
    var lang = document.body.dataset.lang === 'en' ? 'en' : 'ar', L = [];
    var t = function (ar, en) { return lang === 'en' ? en : ar; };
    L.push(t('خطة الترحيل — تحصين', 'Tahsin migration plan') + ' · ' + today());
    L.push(t('المدخل: ', 'Input: ') + (inputName || t('لصق مباشر', 'pasted text')) + (inputHash ? ' sha256 ' + inputHash : ''));
    L.push(t('بصمة الخطة: ', 'Plan fingerprint: ') + (lastFp || t('غير متاحة', 'not available')));
    L.push(t('الخطوات الباقية: ', 'Steps left: ') + res.steps.length + t(' · منجزة: ', ' · done: ') + res.done.length + t(' · المراحل: ', ' · waves: ') + res.waves);
    L.push(t('الجهد الباقي: ', 'Effort left: ') + num(res.effort.total) + t(' يوم عمل (', ' person-days (') + res.effort.unknown + t(' خطوة بلا تقدير)', ' step(s) without an estimate)') + t(' · المسار الحرج: ', ' · critical path: ') + num(res.criticalPath.days));
    L.push(t('فحص الترتيب: ', 'Order check: ') + (res.violations.length ? t(res.violations.length + ' مخالفة', res.violations.length + ' violation(s)') : t('0 مخالفة', '0 violations')));
    L.push('');
    res.steps.forEach(function (s) {
      var a = P.actionName(s)[lang], r = P.reasonText(s)[lang];
      L.push('W' + s.wave + ' · ' + s.step + '. ' + a + (s.owner ? ' — ' + s.owner : '') + (s.days == null ? '' : ' — ' + s.days + t(' يوم', 'd')) + (s.priority ? ' — ' + s.priority : ''));
      L.push('   ' + r);
    });
    if (res.done.length) { L.push(''); L.push(t('منجزة: ', 'Completed: ') + res.done.map(function (d) { return d.asset || d.kind; }).join(' · ')); }
    L.push('');
    L.push(t('افتراضات: ', 'Assumptions: ') + P.ASSUMPTIONS.map(function (a) { return lang === 'en' ? a[1] : a[0]; }).join(' '));
    return L.join('\n');
  }
  var lastFp = null;

  $('bbuild').onclick = build;
  $('bsample').onclick = function () { $('src').value = JSON.stringify({ assets: SAMPLE }, null, 1); $('rules').value = SAMPLE_RULES; isSample = true; inputName = 'sample'; build(); };
  $('bclear').onclick = function () {
    $('src').value = ''; $('rules').value = ''; $('owners').value = ''; $('done').value = ''; $('file').value = '';
    isSample = false; plan = null; lastPlan = null; lastText = null; lastDiff = null; compareWith = null; inputName = ''; inputHash = null;
    $('cmpst').innerHTML = ''; $('copyst').innerHTML = ''; $('copypan').hidden = true;
    showOut(false); showErr();
  };
  $('src').addEventListener('input', function () { isSample = false; });
  $('file').addEventListener('change', function () {
    var f = this.files && this.files[0]; if (!f) return;
    if (f.size > 5 * 1024 * 1024) { showErr('الملف أكبر من 5 ميغابايت.', 'The file is larger than 5 MB.'); return; }
    var rd = new FileReader();
    rd.onload = function () { $('src').value = String(rd.result); isSample = false; inputName = f.name; build(); };
    rd.onerror = function () { showErr('تعذّرت قراءة الملف.', 'Could not read the file.'); };
    rd.readAsText(f);
  });
  $('cmp').addEventListener('change', function () {
    var f = this.files && this.files[0]; if (!f) return;
    var rd = new FileReader();
    rd.onload = function () {
      var j = null;
      try { j = JSON.parse(String(rd.result)); } catch (e) {}
      if (!j || !Array.isArray(j.steps) || !j.steps.every(function (s) { return s && s.key; })) {
        $('cmpst').innerHTML = S('هذا ليس تصدير خطة الترحيل (JSON) من هذه الأداة.', 'That is not a migration plan JSON export from this tool.'); return;
      }
      compareWith = { steps: j.steps, done: (j.completed || []).map(function (c) { return { key: c.key }; }), waves: j.waves, effort: j.effort ? { total: j.effort.total_person_days } : null };
      compareLabel = (j.generated || '') + (j.input && j.input.name ? ' · ' + j.input.name : '') + (j.plan_fingerprint ? ' · ' + String(j.plan_fingerprint).slice(0, 12) : '');
      $('cmpst').innerHTML = S('المقارنة مع تصدير: ' + compareLabel, 'Comparing with export: ' + compareLabel);
      if (plan) { lastDiff = P.diffPlans(compareWith, plan); renderDiff(); }
    };
    rd.onerror = function () { $('cmpst').innerHTML = S('تعذّرت قراءة الملف.', 'Could not read the file.'); };
    rd.readAsText(f);
  });
  $('cmpclear').onclick = function () { compareWith = null; compareLabel = ''; $('cmp').value = ''; $('cmpst').innerHTML = ''; lastDiff = null; renderDiff(); };
  // checkbox delegation: the done list in the textarea is the single source of truth
  $('rows').addEventListener('change', function (e) {
    var c = e.target; if (!c || !c.classList || !c.classList.contains('ck')) return;
    var k = c.getAttribute('data-key'), cur = doneKeys(), at = cur.indexOf(k);
    if (c.checked && at < 0) cur.push(k); else if (!c.checked && at >= 0) cur.splice(at, 1);
    setDone(cur); build(true);
  });
  $('ball').onclick = function () { if (!plan) return; setDone(doneKeys().concat(plan.steps.map(function (s) { return s.key; }))); build(true); };
  $('bdoneclear').onclick = function () { $('done').value = ''; build(true); };
  $('bcopydone').onclick = function () { copyText(doneKeys().join('\n')); };
  $('bcopysum').onclick = function () { if (plan) copyText(summaryText(plan)); };
  $('xcsv').onclick = function () { if (plan) save('tahsin-migration-plan-' + today() + (isSample ? '-SAMPLE' : '') + '.csv', P.toCSV(plan, isSample), 'text/csv;charset=utf-8'); };
  $('xjson').onclick = function () {
    if (!plan) return;
    P.planFingerprint(plan).then(function (f) {
      lastFp = f.hex;
      save('tahsin-migration-plan-' + today() + (isSample ? '-SAMPLE' : '') + '.json',
        P.toJSON(plan, isSample, today(), $('rules').value, {
          generatedAt: new Date().toISOString(),
          input: { name: inputName || 'pasted', sha256: inputHash },
          fingerprint: f.hex, fingerprint_why: f.hex ? null : f.why,
          owners: { rules: $('owners').value.split(/\r?\n/).filter(function (x) { return x.trim() && x.trim()[0] !== '#'; }).length, unassigned_steps: plan.effort.unassigned }
        }), 'application/json');
    });
  };
  $('xprint').onclick = function () { window.print(); };
  $('assump').innerHTML = P.ASSUMPTIONS.map(function (a) { return '<li>' + S(a[0], a[1]) + '</li>'; }).join('');
})();
