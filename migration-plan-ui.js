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

  var isSample = false, plan = null;
  function showOut(b) { $('out').hidden = !b; $('plan').hidden = !b; }
  function showErr(ar, en, list) {
    var e = $('err'); if (!ar) { e.hidden = true; e.innerHTML = ''; return; }
    e.hidden = false; e.innerHTML = '<b>' + S(ar, en) + '</b>' + (list || '');
  }
  function today() { var d = new Date(); return d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0'); }

  function build() {
    showErr();
    showOut(false); plan = null;
    var parsed = P.parseInput($('src').value);
    if (parsed.error) {
      var m = {
        empty: ['لا توجد مدخلات. حمّل ملفًا أو الصق محتواه أو جرّب العيّنة.', 'Nothing to read. Load a file, paste its contents, or try the sample.'],
        json: ['ملف JSON غير صالح.', 'That is not valid JSON.'],
        cols: ['ملف CSV يحتاج عمودي asset وpriority على الأقل (هذا ما يخرجه تصدير CSV في الأداة).', 'The CSV needs at least the asset and priority columns (the assessment tool\'s CSV export has them).'],
        shape: ['لم أجد قائمة أصول. المطلوب تصدير JSON أو CSV من التقييم.', 'No asset list found. Use the JSON or CSV export from the assessment.']
      }[parsed.error];
      showErr(m[0], m[1]); return;
    }
    var res = P.buildPlan(parsed.rows, $('rules').value);
    if (res.error === 'cycle') {
      showErr('قواعدك تُكوّن حلقة: كل أصل فيها ينتظر الآخر، فلا ترتيب ممكن.', 'Your rules form a loop: each asset in it waits for another, so no order exists.', '<p class="small" dir="ltr">' + res.cycle.map(esc).join(' · ') + '</p>');
      return;
    }
    plan = res;
    render(res, parsed.rows.length);
  }

  function pill(p) { return p ? '<span class="pill ' + (p === 'P0' || p === 'P1' ? 'p1' : p === 'P2' ? 'p2' : 'p3') + '">' + esc(p) + '</span>' : '<span class="muted">-</span>'; }
  function render(res, nIn) {
    var warn = '';
    res.warn.forEach(function (w) {
      warn += '<li>' + (w.type === 'syntax' ? S('السطر ' + w.line + ': الصيغة «أصل > أصل».', 'Line ' + w.line + ': use "asset > asset".') : S('السطر ' + w.line + ': اسم غير موجود بين الأصول، فتجاهلته.', 'Line ' + w.line + ': a name is not among the assets, so it was ignored.')) + ' <code dir="ltr">' + esc(w.text) + '</code></li>';
    });
    $('rwarn').innerHTML = warn ? '<div class="alert"><ul>' + warn + '</ul></div>' : '';
    $('samplebar').hidden = !isSample;
    var steps = res.steps, nFix = steps.filter(function (s) { return s.kind === 'fix'; }).length;
    var bad = res.violations.length;
    $('kpis').innerHTML =
      '<div class="kpi hot"><span class="k">' + S('الخطوات', 'Steps') + '</span><b>' + steps.length + '</b><span class="u">' + S('من ' + nIn + ' أصلًا في المدخلات', 'from ' + nIn + ' assets in the input') + '</span></div>' +
      '<div class="kpi"><span class="k">' + S('المراحل', 'Waves') + '</span><b>' + res.waves + '</b><span class="u">' + S('خطوات المرحلة الواحدة لا تعتمد على بعضها', 'steps in one wave do not depend on each other') + '</span></div>' +
      '<div class="kpi"><span class="k">' + S('استبدال الآن', 'Replace now') + '</span><b>' + nFix + '</b><span class="u">' + S('ضعيفة اليوم، بلا متطلبات', 'weak today, no prerequisites') + '</span></div>' +
      '<div class="kpi"><span class="k">' + S('بلا خطوات', 'No step needed') + '</span><b>' + res.skipped.length + '</b><span class="u">' + S('سليمة أو هجينة أو PQC', 'ok, hybrid or PQC') + '</span></div>' +
      (res.daysKnown ? '<div class="kpi"><span class="k">' + S('الجهد الكلي', 'Total effort') + '</span><b>' + Math.round(res.days * 10) / 10 + '</b><span class="u">' + S('أيام عمل للفرد، كما في التقييم', 'person-days, as given in the assessment') + '</span></div>' : '');
    $('check').className = 'alert ' + (bad ? 'err' : 'ok');
    $('check').innerHTML = bad
      ? S('فشل فحص الترتيب: ' + bad + ' خطوة تسبق متطلبها. هذا خطأ في الأداة، لا تعتمد هذه الخطة.', 'Order check failed: ' + bad + ' step(s) come before a prerequisite. That is a bug in the tool; do not rely on this plan.')
      : S('فحص الترتيب: كل خطوة تأتي بعد كل متطلباتها (' + res.links + ' رابط اعتماد، 0 مخالفة). الفحص يغطي القواعد المذكورة أدناه فقط.', 'Order check: every step comes after all of its prerequisites (' + res.links + ' dependency links, 0 violations). The check covers only the rules listed below.');
    var rows = steps.map(function (s) {
      var a = P.actionName(s), r = P.reasonText(s);
      var pr = s.pulledForward ? pill(s.priority) + ' <span class="pillarrow" aria-hidden="true">' + S('←', '→') + '</span> ' + pill(s.effective) : pill(s.kind === 'gate' || s.kind === 'trust' || s.kind === 'caq' ? s.effective : s.priority);
      var pre = s.prereq.length ? '<span dir="ltr">' + s.prereq.join(', ') + '</span>' : '<span class="muted">' + S('لا شيء', 'none') + '</span>';
      var act = s.asset ? '<bdi dir="ltr">' + esc(s.asset) + '</bdi>' : '<span class="ar">' + esc(a.ar) + '</span><span class="en">' + esc(a.en) + '</span>';
      return '<tr id="step-' + s.step + '"><td data-la="الخطوة" data-en="Step" class="sn"><b dir="ltr">' + s.step + '</b><span class="wv" dir="ltr">W' + s.wave + '</span></td>' +
        '<td data-la="العمل" data-en="Action" class="ac"><span class="kind">' + S(P.KIND_AR[s.kind], P.KIND_EN[s.kind]) + '</span><div class="act">' + act + '</div><div class="why"><span class="ar">' + esc(r.ar) + '</span><span class="en">' + esc(r.en) + '</span></div></td>' +
        '<td data-la="الأولوية" data-en="Priority" class="pr">' + pr + '</td>' +
        '<td data-la="بعد الخطوات" data-en="After steps" class="af">' + pre + '</td></tr>';
    }).join('');
    $('rows').innerHTML = rows;
    var sk = res.skipped.length ? '<summary>' + S('أصول بلا خطوات (' + res.skipped.length + ')', 'Assets with no step (' + res.skipped.length + ')') + '</summary><ul>' + res.skipped.map(function (r) { return '<li dir="ltr">' + esc(r.asset) + ' <span class="muted">(' + esc(r.status) + ')</span></li>'; }).join('') + '</ul>' : '';
    $('skipped').innerHTML = sk; $('skipped').hidden = !sk;
    showOut(true);
    $('out').scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  function save(name, text, mime) {
    var b = new Blob([text], { type: mime }), u = URL.createObjectURL(b), a = document.createElement('a');
    a.href = u; a.download = name; document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(u); }, 2000);
  }
  $('bbuild').onclick = build;
  $('bsample').onclick = function () { $('src').value = JSON.stringify({ assets: SAMPLE }, null, 1); $('rules').value = SAMPLE_RULES; isSample = true; build(); };
  $('bclear').onclick = function () { $('src').value = ''; $('rules').value = ''; $('file').value = ''; isSample = false; plan = null; showOut(false); showErr(); };
  $('src').addEventListener('input', function () { isSample = false; });
  $('file').addEventListener('change', function () {
    var f = this.files && this.files[0]; if (!f) return;
    if (f.size > 5 * 1024 * 1024) { showErr('الملف أكبر من 5 ميغابايت.', 'The file is larger than 5 MB.'); return; }
    var rd = new FileReader();
    rd.onload = function () { $('src').value = String(rd.result); isSample = false; build(); };
    rd.onerror = function () { showErr('تعذّرت قراءة الملف.', 'Could not read the file.'); };
    rd.readAsText(f);
  });
  $('xcsv').onclick = function () { if (plan) save('tahsin-migration-plan' + (isSample ? '-SAMPLE' : '') + '.csv', P.toCSV(plan, isSample), 'text/csv;charset=utf-8'); };
  $('xjson').onclick = function () { if (plan) save('tahsin-migration-plan' + (isSample ? '-SAMPLE' : '') + '.json', P.toJSON(plan, isSample, today(), $('rules').value), 'application/json'); };
  $('xprint').onclick = function () { window.print(); };
  // assumptions list
  $('assump').innerHTML = P.ASSUMPTIONS.map(function (a) { return '<li>' + S(a[0], a[1]) + '</li>'; }).join('');
})();
