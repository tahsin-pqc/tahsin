// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
/* Tahsin migration rehearsal page: wiring only. All processing is local; the page makes no
   network requests. The lane rule is enforced here as in the engine: the page writes only
   simulation lines; staging and production lines come only from what the user records. */
(function () {
  'use strict';
  var P = window.TahsinMigrationPlan, A = window.TahsinAssurance;
  var $ = function (id) { return document.getElementById(id); };
  function esc(s) { return String(s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); }
  function S(ar, en) { return '<span class="ar">' + esc(ar) + '</span><span class="en">' + esc(en) + '</span>'; }
  function T(ar, en) { return document.body.dataset.lang === 'en' ? en : ar; }
  function sha(s) {
    return crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)).then(function (b) {
      return Array.prototype.map.call(new Uint8Array(b), function (x) { return x.toString(16).padStart(2, '0'); }).join('');
    });
  }
  function today() { var d = new Date(); return d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0'); }

  // SAMPLE: invented assets for a fictional bank, written into this file. Not a scan of anyone's network.
  var SAMPLE = JSON.stringify({ assets: [
    { asset: 'Root CA RSA-4096 (offline root)', type: 'certificate', status: 'vulnerable', usage_role: 'sig', priority: 'P1' },
    { asset: 'TLS certificate RSA-2048: treasury-portal', type: 'certificate', status: 'vulnerable', usage_role: 'sig', priority: 'P3' },
    { asset: 'TLS key exchange ECDHE-P256: fx-settlement-api', type: 'protocol', status: 'vulnerable', usage_role: 'kex', priority: 'P2' },
    { asset: 'SHA-1 certificate signature: legacy-vpn', type: 'certificate', status: 'weak', usage_role: 'sig', priority: 'P0' },
    { asset: 'Unclassified key: hsm-slot-7', type: 'key', status: 'review', usage_role: 'unknown', priority: 'P2' },
    { asset: 'X25519MLKEM768: edge-cdn', type: 'protocol', status: 'hybrid', usage_role: 'kex', priority: '' }
  ] }, null, 2);

  var isSample = false, proto = null, sim = null, curLog = null, rowsCache = null;

  var STATUS_L = {
    vulnerable: ['معرّض للتسجيل الآن', 'vulnerable'], weak: ['ضعيف اليوم', 'weak'], review: ['يحتاج مراجعة', 'review'],
    ok: ['سليم', 'ok'], hybrid: ['هجين', 'hybrid'], pqc: ['PQC', 'PQC']
  };
  function stL(s) { var l = STATUS_L[s] || [s, s]; return S(l[0], l[1]); }

  function showErr(ar, en) {
    var e = $('err'); if (!ar) { e.hidden = true; e.innerHTML = ''; return; }
    e.hidden = false; e.innerHTML = '<b>' + S(ar, en) + '</b>';
  }

  function checkGroup(key, items) {
    if (!items.length) return '';
    var lab = A.CHECK_LABELS[key];
    return '<div class="ckg"><b>' + S(lab.ar, lab.en) + '</b><ul>' +
      items.map(function (c) { return '<li>' + S(c.ar, c.en) + '</li>'; }).join('') + '</ul>';
  }

  function renderSteps() {
    var h = '';
    proto.steps.forEach(function (e) {
      var badges = '<span class="tag">' + S('مرحلة ', 'Wave ') + e.wave + '</span>' +
        (e.needs_human_confirmation ? '<span class="tag hum">' + S('تأكيد يدوي', 'Human check') + '</span>' : '<span class="tag chg">' + S('تغيير', 'Change') + '</span>');
      h += '<details class="step"><summary><span class="seq">' + e.seq + '</span> ' + S(e.action.ar, e.action.en) + ' ' + badges + '</summary>' +
        '<p class="muted">' + S(e.reason.ar, e.reason.en) + '</p>' +
        (e.prereq.length ? '<p class="muted">' + S('بعد: ', 'After: ') + esc(e.prereq.join('، ')) + '</p>' : '') +
        ['support', 'trust_chain', 'negotiation', 'dependents', 'rollback', 'performance'].map(function (k) { return checkGroup(k, e.checks[k]); }).join('') +
        '</details>';
    });
    $('steps').innerHTML = h;
  }

  function renderSim() {
    var order = ['vulnerable', 'weak', 'review', 'ok', 'hybrid', 'pqc'];
    var rowsH = order.map(function (s) {
      var b = sim.before[s] || 0, a = sim.after[s] || 0;
      if (!b && !a) return '';
      return '<tr><td>' + stL(s) + '</td><td data-num="' + b + '">' + b + '</td><td data-num="' + a + '">' + a + '</td></tr>';
    }).join('');
    $('simtab').innerHTML = '<thead><tr><th>' + S('الحالة', 'State') + '</th><th>' + S('قبل', 'Before') + '</th><th>' + S('بعد المحاكاة', 'After simulation') + '</th></tr></thead><tbody>' + rowsH + '</tbody>';
    var v = $('viol');
    if (sim.order_violations) {
      v.hidden = false;
      v.innerHTML = '<b>' + S('ترتيب مكسور: ', 'Broken order: ') + '</b>' + S(
        sim.order_violations + ' خطوة تبدأ قبل متطلبها. مصدر الترتيب عُدّل؛ لا تعتمد على هذا الترتيب.',
        sim.order_violations + ' steps start before their prerequisite. The ordering source was modified; do not rely on this order.');
    } else { v.hidden = true; v.innerHTML = ''; }
  }

  function renderLog() {
    var lanes = { simulation: 0, staging: 0, production: 0 };
    curLog.lines.forEach(function (l) { lanes[l.lane]++; });
    $('logstat').innerHTML =
      '<div class="kpis">' +
      '<div class="kpi"><b>' + lanes.simulation + '</b><span>' + S('سطر محاكاة', 'simulation lines') + '</span></div>' +
      '<div class="kpi"><b>' + lanes.staging + '</b><span>' + S('سطر staging سجّلته أنت', 'staging lines you recorded') + '</span></div>' +
      '<div class="kpi"><b>' + lanes.production + '</b><span>' + S('سطر production سجّلته أنت', 'production lines you recorded') + '</span></div>' +
      '</div><p class="muted">' + S('رأس السلسلة: ', 'Chain head: ') + '<code class="mono" dir="ltr">' + esc((curLog.head || '').slice(0, 16)) + '…</code></p>';
  }

  function build() {
    showErr();
    var parsed = P.parseInput($('src').value);
    if (parsed.error) {
      var m = { empty: ['لا يوجد مدخل.', 'No input.'], json: ['الـJSON غير صالح.', 'Invalid JSON.'], cbom: ['هذا ملف CBOM؛ صدّر تقييم JSON أو CSV.', 'This is a CBOM file; export the assessment JSON or CSV.'], diff: ['هذا تصدير مقارنة فحص، لا تقييم.', 'This is a scan-diff export, not an assessment.'], plan: ['هذا تصدير خطة، لا تقييم.', 'This is a plan export, not an assessment.'] }[parsed.error] || ['تعذّرت القراءة.', 'Could not read the input.'];
      showErr(m[0], m[1]); return;
    }
    if (!parsed.rows.length) { showErr('لا أصول في المدخل.', 'No assets in the input.'); return; }
    var plan = P.buildPlan(parsed.rows, '');
    if (plan.error) { showErr('تعذّر بناء الخطة.', 'The plan could not be built.'); return; }
    rowsCache = parsed.rows;
    proto = A.protocol(plan);
    sim = A.simulate(parsed.rows, plan);
    $('out').hidden = false; $('logcard').hidden = false; $('reccard').hidden = false;
    $('samplebar').hidden = !isSample;
    $('kpis').innerHTML =
      '<div class="kpi"><b data-num="' + proto.counts.steps + '">' + proto.counts.steps + '</b><span>' + S('خطوة', 'steps') + '</span></div>' +
      '<div class="kpi"><b data-num="' + proto.counts.change_steps + '">' + proto.counts.change_steps + '</b><span>' + S('خطوة تغيير', 'change steps') + '</span></div>' +
      '<div class="kpi"><b data-num="' + proto.counts.human_steps + '">' + proto.counts.human_steps + '</b><span>' + S('تأكيد يدوي', 'human checks') + '</span></div>' +
      '<div class="kpi"><b data-num="' + sim.moved_assets + '">' + sim.moved_assets + '</b><span>' + S('أصل تحرك في المحاكاة', 'assets moved in simulation') + '</span></div>';
    renderSteps(); renderSim();
    var meta = { generated: today(), generatedAt: new Date().toISOString() };
    Promise.all([sha(sim.baseline_fingerprint_src), sha(sim.end_fingerprint_src)]).then(function (fp) {
      return A.buildLog(proto, sim, meta, { baseline: fp[0], simulatedEnd: fp[1] }, sha);
    }).then(function (log) { curLog = log; renderLog(); });
  }

  function download(name, text, type) {
    var b = new Blob([text], { type: type || 'application/jsonl' });
    var a = document.createElement('a'); a.href = URL.createObjectURL(b); a.download = name;
    document.body.appendChild(a); a.click();
    setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 500);
  }

  function verify() {
    var r = $('vresult');
    A.verifyLog($('vsrc').value, sha).then(function (v) {
      if (v.empty) { r.innerHTML = '<b>' + S('لا أسطر في المدخل: الصق سجل JSONL نزّلته من هذه الصفحة.', 'No lines in the input: paste a JSONL log you downloaded from this page.') + '</b>'; return; }
      if (!v.ok) {
        var head = (v.reason === 'json' || v.reason === 'lane')
          ? S('السطر ' + (v.bad_line + 1) + ' ليس سطر سجل صالحًا (JSON أو مسار غير مقروء).', 'Line ' + (v.bad_line + 1) + ' is not a valid record (unreadable JSON or lane).')
          : S('السلسلة مكسورة عند السطر ' + (v.bad_line + 1) + '.', 'Chain broken at line ' + (v.bad_line + 1) + '.');
        r.innerHTML = '<b>' + head + '</b> ' + S(
          'فُحص ' + v.checked + ' سطر سليم قبل هذا الموضع: ' + v.lanes.simulation + ' محاكاة، ' + v.lanes.staging + ' staging، ' + v.lanes.production + ' production.',
          v.checked + ' valid lines checked before that point: ' + v.lanes.simulation + ' simulation, ' + v.lanes.staging + ' staging, ' + v.lanes.production + ' production.') +
          ' <span class="muted">' + S('السطر المكسور لا يثبت شيئًا عن أي خدمة.', 'A broken line proves nothing about any service.') + '</span>';
        return;
      }
      r.innerHTML = '<b>' + S('السلسلة سليمة: ', 'Chain intact: ') + '</b>' +
        S(v.checked + ' سطر فُحص: ' + v.lanes.simulation + ' محاكاة، ' + v.lanes.staging + ' staging، ' + v.lanes.production + ' production.',
          v.checked + ' lines checked: ' + v.lanes.simulation + ' simulation, ' + v.lanes.staging + ' staging, ' + v.lanes.production + ' production.') +
        ' <span class="muted">' + S('السلامة تعني أن السجل لم يُحرَّر بعد الختم؛ لا تثبت شيئًا عن أي خدمة.', 'Integrity means the record was not edited after sealing; it proves nothing about any service.') + '</span>';
    });
  }

  function record() {
    if (!curLog) return;
    var lane = $('rlane').value, st = $('rstat');
    if (!$('rhash').value.trim()) { st.innerHTML = '<b>' + S('بصمة إعادة الفحص مطلوبة: سطر staging أو production بلا دليل لا يُقبل.', 'The re-scan fingerprint is required: a staging or production line without evidence is not accepted.') + '</b>'; return; }
    A.recordLine(curLog, lane, {
      step_key: $('rstep').value.trim() || null,
      rescan_fingerprint: $('rhash').value.trim(),
      note: $('rnote').value.trim() || null,
      recorded_at: new Date().toISOString(),
      source: 'recorded by the user from their own re-scan'
    }, sha).then(function (r) {
      if (r.error) { st.innerHTML = '<b>' + S('المسار غير صالح.', 'Invalid lane.') + '</b>'; return; }
      renderLog();
      st.innerHTML = S('سُجّل في مسار ' + lane + '. نزّل السجل من جديد ليحمل السطر.', 'Recorded in the ' + lane + ' lane. Download the log again to carry the line.');
    });
  }

  $('bbuild').addEventListener('click', build);
  $('bsample').addEventListener('click', function () { isSample = true; $('src').value = SAMPLE; build(); });
  $('bclear').addEventListener('click', function () {
    isSample = false; proto = sim = curLog = rowsCache = null;
    $('src').value = ''; $('file').value = ''; $('out').hidden = true; $('logcard').hidden = true; $('reccard').hidden = true;
    showErr();
  });
  $('file').addEventListener('change', function () {
    var f = this.files && this.files[0]; if (!f) return;
    var rd = new FileReader();
    rd.onload = function () { isSample = false; $('src').value = String(rd.result || ''); build(); };
    rd.readAsText(f);
  });
  $('xjsonl').addEventListener('click', function () { if (curLog) download('tahsin-rehearsal-' + today() + '.jsonl', A.logToJSONL(curLog)); });
  $('xprint').addEventListener('click', function () {
    // Print carries the whole protocol: open every step so its reason and six checks print,
    // then put the page back the way the visitor had it.
    var ds = Array.prototype.slice.call(document.querySelectorAll('#steps details'));
    var was = ds.map(function (d) { return d.open; });
    ds.forEach(function (d) { d.open = true; });
    var done = false;
    function restore() {
      if (done) return; done = true;
      ds.forEach(function (d, i) { d.open = was[i]; });
      window.removeEventListener('afterprint', restore);
    }
    window.addEventListener('afterprint', restore);
    window.print();
    setTimeout(restore, 1000);
  });
  $('bverify').addEventListener('click', verify);
  $('brecord').addEventListener('click', record);
})();
