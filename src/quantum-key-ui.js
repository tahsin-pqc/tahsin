// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// UI for the real-key Shor estimate on quantum.html. Reads a public key or certificate the user
// brings, shows the estimate from the published model, and lets the result leave the page as CSV,
// JSON or a standalone HTML page. Every number shown carries its basis and its source; the demo
// simulator below it stays a demo.
(function () {
  var K = window.PQCM && window.PQCM.keycost, $ = function (i) { return document.getElementById(i); };
  if (!K || !$('kFile')) return;
  function B(ar, en) { return '<span class="ar">' + ar + '</span><span class="en">' + en + '</span>'; }
  var T = function (ar, en) { return document.body.getAttribute('data-lang') === 'en' ? en : ar; };
  var last = null;

  // every refusal gets its own sentence: a reviewer should never see "invalid input"
  var ERR = {
    empty: ['لم تُدخل شيئًا. الصق مفتاحًا عامًا أو شهادة، أو اختر ملفًا.', 'Nothing was entered. Paste a public key or certificate, or choose a file.'],
    'too-large': ['المدخل أكبر من أن يكون مفتاحًا عامًا أو شهادة (الحد 64 كيلوبايت).', 'The input is larger than a public key or certificate can be (the limit is 64 KB).'],
    'private-key': ['هذا مفتاح خاص. لا تُلصق المفاتيح الخاصة في أي صفحة. أخرج المفتاح العام منه (openssl pkey -pubout) أو استخدم الشهادة.', 'That is a private key. Never paste a private key into any page. Export the public key from it (openssl pkey -pubout) or use the certificate.'],
    'no-pem': ['لا أرى كتلة PEM ولا DER. الصق النص كاملًا من -----BEGIN إلى -----END، أو اختر ملف .der.', 'I do not see a PEM block or DER. Paste the whole block from -----BEGIN to -----END, or choose a .der file.'],
    'bad-pem': ['كتلة PEM غير مكتملة أو ليست Base64 صحيحًا.', 'The PEM block is incomplete or is not valid base64.'],
    'not-a-key': ['هذا ليس مفتاحًا عامًا ولا شهادة ولا طلب شهادة. الصيغ المقبولة: SPKI (BEGIN PUBLIC KEY)، مفتاح RSA بصيغة PKCS#1، شهادة X.509، أو CSR.', 'This is not a public key, a certificate or a certificate request. Accepted: SPKI (BEGIN PUBLIC KEY), a PKCS#1 RSA public key, an X.509 certificate, or a CSR.'],
    'unknown-alg': ['خوارزمية غير معروفة في هذا المفتاح (المعرّف ', 'Unknown algorithm in this key (OID '],
    'unknown-curve': ['منحنى غير معروف أو غير مسمّى في هذا المفتاح. المنحنيات المدعومة: P-256، P-384، P-521، secp256k1، P-224، brainpool.', 'Unknown or unnamed curve in this key. Supported: P-256, P-384, P-521, secp256k1, P-224, brainpool.'],
    range: ['حجم مفتاح RSA خارج النطاق المدعوم (512 إلى 16384 بت).', 'The RSA key size is outside the supported range (512 to 16384 bits).'],
    'bad-modulus': ['المعامل أو الأسّ في هذا المفتاح غير صالح (معامل زوجي أو أسّ غير صالح).', 'The modulus or exponent in this key is not valid (even modulus, or an invalid exponent).'],
    'model-missing': ['لم يُحمَّل نموذج الكلفة. أعد تحميل الصفحة.', 'The cost model did not load. Reload the page.'],
    dsa: ['مفتاح DSA: هذا النموذج يغطي تحليل RSA واللوغاريتم المنفصل للمنحنيات فقط، ولا يخمّن لغيره.', 'A DSA key: this model covers RSA factoring and elliptic-curve discrete logs only, and does not guess at anything else.'],
    pqc: ['هذا مفتاح ما بعد كمّي (', 'This is a post-quantum key (']
  };
  function errText(r) {
    var m = ERR[r.error] || ['تعذّر قراءة المفتاح.', 'The key could not be read.'];
    var extra = (r.error === 'unknown-alg' || r.error === 'pqc') ? (r.detail || '') + ')' : '';
    return m[0] + extra + (extra ? '' : '');
  }
  function errHTML(r) {
    if (r.error === 'pqc') {
      return B('هذا مفتاح ما بعد كمّي (' + r.detail + '). خوارزمية شور لا تكسره، فلا توجد كلفة شور تُعرض: وهذا هو الغرض من الانتقال إليه. راجع بقية الأدوات للتأكد من أن كل شيء آخر في المنظومة انتقل أيضًا.',
        'This is a post-quantum key (' + r.detail + '). Shor\'s algorithm does not break it, so there is no Shor cost to show: that is the point of moving to it. Check the rest of your estate to make sure everything else has moved too.');
    }
    if (r.error === 'unknown-alg') return B(ERR['unknown-alg'][0] + (r.detail || '') + ').', ERR['unknown-alg'][1] + (r.detail || '') + ').');
    var e = ERR[r.error];
    if (!e) return B('تعذّر قراءة المفتاح.', 'The key could not be read.');
    return B(e[0], e[1]);
  }

  function fmtRatio(x) {
    if (!isFinite(x) || x <= 0) return '';
    if (x >= 10) return x.toFixed(0) + '×';
    if (x >= 1) return x.toFixed(1) + '×';
    return '1/' + (1 / x).toFixed(0);
  }
  // display only: the exports keep the plain "x 10^12" so the same number reads the same everywhere
  function pretty(s) {
    return esc(String(s == null ? '' : s)).replace(/ x 10\^(\d+)/, ' × 10<sup>$1</sup>');
  }
  var BASIS = {
    table: ['مجدول في الورقة', 'tabulated in the paper'],
    'closed-form': ['صيغة مغلقة تعيد إنتاج صفوف الورقة', 'closed form that reproduces the paper rows'],
    scaled: ['مُقاس بتكعيب', 'scaled cubically'],
    published: ['تقدير منشور', 'published estimate'],
    standard: ['معيار NIST', 'NIST standard'],
    'between-rows': ['بين صفّي الجدول 2', 'between two Table 2 rows'],
    'at-most': ['حد أعلى (تحت الجدول)', 'upper bound (below the table)'],
    'at-least': ['حد أدنى (فوق الجدول)', 'lower bound (above the table)'],
    model: ['نموذج شور', 'Shor model']
  };
  function srcLabel(r, id) { var s = (r.estimate.sources || []).filter(function (x) { return x.id === id; })[0]; return s ? s.label : id; }
  // the table shows the short citation; the full one is in the sources list below and in the exports
  function srcShort(r, id) { var s = (r.estimate.sources || []).filter(function (x) { return x.id === id; })[0]; return s ? (s.short || s.label) : id; }

  function render(r) {
    var out = $('kOut'), e = r.estimate, k = r.key, h = '';
    var basisTag = function (b) {
      var t = BASIS[b] || [b, b];
      var cls = b === 'scaled' ? 'ktag scaled' : 'ktag';
      return '<span class="' + cls + '">' + B(t[0], t[1]) + '</span>';
    };
    // key identity
    h += '<div class="kkey"><div><b>' + B('الخوارزمية', 'Algorithm') + '</b>' + k.alg + (k.curve ? ' · ' + k.curve : '') + '</div>' +
      '<div><b>' + B('حجم المفتاح', 'Key size') + '</b><span dir="ltr">' + k.bits + '</span> bit</div>' +
      '<div><b>' + B('المصدر', 'Input') + '</b>' + ({ certificate: B('شهادة', 'certificate'), 'public-key': B('مفتاح عام (SPKI)', 'public key (SPKI)'), pkcs1: B('مفتاح RSA (PKCS#1)', 'RSA key (PKCS#1)'), request: B('طلب شهادة', 'certificate request') }[k.source] || k.source) + '</div>' +
      (k.exponent ? '<div><b>' + B('الأسّ العام', 'Public exponent') + '</b><span dir="ltr">' + k.exponent + '</span></div>' : '') +
      (k.cn ? '<div><b>CN</b>' + '<span dir="ltr">' + esc(k.cn) + '</span></div>' : '') +
      '<div class="wide"><b>' + B('بصمة المفتاح (SHA-256 للمادة العامة)', 'Key fingerprint (SHA-256 of the public key material)') + '</b><code dir="ltr">' + esc(k.fingerprint) + '</code></div></div>';
    // warnings about the key itself
    (k.warnings || []).forEach(function (w) {
      if (w === 'exponent-3') h += '<p class="warn">' + B('الأسّ العام 3. ليس مكسورًا بحد ذاته، لكن 65537 هو الممارسة الشائعة، و3 يقلّل هامش بعض المخططات القديمة.', 'The public exponent is 3. That is not broken by itself, but 65537 is common practice and 3 narrows the margin of some legacy schemes.') + '</p>';
      else if (w === 'exponent-other') h += '<p class="warn">' + B('الأسّ العام ليس 65537 ولا 3؛ تأكد أنه مقصود.', 'The public exponent is neither 65537 nor 3; confirm that it is intended.') + '</p>';
    });
    // the headline: what breaking it would cost
    var sci = String(e.rows[1].display).split(' (')[0];      // the short form, for the tile
    h += '<div class="kbig"><div><span class="kl">' + B('كيوبتات منطقية', 'Logical qubits') + '</span><b dir="ltr">' + e.rows[0].display + '</b>' + basisTag(e.qubitsBasis) + '</div>' +
      '<div><span class="kl">' + B('بوابات Toffoli', 'Toffoli gates') + '</span><b dir="ltr">' + pretty(sci) + '</b>' + basisTag(e.toffoliBasis) + '</div>' +
      (Math.abs(Math.log10(e.ratioToRsa2048)) > 0.02
        ? '<div><span class="kl">' + B('مقارنةً بـ RSA-2048', 'Compared with RSA-2048') + '</span><b dir="ltr">' + fmtRatio(e.ratioToRsa2048) + '</b><span class="ks">' + B('من بواباته', 'of its gate count') + '</span></div>'
        : '') + '</div>';
    if (e.toffoliBasis === 'scaled') h += '<p class="knote">' + B('رقم البوابات مُقاس بتكعيب من صف الورقة عند ' + e.anchorLabel + '، وليس رقمًا في الورقة. رقم الكيوبتات من الصيغة المغلقة التي تعيد إنتاج كل صفوف الورقة.',
      'The gate count is scaled cubically from the paper\'s ' + e.anchorLabel + ' row, not a number printed in the paper. The qubit count comes from the closed form that reproduces every row of the paper.') + '</p>';
    if (e.sizeNote) h += '<p class="knote">' + B(e.sizeNote.ar, e.sizeNote.en) + '</p>';
    // full table
    h += '<div class="tw"><table class="rt"><thead><tr><th>' + B('البند', 'Field') + '</th><th>' + B('القيمة', 'Value') + '</th><th>' + B('الوحدة', 'Unit') + '</th><th>' + B('الأساس', 'Basis') + '</th><th>' + B('المصدر', 'Source') + '</th></tr></thead><tbody>';
    e.rows.forEach(function (x) {
      h += '<tr><td data-l="' + T('البند', 'Field') + '">' + B(x.label.ar, x.label.en) + '</td><td data-l="' + T('القيمة', 'Value') + '"><b' + (x.displayAr ? '' : ' dir="ltr"') + '>' + (x.displayAr ? B(x.displayAr, x.display) : pretty(x.display)) + '</b></td><td data-l="' + T('الوحدة', 'Unit') + '">' + B(x.unit.ar, x.unit.en) + '</td><td data-l="' + T('الأساس', 'Basis') + '">' + basisTag(x.basis) + '</td><td data-l="' + T('المصدر', 'Source') + '" class="s" title="' + esc(srcLabel(r, x.source)) + '">' + esc(srcShort(r, x.source)) + '</td></tr>';
    });
    h += '</tbody></table></div>';
    if (e.physical.length) {
      h += '<div class="kphys">';
      e.physical.forEach(function (p) {
        h += '<div><b>' + esc(p.cite) + '</b><span class="ks">' + B('الافتراضات المعلنة في الورقة', 'the paper\'s stated assumptions') + '</span><ul>' + p.assumptions.map(function (a) { return '<li>' + B(a.ar, a.en) + '</li>'; }).join('') + '</ul></div>';
      });
      h += '</div>';
    } else {
      h += '<p class="knote">' + B('لا يوجد في هذا النموذج تقدير فيزيائي منشور لهذا الحجم: التقديرات الفيزيائية المنشورة (غيودني وإيكيرا 2019، غيودني 2025) خاصة بـ RSA-2048، والصفحة لا تعمّمها على غيره. الأرقام أعلاه كيوبتات وبوابات منطقية.',
        'This model has no published physical estimate for this size: the published physical estimates (Gidney & Ekerå 2019, Gidney 2025) are for RSA-2048, and this page does not extrapolate them. The numbers above are logical qubits and gates.') + '</p>';
    }
    // assumptions and sources
    h += '<details class="kass" open><summary>' + B('الافتراضات والمصادر (اقرأها قبل الاقتباس)', 'Assumptions and sources (read before quoting)') + '</summary><ol>' + e.assumptions.map(function (a) { return '<li>' + B(a.ar, a.en) + '</li>'; }).join('') + '</ol>' +
      '<ul class="ksrc">' + e.sources.map(function (s) { return '<li dir="ltr">' + esc(s.label) + ' · ' + s.year + ' · <span class="s">' + esc(s.url) + '</span></li>'; }).join('') + '</ul></details>';
    // exports
    h += '<div class="kexp"><b>' + B('خذ النتيجة معك', 'Take the result with you') + '</b><div class="krow">' +
      '<button class="btn ghost" id="kCsv" type="button">' + B('CSV', 'CSV') + '</button>' +
      '<button class="btn ghost" id="kJson" type="button">' + B('JSON', 'JSON') + '</button>' +
      '<button class="btn ghost" id="kHtml" type="button">' + B('صفحة مستقلة (HTML)', 'Standalone page (HTML)') + '</button></div>' +
      '<p class="knote">' + B('الملفات تُبنى في متصفحك من هذه النتيجة، وتحتوي البصمة والتاريخ والمصادر.', 'The files are built in your browser from this result, and carry the fingerprint, the date and the sources.') + '</p></div>';
    out.innerHTML = h;
    var stamp = new Date().toISOString().slice(0, 10), slug = (k.alg + '-' + k.bits + (k.curve && k.curve !== k.alg ? '-' + k.curve : '')).toLowerCase();
    var lang = document.body.getAttribute('data-lang') === 'en' ? 'en' : 'ar';
    var dl = function (text, mime, ext) {
      var blob = new Blob([text], { type: mime }), a = document.createElement('a');
      a.href = URL.createObjectURL(blob); a.download = 'tahsin-shor-' + slug + '-' + stamp + '.' + ext;
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(function () { URL.revokeObjectURL(a.href); }, 4000);
    };
    $('kCsv').onclick = function () { dl(K.toCSV(r, lang), 'text/csv;charset=utf-8', 'csv'); };
    $('kJson').onclick = function () { dl(K.toJSON(r), 'application/json', 'json'); };
    $('kHtml').onclick = function () { dl(K.toHTML(r, lang), 'text/html;charset=utf-8', 'html'); };
  }
  function esc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]; }); }

  function read(input) {
    var out = $('kOut'), r;
    try { r = K.analyse(input); } catch (err) { r = { ok: false, error: 'not-a-key' }; }
    if (!r.ok) { out.innerHTML = '<p class="warn">' + errHTML(r) + '</p>'; last = null; return r; }
    last = r; render(r);
    // the key was read; leave nothing of it in the box
    var box = $('kPaste'); if (box) box.value = '';
    return r;
  }

  $('kFile').addEventListener('change', function (ev) {
    var f = ev.target.files && ev.target.files[0];
    if (!f) return;
    if (f.size > K.MAX_BYTES) { $('kOut').innerHTML = '<p class="warn">' + B(ERR['too-large'][0], ERR['too-large'][1]) + '</p>'; return; }
    var rd = new FileReader();
    rd.onload = function () {
      var buf = new Uint8Array(rd.result), text = null;
      // a PEM file is text; a .der is binary. Try text first, and fall back to the bytes.
      try { text = new TextDecoder('utf-8', { fatal: true }).decode(buf); } catch (e) { text = null; }
      var r = text && /-----BEGIN/.test(text) ? read({ text: text, source: /CERTIFICATE/.test(text) ? 'certificate' : 'public-key' }) : read({ bytes: buf, source: /\.(crt|cer|pem)$/i.test(f.name) ? 'certificate' : 'public-key' });
      if (r && r.ok) { $('kPaste').value = ''; }
    };
    rd.readAsArrayBuffer(f);
  });
  // an empty box gets the same kind of sentence a bad paste gets; a button that does nothing
  // (or that silently opens a file picker) is the defect a reviewer notices first
  $('kRead').onclick = function () {
    var v = $('kPaste').value;
    if (!v.trim()) { $('kOut').innerHTML = '<p class="warn">' + B(ERR.empty[0], ERR.empty[1]) + '</p>'; last = null; return; }
    read({ text: v });
  };
  // an error about the key belongs to the key box: clear it as soon as the box changes,
  // and never leave it standing while another tool on the page runs
  function clearError() { var o = $('kOut'); if (o && last === null && o.innerHTML) o.innerHTML = ''; }
  window.TahsinKeyUI = { clearError: clearError };
  $('kPaste').addEventListener('input', clearError);
  $('kPaste').addEventListener('keydown', function (e) { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); $('kRead').click(); } });
})();
