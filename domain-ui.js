// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Domain check page logic. Reads public records through domain-core.js and draws them. Nothing here
// decides anything: every line on the screen comes from a named source, or it is not shown.
var $ = function (id) { return document.getElementById(id); };
function esc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); }
function B(ar, en) { return '<span class="ar">' + esc(ar) + '</span><span class="en">' + esc(en) + '</span>'; }
// The same pair for strings written here, with their own markup kept: nothing from a source passes through it.
function BR(ar, en) { return '<span class="ar">' + ar + '</span><span class="en">' + en + '</span>'; }
function setMsg(el, kind, ar, en) { el.className = 'msg ' + kind; el.innerHTML = B(ar, en); el.hidden = false; }
var D = (window.PQCM || {}).domain;
var S = { last: null, running: false };

// Every finding's wording, once, in both languages. {n}, {keys}, {all}, {days} come from the check.
var F = {
  'cert-sha1': ['{n} شهادة منشورة موقّعة بـ SHA-1. SHA-1 مكسور للتصادم، وأي توقيع به لا يُعتمد عليه اليوم.', '{n} published certificate(s) signed with SHA-1. SHA-1 is collision-broken, and no signature made with it can be relied on today.'],
  'cert-md5': ['{n} شهادة منشورة موقّعة بـ MD5. MD5 مكسور للتصادم.', '{n} published certificate(s) signed with MD5. MD5 is collision-broken.'],
  'cert-rsa-small': ['{n} شهادة بمفتاح RSA أقل من 2048 بت. هذا قصير اليوم، قبل أي اعتبار كمّي.', '{n} certificate(s) with an RSA key under 2048 bits. That is short today, before any quantum consideration.'],
  'cert-expired': ['{n} شهادة منشورة منتهية الصلاحية ما زالت في سجلات الشفافية. قد تكون قديمة فقط: الشهادة المنتهية في السجل لا تعني أن الموقع يستخدمها.', '{n} published certificate(s) past their validity date are still in the transparency logs. They may simply be old: an expired certificate in a log does not mean the site still serves it.'],
  'cert-classical': ['كل الشهادات المنشورة ({n}) تستخدم خوارزمية مفتاح عام يكسرها كمبيوتر كمّي: {keys}. هذا هو سبب وجود الأداة، لا خطأ في الإعداد.', 'Every published certificate ({n}) uses a public-key algorithm a quantum computer breaks: {keys}. This is why the tool exists, not a misconfiguration.'],
  'cert-expiring': ['{n} شهادة تنتهي خلال {days} يومًا.', '{n} certificate(s) expire within {days} days.'],
  'cert-wildcard': ['{n} شهادة بنطاق شامل (*). النطاق الشامل يغطي أسماء لم تُدرج هنا، ويوسّع أثر أي تسريب مفتاح.', '{n} wildcard certificate(s) (*). A wildcard covers names not listed here, and it widens the effect of a leaked key.'],
  'many-issuers': ['{n} جهة إصدار مختلفة في السجلات. كل جهة إضافية توسّع ما يجب متابعته عند الترحيل.', '{n} different issuers appear in the logs. Each extra issuer widens what has to be followed during migration.'],
  'spf-missing': ['لا سجل SPF على هذا الاسم. أي خادم يستطيع إرسال بريد باسمه.', 'No SPF record on this name. Any server can send mail using it.'],
  'spf-weak': ['سجل SPF ينتهي بـ {all}. هذا لا يمنع انتحالًا فعليًا.', 'The SPF record ends with {all}. That does not stop real spoofing.'],
  'dmarc-missing': ['لا سجل DMARC. لا سياسة معلنة لما يفعله المستلمون بالبريد المنتحل.', 'No DMARC record. There is no published policy for what receivers should do with spoofed mail.'],
  'dmarc-none': ['DMARC منشور بـ p=none: يراقب ولا يمنع.', 'DMARC is published with p=none: it monitors, it does not block.'],
  'dmarc-no-policy': ['سجل DMARC بلا p= صالح: لا سياسة تُطبَّق.', 'The DMARC record has no valid p=: no policy is applied.'],
  'caa-missing': ['لا سجل CAA. أي جهة إصدار تستطيع إصدار شهادة لهذا الاسم.', 'No CAA record. Any certificate authority may issue for this name.'],
  'dnssec-off': ['الاسم غير موقّع بـ DNSSEC: ردود DNS لا يمكن التحقق من صحتها تشفيريًا.', 'The name is not DNSSEC-signed: DNS answers cannot be verified cryptographically.']
};
var PRN = { P0: ['P0 الآن', 'P0 now'], P1: ['P1 عاجل', 'P1 urgent'], P2: ['P2 مخطط', 'P2 planned'], P3: ['P3 لاحقًا', 'P3 later'] };
var LVL = { critical: ['حرج', 'Critical'], high: ['عالٍ', 'High'], medium: ['متوسط', 'Medium'], low: ['منخفض', 'Low'], none: ['لا نتيجة', 'Nothing found'] };

function fill(tpl, args) {
  return String(tpl).replace(/\{(\w+)\}/g, function (m, k) { return args && args[k] != null ? String(args[k]) : m; });
}
function when(ms) { return ms ? new Date(ms).toISOString().slice(0, 10) : '—'; }
function srcOf(r, needle) { var s = (r.sources || []).filter(function (x) { return x.name.indexOf(needle) >= 0; })[0]; return s || {}; }

// Evidence: the source, the exact request, and the value as published. No finding is drawn without it.
function evidence(r, f) {
  var ev = { src: '', url: '', raw: '' };
  if (/^cert-/.test(f.id)) {
    var ct = srcOf(r, 'Cert Spotter');
    ev.src = 'Cert Spotter'; ev.url = ct.url || '';
    ev.raw = (r.certs.groups || []).map(function (g) { return g.sig + ' · ' + g.key + ' ×' + g.count; }).join(' | ');
  } else if (f.id.indexOf('spf') === 0) {
    var sp = srcOf(r, 'SPF'); ev.src = sp.name; ev.url = sp.url || ''; ev.raw = r.dns.spf.raw || '—';
  } else if (f.id.indexOf('dmarc') === 0) {
    var dm = srcOf(r, 'DMARC'); ev.src = dm.name; ev.url = dm.url || ''; ev.raw = r.dns.dmarc.raw || '—';
  } else if (f.id === 'caa-missing') {
    var ca = srcOf(r, 'CAA'); ev.src = ca.name; ev.url = ca.url || '';
    if (r.dns.caa.length) ev.raw = r.dns.caa.join(' | ');
    else ev.rawB = ['لا يوجد رد CAA', 'no CAA answer'];
  } else if (f.id === 'dnssec-off') {
    var ds = srcOf(r, 'DS'); ev.src = ds.name; ev.url = ds.url || ''; ev.raw = 'DS answers: ' + r.dns.dnssec.ds + ' · DNSKEY answers: ' + r.dns.dnssec.dnskey;
  }
  return ev;
}

var SRCNAME = { ct: ['سجلات الشفافية', 'the transparency logs'], spf: ['SPF', 'SPF'], dmarc: ['DMARC', 'DMARC'], caa: ['CAA', 'CAA'], mx: ['MX', 'MX'] };
function missingNames(r) {
  return (r.failed || []).map(function (k) {
    // The log was read from the fallback, so what is missing is the key type, not the log itself.
    if (k === 'ct' && r.certs && r.certs.fallback) return ['سجلات الشفافية بلا نوع مفتاح', 'the logs without a key type'];
    return SRCNAME[k] || [k, k];
  });
}
function verdict(r) {
  var c = r.counts, lvl = LVL[r.level] || LVL.none;
  var miss = missingNames(r), incomplete = miss.length > 0;
  // A level is a statement about what was read. When a source did not answer, the page says so instead
  // of printing a calmer level than the evidence supports.
  var cls = incomplete ? 'p-warn' : (r.level === 'critical' ? 'p-bad' : (r.level === 'high' ? 'p-warn' : 'p-ok'));
  var h = '<div id="tierbar">' +
    '<span class="p-badge ' + cls + '"><b>' + (incomplete ? (r.certs && r.certs.fallback ? B('ناقص', 'Partial') : B('غير مكتمل', 'Incomplete')) : B(lvl[0], lvl[1])) + '</b></span>' +
    '<span class="p-badge">P0 ' + c.P0 + ' · P1 ' + c.P1 + ' · P2 ' + c.P2 + ' · P3 ' + c.P3 + '</span>' +
    (incomplete ? '<span class="p-badge p-warn">' + B('لم يجب: ', 'no answer from: ') + miss.map(function (m) { return B(m[0], m[1]); }).join(' · ') + '</span>' : '') +
    '<span class="p-badge" dir="ltr">' + esc(r.domain) + '</span>' +
    '<span class="p-badge">' + B('قرئ في', 'read at') + ' <span dir="ltr">' + esc(new Date(r.startedAt).toISOString().slice(0, 16).replace('T', ' ')) + 'Z</span></span>' +
    '</div>';
  var kpi = '<div id="kpis">' + certKpis(r) +
    kpiBox(r.dns.dnssec.answered ? (r.dns.dnssec.signed ? B('موقّع', 'signed') : B('غير موقّع', 'not signed')) : unknown(), 'DNSSEC', 'DNSSEC') +
    '</div>';
  return h + kpi;
}
// "—" is not zero: a cell whose source did not answer says so in words next to it.
function unknown() { return B('— غير معروف', '— unknown'); }
function kpiBox(v, ar, en, note) {
  var shown = (v === null || v === undefined || v === '') ? unknown() : (typeof v === 'string' ? v : esc(v));
  return '<div class="p-kpi"><span class="p-k">' + B(ar, en) + '</span><b>' + shown + '</b>' + (note ? '<span class="p-k">' + note + '</span>' : '') + '</div>';
}
function certKpis(r) {
  var c = r.certs, fb = c.fallback;
  if (fb) {
    // crt.sh knows names, issuers and dates. It does not hand over the certificate, so the key type,
    // the lifetime and the expiry count are not known, and the cells say that instead of zero.
    return kpiBox(fb.names.length, 'اسم في السجلات', 'names in the logs', B('من crt.sh، بلا نوع مفتاح', 'from crt.sh, no key type')) +
      kpiBox(fb.issuers.length, 'جهة إصدار', 'issuers') +
      kpiBox(fb.entries, 'إصدار في السجل', 'log entries') +
      kpiBox(null, 'وسيط العمر بالأيام', 'median lifetime, days') +
      kpiBox(null, 'تنتهي خلال ٣٠ يومًا', 'expiring in 30 days') +
      kpiBox(null, 'بنطاق شامل *', 'wildcard');
  }
  if (!c.read) {
    return kpiBox(null, 'شهادة منشورة', 'published certificates') + kpiBox(null, 'جهة إصدار', 'issuers') +
      kpiBox(null, 'وسيط العمر بالأيام', 'median lifetime, days') + kpiBox(null, 'تنتهي خلال ٣٠ يومًا', 'expiring in 30 days') +
      kpiBox(null, 'بنطاق شامل *', 'wildcard');
  }
  return kpiBox(c.total, 'شهادة منشورة', 'published certificates') +
    kpiBox((c.issuers || []).length, 'جهة إصدار', 'issuers') +
    kpiBox(c.medianDays == null ? null : c.medianDays, 'وسيط العمر بالأيام', 'median lifetime, days') +
    kpiBox(c.expiring30, 'تنتهي خلال ٣٠ يومًا', 'expiring in 30 days') +
    kpiBox(c.wildcards, 'بنطاق شامل *', 'wildcard');
}

function certsSection(r) {
  var c = r.certs, ct = srcOf(r, 'Cert Spotter');
  var h = '<h2>' + B('الشهادات المنشورة', 'Published certificates') + '</h2>';
  if (!ct.ok && c.fallback) {
    var fb = c.fallback;
    h += '<p class="p-note warn-note">' + BR('لم تُجب خدمة سجلات الشفافية الأولى (' + esc(ct.error === 'rate-limited' ? 'حد الاستخدام 429' : (ct.error || 'خطأ')) + ')، فقُرئ السجل من crt.sh. <b>crt.sh لا يعطي جسم الشهادة، فلا نوع مفتاح ولا خوارزمية:</b> سؤال "أي خوارزمية تُوقّع بها هذه الشهادات" بلا جواب هنا، ولم تُصنَّف شهادة واحدة. الأسماء وتواريخ الصلاحية وجهات الإصدار أدناه كما نُشرت.',
      'The first transparency service did not answer (' + esc(ct.error === 'rate-limited' ? 'rate limit, 429' : (ct.error || 'error')) + '), so the log was read from crt.sh. <b>crt.sh does not hand over the certificate, so there is no key type and no algorithm:</b> the question "which algorithm signs these certificates" is unanswered here, and no certificate was classified. The names, dates and issuers below are as published.') + '</p>';
    h += '<div class="d-grid">' +
      '<div class="d-cell"><b>' + B('أسماء في السجل', 'names in the logs') + '</b><div class="d-raw" dir="ltr">' + esc(fb.names.slice(0, 12).join('\n')) + '</div></div>' +
      '<div class="d-cell"><b>' + B('جهات الإصدار', 'issuers') + '</b><div class="d-raw" dir="ltr">' + esc(fb.issuers.join('\n')) + '</div></div>' +
      '<div class="d-cell"><b>' + B('أقدم إصدار / أحدث انتهاء', 'earliest issue / latest expiry') + '</b><div class="d-raw" dir="ltr">' + when(fb.earliest) + ' / ' + when(fb.latest) + '</div></div>' +
      '</div>';
    h += '<p class="p-note">' + B('المصدر: ', 'Source: ') + '<a href="' + esc(fb.url || '') + '" rel="noopener noreferrer" dir="ltr">crt.sh</a> · ' + esc(fb.entries) + ' ' + B('إصدار في الرد', 'log entries in the answer') + '</p>';
    return h;
  }
  if (!ct.ok) {
    h += '<p class="p-note warn-note">' + BR('<b>الشهادات هنا غير معروفة، وليست صفرًا.</b> لم يُقرأ أي سجل، فالصفحة لا تقول عن هذا الاسم شيئًا عن شهاداته.', '<b>The certificates here are unknown, not zero.</b> No log was read, so this page says nothing about this name\'s certificates.') + '</p>';
    h += '<p class="p-note warn-note">' + B('لم تُقرأ سجلات الشفافية: ' + (ct.error === 'rate-limited' ? 'الخدمة رفضت الطلب لحد الاستخدام (429). أعد المحاولة بعد قليل.' : 'الطلب فشل (' + (ct.error || 'unknown') + ').'), 'The transparency logs were not read: ' + (ct.error === 'rate-limited' ? 'the service refused the request on its rate limit (429). Try again shortly.' : 'the request failed (' + (ct.error || 'unknown') + ').')) + '</p>';
    return h;
  }
  if (!c.total) {
    h += '<p class="p-note warn-note">' + BR('لم تُرجع الخدمة أي شهادة لهذا الاسم. <b>هذا لا يعني أنه بلا شهادة:</b> البحث بالاسم لا يطابق شهادة بنطاق شامل مثل <span dir="ltr">*.github.io</span>، ولا شهادة مسجّلة باسم آخر. اقرأها "لا شيء معروف" لا "نظيف".', 'The service returned no certificate for this name. <b>That does not mean it has none:</b> a hostname search does not match a wildcard certificate such as <span dir="ltr">*.github.io</span>, nor a certificate logged under another name. Read it as "nothing known", not "clean".') + '</p>';
    return h;
  }
  h += '<div class="d-scroll"><table class="d-tab"><thead><tr>' +
    '<th>' + B('التوقيع', 'Signature') + '</th><th>' + B('المفتاح', 'Key') + '</th><th>' + B('العدد', 'Count') + '</th>' +
    '<th>' + B('العمر بالأيام', 'Lifetime, days') + '</th><th>' + B('أحدث انتهاء', 'Newest expiry') + '</th><th>' + B('شامل *', 'Wildcard') + '</th></tr></thead><tbody>';
  c.groups.forEach(function (g) {
    h += '<tr><td dir="ltr">' + esc(g.sig) + '</td><td dir="ltr">' + esc(g.key) + '</td><td>' + g.count + '</td><td>' + (g.days == null ? '—' : g.days) + '</td><td dir="ltr">' + when(g.notAfter) + '</td><td>' + (g.wildcard ? '✓' : '—') + '</td></tr>';
  });
  h += '</tbody></table></div>';
  if (c.issuers.length) h += '<p class="p-note">' + B('جهات الإصدار: ', 'Issuers: ') + '<span dir="ltr">' + c.issuers.map(esc).join(' · ') + '</span></p>';
  if (c.truncated) h += '<p class="p-note">' + B('قُرئت أول ' + c.total + ' شهادة قابلة للقراءة من قائمة أطول. القائمة الكاملة تحتاج مصدرًا آخر.', 'The first ' + c.total + ' readable certificates were read from a longer list. A full list needs another source.') + '</p>';
  h += '<p class="p-note">' + B('كل سطر أعلاه مقروء من الشهادة نفسها بمحلّل X.509 المحلي: الخوارزمية ونوع المفتاح وحجمه وتواريخ الصلاحية. الرابط: ', 'Every row above is read from the certificate itself with the local X.509 parser: algorithm, key type and size, validity dates. Source: ') + '<a href="' + esc(ct.url || '') + '" rel="noopener noreferrer" dir="ltr">Cert Spotter</a></p>';
  return h;
}

function mailSection(r) {
  var d = r.dns;
  var h = '<h2>' + B('البريد و DNS', 'Mail and DNS') + '</h2><div class="d-grid">';
  h += '<div class="d-cell"><b>' + B('MX', 'MX') + '</b><div dir="ltr" class="d-raw">' + (d.mx.length ? d.mx.map(esc).join('<br>') : B('لا سجل MX', 'no MX record')) + '</div>' +
    (d.mx.indexOf('0 .') >= 0 ? '<p class="p-note">' + B('سجل MX صفري: الاسم يعلن أنه لا يستقبل بريدًا.', 'Null MX: the name declares that it accepts no mail.') + '</p>' : '') + '</div>';
  h += '<div class="d-cell"><b>SPF</b><div dir="ltr" class="d-raw">' + (d.spf.raw ? esc(d.spf.raw) : B('لا سجل', 'none')) + '</div>' +
    (d.spf.state === 'present' ? '<p class="p-note">' + B('ينتهي بـ ', 'ends with ') + '<span dir="ltr">' + esc(d.spf.all || '—') + '</span></p>' : '') + '</div>';
  h += '<div class="d-cell"><b>DMARC</b><div dir="ltr" class="d-raw">' + (d.dmarc.raw ? esc(d.dmarc.raw) : B('لا سجل', 'none')) + '</div>' +
    (d.dmarc.policy ? '<p class="p-note">p=' + esc(d.dmarc.policy) + (d.dmarc.subdomainPolicy ? ' · sp=' + esc(d.dmarc.subdomainPolicy) : '') + '</p>' : '') + '</div>';
  h += '<div class="d-cell"><b>CAA</b><div dir="ltr" class="d-raw">' + (d.caa.length ? d.caa.map(esc).join('<br>') : B('لا سجل', 'none')) + '</div></div>';
  h += '<div class="d-cell"><b>DNSSEC</b><div class="d-raw">' + (d.dnssec.answered ? (d.dnssec.signed ? B('موقّع: يوجد DS/DNSKEY', 'signed: DS/DNSKEY present') : B('غير موقّع: لا DS ولا DNSKEY', 'not signed: no DS, no DNSKEY')) : B('لم يجب أي مُحلّل', 'no resolver answered')) + '</div>' +
    (d.dnssec.source ? '<p class="p-note">' + esc(d.dnssec.source) + '</p>' : '') + '</div>';
  h += '</div>';
  return h;
}

function findingsSection(r) {
  var h = '<h2>' + B('النتائج، مرتبة', 'Findings, ranked') + '</h2>';
  if (!r.findings.length) {
    h += '<p class="p-note">' + B('لا نتيجة من الفحوص التي أُجريت. هذا يعني أن ما قرأته الصفحة لم يظهر فيه ما تصنّفه، ولا يعني أن الاسم سليم: القائمة أدناه تقول ما لم يُقرأ.', 'No finding from the checks that ran. That means nothing it read matched what it ranks; it does not mean the name is sound: the list below says what was not read.') + '</p>';
    return h;
  }
  h += '<div class="d-find">';
  ['P0', 'P1', 'P2', 'P3'].forEach(function (pr) {
    r.findings.filter(function (f) { return f.pr === pr; }).forEach(function (f) {
      var t = F[f.id] || ['—', '—'], ev = evidence(r, f);
      h += '<div class="d-f d-' + pr + '"><div class="d-fh"><span class="d-pr">' + esc(pr) + '</span><span class="d-pl">' + B(PRN[pr][0], PRN[pr][1]) + '</span></div>' +
        '<p>' + B(fill(t[0], f.args), fill(t[1], f.args)) + '</p>' +
        '<p class="p-note">' + B('المصدر: ', 'Source: ') + esc(ev.src) + (ev.url ? ' · <a href="' + esc(ev.url) + '" rel="noopener noreferrer" dir="ltr">' + B('الطلب', 'request') + '</a>' : '') + '</p>' +
        (ev.raw ? '<div class="d-raw" dir="ltr">' + esc(ev.raw).slice(0, 400) + '</div>' : '') +
        (ev.rawB ? '<div class="d-raw">' + B(ev.rawB[0], ev.rawB[1]) + '</div>' : '') + '</div>';
    });
  });
  h += '</div>';
  return h;
}

function moscaSection(r) {
  var m = r.mosca;
  if (!m) return '';
  var h = '<h2>' + B('نافذة التعرّض (متباينة موسكا)', 'Exposure window (Mosca inequality)') + '</h2>';
  var cell = function (id, ar, en, v) { return '<div><label class="fl" for="' + id + '">' + B(ar, en) + '</label><input id="' + id + '" class="in" type="number" min="0" max="100" value="' + v + '"></div>'; };
  h += '<div class="d-mos">' +
    cell('mx', 'X: سنوات يجب أن تبقى البيانات سرية', 'X: years the data must stay secret', m.X) +
    cell('my', 'Y: سنوات الانتقال', 'Y: years to migrate', m.Y) +
    cell('mz', 'Z: سنوات حتى يُكسر RSA/ECC (افتراض)', 'Z: years until RSA/ECC is broken (an assumption)', m.Z) +
    '<div><button class="qb ghost" id="mgo" type="button">' + B('أعد الحساب', 'Recalculate') + '</button></div></div>';
  h += '<p class="mono d-formula" dir="ltr">X + Y = ' + m.X + ' + ' + m.Y + ' = ' + m.sum + (m.exposed ? ' &gt; ' : ' &le; ') + 'Z = ' + m.Z + '</p>';
  h += '<p><b class="' + (m.exposed ? 'd-bad' : 'd-ok') + '">' + (m.exposed ? B('معرّض ضمن هذه الافتراضات', 'Exposed under these assumptions') : B('غير معرّض ضمن هذه الافتراضات', 'Not exposed under these assumptions')) + '</b></p>';
  h += '<p class="p-note">' + B('X ليس في السجلات العامة: الشهادات تقول بأي خوارزمية تُوقّع، ولا تقول ماذا تحمي ولا كم يجب أن يبقى سريًا. X هنا افتراضك أنت. Y و Z كذلك. الناتج مؤشر تخطيط داخلي، وليس تنبؤًا.', 'X is not in the public records: certificates say which algorithm signs, not what it protects or how long that must stay secret. X here is your assumption, and so are Y and Z. The result is an internal planning indicator, not a forecast.') + '</p>';
  h += '<p class="p-note">' + B('المصدر: ', 'Source: ') + '<a href="https://eprint.iacr.org/2015/1075" rel="noopener noreferrer" dir="ltr">' + esc(m.src) + '</a></p>';
  return h;
}

function sourcesSection(r) {
  var h = '<h2>' + B('المصادر: ماذا أجاب', 'Sources: what answered') + '</h2><div class="d-scroll"><table class="d-tab"><thead><tr><th>' + B('المصدر', 'Source') + '</th><th>' + B('الحالة', 'State') + '</th><th>' + B('الزمن', 'Time') + '</th><th>' + B('العناصر', 'Items') + '</th></tr></thead><tbody>';
  r.sources.forEach(function (s) {
    var ok = s.ok, state = ok ? B('أجاب', 'answered') : B('فشل: ' + (s.error || 'unknown'), 'failed: ' + (s.error || 'unknown'));
    h += '<tr><td>' + esc(s.name) + '</td><td class="' + (ok ? 'd-ok' : 'd-bad') + '">' + state + '</td><td>' + (s.ms == null ? '—' : s.ms + ' ms') + '</td><td>' + (s.count == null ? '—' : s.count) + '</td></tr>';
  });
  h += '</tbody></table></div>';
  if (r.notes.length) h += '<p class="p-note" dir="ltr">' + esc(r.notes.join(' · ')) + '</p>';
  return h;
}

function render(r) {
  var out = $('out');
  out.innerHTML = verdict(r) + '<div class="card">' + certsSection(r) + '</div><div class="card">' + mailSection(r) + '</div><div class="card">' + findingsSection(r) + '</div><div class="card">' + moscaSection(r) + '</div><div class="card">' + sourcesSection(r) + '</div>';
  out.hidden = false;
  var go = $('mgo');
  if (go) go.addEventListener('click', function () { recalc(); });
  out.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

// Recalculating the Mosca line reads nothing: it is arithmetic on the numbers already on screen.
function recalc() {
  if (!S.last) return;
  S.last.mosca = D.moscaWindow({ x: $('mx').value, y: $('my').value, z: $('mz').value }, S.last);
  render(S.last);
}

async function run() {
  if (S.running) return;
  var dom = D.cleanDomain($('dom').value);
  if (!dom) { setMsg($('dmsg'), 'err', 'اكتب نطاقًا مثل example.com، بلا https وبلا مسار.', 'Type a domain such as example.com, without https and without a path.'); return; }
  S.running = true;
  var btn = $('go');
  btn.disabled = true;
  setMsg($('dmsg'), 'warn', 'يُقرأ الآن من الخدمات العامة. عادةً ثوانٍ قليلة، وإذا رفضت خدمة الشفافية الأولى فالبديل قد يستغرق حتى نصف دقيقة. لا شيء يُرسل إلى النطاق نفسه.', 'Reading from the public services now. Usually a few seconds; if the first transparency service refuses, the fallback can take up to half a minute. Nothing is sent to the domain itself.');
  try {
    var r = await D.check(dom, {});
    r.now = Date.now();
    S.last = r;
    $('dmsg').hidden = true;
    render(r);
  } catch (e) {
    setMsg($('dmsg'), 'err', 'تعذّر إكمال القراءة: ' + (e && e.message ? e.message : 'خطأ غير معروف'), 'The read did not finish: ' + (e && e.message ? e.message : 'unknown error'));
  }
  btn.disabled = false;
  S.running = false;
}

document.addEventListener('DOMContentLoaded', function () {
  $('go').addEventListener('click', run);
  $('dom').addEventListener('keydown', function (e) { if (e.key === 'Enter') run(); });
});
