// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Witness page logic. Reads public records through PQCM.domain.check, builds one hash-sealed record with
// PQCM.witness, shows it, and lets the visitor download it, print it, or verify any record file.
// Nothing is stored and nothing is sent anywhere by this script except the public reads domain-core makes.
var $ = function (id) { return document.getElementById(id); };
function esc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); }
function B(ar, en) { return '<span class="ar">' + esc(ar) + '</span><span class="en">' + esc(en) + '</span>'; }
function setMsg(el, kind, ar, en) { el.className = 'msg ' + kind; el.innerHTML = B(ar, en); el.hidden = false; }
var D = (window.PQCM || {}).domain, W = (window.PQCM || {}).witness;
var S = { rec: null, line: '', running: false };

var NMAR = {
  tls_versions: 'يحتاج مصافحة TLS مع النطاق؛ صفحة الويب لا تستطيع فتحها وهذه الصفحة تتصل بخدمات السجلات العامة فقط',
  tls13_key_exchange: 'يحتاج مصافحة TLS مع النطاق',
  certificate_as_served: 'يحتاج مصافحة TLS؛ الشهادات في هذه الوثيقة هي المنشورة في سجلات الشفافية، وليست بالضرورة المخدومة الآن',
  http_headers: 'يحتاج طلبًا إلى النطاق نفسه، وهذه الصفحة لا تفعل ذلك أبدًا',
  dkim: 'أسماء المحدِّدات (selectors) ليست عامة'
};
var SRCFAIL = ['ct', 'caa', 'mx', 'spf', 'dmarc'];
function chip(kind, inner) { return '<span class="w-chip w-' + kind + '">' + inner + '</span>'; }
function row(ar, en, val, kind) { return '<tr><th scope="row">' + B(ar, en) + '</th><td dir="ltr">' + (kind ? chip(kind, val) + ' ' : val) + '</td></tr>'; }
function none() { return B('لم يُقرأ', 'not read'); }
function list(a) { return a == null ? none() : (a.length ? esc(a.join(' · ')) : B('لا شيء منشور', 'nothing published')); }
function lk(a) { return a == null ? 'na' : (a.length ? '' : 'warn'); }
var SHIELD = '<svg viewBox="0 0 24 24" width="34" height="34" fill="none" stroke="#c2410c" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3l7 3v5c0 4.5-3 8-7 10-4-2-7-5.5-7-10V6z"/><path d="M9 12l2 2 4-4"/></svg>';

function docHtml(r) {
  var m = r.measured, c = m.certificates_in_ct;
  var h = '<div class="card" id="doc">';
  h += '<div class="w-head"><div class="w-brand">' + SHIELD + '<div><b>تحصين · Tahsin</b><span>' + B('وثيقة شاهد: قراءة من سجلات عامة', 'Witness document: a read of public records') + '</span></div></div>' +
    '<div class="w-meta"><span class="w-fmt" dir="ltr">Shahed v1</span></div></div>';
  h += '<div class="w-title"><div class="w-k">' + B('النطاق', 'Domain') + '</div><div class="w-dom" dir="ltr">' + esc(r.domain) + '</div>' +
    '<div class="w-k">' + B('وقت القراءة (UTC)', 'Read at (UTC)') + '</div><div class="w-time" dir="ltr">' + esc(r.observed_at) + '</div>' +
    '<div class="w-scope">' + B('سجلات عامة فقط، بلا مصافحة TLS وبلا اتصال بالنطاق.', 'Public records only. No TLS handshake and no contact with the domain.') + '</div></div>';
  h += '<h3>' + B('ما قالته السجلات', 'What the records said') + '</h3><table class="d-tab w-tab"><tbody>';
  h += row('الشهادات في سجلات الشفافية', 'Certificates in the transparency logs', c ? esc(c.total) + (c.total === 0 ? ' (' + B('الرد فارغ، وهذا لا يعني نطاقًا سليمًا', 'the answer was empty, which does not mean a clean domain') + ')' : '') + (c.truncated ? ' (' + B('أول دفعة فقط', 'first batch only') + ')' : '') : none(), c ? (c.total ? 'ok' : 'warn') : 'na');
  if (!c && m.ct_fallback) {
    var fb = m.ct_fallback;
    h += row('سجل crt.sh (بديل)', 'crt.sh fallback', esc(fb.entries) + ' ' + ' (' + B('أسماء وجهات إصدار وتواريخ فقط، بلا نوع المفتاح', 'names, issuers and dates only, no key type') + ')', 'warn');
    h += row('جهات الإصدار', 'Issuers', list(fb.issuers));
    h += row('أبكر بدء / أحدث انتهاء', 'Earliest start / latest end', esc((fb.earliest_not_before || '-').slice(0, 10) + ' / ' + (fb.latest_not_after || '-').slice(0, 10)));
  }
  if (c && c.total) {
    h += row('خوارزميات المفتاح', 'Key algorithms', list(c.key_algorithms));
    h += row('خوارزميات التوقيع', 'Signature algorithms', list(c.signature_algorithms));
    h += row('كلاسيكية / ما بعد الكم', 'Classical / post-quantum', esc(c.classical) + ' / ' + esc(c.post_quantum));
    h += row('منتهية / تنتهي خلال 30 يومًا', 'Expired / expiring in 30 days', esc(c.expired) + ' / ' + esc(c.expiring_30d));
  }
  h += row('CAA', 'CAA', list(m.caa), lk(m.caa));
  h += row('MX', 'MX', list(m.mx), lk(m.mx));
  h += row('SPF', 'SPF', m.spf ? esc(m.spf.state + (m.spf.all ? ' · ' + m.spf.all : '')) : none(), m.spf ? (m.spf.state === 'present' ? 'ok' : 'warn') : 'na');
  h += row('DMARC', 'DMARC', m.dmarc ? esc(m.dmarc.state + (m.dmarc.p ? ' · p=' + m.dmarc.p : '')) : none(), m.dmarc ? (m.dmarc.state === 'present' ? 'ok' : 'warn') : 'na');
  h += row('DNSSEC', 'DNSSEC', m.dnssec ? esc((m.dnssec.signed ? 'signed' : 'not signed') + ' · DS ' + m.dnssec.ds + ' · DNSKEY ' + m.dnssec.dnskey) : none(), m.dnssec ? (m.dnssec.signed ? 'ok' : 'warn') : 'na');
  h += '</tbody></table>';
  h += '<div class="w-nm"><h3>' + B('لم يُقس', 'Not measured') + '</h3><p><b>' + B('تبادل المفاتيح ما بعد الكم: لم يُقس.', 'Post-quantum key exchange: not measured.') + '</b> ' + B('لا يمكن لصفحة ويب أن تفتح مصافحة TLS. للقياس الفعلي استخدم pqcheck على جهازك.', 'A web page cannot open a TLS handshake. For a real measurement run pqcheck on your machine.') + '</p><ul>';
  r.not_measured.forEach(function (n) {
    var ar = NMAR[n.field] || (SRCFAIL.indexOf(n.field) >= 0 && /did not answer/.test(n.reason) ? 'المصدر العام لم يجب' : null);
    h += '<li><b dir="ltr">' + esc(n.field) + '</b> ' + (ar ? '<span class="ar">' + esc(ar) + '</span><span class="en" dir="ltr">' + esc(n.reason) + '</span>' : '<span dir="ltr">' + esc(n.reason) + '</span>') + '</li>';
  });
  h += '</ul></div>';
  h += '<div class="w-seal"><h3>' + B('الختم', 'Seal') + '</h3><p class="mono" dir="ltr">entry_hash<br>' + esc(r.entry_hash) + '<br>posture_hash<br>' + esc(r.posture_hash) + '</p>' +
    '<p><b>' + B('كيف تتحقق', 'How to verify') + '</b> ' + B('احفظ الملف (.jsonl) ثم شغّل أحد الأمرين، أو الصقه في مربع التحقق في صفحة وثيقة شاهد:', 'Keep the .jsonl file and run either command, or paste it into the verify box on the witness page:') + '</p>' +
    '<p class="mono" dir="ltr">node shahed/verify.mjs FILE.jsonl<br>python3 shahed/verify.py FILE.jsonl<br>https://tahsin-pqc.github.io/tahsin/witness.html</p>' +
    '<p class="w-fine">' + B('ختم تجزئة: يكشف أي تغيير بعد الإصدار، ولا يثبت من أصدر الوثيقة. ليست إقرارًا ولا شهادة ولا تقرير تدقيق. الشهادات المذكورة هي المنشورة في سجلات الشفافية وليست بالضرورة المخدومة الآن.', 'A hash seal: it reveals any change after the document was made. It does not show who made it. This is not an attestation, a certificate or an audit report. The certificates named are those published in the transparency logs, not necessarily the one served now.') + '</p></div>';
  h += '<div class="d-form w-act"><div><button class="qb" id="wdl" type="button">' + B('نزّل الوثيقة (.jsonl)', 'Download the document (.jsonl)') + '</button></div><div><button class="qb ghost" id="wpr" type="button">' + B('اطبع / احفظ PDF', 'Print / save as PDF') + '</button></div></div></div>';
  return h;
}

function fname(r) { return 'shahed-' + r.domain.replace(/[^a-z0-9.-]/gi, '_') + '-' + r.observed_at.replace(/[:]/g, '').replace(/Z$/, 'Z') + '.jsonl'; }
function download() {
  if (!S.line) return;
  var blob = new Blob([S.line + '\n'], { type: 'application/x-ndjson' });
  var a = document.createElement('a');
  a.href = URL.createObjectURL(blob); a.download = fname(S.rec);
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(function () { URL.revokeObjectURL(a.href); }, 4000);
}

async function run() {
  if (S.running) return;
  var dom = D.cleanDomain($('dom').value);
  if (!dom) { setMsg($('dmsg'), 'err', 'اكتب نطاقًا مثل example.com، بلا https وبلا مسار.', 'Type a domain such as example.com, without https and without a path.'); return; }
  S.running = true; $('go').disabled = true;
  setMsg($('dmsg'), 'warn', 'يُقرأ الآن من الخدمات العامة، ثم تُختم الوثيقة. لا شيء يُرسل إلى النطاق نفسه.', 'Reading from the public services, then sealing the document. Nothing is sent to the domain itself.');
  try {
    var res = await D.check(dom, {});
    if (!res.ok && !(res.certs && res.certs.read)) throw new Error('no public source answered');
    var rec = await W.seal(W.recordFromCheck(res, Date.now(), (navigator.userAgent || '').slice(0, 120)));
    S.rec = rec; S.line = W.toLine(rec);
    var v = await W.verifyLines([S.line]);
    if (!v[0]) throw new Error('self-check failed: ' + v[1]);
    $('dmsg').hidden = true;
    var out = $('out'); out.innerHTML = docHtml(rec); out.hidden = false;
    $('wdl').addEventListener('click', download);
    $('wpr').addEventListener('click', function () { window.print(); });
    out.scrollIntoView({ behavior: 'smooth', block: 'start' });
  } catch (e) {
    setMsg($('dmsg'), 'err', 'تعذّر إصدار الوثيقة: ' + (e && e.message ? e.message : 'خطأ غير معروف'), 'The document could not be made: ' + (e && e.message ? e.message : 'unknown error'));
  }
  $('go').disabled = false; S.running = false;
}

async function verifyText(text) {
  var lines = String(text).split('\n').filter(function (l) { return l.trim() !== ''; });
  var box = $('vres');
  if (!lines.length) { box.className = 'msg err'; box.innerHTML = B('الملف فارغ.', 'The file is empty.'); box.hidden = false; return; }
  var v;
  try { v = await W.verifyLines(lines); } catch (e) { v = [false, 'BROKEN: ' + (e && e.message ? e.message : 'unreadable')]; }
  box.className = 'msg ' + (v[0] ? 'ok' : 'err');
  box.innerHTML = (v[0] ? B('سليم: ', 'Intact: ') : B('مكسور: ', 'Broken: ')) + '<span dir="ltr">' + esc(v[1]) + '</span>' +
    '<br><span class="p-note">' + B('هذا يثبت أن السلسلة سليمة من الداخل فقط. لا يثبت من كتبها ولا أن ما فيها صحيح.', 'This shows the chain is internally intact only. It does not show who wrote it or that its content is true.') + '</span>';
  box.hidden = false;
}

function flat(o, p, out) {
  if (o !== null && typeof o === 'object' && !Array.isArray(o)) { Object.keys(o).sort().forEach(function (k) { flat(o[k], p ? p + '.' + k : k, out); }); }
  else out[p] = JSON.stringify(o);
  return out;
}
async function compareDocs(ta, tb) {
  var box = $('cres'), A, Bd;
  function one(t) { var l = String(t).split('\n').filter(function (x) { return x.trim(); }); return l; }
  var la = one(ta), lb = one(tb);
  function bad(ar, en) { box.className = 'msg err'; box.innerHTML = B(ar, en); box.hidden = false; }
  if (la.length !== 1 || lb.length !== 1) return bad('ألصق وثيقة واحدة (سطر واحد) في كل مربع.', 'Paste one document (one line) in each box.');
  var va = await W.verifyLines(la), vb = await W.verifyLines(lb);
  if (!va[0] || !vb[0]) return bad('إحدى الوثيقتين مكسورة، فلا تُقارن: ' + (va[0] ? '' : 'الأولى ') + (vb[0] ? '' : 'الثانية'), 'One of the two documents is broken, so they are not compared: ' + (va[0] ? '' : 'first ') + (vb[0] ? '' : 'second'));
  A = JSON.parse(la[0]); Bd = JSON.parse(lb[0]);
  if (A.domain !== Bd.domain) return bad('النطاقان مختلفان (' + A.domain + ' و ' + Bd.domain + ')، فلا تُقارن.', 'The domains differ (' + A.domain + ' and ' + Bd.domain + '), so they are not compared.');
  if (A.observed_at > Bd.observed_at) { var t = A; A = Bd; Bd = t; }
  var fa = flat(A.measured, '', {}), fb = flat(Bd.measured, '', {}), keys = Object.keys(Object.assign({}, fa, fb)).sort(), rows = [];
  keys.forEach(function (k) { if (fa[k] !== fb[k]) rows.push('<tr><th scope="row" dir="ltr">' + esc(k) + '</th><td dir="ltr">' + esc(fa[k] === undefined ? '-' : fa[k]) + '</td><td dir="ltr">' + esc(fb[k] === undefined ? '-' : fb[k]) + '</td></tr>'); });
  var h = '<p dir="ltr"><b>' + esc(A.domain) + '</b>: ' + esc(A.observed_at) + ' &rarr; ' + esc(Bd.observed_at) + '</p>';
  h += rows.length ? '<div class="d-scroll"><table class="d-tab"><thead><tr><th>' + B('الحقل', 'Field') + '</th><th>' + B('الأقدم', 'Earlier') + '</th><th>' + B('الأحدث', 'Later') + '</th></tr></thead><tbody>' + rows.join('') + '</tbody></table></div>' : '<p><b>' + B('لا فرق في الحقول المقاسة.', 'No difference in the measured fields.') + '</b></p>';
  h += '<p class="p-note">' + B('المقارنة بين ما قالته السجلات في لحظتين فقط. فرق في السجلات قد يأتي من تغيّر النطاق أو من اختلاف ما أجابت به الخدمات، ولا يثبت أيًّا منهما. حقل "لم يُقرأ" (null) في أحد الجانبين يعني أن مصدرًا لم يجب.', 'This compares what the records said at two moments only. A difference can come from a change on the domain or from the services answering differently, and it does not show which. A null on one side means a source did not answer.') + '</p>';
  box.className = 'msg ok'; box.innerHTML = h; box.hidden = false;
}

document.addEventListener('DOMContentLoaded', function () {
  $('cgo').addEventListener('click', function () { compareDocs($('ctxa').value, $('ctxb').value); });
  ['a', 'b'].forEach(function (s) { $('cf' + s).addEventListener('change', function (e) { var f = e.target.files && e.target.files[0]; if (!f) return; if (f.size > 2000000) return; f.text().then(function (t) { $('ctx' + s).value = t.trim(); }); }); });
  $('go').addEventListener('click', run);
  $('dom').addEventListener('keydown', function (e) { if (e.key === 'Enter') run(); });
  $('vgo').addEventListener('click', function () { verifyText($('vtxt').value); });
  $('vfile').addEventListener('change', function (e) {
    var f = e.target.files && e.target.files[0]; if (!f) return;
    if (f.size > 2000000) { setMsg($('vres'), 'err', 'الملف أكبر من 2 ميغابايت.', 'The file is larger than 2 MB.'); return; }
    f.text().then(function (t) { $('vtxt').value = t; verifyText(t); });
  });
});
