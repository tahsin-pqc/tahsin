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

function row(ar, en, val) { return '<tr><th scope="row">' + B(ar, en) + '</th><td dir="ltr">' + val + '</td></tr>'; }
function none() { return B('لم يُقرأ', 'not read'); }
function list(a) { return a == null ? none() : (a.length ? esc(a.join(' · ')) : B('لا شيء منشور', 'nothing published')); }

function docHtml(r) {
  var m = r.measured, c = m.certificates_in_ct, h = '<div class="card" id="doc"><h2>' + B('وثيقة شاهد', 'Witness document') + '</h2>';
  h += '<p class="p-note">' + B('ما يلي ما قالته السجلات العامة عن هذا النطاق، من هذا المتصفح، في هذه اللحظة. الختم ختم تجزئة: يثبت أن الملف لم يتغير بعد صدوره، ولا يثبت من أصدره.', 'What follows is what public records said about this domain, from this browser, at this moment. The seal is a hash seal: it shows the file has not changed since it was made. It does not show who made it.') + '</p>';
  h += '<div class="d-scroll"><table class="d-tab"><tbody>';
  h += row('النطاق', 'Domain', esc(r.domain));
  h += row('وقت القراءة (UTC)', 'Read at (UTC)', esc(r.observed_at));
  h += row('نوع القراءة', 'Kind of read', B('سجلات عامة فقط، بلا مصافحة', 'public records only, no handshake'));
  h += row('الشهادات في سجلات الشفافية', 'Certificates in the transparency logs', c ? esc(c.total) + (c.total === 0 ? ' (' + B('الرد فارغ، وهذا لا يعني نطاقًا سليمًا', 'the answer was empty, which does not mean a clean domain') + ')' : '') + (c.truncated ? ' (' + B('أول دفعة فقط', 'first batch only') + ')' : '') : none() + (m.ct_source ? ' · ' + esc(m.ct_source) : ''));
  if (c) {
    h += row('خوارزميات المفتاح', 'Key algorithms', list(c.key_algorithms));
    h += row('خوارزميات التوقيع', 'Signature algorithms', list(c.signature_algorithms));
    h += row('كلاسيكية / ما بعد الكم', 'Classical / post-quantum', esc(c.classical) + ' / ' + esc(c.post_quantum));
    h += row('منتهية / تنتهي خلال 30 يومًا', 'Expired / expiring in 30 days', esc(c.expired) + ' / ' + esc(c.expiring_30d));
  }
  h += row('CAA', 'CAA', list(m.caa));
  h += row('MX', 'MX', list(m.mx));
  h += row('SPF', 'SPF', m.spf ? esc(m.spf.state + (m.spf.all ? ' · ' + m.spf.all : '')) : none());
  h += row('DMARC', 'DMARC', m.dmarc ? esc(m.dmarc.state + (m.dmarc.p ? ' · p=' + m.dmarc.p : '')) : none());
  h += row('DNSSEC', 'DNSSEC', m.dnssec ? esc((m.dnssec.signed ? 'signed' : 'not signed') + ' · DS ' + m.dnssec.ds + ' · DNSKEY ' + m.dnssec.dnskey) : none());
  h += '</tbody></table></div>';
  h += '<h3>' + B('لم يُقس', 'Not measured') + '</h3><ul class="d-list">';
  r.not_measured.forEach(function (n) { h += '<li><span dir="ltr"><b>' + esc(n.field) + '</b></span>: <span dir="ltr">' + esc(n.reason) + '</span></li>'; });
  h += '</ul><p><b>' + B('تبادل المفاتيح ما بعد الكم: لم يُقس.', 'Post-quantum key exchange: not measured.') + '</b> ' + B('لا يمكن لصفحة ويب أن تفتح مصافحة TLS. للقياس الفعلي استخدم pqcheck على جهازك.', 'A web page cannot open a TLS handshake. For a real measurement run pqcheck on your machine.') + '</p>';
  h += '<h3>' + B('الختم', 'Seal') + '</h3><p class="mono" dir="ltr" style="word-break:break-all">entry_hash: ' + esc(r.entry_hash) + '<br>posture_hash: ' + esc(r.posture_hash) + '</p>';
  h += '<p class="p-note">' + B('تحقق من الملف بأي من المدقّقين المرفقين، أو بالمربع أدناه: يطبّق القواعد نفسها في shahed/SPEC.md.', 'Check the file with either bundled verifier, or with the box below: it applies the same rules as shahed/SPEC.md.') + '</p>';
  h += '<div class="d-form"><div><button class="qb" id="wdl" type="button">' + B('نزّل الوثيقة (.jsonl)', 'Download the document (.jsonl)') + '</button></div><div><button class="qb ghost" id="wpr" type="button">' + B('اطبع / احفظ PDF', 'Print / save as PDF') + '</button></div></div></div>';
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

document.addEventListener('DOMContentLoaded', function () {
  $('go').addEventListener('click', run);
  $('dom').addEventListener('keydown', function (e) { if (e.key === 'Enter') run(); });
  $('vgo').addEventListener('click', function () { verifyText($('vtxt').value); });
  $('vfile').addEventListener('change', function (e) {
    var f = e.target.files && e.target.files[0]; if (!f) return;
    if (f.size > 2000000) { setMsg($('vres'), 'err', 'الملف أكبر من 2 ميغابايت.', 'The file is larger than 2 MB.'); return; }
    f.text().then(function (t) { $('vtxt').value = t; verifyText(t); });
  });
});
