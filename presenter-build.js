// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Builds presenter.html, the unlisted presenter dashboard. It is not in the menu, not in the sitemap
// and not linked from any page: the reviewer asked for a demo page, not a public one.
//
//   node presenter-build.js
//
// Everything it needs is inline: the same ML-DSA-65 bundle /verify uses, pqsign.js, present-core.js,
// present-ui.js, and present-demo.json (synthetic, made by scripts/make-present-demo.mjs). The page
// makes no network request at all.
const fs = require('fs'), path = require('path'), addCsp = require('./csp.js');
const { execFileSync } = require('child_process');
const { navHtml, footerHtml } = require('./nav.js');
const rd = f => fs.readFileSync(path.join(__dirname, f), 'utf8');
const T = (ar, en) => '<span class="ar">' + ar + '</span><span class="en">' + en + '</span>';

const bundle = rd('vendor/noble/tahsin-dsa.bundle.js');
const pqsign = rd('pqsign.js');
const core = rd('present-core.js');
const ui = rd('present-ui.js');
const demo = rd('present-demo.json');
// A report may contain the characters that would end this script block; JSON escaping keeps it inert.
const demoInline = JSON.stringify(JSON.parse(demo)).replace(/</g, '\\u003c').replace(/\u2028|\u2029/g, '');

const css = rd('present-page.css');
const ico = '<svg viewBox="0 0 24 24" width="26" height="26" fill="none" stroke="#ff9a5a" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="4" width="18" height="13" rx="2"/><path d="M8 21h8M12 17v4"/><path d="M7 12l2.5-2.5L12 12l2-3 3 3"/></svg>';

const head = `<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="author" content="Osama Mohamed">
<meta name="robots" content="noindex,nofollow"><meta name="author" content="Osama Mohamed">
<title>لوحة العرض · Presenter dashboard | تحصين Tahsin</title>
<meta name="description" content="A presenter dashboard for signed pqcheck reports: exposure window, findings by severity, the chain over time, a before/after diff and a printable report. Unlisted. Demo data is synthetic.">
<meta property="og:type" content="website"><meta property="og:site_name" content="Tahsin | تحصين">
<meta property="og:title" content="Presenter dashboard | تحصين"><meta property="og:description" content="Signed pqcheck reports, drawn in the browser. Unlisted page, synthetic demo data.">
<meta property="og:image" content="https://tahsin-pqc.github.io/tahsin/og.png"><link rel="canonical" href="https://tahsin-pqc.github.io/tahsin/presenter.html"><meta property="og:url" content="https://tahsin-pqc.github.io/tahsin/presenter.html"><meta name="twitter:card" content="summary_large_image">
<link rel="icon" href="favicon.svg" type="image/svg+xml"><link rel="icon" href="favicon-32.png" sizes="32x32" type="image/png"><link rel="icon" href="favicon.ico" sizes="any" type="image/x-icon">
<link rel="stylesheet" href="fonts/fonts.css" integrity="sha384-RzNiu+JLTNuD87ZVy7OEb1UXRORvNHq3Vw/3wWbt2AAmmeDlkBwQSNWi03FTglK7">
<style>${css}</style></head><body data-lang="ar" data-t-ar="لوحة العرض | تحصين" data-t-en="Presenter dashboard | Tahsin">
${navHtml('presenter.html')}`;

const hero = `<header class="hero"><div class="wrap"><div class="ic" aria-hidden="true">${ico}</div>
<h1>${T('لوحة العرض', 'Presenter dashboard')}</h1>
<p>${T('تفتح تقارير pqcheck الموقّعة في المتصفح وتعرضها: نافذة التعرّض، النتائج حسب الأولوية والخطورة، السلسلة عبر الزمن، الفرق بين تقريرين، وتقرير للطباعة. لا اتصال بأي خدمة، ولا رفع.', 'Opens signed pqcheck reports in the browser and draws them: the exposure window, findings by priority and severity, the chain over time, the difference between two reports, and a printable report. No service is contacted and nothing is uploaded.')}</p></div></header>`;

const gate = `<section class="card" id="gate"><h2>${T('1 · افتح مجموعة', '1 · Open a set')}</h2>
<p>${T('اللوحة لا تعمل إلا على ما تفتحه الآن. المجموعة المختومة ملف واحد فيه تقارير موقّعة، مقفول بعبارة مرور لم تُرسل إلى أحد. الحفظ في متصفحك، والفتح من متصفحك.', 'The dashboard only shows what you open now. A sealed set is one file holding signed reports, locked with a passphrase that was never sent anywhere. It is sealed in your browser and opened in your browser.')}</p>
<div class="p-open">
 <div><h3>${T('مجموعة مختومة', 'Sealed set')}</h3>
  <p>${T('ملف ينتهي بـ tahsin-sealed.json.', 'A file ending in tahsin-sealed.json.')}</p>
  <label class="fl" for="pass">${T('عبارة المرور', 'Passphrase')}</label><input id="pass" class="in" type="password" autocomplete="off" spellcheck="false">
  <div class="row"><label class="qb ghost filebtn" for="blob">${T('اختر الملف…', 'Choose the file…')}</label><input id="blob" class="vh" type="file" accept=".json,application/json"></div>
  <div class="row"><button class="qb" id="openbtn" type="button">${T('افتح المجموعة', 'Open the set')}</button></div>
  <p class="p-note">${T('لا شيء يُرسل. الفتح يفكّ التشفير محليًا؛ عبارة خاطئة أو ملف تغيّر بعد ختمه لا يُفتح.', 'Nothing is sent. Opening decrypts locally; a wrong passphrase or a file edited after sealing does not open.')}</p>
 </div>
 <div><h3>${T('تقارير موقّعة كما هي', 'Plain signed reports')}</h3>
  <p>${T('ملفات tahsin-signed-report/1 من pqcheck، بلا ختم. تُقرأ وتُتحقق مباشرة.', 'tahsin-signed-report/1 files from pqcheck, unsealed. Read and verified directly.')}</p>
  <div class="row"><label class="qb ghost filebtn" for="plain">${T('اختر ملفًا أو أكثر…', 'Choose one or more…')}</label><input id="plain" class="vh" type="file" accept=".json,application/json" multiple></div>
  <div class="row"><button class="qb ghost" id="plainbtn" type="button">${T('افتح', 'Open')}</button></div>
  <p class="p-note">${T('للتجربة الحيّة: بيانات العرض أدناه صناعية، وتُختم الآن بعبارة تختارها أنت.', 'For a live demo: the demo data below is synthetic, and it is sealed now with a passphrase you choose.')}</p>
 </div>
</div>
<div class="row"><button class="qb" id="demobtn" type="button">${T('افتح بيانات العرض الصناعية', 'Open the synthetic demo data')}</button></div>
<p class="p-note">${T('بيانات العرض: أربعة تقارير بنطاقين، موقّعة بمفتاح عرض يأتي مع هذه الصفحة ويستطيع أي أحد توليده. الشارة الخضراء تعني أن الملف يطابق مفتاحه، لا أن مسحًا وقع ولا أن أحدًا يضمن الأرقام. عبارة المرور: 12 حرفًا على الأقل، في الخانة أعلاه.', 'Demo data: four reports over two scopes, signed with a demo key that ships with this page and that anyone can regenerate. A green badge means the file matches its key, not that a scan happened or that anyone vouches for the numbers. Passphrase: 12 characters at least, in the field above.')}</p>
<div id="gmsg" class="msg" hidden></div></section>`;

const dash = `<section class="card" id="dash" hidden><h2>${T('2 · العرض', '2 · The dashboard')}</h2>
<div class="row"><label class="fl" for="pick" style="margin:0">${T('التقرير', 'Report')}</label><select id="pick" class="in" style="max-width:520px"></select>
<button class="qb ghost" id="printbtn" type="button">${T('طباعة التقرير', 'Print the report')}</button>
<button class="qb ghost" id="reset" type="button">${T('أغلق', 'Close')}</button></div>
<div id="tierbar"></div>
<div id="kpis"></div>
<div class="p-cols2"><div><b class="p-h">${T('الأولوية والخطورة', 'Priority and severity')}</b><div id="sev"></div></div>
<div><b class="p-h">${T('نافذة التعرّض (Mosca)', 'Exposure window (Mosca)')}</b><div id="exp"></div></div></div>
<b class="p-h" style="margin-top:18px">${T('النتائج — اضغط صفًا للتفصيل', 'Findings — click a row for the detail')}</b><div id="find"></div>
<b class="p-h" style="margin-top:18px">${T('فحص الصفحات والمخاطر', 'Page checks and risks')}</b><div id="web"></div>
<b class="p-h" style="margin-top:18px">${T('السلسلة عبر الزمن', 'The chain over time')}</b><div id="chain"></div>
<b class="p-h" style="margin-top:18px">${T('الفرق بين تقريرين', 'The difference between two reports')}</b><div id="diff"></div>
<b class="p-h" style="margin-top:18px">${T('التوقيع والبصمة', 'Signature and fingerprint')}</b><div id="sig"></div>
</section>
<section class="card" id="consent"><h2>${T('3 · لوحة الموافقة', '3 · Consent panel')}</h2>
<p>${T('تُسأل عن اسم الشخص وبريده فقط؛ التاريخ تلقائي. السجل يبقى في الملف المختوم الذي تنزّله، ولا يُرسل إلى أي جهة. ليس سجلًا قانونيًا ولا إقرارًا نيابة عن أحد.', 'It asks only for the person\'s name and email; the date is automatic. The record stays in the sealed file you download and is not sent anywhere. It is not a legal record and it is not a statement made on anyone\'s behalf.')}</p>
<div class="p-seal"><div><label class="fl" for="cname">${T('اسم الشخص', 'Person\'s name')}</label><input id="cname" class="in" type="text" autocomplete="off"></div>
<div><label class="fl" for="cemail">${T('بريده', 'Their email')}</label><input id="cemail" class="in" type="email" autocomplete="off" dir="ltr"></div></div>
<div class="row"><button class="qb ghost" id="cadd" type="button">${T('أضف السجل', 'Add the record')}</button></div>
<div id="cmsg" class="msg" hidden></div>
<ul id="clist" class="p-list"></ul>
<p class="p-note">${T('قبل عرض نتائج جهة خارجية: استخدم بيانات صناعية أو نطاقات تملكها. هذه الصفحة لا تمنعك من عرض ما شئت، لكن ما تعرضه يظل مسؤوليتك.', 'Before showing a third party\'s results: use synthetic data or domains you own. This page does not stop you showing anything, but what you show stays your responsibility.')}</p>
</section>
<section class="card" id="sealcard"><h2>${T('4 · اختم واحفظ', '4 · Seal and save')}</h2>
<p>${T('الختم في متصفحك: PBKDF2-SHA-256 بـ 600000 دورة، ثم AES-GCM-256. يحمي الملف الذي تحفظه. لا يحمي الصفحة نفسها، ولا بيانات العرض المدمجة في كودها، ولا جهازًا مخترقًا، ولا يستطيع أحد استعادة عبارة المرور.', 'Sealing happens in your browser: PBKDF2-SHA-256 at 600,000 iterations, then AES-GCM-256. It protects the file you keep. It does not protect the page itself, the demo data built into its code, or a compromised device, and nobody can recover the passphrase.')}</p>
<div class="p-seal"><div><label class="fl" for="spass">${T('عبارة المرور', 'Passphrase')}</label><input id="spass" class="in" type="password" autocomplete="new-password"></div>
<div><label class="fl" for="spass2">${T('أعد كتابتها', 'Type it again')}</label><input id="spass2" class="in" type="password" autocomplete="new-password"></div></div>
<div class="row"><button class="qb" id="sealbtn" type="button">${T('اختم ونزّل', 'Seal and download')}</button></div>
<div id="smsg" class="msg" hidden></div>
</section>`;

const limits = `<section class="card" id="limits"><h2>${T('ما تفعله هذه الصفحة وما لا تفعله', 'What this page does and does not do')}</h2><ul>
<li>${T('<b>لا اتصال بخدمة خارجية.</b> الشيء الوحيد الذي تقرأه الصفحة من الشبكة هو ملف اللغة من هذا الموقع نفسه؛ لا تحليلات، ولا خطوط من خدمة، ولا رفع. سياسة الصفحة تمنع الاتصال بأي خادم آخر.', '<b>No third-party service is contacted.</b> The one thing the page reads from the network is its own language file on this site: no analytics, no hosted fonts, no upload. The page\'s policy blocks a connection to any other server.')}</li>
<li>${T('<b>الأرقام من التقرير.</b> الصفحة تعيد رسم ما في الملف. لا تحسب من جديد ولا تصلح تعارضًا: إن كان التقرير خاطئًا فاللوحة تعرضه خطأً.', '<b>The numbers are the report\'s.</b> The page redraws what is in the file. It does not recompute anything and does not repair a contradiction: if the report is wrong, the dashboard shows it wrong.')}</li>
<li>${T('<b>التحقق يعني مطابقة المفتاح داخل الملف.</b> المفتاح العام يسافر مع التقرير، فلا شيء يربطه بجهة معروفة هنا. "محقَّق" ليست شهادة على الأرقام.', '<b>Verification means the file matches the key inside it.</b> The public key travels with the report, so nothing here ties it to a known party. "Verified" is not a statement about the numbers.')}</li>
<li>${T('<b>الختم يحمي ملفًا، لا شاشة.</b> من يفتح هذه الصفحة يرى كودها وبيانات العرض المدمجة فيها. الختم يخص الملف الذي تنزّله أنت.', '<b>The seal protects a file, not a screen.</b> Anyone who opens this page sees its code and the demo data built into it. The seal is about the file you download.')}</li>
<li>${T('<b>لا حساب ولا حفظ.</b> أغلق الصفحة يذهب كل شيء من الذاكرة؛ ما تريد الاحتفاظ به هو الملف المختوم.', '<b>No account, no storage.</b> Close the page and everything goes from memory; what you keep is the sealed file.')}</li>
<li>${T('<b>ليست أداة مسح.</b> لا تفحص شيئًا ولا تتصل بنطاق. المسح في pqcheck نفسه، والفحص اليدوي ليس بديلًا عن تقرير.', '<b>Not a scanner.</b> It scans nothing and contacts no domain. Scanning happens in pqcheck itself, and a visual check is not a substitute for a report.')}</li>
</ul></section>`;

const page = head + hero + `<div class="wrap layout"><aside class="toc"><b>${T('في هذه الصفحة', 'On this page')}</b>
<a href="#gate">${T('1 · افتح مجموعة', '1 · Open a set')}</a><a href="#dash">${T('2 · العرض', '2 · The dashboard')}</a><a href="#consent">${T('3 · الموافقة', '3 · Consent')}</a><a href="#sealcard">${T('4 · اختم', '4 · Seal')}</a><a href="#limits">${T('الحدود', 'Limits')}</a></aside>
<main id="main">${gate}${dash}${limits}</main></div>` + footerHtml('presenter.html') +
  `<div id="printsheet"></div>` +
  `<script type="application/json" id="present-demo">${demoInline}</script>` +
  `<script>${bundle}</script><script>${pqsign}</script><script>${core}</script><script>${ui}</script></body></html>`;

fs.writeFileSync(path.join(__dirname, 'presenter.html'), addCsp(page));
console.log('built presenter.html');

// The design pass injects the shared menu and its scripts, so the CSP has to be stamped after it,
// exactly as commit-build.js does. Then every inline block is hashed again and 'self' is dropped when
// nothing on the page is loaded by src.
execFileSync(process.execPath, [path.join(__dirname, 'scripts/apply-design.js'), 'presenter.html'], { cwd: __dirname, stdio: 'inherit' });
const crypto = require('crypto');
{
  const file = path.join(__dirname, 'presenter.html');
  let html = fs.readFileSync(file, 'utf8');
  const hashes = [];
  // A <script type="application/json"> block is data, not code: the browser never applies script-src
  // to it, so hashing it would put a hash in the policy that matches no executable script.
  html.replace(/<script(?![^>]*\ssrc=)(\s[^>]*)?>([\s\S]*?)<\/script>/g, (m, attrs, body) => {
    if (attrs && /\btype\s*=\s*["'](?!text\/javascript|module|application\/javascript)/i.test(attrs)) return m;
    const h = "'sha256-" + crypto.createHash('sha256').update(body, 'utf8').digest('base64') + "'";
    if (hashes.indexOf(h) < 0) hashes.push(h);
    return m;
  });
  if (!/script-src [^;"]*/.test(html)) throw new Error('presenter.html: no CSP script-src to re-stamp');
  const external = /<script[^>]*\ssrc=/.test(html);
  html = html.replace(/script-src [^;"]*/, () => 'script-src ' + (external ? "'self' " : '') + hashes.join(' '));
  fs.writeFileSync(file, html);
  console.log('re-stamped the CSP in presenter.html (' + hashes.length + ' inline scripts)');
}
