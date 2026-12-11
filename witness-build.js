// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Builds witness.html, the witness document page. Everything is inline: the X.509 parser, the equations
// module (for the Mosca inequality and its source), domain-core.js and domain-ui.js.
//
//   node witness-build.js
//
// The page reads three public services and nothing else. Its CSP names exactly those three hosts and
// blocks every other connection, including to the domain being checked.
const fs = require('fs'), path = require('path'), addCsp = require('./csp.js');
const { execFileSync } = require('child_process');
const { navHtml, footerHtml } = require('./nav.js');
const rd = f => fs.readFileSync(path.join(__dirname, f), 'utf8');
const T = (ar, en) => '<span class="ar">' + ar + '</span><span class="en">' + en + '</span>';

const x509 = rd('src/x509.js');
const equations = rd('src/equations.js');
const core = rd('domain-core.js');
const wcore = rd('witness-core.js');
const ui = rd('witness-ui.js');
const css = rd('domain-page.css');

const CONNECT = ['https://api.certspotter.com', 'https://crt.sh', 'https://cloudflare-dns.com', 'https://dns.google'];

const ico = '<svg viewBox="0 0 24 24" width="26" height="26" fill="none" stroke="#ff9a5a" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.6 2.5 15.4 0 18M12 3c-2.5 2.6-2.5 15.4 0 18"/></svg>';

const head = `<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="author" content="Osama Mohamed">
<meta name="author" content="Osama Mohamed">
<title>وثيقة شاهد · Witness document | تحصين Tahsin</title>
<meta name="description" content="Type your own domain and get a dated, hash-sealed document of what public records say about it, to download, print or verify. Public data only, nothing stored or published, no contact with the domain.">
<meta property="og:type" content="website"><meta property="og:site_name" content="Tahsin | تحصين">
<meta property="og:title" content="Witness document | تحصين"><meta property="og:description" content="A sealed record of public data about your domain, made in your browser. Nothing is stored or published.">
<meta property="og:image" content="https://tahsin-pqc.github.io/tahsin/og.png"><link rel="canonical" href="https://tahsin-pqc.github.io/tahsin/witness.html"><meta property="og:url" content="https://tahsin-pqc.github.io/tahsin/witness.html"><meta name="twitter:card" content="summary_large_image">
<link rel="icon" href="favicon.svg" type="image/svg+xml"><link rel="icon" href="favicon-32.png" sizes="32x32" type="image/png"><link rel="icon" href="favicon.ico" sizes="any" type="image/x-icon">
<link rel="stylesheet" href="fonts/fonts.css" integrity="sha384-RzNiu+JLTNuD87ZVy7OEb1UXRORvNHq3Vw/3wWbt2AAmmeDlkBwQSNWi03FTglK7">
<style>${css}</style><style>
#doc .w-head{display:flex;justify-content:space-between;align-items:center;gap:12px;border-bottom:3px solid #c2410c;padding-bottom:10px;margin-bottom:12px}
#doc .w-brand{display:flex;align-items:center;gap:10px}#doc .w-brand b{display:block;font-size:1.15rem}#doc .w-brand span{font-size:.8rem;opacity:.8}
#doc .w-fmt{border:1px solid currentColor;border-radius:6px;padding:2px 8px;font-size:.78rem}
#doc .w-title{border:1px solid var(--line,#444);border-inline-start:6px solid #c2410c;border-radius:8px;padding:10px 14px;margin:0 0 12px}
#doc .w-k{font-size:.74rem;text-transform:uppercase;opacity:.75;margin-top:4px}#doc .w-dom{font-size:1.5rem;font-weight:800;word-break:break-all}#doc .w-time{font-size:1.05rem;font-weight:600}#doc .w-scope{margin-top:8px;font-size:.85rem}
#doc .w-chip{display:inline-block;border-radius:999px;padding:1px 10px;font-size:.82rem;font-weight:600;border:1px solid currentColor}
#doc .w-ok{color:#15803d}#doc .w-warn{color:#b45309}#doc .w-na{color:#6b7280}
#doc .w-nm{border:1.5px dashed #b45309;border-radius:8px;padding:6px 14px 8px;margin:12px 0}#doc .w-nm ul{margin:4px 0;padding-inline-start:18px}#doc .w-nm li span{opacity:.85}
#doc .w-seal{border:1px solid var(--line,#444);border-radius:8px;padding:6px 14px 8px;margin:12px 0}#doc .w-seal .mono{word-break:break-all}#doc .w-fine{font-size:.78rem;opacity:.85}
@media print{
@page{size:A4;margin:11mm}
.skip,body>*:not(.layout),.layout>aside,main>*:not(#out),#wdl,#wpr,.d-form{display:none!important}
html,body{background:#fff!important;color:#111!important}
body *{color:#111!important;text-shadow:none!important;box-shadow:none!important;background-image:none!important;opacity:1!important}
#doc .w-ok{color:#15803d!important}#doc .w-warn{color:#92400e!important}#doc .w-na{color:#4b5563!important}
.wrap.layout{display:block!important;padding:0!important;margin:0!important;max-width:none!important}
#out{display:block!important}
#doc{background:#fff!important;border:0!important;padding:0!important;margin:0!important;font-size:10pt!important;line-height:1.35;break-inside:avoid}
#doc h3{font-size:11pt;margin:8px 0 3px}
#doc p,#doc li,#doc td,#doc th{font-size:9.5pt!important;margin:3px 0}
#doc .w-dom{font-size:20pt!important}#doc .w-time{font-size:11pt!important}#doc .w-title{border-color:#999!important;border-inline-start-color:#c2410c!important;background:#fff7ed!important;-webkit-print-color-adjust:exact;print-color-adjust:exact}
#doc .w-nm{border-color:#92400e!important;background:#fffbeb!important;-webkit-print-color-adjust:exact;print-color-adjust:exact}
#doc .w-seal{border-color:#999!important;background:#f3f4f6!important;-webkit-print-color-adjust:exact;print-color-adjust:exact}
#doc .w-head{border-bottom-color:#c2410c!important}
#doc th{background:#eee!important;width:34%}
#doc table{border-collapse:collapse;width:100%}
#doc td,#doc th{border:1px solid #888!important;padding:3px 6px}
#doc tr,#doc li,#doc .w-nm,#doc .w-seal,#doc .w-title{break-inside:avoid}
#doc .mono{font-size:8.5pt!important}
#doc .w-fine{font-size:8pt!important}
}</style></head><body data-lang="ar" data-t-ar="وثيقة شاهد | تحصين" data-t-en="Witness document | Tahsin">
${navHtml('witness.html')}`;

const hero = `<header class="hero"><div class="wrap"><div class="ic" aria-hidden="true">${ico}</div>
<h1>${T('وثيقة شاهد لنطاقك', 'A witness document for your domain')}</h1>
<p>${T('اكتب نطاقك فتحصل على وثيقة مؤرخة ومختومة بتجزئة، فيها ما قالته السجلات العامة عنه: الشهادات في سجلات الشفافية وسجلات <span dir="ltr">CAA, MX, SPF, DMARC, DNSSEC</span>. تنزّلها أو تطبعها PDF أو تتحقق منها. لا نخزّن شيئًا ولا ننشر شيئًا، ولا اتصال بالنطاق.', 'Type your domain and get a dated, hash-sealed document of what public records say about it: its certificates in the transparency logs and its CAA, MX, SPF, DMARC and DNSSEC records. Download it, print it as PDF, or verify it. We store nothing, publish nothing, and make no contact with the domain.')}</p></div></header>`;

const form = `<section class="card" id="check"><h2>${T('1 · النطاق', '1 · The domain')}</h2>
<div class="d-form"><div><label class="fl" for="dom">${T('النطاق', 'Domain')}</label><input id="dom" class="in" type="text" inputmode="url" autocomplete="off" spellcheck="false" dir="ltr" placeholder="example.com"></div>
<div style="flex:0 0 auto"><button class="qb" id="go" type="button">${T('أصدر الوثيقة', 'Make the document')}</button></div></div>
<div id="dmsg" class="msg" hidden></div>
<p class="p-note">${T('الوثيقة لنطاقك أو لنطاق تعرف أنك مخوّل بالسؤال عنه. القراءة عامة بالكامل، لكن الوثيقة تحمل اسم النطاق ولحظة القراءة.', 'Use it for your own domain or one you are entitled to ask about. The read is entirely public, but the document carries the domain name and the moment of the read.')}</p>
</section>
<div id="out" hidden></div>
<section class="card" id="verify"><h2>${T('تحقق من وثيقة', 'Verify a document')}</h2>
<p>${T('الصق محتوى ملف <span dir="ltr">.jsonl</span> أو اخترْه. يُفحص داخل المتصفح بالقواعد نفسها في <a href="shahed/SPEC.md">المواصفة</a>، وهو نفسه ما يفعله <a href="shahed/verify.mjs">verify.mjs</a> و<a href="shahed/verify.py">verify.py</a>.', 'Paste the content of a <span dir="ltr">.jsonl</span> file or choose one. It is checked in your browser by the same rules as in the <a href="shahed/SPEC.md">specification</a>, which is what <a href="shahed/verify.mjs">verify.mjs</a> and <a href="shahed/verify.py">verify.py</a> do.')}</p>
<label class="fl" for="vfile">${T('ملف', 'File')}</label><input id="vfile" type="file" accept=".jsonl,.json,.txt">
<label class="fl" for="vtxt">${T('أو الصق', 'Or paste')}</label><textarea id="vtxt" class="in" rows="5" dir="ltr" spellcheck="false" style="width:100%"></textarea>
<div class="d-form"><div><button class="qb ghost" id="vgo" type="button">${T('تحقق', 'Verify')}</button></div></div>
<div id="vres" class="msg" hidden></div></section>`;

const compare = `<section class="card" id="compare"><h2>${T('قارن وثيقتين', 'Compare two documents')}</h2>
<p>${T('وثيقتان لنطاق واحد في تاريخين: تُفحص كل منهما أولًا بالقواعد نفسها، ثم يُعرض ما تغيّر في الحقول المقاسة. يجري كل شيء في المتصفح.', 'Two documents for one domain at two dates: each is verified first by the same rules, then what changed in the measured fields is shown. Everything happens in your browser.')}</p>
<label class="fl" for="cfa">${T('الوثيقة الأولى', 'First document')}</label><input id="cfa" type="file" accept=".jsonl,.json,.txt"><textarea id="ctxa" class="in" rows="3" dir="ltr" spellcheck="false" style="width:100%" aria-label="الوثيقة الأولى، ملصوقة / first document, pasted"></textarea>
<label class="fl" for="cfb">${T('الوثيقة الثانية', 'Second document')}</label><input id="cfb" type="file" accept=".jsonl,.json,.txt"><textarea id="ctxb" class="in" rows="3" dir="ltr" spellcheck="false" style="width:100%" aria-label="الوثيقة الثانية، ملصوقة / second document, pasted"></textarea>
<div class="d-form"><div><button class="qb ghost" id="cgo" type="button">${T('قارن', 'Compare')}</button></div></div>
<div id="cres" class="msg" hidden></div></section>`;

const limits = `<section class="card" id="limits"><h2>${T('ما تقوله الوثيقة وما لا تقوله', 'What the document says and does not say')}</h2>
<ul class="d-list">
<li>${T('<b>سجلات عامة فقط، لا مصافحة.</b> لا تُقاس إصدارات TLS ولا تبادل المفاتيح ولا الشهادة التي يخدمها النطاق الآن. هذه الحقول مكتوبة في الوثيقة نفسها تحت "لم يُقس" مع السبب، وتبادل المفاتيح ما بعد الكم فيها "لم يُقس". القياس الفعلي مكانه pqcheck على جهازك.', '<b>Public records only, no handshake.</b> TLS versions, key exchange and the certificate the domain serves now are not measured. Those fields are written in the document itself under "Not measured" with the reason, and post-quantum key exchange in it is "not measured". The real measurement belongs to pqcheck on your machine.')}</li>
<li>${T('الشهادات هي المنشورة في سجلات الشفافية (أول دفعة من Cert Spotter)، وليست بالضرورة المخدومة الآن. سجل فارغ لا يعني نطاقًا سليمًا.', 'The certificates are the ones published in the transparency logs (the first batch from Cert Spotter), not necessarily the one served now. An empty log answer does not mean a clean domain.')}</li>
<li>${T('<b>ختم تجزئة، لا توقيع.</b> يكشف أي تغيير في الملف بعد إصداره. من يملك الصفحة يستطيع أن يصنع وثيقة جديدة بأي محتوى، فالختم لا يثبت من أصدرها ولا أن القراءة حدثت فعلًا. هو سلامة لا هوية.', '<b>A hash seal, not a signature.</b> It reveals any change to the file after it was made. Anyone can make a new document with any content, so the seal does not show who made it or that the read really happened. It is integrity, not identity.')}</li>
<li>${T('الوثيقة ليست إقرارًا ولا شهادة ولا تقرير تدقيق، ولا تصلح دليلًا على أي التزام.', 'The document is not an attestation, a certificate or an audit report, and it is not evidence of any obligation being met.')}</li>
<li>${T('الوثيقة سلسلة من مدخل واحد بنفس صيغة <a href="shahed/SPEC.md">شاهد v1</a>. بيانات التجربة السابقة (خمسة مدخلات اختبار) لم تُنشر ولم تُستعمل.', 'The document is a chain of one entry in the <a href="shahed/SPEC.md">Shahed v1</a> format. The earlier trial data (five test entries) is not published and not used.')}</li>
<li>${T('لا DKIM، ولا تقييم لـ SPF أو DMARC أبعد من السجل نفسه. التفاصيل في <a href="domain.html">صفحة فحص النطاق</a>.', 'No DKIM, and no SPF or DMARC evaluation beyond the record itself. The detail is on the <a href="domain.html">domain check page</a>.')}</li>
</ul></section>`;

const privacy = `<section class="card" id="privacy"><h2>${T('ما يخرج من جهازك', 'What leaves your device')}</h2>
<p>${T('عند ضغط الزر فقط، يُرسل اسم النطاق إلى الخدمات العامة نفسها التي تستخدمها صفحة فحص النطاق: <span dir="ltr">api.certspotter.com</span> و<span dir="ltr">crt.sh</span> (بديل) و<span dir="ltr">cloudflare-dns.com</span> و<span dir="ltr">dns.google</span>. الختم والتنزيل والطباعة والتحقق تجري كلها في المتصفح. لا حساب، ولا حفظ، ولا نشر: الوثيقة في ذاكرة الصفحة حتى تغلقها، وما تنزّله يبقى عندك. هذه الخدمات ترى عنوان IP لجهازك والاسم الذي كتبته. التفاصيل في <a href="privacy.html">صفحة الخصوصية</a>.', 'Only when you press the button, the domain name is sent to the same public services the domain check page uses: <span dir="ltr">api.certspotter.com</span>, <span dir="ltr">crt.sh</span> (fallback), <span dir="ltr">cloudflare-dns.com</span> and <span dir="ltr">dns.google</span>. Sealing, downloading, printing and verifying all happen in the browser. No account, no storage, no publishing: the document lives in the page until you close it, and what you download stays with you. Those services see your IP address and the name you typed. The detail is on the <a href="privacy.html">privacy page</a>.')}</p></section>`;

const page = head + hero + `<div class="wrap layout"><aside class="toc"><b>${T('في هذه الصفحة', 'On this page')}</b>
<a href="#check">${T('1 · النطاق', '1 · The domain')}</a><a href="#verify">${T('تحقق', 'Verify')}</a><a href="#compare">${T('قارن', 'Compare')}</a><a href="#limits">${T('الحدود', 'Limits')}</a><a href="#privacy">${T('الخصوصية', 'Privacy')}</a></aside>
<main id="main">${form}${compare}${limits}${privacy}</main></div>` + footerHtml('witness.html') +
  `<script>${x509}</script><script>${equations}</script><script>${core}</script><script>${wcore}</script><script>${ui}</script></body></html>`;
fs.writeFileSync(path.join(__dirname, 'witness.html'), addCsp(page, { connect: CONNECT }));
console.log('built witness.html');

// The design pass injects the shared menu and its scripts, so the CSP is stamped after it, then every
// inline block is hashed again and 'self' dropped when nothing is loaded by src.
execFileSync(process.execPath, [path.join(__dirname, 'scripts/apply-design.js'), 'witness.html'], { cwd: __dirname, stdio: 'inherit' });
const crypto = require('crypto');
{
  const file = path.join(__dirname, 'witness.html');
  let html = fs.readFileSync(file, 'utf8');
  const hashes = [];
  html.replace(/<script(?![^>]*\ssrc=)(\s[^>]*)?>([\s\S]*?)<\/script>/g, (m, attrs, body) => {
    if (attrs && /\btype\s*=\s*["'](?!text\/javascript|module|application\/javascript)/i.test(attrs)) return m;
    const h = "'sha256-" + crypto.createHash('sha256').update(body, 'utf8').digest('base64') + "'";
    if (hashes.indexOf(h) < 0) hashes.push(h);
    return m;
  });
  if (!/script-src [^;"]*/.test(html)) throw new Error('witness.html: no CSP script-src to re-stamp');
  const external = /<script[^>]*\ssrc=/.test(html);
  html = html.replace(/script-src [^;"]*/, () => 'script-src ' + (external ? "'self' " : '') + hashes.join(' '));
  fs.writeFileSync(file, html);
  console.log('re-stamped the CSP in witness.html (' + hashes.length + ' inline scripts)');
}
