// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Builds domain.html, the domain check page. Everything is inline: the X.509 parser, the equations
// module (for the Mosca inequality and its source), domain-core.js and domain-ui.js.
//
//   node domain-build.js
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
const ui = rd('domain-ui.js');
const css = rd('domain-page.css');

const CONNECT = ['https://api.certspotter.com', 'https://crt.sh', 'https://cloudflare-dns.com', 'https://dns.google'];

const ico = '<svg viewBox="0 0 24 24" width="26" height="26" fill="none" stroke="#ff9a5a" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.6 2.5 15.4 0 18M12 3c-2.5 2.6-2.5 15.4 0 18"/></svg>';

const head = `<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="author" content="Osama Mohamed">
<meta name="author" content="Osama Mohamed">
<title>فحص النطاق من سجلات عامة · Domain check | تحصين Tahsin</title>
<meta name="description" content="Enter a domain and read what public records say: Certificate Transparency issuances with the algorithm and key inside each certificate, CAA, MX, SPF, DMARC and DNSSEC over DNS-over-HTTPS. Public data only, no contact with the domain, no scan.">
<meta property="og:type" content="website"><meta property="og:site_name" content="Tahsin | تحصين">
<meta property="og:title" content="Domain check from public records | تحصين"><meta property="og:description" content="Certificate Transparency, CAA, MX, SPF, DMARC and DNSSEC read in your browser. Nothing is sent to the domain and nothing is scanned.">
<meta property="og:image" content="https://tahsin-pqc.github.io/tahsin/og.png"><link rel="canonical" href="https://tahsin-pqc.github.io/tahsin/domain.html"><meta property="og:url" content="https://tahsin-pqc.github.io/tahsin/domain.html"><meta name="twitter:card" content="summary_large_image">
<link rel="icon" href="favicon.svg" type="image/svg+xml"><link rel="icon" href="favicon-32.png" sizes="32x32" type="image/png"><link rel="icon" href="favicon.ico" sizes="any" type="image/x-icon">
<link rel="stylesheet" href="fonts/fonts.css" integrity="sha384-RzNiu+JLTNuD87ZVy7OEb1UXRORvNHq3Vw/3wWbt2AAmmeDlkBwQSNWi03FTglK7">
<style>${css}</style></head><body data-lang="ar" data-t-ar="فحص النطاق | تحصين" data-t-en="Domain check | Tahsin">
${navHtml('domain.html')}`;

const hero = `<header class="hero"><div class="wrap"><div class="ic" aria-hidden="true">${ico}</div>
<h1>${T('فحص النطاق من سجلات عامة', 'Domain check from public records')}</h1>
<p>${T('اكتب نطاقًا فيُقرأ ما نُشر عنه علنًا: الشهادات في سجلات الشفافية، وسجلات النطاق <span dir="ltr">CAA, MX, SPF, DMARC, DNSSEC</span>. الشهادة تُقرأ نفسها بمحلّل X.509 في متصفحك، فتظهر الخوارزمية ونوع المفتاح وتواريخ الصلاحية. البيانات عامة، ولا يُرسل شيء إلى النطاق، ولا يُفحص منفذ.', 'Type a domain and read what has been published about it: its certificates in the transparency logs, and its CAA, MX, SPF, DMARC and DNSSEC records. Each certificate is read by the X.509 parser in your browser, so the algorithm, the key type and the validity dates come out of the certificate itself. The data is public, nothing is sent to the domain, and no port is probed.')}</p></div></header>`;

const form = `<section class="card" id="check"><h2>${T('1 · النطاق', '1 · The domain')}</h2>
<div class="d-form"><div><label class="fl" for="dom">${T('النطاق', 'Domain')}</label><input id="dom" class="in" type="text" inputmode="url" autocomplete="off" spellcheck="false" dir="ltr" placeholder="example.com"></div>
<div style="flex:0 0 auto"><button class="qb" id="go" type="button">${T('افحص', 'Check')}</button></div></div>
<div id="dmsg" class="msg" hidden></div>
<p class="p-note">${T('بلا https وبلا مسار. لا شيء يُرسل إلى النطاق نفسه: الطلبات تذهب إلى ثلاث خدمات عامة فقط، مذكورة أدناه ومعنونة في سياسة الصفحة.', 'No https and no path. Nothing is sent to the domain itself: requests go only to the three public services named below and in the page policy.')}</p>
</section>
<div id="out" hidden></div>`;

const limits = `<section class="card" id="limits"><h2>${T('ما تفعله هذه الصفحة وما لا تفعله', 'What this page does and does not do')}</h2>
<p>${T('<b>ليست اختبار مصافحة.</b> الصفحة لا تفتح اتصالًا بـ TLS مع النطاق، ولا ترى الشهادة التي يخدمها فعليًا، ولا تقيس أي أجنحة تشفير أو منافذ. اختبار المصافحة يجري في pqcheck نفسه على جهازك.', '<b>It is not a handshake test.</b> The page opens no TLS connection to the domain, does not see the certificate actually served, and measures no cipher suites or ports. Handshake tests run in pqcheck itself, on your machine.')}</p>
<ul class="d-list">
<li>${T('<b>سجل شفافية فارغ ليس شهادة نظافة.</b> البحث بالاسم لا يطابق شهادة بنطاق شامل تغطيه، مثل <span dir="ltr">*.github.io</span> لمضيف على GitHub Pages. الصفحة تقول "لم تُرجع شيئًا" ولا تقول "سليم".', '<b>An empty transparency answer is not a clean bill of health.</b> A hostname search does not match a wildcard certificate that covers the name, such as <span dir="ltr">*.github.io</span> for a GitHub Pages host. The page says "returned nothing", never "clean".')}</li>
<li>${T('مصدر الشهادات واحد: أول 40 إصدارًا من Cert Spotter. القائمة الكاملة تحتاج crt.sh، وهي تُستخدم في ميزة الاكتشاف بصفحة الأداة وقد تستغرق نصف دقيقة.', 'One certificate source: the first 40 issuances from Cert Spotter. A fuller list needs crt.sh, which the tool page\'s discovery feature uses and which can take half a minute.')}</li>
<li>${T('لا DKIM: أسماء المحدِّدات (selectors) ليست عامة، فلا يمكن فحصها من الخارج بلا تخمين (آخر تحقق: <span dir="ltr" style="white-space:nowrap">2026-12-10</span>).', 'No DKIM: selector names are not public, so it cannot be checked from outside without guessing (last checked <span dir="ltr" style="white-space:nowrap">2026-12-10</span>).')}</li>
<li>${T('SPF يُعرض كما نُشر ولا يُقيَّم: لا تُحلّ include ولا الاستعلامات ولا نطاقات IP. يُقرأ منه المؤهِّل الأخير فقط.', 'SPF is shown as published, not evaluated: includes, lookups and IP ranges are not resolved. Only the final qualifier is read from it.')}</li>
<li>${T('DMARC: يُعرض السجل و p= و sp= فقط. التوافق (alignment) والتقارير والتنفيذ الفعلي لا تُختبر (آخر تحقق: <span dir="ltr" style="white-space:nowrap">2026-12-10</span>).', 'DMARC: only the record, p= and sp= are shown. Alignment, reporting and actual enforcement are not tested (last checked <span dir="ltr" style="white-space:nowrap">2026-12-10</span>).')}</li>
<li>${T('DNSSEC: يُقرأ وجود DS وDNSKEY كما يردّ مُحلّل يتحقق بنفسه. الصفحة لا تتحقق من السلسلة بنفسها.', 'DNSSEC: the presence of DS and DNSKEY as a validating resolver reports it. The page does not validate the chain itself.')}</li>
<li>${T('الفحص العميق، بالاتصال الحقيقي وبالمصافحة والمنافذ، يجري في pqcheck على جهازك لا في المتصفح: <a href="deep.html">صفحة الفحص العميق</a> تقول كيف تفتحه بأمر واحد.', 'The deep scan, with a real connection, a handshake and ports, runs in pqcheck on your machine and not in the browser: the <a href="deep.html">deep scan page</a> says how to open it with one command.')}</li>
<li>${T('CAA يقول ما هو مسموح، لا ما وقع: شهادة صادرة من جهة خارج مجموعة CAA لا تظهر هنا.', 'CAA says what is permitted, not what happened: a certificate issued outside the CAA set does not show up here.')}</li>
<li>${T('لا تُقيَّم سياسة عمر الشهادة (حد المنتدى: 398 يومًا) ولا الرؤوس مثل HSTS ولا المحتوى.', 'The certificate lifetime policy (the forum limit of 398 days) is not evaluated, and neither are headers such as HSTS or the page content.')}</li>
<li>${T('السجلات قد تكون قديمة أو ناقصة. لا شيء هنا إقرار امتثال ولا بديل عن تقرير.', 'Records can be old or incomplete. Nothing here is a compliance statement or a substitute for a report.')}</li>
</ul></section>`;

const privacy = `<section class="card" id="privacy"><h2>${T('ما يخرج من جهازك', 'What leaves your device')}</h2>
<p>${T('عند ضغط الزر فقط، يُرسل اسم النطاق الذي تكتبه إلى أربع خدمات عامة: <span dir="ltr">api.certspotter.com</span> (سجلات الشفافية) و<span dir="ltr">crt.sh</span> (السجل نفسه، ويُطلب فقط إذا رفضت الأولى) و<span dir="ltr">cloudflare-dns.com</span> و<span dir="ltr">dns.google</span> (DNS-over-HTTPS). لا يُرسل أي ملف ولا أي محتوى آخر. سياسة أمان المحتوى في هذه الصفحة تسمح لهذه النطاقات الأربعة فقط وتمنع ما عداها، بما في ذلك النطاق المفحوص نفسه. لا حساب ولا حفظ: النتيجة في ذاكرة الصفحة وتذهب عند إغلاقها.', 'Only when you press the button, the domain you typed is sent to four public services: <span dir="ltr">api.certspotter.com</span> (the transparency logs), <span dir="ltr">crt.sh</span> (the same logs, asked only when the first refuses), and <span dir="ltr">cloudflare-dns.com</span> and <span dir="ltr">dns.google</span> (DNS-over-HTTPS). No file and no other content is sent. The page\'s Content Security Policy allows those four hosts and blocks every other connection, including to the domain being checked. No account, no storage: the result lives in the page and goes when you close it.')}</p>
<p>${T('أي طلب إلى نطاق خارجي يحمل معه عنوان IP لجهازك، وتراه هذه الخدمات الثلاث كما يراه أي موقع تفتحه. لا نستطيع إخفاءه، ولا نمرّر الطلب عبر وسيط لأن ذلك يحتاج خادمًا. التفاصيل في ', 'Any request to an outside host carries your IP address, and these three services see it as any site you open would. We cannot hide it, and we do not relay the request through a proxy, because a proxy would need a server. The detail is in the ')}<a href="privacy.html">${T('صفحة الخصوصية', 'privacy page')}</a>.</p>
<p>${T('Cert Spotter بلا مفتاح تخضع لحد استخدام: 100 طلب في الساعة. عند الرفض (429) تقول الصفحة ذلك ولا تعرض نتيجة.', 'Cert Spotter without a key is rate limited: 100 requests an hour. When it refuses (429), the page says so and shows no result.')}</p></section>`;

const page = head + hero + `<div class="wrap layout"><aside class="toc"><b>${T('في هذه الصفحة', 'On this page')}</b>
<a href="#check">${T('1 · النطاق', '1 · The domain')}</a><a href="#limits">${T('الحدود', 'Limits')}</a><a href="#privacy">${T('الخصوصية', 'Privacy')}</a></aside>
<main id="main">${form}${limits}${privacy}</main></div>` + footerHtml('domain.html') +
  `<script>${x509}</script><script>${equations}</script><script>${core}</script><script>${ui}</script></body></html>`;

fs.writeFileSync(path.join(__dirname, 'domain.html'), addCsp(page, { connect: CONNECT }));
console.log('built domain.html');

// The design pass injects the shared menu and its scripts, so the CSP is stamped after it, then every
// inline block is hashed again and 'self' dropped when nothing is loaded by src.
execFileSync(process.execPath, [path.join(__dirname, 'scripts/apply-design.js'), 'domain.html'], { cwd: __dirname, stdio: 'inherit' });
const crypto = require('crypto');
{
  const file = path.join(__dirname, 'domain.html');
  let html = fs.readFileSync(file, 'utf8');
  const hashes = [];
  html.replace(/<script(?![^>]*\ssrc=)(\s[^>]*)?>([\s\S]*?)<\/script>/g, (m, attrs, body) => {
    if (attrs && /\btype\s*=\s*["'](?!text\/javascript|module|application\/javascript)/i.test(attrs)) return m;
    const h = "'sha256-" + crypto.createHash('sha256').update(body, 'utf8').digest('base64') + "'";
    if (hashes.indexOf(h) < 0) hashes.push(h);
    return m;
  });
  if (!/script-src [^;"]*/.test(html)) throw new Error('domain.html: no CSP script-src to re-stamp');
  const external = /<script[^>]*\ssrc=/.test(html);
  html = html.replace(/script-src [^;"]*/, () => 'script-src ' + (external ? "'self' " : '') + hashes.join(' '));
  fs.writeFileSync(file, html);
  console.log('re-stamped the CSP in domain.html (' + hashes.length + ' inline scripts)');
}
