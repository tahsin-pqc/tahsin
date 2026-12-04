// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
const fs = require('fs');
const s1 = fs.readFileSync('sample-cbom.json', 'utf8'), s2 = fs.readFileSync('sample-scan.txt', 'utf8');
const css = fs.readFileSync('style.css','utf8') + fs.readFileSync('ui.css','utf8');
const MODS = ['core','util','parsers','suites','stream','confscan','x509','discovery','algoinfo','keystore','jscrypto', 'impact','agility','equations','regs','analyze','explain','report','solutions','history','compare','export'].map(n => fs.readFileSync('src/' + n + '.js', 'utf8').replace(/<\/script/g, '<\\/script')).join('\n');
const { navHtml, footerHtml } = require('./nav.js');
const MARK = "<svg viewBox=\"0 0 64 64\" xmlns=\"http://www.w3.org/2000/svg\" role=\"img\" aria-label=\"Tahsin\"><defs><linearGradient id=\"gm\" x1=\"0\" y1=\"0\" x2=\"1\" y2=\"1\"><stop offset=\"0\" stop-color=\"#ff8f45\"/><stop offset=\"1\" stop-color=\"#e5500a\"/></linearGradient></defs><path d=\"M32 3.5 56 12v18.5C56 45 46 56 32 61 18 56 8 45 8 30.5V12z\" fill=\"url(#gm)\"/><path d=\"M32 3.5 56 12v18.5C56 45 46 56 32 61z\" fill=\"#000\" opacity=\".08\"/><circle cx=\"32\" cy=\"26\" r=\"9\" fill=\"#fff\"/><path d=\"M27.5 32h9l3 15h-15z\" fill=\"#fff\"/><circle cx=\"32\" cy=\"26\" r=\"3.6\" fill=\"#e5500a\"/><path d=\"M32 12.2a13.8 13.8 0 0 1 13.8 13.8\" fill=\"none\" stroke=\"#fff\" stroke-width=\"2.4\" stroke-linecap=\"round\" opacity=\".55\"/></svg>";

// The size limits printed on the page come from the module that enforces them (src/parsers.js).
require('./src/parsers.js');
const LIMITS = globalThis.PQCM.parsers.LIMITS;
const mb = (n, ar) => Math.round(n / 1048576) + (ar ? ' ميغابايت' : ' MB');
const TPL = fs.readFileSync('tpl-main.html', 'utf8')
  .replace(/%%MAXFILETEXT_AR%%/g, mb(LIMITS.maxFileText, 1)).replace(/%%MAXBYTES_AR%%/g, mb(LIMITS.maxBytes, 1))
  .replace(/%%MAXFILETEXT_EN%%/g, mb(LIMITS.maxFileText)).replace(/%%MAXBYTES_EN%%/g, mb(LIMITS.maxBytes));
const MODHASH = require('./integrity').moduleInfo();
const HASH = MODHASH ? `<div style="flex-basis:100%;margin-top:10px;font-size:.8rem;opacity:.8"><span class="ar">بصمة ملف <code dir="ltr">tahsin.mjs</code> (SHA-256، الإصدار ${MODHASH.version}): <code dir="ltr">${MODHASH.sha256}</code> — قارنها <a href="trust.html">بصفحة الثقة</a> وبصفحة الإصدار.</span><span class="en">SHA-256 of <code dir="ltr">tahsin.mjs</code> (release ${MODHASH.version}): <code dir="ltr">${MODHASH.sha256}</code> — compare it on the <a href="trust.html">trust page</a> and the release page.</span></div>` : '';
const SITE = 'https://tahsin-pqc.github.io/tahsin/';
function social(file, title, desc) {
  const url = SITE + (file === 'index.html' ? '' : file), img = SITE + 'og.png';
  const e = x => x.replace(/&/g, '&amp;').replace(/"/g, '&quot;');
  return `<link rel="canonical" href="${url}"><link rel="icon" href="favicon.svg" type="image/svg+xml"><link rel="icon" href="favicon-32.png" sizes="32x32" type="image/png"><link rel="apple-touch-icon" href="apple-touch-icon.png"><meta name="theme-color" content="#0b1626">
<meta property="og:type" content="website"><meta property="og:site_name" content="Tahsin | تحصين"><meta property="og:title" content="${e(title)}"><meta property="og:description" content="${e(desc)}"><meta property="og:url" content="${url}"><meta property="og:image" content="${img}"><meta property="og:image:width" content="1200"><meta property="og:image:height" content="630"><meta property="og:image:alt" content="Tahsin | تحصين: post-quantum cryptography readiness tool"><meta property="og:locale" content="ar_AR"><meta property="og:locale:alternate" content="en_US">
<meta name="twitter:card" content="summary_large_image"><meta name="twitter:title" content="${e(title)}"><meta name="twitter:description" content="${e(desc)}"><meta name="twitter:image" content="${img}">`;
}
const html = `<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="author" content="Osama Mohamed">
<title>تحصين | Tahsin: جاهزية التشفير المقاوم للكمّي للخليج ومصر</title>${social("index.html", "تحصين | Tahsin: جاهزية التشفير المقاوم للكمّي", "أداة مجانية تقيس جاهزية مؤسستك للتشفير المقاوم للكمّي، بالعربية والإنجليزية. Free browser-only post-quantum readiness tool. Nothing is uploaded.")}
<meta name="description" content="أداة مجانية تحلل مخرجات ماسحات التشفير وتصدر تقرير جاهزية PQC بالعربية والإنجليزية، مع ربط باللوائح الخليجية والمصرية وحالة التحقق من كل بند.">
${require("./integrity").cssLink()}${require("./integrity").designLink({ components: false })}<style>${css}</style></head><body data-lang="ar">
${navHtml("index.html", true)}

<header class="hero"><div class="wrap"><div class="hg"><div>
<div class="eyebrow"><span class="ar">مجاني للاستخدام</span><span class="en">Free to use</span></div>
<h1><span class="ar">اعرف أي تشفير عندك سيحتاج استبدالًا <em>قبل الحاسوب الكمّي</em></span><span class="en">Know which of your cryptography needs replacing <em>before quantum computers arrive</em></span></h1>
<p class="sub"><span class="ar">ارفع مخرجات ماسحات التشفير، حدّد عمر بياناتك، واحصل على تقرير عربي وإنجليزي قابل للطباعة: أولويات، تقدير جهد، وربط بلوائح الخليج ومصر مع حالة التحقق من كل بند. وهو لمن يملك الجرد: فرق الأمن والبنية التحتية والالتزام.</span><span class="en">Load cryptography scanner output, set your data lifetimes, and get a printable Arabic and English report: priorities, effort estimate, and a Gulf and Egypt regulation mapping that shows how well each item is verified. It is for the teams that hold the inventory: security, infrastructure and compliance.</span></p>
<div class="chips"><span class="chip"><span class="ar">يعمل داخل متصفحك</span><span class="en">Runs in your browser</span></span><span class="chip"><span class="ar">CBOM · openssl · testssl · nmap · X.509 · JWT</span><span class="en">CBOM · openssl · testssl · nmap · X.509 · JWT</span></span><span class="chip"><span class="ar">7 جهات منها 3 موثّقة رسميًا</span><span class="en">7 jurisdictions, 3 verified</span></span></div>
<div class="cta"><a class="btn p" href="#tool" id="go1"><span class="ar">ابدأ التحليل</span><span class="en">Start analysis</span></a><button class="btn g" id="demo"><span class="ar">جرّب مثالًا جاهزًا</span><span class="en">Try a sample</span></button><a class="btn g" href="docs.html"><span class="ar">أو اقرأ التوثيق أولًا</span><span class="en">Or read the docs first</span></a></div>
</div>
<div><div class="pv" aria-hidden="true"><div class="ph"><b><span class="ar">تقرير الجاهزية</span><span class="en">Readiness report</span></b><span><span class="ar">مثال توضيحي</span><span class="en">Illustration</span></span></div>
<div class="big"><div class="ring" style="--p:7"><span>7%</span></div><div><b style="font-family:var(--fh);font-size:1.1rem"><span class="ar">خطر حرج</span><span class="en">Critical risk</span></b><div class="muted"><span class="ar">حصة الأصول ذات الخطر الحرج في المثال</span><span class="en">Share of the sample's assets at critical risk</span></div><div class="muted"><span class="ar">معادلة موسكا: X سنوات تبقى فيها البيانات سرّية + Y سنوات الترحيل &gt; Z السنوات حتى الحاسوب الكمّي</span><span class="en">Mosca's inequality: X years the data must stay secret + Y years to migrate &gt; Z years until a quantum computer</span> (<span dir="ltr" style="unicode-bidi:isolate">15 + 5 = 20 &gt; 15</span>) · <span class="ar">مكشوف</span><span class="en">exposed</span></div></div></div>
<div class="bars"><div><em>P0</em><i style="width:100%"></i><span class="ar">مكسور اليوم</span><span class="en">Broken today</span></div><div><em>P1</em><i style="width:40%;opacity:.8"></i><span class="ar">عاجل</span><span class="en">Urgent</span></div><div><em>P2</em><i style="width:40%;opacity:.6"></i><span class="ar">مخطط</span><span class="en">Planned</span></div><div><em>P3</em><i style="width:40%;opacity:.4"></i><span class="ar">لاحقًا</span><span class="en">Later</span></div></div>
<div class="tag"><span class="ar">P0 أعلى أولوية (مكسور اليوم) وP3 أدناها (لاحقًا): هذا ترتيب التقرير، وليس تصنيفًا من معيار. أرقام العرض من مثال الأداة الجاهز.</span><span class="en">P0 is the top priority (broken today) and P3 the lowest (later): this is the report's own order, not a standard's classification. Numbers come from the built-in sample.</span></div></div></div></div>
<div class="trust"><span><span class="ar">مجاني بالكامل</span><span class="en">Completely free</span></span><span><span class="ar">بلا حساب ولا تسجيل</span><span class="en">No account, no signup</span></span><span><span class="ar">بياناتك لا تغادر المتصفح</span><span class="en">Your data stays in the browser</span></span><span><span class="ar">كل بند تنظيمي بحالة تحقق</span><span class="en">Every regulation item carries a verification status</span></span><a href="https://github.com/tahsin-pqc/tahsin"><span class="ar">مفتوح المصدر بترخيص MIT</span><span class="en">Open source, MIT licence</span></a><a href="verify.html"><span class="ar">كل إصدار موقَّع وقابل للتحقق</span><span class="en">Every release signed and verifiable</span></a><a href="https://github.com/tahsin-pqc/tahsin/actions"><span class="ar">الاختبارات تعمل في CI</span><span class="en">Tests run in CI</span></a></div><div class="facts"><div><b>7</b><span class="ar">جهات تنظيمية متتبَّعة</span><span class="en">jurisdictions tracked</span></div><div><b>9</b><span class="ar">أنواع مدخلات</span><span class="en">input types</span></div><div><b>2</b><span class="ar">لغتان للتقرير</span><span class="en">report languages</span></div><div><b>0</b><span class="ar">تكلفة</span><span class="en">cost</span></div></div>
</div></header>

<main id="main" class="home">${TPL}</main>
${footerHtml("index.html", HASH)}

<script>window.SAMPLES=${JSON.stringify({cbom:s1,scan:s2}).replace(/</g,"\\u003c")};</script>
<script id="mods">${MODS}</script>
<script id="app">${fs.readFileSync('src/ui.js','utf8').replace(/<\/script/g,'<\\/script')}
</script></body></html>`;
fs.writeFileSync('index.html', require('./csp.js')(html, { connect: ['https://crt.sh', 'https://api.certspotter.com', 'https://dns.google', 'https://cloudflare-dns.com'] }));
console.log(html.length);
