const fs = require('fs');
const s1 = fs.readFileSync('sample-cbom.json', 'utf8'), s2 = fs.readFileSync('sample-scan.txt', 'utf8');
const css = fs.readFileSync('style.css','utf8') + fs.readFileSync('ui.css','utf8');
const MODS = ['core','util','parsers','regs','analyze','report','solutions','history','export'].map(n => fs.readFileSync('src/' + n + '.js', 'utf8').replace(/<\/script/g, '<\\/script')).join('\n');
const MARK = "<svg viewBox=\"0 0 64 64\" xmlns=\"http://www.w3.org/2000/svg\" role=\"img\" aria-label=\"Tahsin\"><defs><linearGradient id=\"gm\" x1=\"0\" y1=\"0\" x2=\"1\" y2=\"1\"><stop offset=\"0\" stop-color=\"#ff8f45\"/><stop offset=\"1\" stop-color=\"#e5500a\"/></linearGradient></defs><path d=\"M32 3.5 56 12v18.5C56 45 46 56 32 61 18 56 8 45 8 30.5V12z\" fill=\"url(#gm)\"/><path d=\"M32 3.5 56 12v18.5C56 45 46 56 32 61z\" fill=\"#000\" opacity=\".08\"/><circle cx=\"32\" cy=\"26\" r=\"9\" fill=\"#fff\"/><path d=\"M27.5 32h9l3 15h-15z\" fill=\"#fff\"/><circle cx=\"32\" cy=\"26\" r=\"3.6\" fill=\"#e5500a\"/><path d=\"M32 12.2a13.8 13.8 0 0 1 13.8 13.8\" fill=\"none\" stroke=\"#fff\" stroke-width=\"2.4\" stroke-linecap=\"round\" opacity=\".55\"/></svg>";
const html = `<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>تحصين | Tahsin: جاهزية التشفير المقاوم للكمّي للخليج ومصر</title><link rel="icon" href="data:image/svg+xml,${encodeURIComponent(MARK)}">
<meta name="description" content="أداة مجانية تحلل مخرجات ماسحات التشفير وتصدر تقرير جاهزية PQC بالعربية والإنجليزية، مع ربط باللوائح الخليجية والمصرية وحالة التحقق من كل بند.">
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin><link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Sans+Arabic:wght@400;500;600&family=Inter:wght@400;500;600&family=Noto+Naskh+Arabic:wght@500;700&family=Source+Serif+4:wght@600;700&display=swap" rel="stylesheet"><style>${css}</style></head><body data-lang="ar">
<nav class="top"><div class="wrap"><div class="logo">${MARK}<span class="wm"><b><span class="ar">تحصين</span><span class="en">Tahsin</span></b><small><span class="ar">جاهزية التشفير الكمّي</span><span class="en">Quantum readiness</span></small></span></div>
<a class="l" href="#tool"><span class="ar">الأداة</span><span class="en">Tool</span></a><a class="l" href="#reg"><span class="ar">اللوائح</span><span class="en">Regulation</span></a><a class="l" href="#how"><span class="ar">المنهجية</span><span class="en">Method</span></a>
<div class="sp"></div><div class="lang"><button class="lba" id="lar">عربي</button><button class="lbe" id="len">English</button></div></div></nav>

<header class="hero"><div class="wrap"><div class="hg"><div>
<div class="eyebrow"><span class="ar">مجاني ومفتوح المصدر</span><span class="en">Free and open source</span></div>
<h1><span class="ar">اعرف أي تشفير عندك سيحتاج استبدالًا <em>قبل الحاسوب الكمّي</em></span><span class="en">Know which of your cryptography needs replacing <em>before quantum computers arrive</em></span></h1>
<p class="sub"><span class="ar">ارفع مخرجات ماسحات التشفير، حدّد عمر بياناتك، واحصل على تقرير عربي وإنجليزي قابل للطباعة: أولويات، تقدير جهد، وربط بلوائح الخليج ومصر مع حالة التحقق من كل بند.</span><span class="en">Load cryptography scanner output, set your data lifetimes, and get a printable Arabic and English report: priorities, effort estimate, and a Gulf and Egypt regulation mapping that shows how well each item is verified.</span></p>
<div class="chips"><span class="chip"><span class="ar">يعمل داخل متصفحك</span><span class="en">Runs in your browser</span></span><span class="chip"><span class="ar">CBOM · openssl · testssl</span><span class="en">CBOM · openssl · testssl</span></span><span class="chip"><span class="ar">7 دول</span><span class="en">7 countries</span></span></div>
<div class="cta"><a class="btn p" href="#tool" id="go1"><span class="ar">ابدأ التحليل</span><span class="en">Start analysis</span></a><button class="btn g" id="demo"><span class="ar">جرّب مثالًا جاهزًا</span><span class="en">Try a sample</span></button></div>
</div>
<div><div class="pv" aria-hidden="true"><div class="ph"><b><span class="ar">تقرير الجاهزية</span><span class="en">Readiness report</span></b><span><span class="ar">مثال توضيحي</span><span class="en">Illustration</span></span></div>
<div class="big"><div class="ring" style="--p:14"><span>14%</span></div><div><b style="font-family:var(--fh);font-size:1.1rem"><span class="ar">خطر حرج</span><span class="en">Critical risk</span></b><div class="muted">X + Y = 20 &gt; Z = 15</div></div></div>
<div class="bars"><div><em>P0</em><i style="width:100%"></i><span class="ar">مكسور اليوم</span><span class="en">Broken today</span></div><div><em>P1</em><i style="width:40%;opacity:.8"></i><span class="ar">عاجل</span><span class="en">Urgent</span></div><div><em>P2</em><i style="width:40%;opacity:.6"></i><span class="ar">مخطط</span><span class="en">Planned</span></div><div><em>P3</em><i style="width:40%;opacity:.4"></i><span class="ar">لاحقًا</span><span class="en">Later</span></div></div>
<div class="tag"><span class="ar">أرقام العرض من مثال الأداة الجاهز.</span><span class="en">Numbers come from the built-in sample.</span></div></div></div></div>
<div class="trust"><span><span class="ar">مجاني بالكامل</span><span class="en">Completely free</span></span><span><span class="ar">مفتوح المصدر</span><span class="en">Open source</span></span><span><span class="ar">بياناتك لا تغادر المتصفح</span><span class="en">Your data stays in the browser</span></span><span><span class="ar">كل بند تنظيمي بحالة تحقق</span><span class="en">Every regulation item carries a verification status</span></span></div><div class="facts"><div><b>7</b><span class="ar">دول مغطاة</span><span class="en">countries covered</span></div><div><b>3</b><span class="ar">صيغ إدخال</span><span class="en">input formats</span></div><div><b>2</b><span class="ar">لغتان للتقرير</span><span class="en">report languages</span></div><div><b>0</b><span class="ar">تكلفة</span><span class="en">cost</span></div></div>
</div></header>

${fs.readFileSync('tpl-main.html','utf8')}
<footer><div class="wrap"><div class="logo" style="color:#fff;margin-bottom:12px">${MARK}<span class="wm"><b>Tahsin · تحصين</b></span></div><span class="ar">مفتوح المصدر: <a href="https://github.com/zoneapp-ar/tahsin">github.com/zoneapp-ar/tahsin</a> · جميع المعالجة داخل متصفحك.</span><span class="en">Open source: <a href="https://github.com/zoneapp-ar/tahsin">github.com/zoneapp-ar/tahsin</a> · All processing happens in your browser.</span></div></footer>

<script>window.SAMPLES=${JSON.stringify({cbom:s1,scan:s2}).replace(/</g,"\\u003c")};</script>
<script id="mods">${MODS}</script>
<script id="app">${fs.readFileSync('src/ui.js','utf8').replace(/<\/script/g,'<\\/script')}
</script></body></html>`;
fs.writeFileSync('index.html', html);
console.log(html.length);
