// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The developers page (developers.html): kept in its own module because it is long
// and mostly prose. gen-pages.js passes its helpers in and inserts the result into PAGES.
module.exports = function ({ sec, P, UL, code, B, REPO, fs, cp }) {
  const PIN = JSON.parse(fs.readFileSync('package.json', 'utf8')).version;
  const HASH = require('crypto').createHash('sha384').update(fs.readFileSync('tahsin-' + PIN + '.mjs')).digest('base64');
  return {
    t: ['للمطوّرين: المحرّك كوحدة ES', 'Developers: the engine as an ES module'],
    lead: ['محرّك تحصين نفسه في ملف ES واحد: استورده، شغّله على مخرجاتك، واحصل على نتيجة أو تقرير أو JSON. الأمثلة أدناه ملفات حقيقية في المستودع ينفّذها الاختبار.', 'The same engine this site runs, in one ES module: import it, run it on your own scanner output, and get a result, an HTML report or JSON. The examples below are real files in the repository that the test suite executes.'],
    icon: '<svg viewBox="0 0 24 24" width="26" height="26" fill="none" stroke="#ff9a5a" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M8 7l-4 5 4 5M16 7l4 5-4 5"/><path d="M13 5l-2 14"/></svg>',
    body: [
      sec('get', 'كيف تحصل على الوحدة', 'Getting the module',
        P('ملف واحد اسمه <code dir="ltr">tahsin.mjs</code>، بلا أي اعتماديات وبلا أي طلب شبكة. استورده من الموقع مباشرة، من الرابط المثبّت على إصدار.', 'One file, <code dir="ltr">tahsin.mjs</code>, with no dependencies and no network calls. Import it straight from the site, from the version-pinned URL.') +
        code("// in your own page or module: pin the exact version\nimport { analyze } from 'https://tahsin-pqc.github.io/tahsin/tahsin-" + PIN + ".mjs';") +
        P('هذا الرابط مثبّت على إصدار بعينه ولن يتغير محتواه. أما <code dir="ltr">tahsin.mjs</code> فيتحرك مع كل إصدار جديد، ولهذا لا نوصي بالاستيراد منه في كود يعمل عند الآخرين: أي تغيير فيه يصل إلى موقعك فورًا بلا مراجعة منك، وإن أُفسد الملف أو استُبدل فسيعمل عندك كما هو.', 'That URL is pinned to one version and its content will not change. <code dir="ltr">tahsin.mjs</code> moves with every release, so we do not recommend importing it in code that runs on other people\'s pages: any change to it reaches your site at once, with no review by you, and if the file were ever broken or replaced it would run as is.') +
        P('بصمة SHA-384 للملف المثبّت (محسوبة وقت توليد هذه الصفحة):', 'SHA-384 of the pinned file (computed when this page was generated):') +
        code('sha384-' + HASH) +
        P('تحقق منها بنفسك، وأضف سطر التحميل المسبق مع <code dir="ltr">integrity</code> قبل استيراد الوحدة. المتصفح يرفض الملف إن لم تطابق بصمته. نكتب هذا بحذر: <code dir="ltr">integrity</code> على <code dir="ltr">modulepreload</code> تدعمه المتصفحات الحديثة، والاستيراد نفسه بلا <code dir="ltr">integrity</code> في المتصفحات الأقدم.', 'Verify it yourself, and add a preload line with <code dir="ltr">integrity</code> before importing the module. The browser rejects the file if its hash does not match. We say this with care: <code dir="ltr">integrity</code> on <code dir="ltr">modulepreload</code> is supported by current browsers, and in older ones the import itself runs without an integrity check.') +
        code('curl -s https://tahsin-pqc.github.io/tahsin/tahsin-' + PIN + '.mjs | openssl dgst -sha384 -binary | openssl base64 -A\n\n<link rel="modulepreload" href="https://tahsin-pqc.github.io/tahsin/tahsin-' + PIN + '.mjs" integrity="sha384-' + HASH + '">') +
        P('يعمل في المتصفح كما يعمل في Node 18 أو أحدث. لا خطوة بناء ولا حزم. الملف مولَّد من <code dir="ltr">src/*.js</code> بالسكربت <code dir="ltr">build-esm.js</code>، ورقم إصداره هو رقم إصدار الحزمة، ويُعاد توليده في كل بناء ويتحقق منه الاختبار. رقم إصدار الوحدة (0.4.x) منفصل عن رقم إصدار المشروع (v1.6.x) الذي تراه في صفحة الإصدارات على GitHub: الأول يخصّ المحرّك وملفه، والثاني يخصّ الموقع كله.', 'It runs in the browser exactly as it does in Node 18 or later. No build step, no packages. The file is generated from <code dir="ltr">src/*.js</code> by <code dir="ltr">build-esm.js</code>, its version is the package version, and CI regenerates it and checks it on every build. The module version (0.4.x) is separate from the project release (v1.6.x) on GitHub: the first versions the engine file, the second versions the whole site.') +
        P('الترخيص MIT يسمح لك بنسخ الملف إلى مشروعك، لكن الاستيراد من الرابط المثبّت يبقيك على إصدار معروف ببصمة معروفة. لا ننشر على npm، ولا نطلب منك حسابًا.', 'The MIT licence lets you copy the file into your project, but importing from the pinned URL keeps you on a known version with a known hash. There is no npm package, and no account is needed.')),

      sec('api', 'ما تصدّره الوحدة', 'What the module exports',
        `<div class="tw"><table><thead><tr><th>${B('الاسم', 'Export')}</th><th>${B('ما يفعله', 'What it does')}</th></tr></thead><tbody>
<tr><td><code dir="ltr">analyze(settings)</code></td><td>${B('يحلّل مصدرًا أو أكثر ويعيد النتيجة: الأصول، الأولويات، الجهد، مؤشر الجاهزية.', 'Analyzes one or more sources and returns the result: assets, priorities, effort, readiness indicator.')}</td></tr>
<tr><td><code dir="ltr">defaults()</code></td><td>${B('الافتراضات الافتراضية (Y وZ والسيناريوهات ووحدات الجهد) لتعديلها قبل التحليل.', 'The default assumptions (Y, Z, scenarios, effort units) so you can change them before analyzing.')}</td></tr>
<tr><td><code dir="ltr">reportHtml(result, lang, date)</code></td><td>${B('مقطع HTML للتقرير بالعربية أو الإنجليزية، تُدخله في صفحتك.', 'An HTML fragment of the report in Arabic or English, to drop into your own page.')}</td></tr>
<tr><td><code dir="ltr">toJSON(result, date)</code></td><td>${B('نص JSON: الملخص والأصول والخطة والافتراضات.', 'A JSON string: summary, assets, plan and assumptions.')}</td></tr>
<tr><td><code dir="ltr">version</code> / <code dir="ltr">engineVersion</code></td><td>${B('إصدار الوحدة (0.4.x) وإصدار المحرّك وقواعد التصنيف.', 'Module version (0.4.x), engine version and rules date.')}</td></tr>
</tbody></table></div>` +
        P('<code dir="ltr">settings</code> يقبل: <code dir="ltr">sources</code> (كل مصدر فيه <code dir="ltr">label</code> و<code dir="ltr">text</code> و<code dir="ltr">life</code> اختياري)، و<code dir="ltr">Y</code> سنوات الهجرة، و<code dir="ltr">Z</code> سنوات حتى يُكسر RSA/ECC، و<code dir="ltr">team</code> حجم الفريق، و<code dir="ltr">rate</code> تكلفة يوم العمل. تفاصيل الحقول في <a href="api.html">صفحة واجهة البرمجة</a>.', '<code dir="ltr">settings</code> accepts: <code dir="ltr">sources</code> (each with <code dir="ltr">label</code>, <code dir="ltr">text</code> and an optional <code dir="ltr">life</code>), <code dir="ltr">Y</code> migration years, <code dir="ltr">Z</code> years until RSA/ECC breaks, <code dir="ltr">team</code> size and <code dir="ltr">rate</code> cost per person-day. Field details are on the <a href="api.html">API page</a>.')),

      sec('example-analyze', 'مثال 1: تحليل CBOM وقراءة النتيجة', 'Example 1: analyze a CBOM and read the result',
        P('هذا الملف هو <code dir="ltr">examples/dev/analyze.mjs</code> كما هو في المستودع، والاختبار ينفّذه فعليًا في كل بناء.', 'This is <code dir="ltr">examples/dev/analyze.mjs</code> exactly as it is in the repository; the test suite runs it on every build.') +
        code(fs.readFileSync('examples/dev/analyze.mjs', 'utf8')) +
        P('مخرجات تشغيله الآن:', 'Its output right now:') +
        code(cp.execFileSync('node', ['examples/dev/analyze.mjs'], { encoding: 'utf8' }))),

      sec('example-json', 'مثال 2: تصدير JSON للوحة تحكم أو CI', 'Example 2: export JSON for a dashboard or CI',
        P('الملف <code dir="ltr">examples/dev/json.mjs</code>، ويُشغَّل بنفس الطريقة.', 'The file <code dir="ltr">examples/dev/json.mjs</code>, run the same way.') +
        code(fs.readFileSync('examples/dev/json.mjs', 'utf8'))),

      sec('worked', 'مثال محلول على عيّنة الأداة', 'A worked example on the built-in sample',
        P('هذه الأرقام ليست مكتوبة بيدي: تُحسب وقت توليد هذه الصفحة بتشغيل الوحدة على <code dir="ltr">sample-cbom.json</code> الموجود في المستودع.', 'These numbers are not typed by hand: they are computed when this page is generated, by running the module on <code dir="ltr">sample-cbom.json</code> from the repository.') +
        (function () {
          const w = JSON.parse(cp.execFileSync('node', ['-e', "import('./tahsin.mjs').then(m=>{const fs=require('fs');const r=m.analyze({sources:[{label:'sample-cbom.json',text:fs.readFileSync('sample-cbom.json','utf8'),life:15}]});console.log(JSON.stringify({assets:r.list.length,p0:r.counts.P0,p1:r.counts.P1,ready:r.ready,level:r.level,days:r.days}));})"], { encoding: 'utf8' }));
          return '<div class="tw"><table><thead><tr><th>' + B('المخرَج', 'Output') + '</th><th>' + B('القيمة', 'Value') + '</th></tr></thead><tbody>'
            + '<tr><td>' + B('أصول فريدة', 'Unique assets') + '</td><td dir="ltr">' + w.assets + '</td></tr>'
            + '<tr><td>' + B('بنود P0 (اليوم)', 'P0 items (now)') + '</td><td dir="ltr">' + w.p0 + '</td></tr>'
            + '<tr><td>' + B('بنود P1 (عاجل)', 'P1 items (urgent)') + '</td><td dir="ltr">' + w.p1 + '</td></tr>'
            + '<tr><td>' + B('مؤشر الجاهزية', 'Readiness indicator') + '</td><td dir="ltr">' + w.ready + '%</td></tr>'
            + '<tr><td>' + B('مستوى الخطر', 'Risk level') + '</td><td>' + B({ none: 'لا بيانات', low: 'منخفض', medium: 'يحتاج مراجعة', high: 'مرتفع', critical: 'حرج' }[w.level] || w.level, { none: 'no data', low: 'low', medium: 'needs review', high: 'high', critical: 'critical' }[w.level] || w.level) + '</td></tr>'
            + '<tr><td>' + B('الجهد التقديري (يوم عمل)', 'Estimated effort (person-days)') + '</td><td dir="ltr">' + w.days + '</td></tr>'
            + '</tbody></table></div>';
        })() +
        P('مؤشر الجاهزية مقياس داخلي للأداة وليس معيارًا رسميًا. و<code dir="ltr">Z</code> افتراض تضعه أنت، لا تنبؤ بموعد الحاسوب الكمّي.', 'The readiness indicator is this tool\'s own internal measure, not an official standard. <code dir="ltr">Z</code> is an assumption you set, not a forecast of when a quantum computer arrives.')),

      sec('limits', 'حدود الوحدة', 'What the module does not do',
        UL([
          ['<b>لا تتصل بالشبكة.</b> لا تُجري فحصًا على خادم ولا تجلب شيئًا؛ تعمل على النص الذي تعطيها إياه.', '<b>It never touches the network.</b> It scans no server and fetches nothing; it works on the text you hand it.'],
          ['<b>ليست تدقيقًا.</b> هي مساعد تخطيط: التصنيف قائم على قواعد نصية، وما لا تعرفه يُعرض للمراجعة اليدوية بدل تخمينه.', '<b>It is not an audit.</b> It is a planning aid: classification is rule-based on text, and anything it cannot place is flagged for manual review instead of guessed.'],
          ['<b>ليست واجهة الموقع.</b> الوحدة تحوي المحرّك والتقارير والتصدير، ولا تحوي واجهة الصفحة ولا محاكي Shor ولا مصنّف الـ wasm.', '<b>It is not the site UI.</b> The module carries the engine, reports and exports; it does not carry the page UI, the Shor demo or the WASM classifier.'],
          ['<b>الأرقام قابلة للتعديل.</b> الافتراضات (Y وZ ووحدات الجهد) تخصك أنت، وتغييرها يغيّر النتيجة.', '<b>The numbers are yours to set.</b> The assumptions (Y, Z, effort units) belong to you, and changing them changes the result.']
        ])),

      sec('licence', 'الترخيص', 'Licence',
        P('الوحدة مفتوحة المصدر بترخيص MIT: لك أن تستخدمها وتعدّلها وتوزّعها بشرط الإبقاء على إشعار الترخيص. النص الكامل في ملف <a href="' + REPO + '/blob/main/LICENSE" dir="ltr">LICENSE</a>، والتفاصيل في <a href="copyright.html">صفحة حقوق النشر</a>.', 'The module is open source under the MIT licence: you may use, modify and redistribute it as long as you keep the licence notice. The full text is in <a href="' + REPO + '/blob/main/LICENSE" dir="ltr">LICENSE</a>; details on the <a href="copyright.html">copyright page</a>.') +
        P('الشيفرة منشورة للقراءة على <a href="' + REPO + '" dir="ltr">github.com/tahsin-pqc/tahsin</a>. إن وجدت خطأ في تصنيف، افتح بلاغًا مع المدخل والمخرَج المتوقع.', 'The code is published for reading at <a href="' + REPO + '" dir="ltr">github.com/tahsin-pqc/tahsin</a>. If a classification is wrong, open an issue with the input and the output you expected.'))
    ]
  };
};
