// Generates the static info pages: docs, api, privacy, terms, copyright. Run: node gen-pages.js
const fs = require('fs');
const REPO = 'https://github.com/tahsin-pqc/tahsin';
const MARK = '<svg viewBox="0 0 64 64" xmlns="http://www.w3.org/2000/svg" aria-hidden="true"><defs><linearGradient id="gm" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#ff8f45"/><stop offset="1" stop-color="#e5500a"/></linearGradient></defs><path d="M32 3.5 56 12v18.5C56 45 46 56 32 61 18 56 8 45 8 30.5V12z" fill="url(#gm)"/><circle cx="32" cy="27" r="7" fill="#fff"/><rect x="29.5" y="30" width="5" height="14" rx="2.5" fill="#fff"/></svg>';
const NAV = [['index.html', 'الأداة', 'Tool'], ['docs.html', 'التوثيق', 'Docs'], ['api.html', 'واجهة البرمجة', 'API'], ['privacy.html', 'الخصوصية', 'Privacy'], ['terms.html', 'الشروط', 'Terms'], ['copyright.html', 'حقوق النشر', 'Copyright']];
const B = (ar, en) => `<span class="ar">${ar}</span><span class="en">${en}</span>`;
const code = s => `<pre dir="ltr"><code>${s.replace(/&/g, '&amp;').replace(/</g, '&lt;')}</code></pre>`;
const c = s => `<code dir="ltr">${s.replace(/&/g, '&amp;').replace(/</g, '&lt;')}</code>`;
const sec = (id, ar, en, body) => `<section class="card" id="${id}"><h2>${B(ar, en)}</h2>${body}</section>`;
const P = (ar, en) => `<p>${B(ar, en)}</p>`;
const UL = items => `<ul>${items.map(i => `<li>${B(i[0], i[1])}</li>`).join('')}</ul>`;
const DATE = '2026-11-30';

const PAGES = {
  'docs.html': {
    t: ['التوثيق', 'Documentation'], lead: ['كيف تستخدم تحصين خطوة بخطوة، وما الذي تفعله الأداة وما لا تفعله.', 'How to use Tahsin step by step, and what it does and does not do.'],
    icon: '<svg viewBox="0 0 24 24" width="26" height="26" fill="none" stroke="#ff9a5a" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M5 4h11a3 3 0 0 1 3 3v13H8a3 3 0 0 1-3-3z"/><path d="M5 17a3 3 0 0 1 3-3h11"/></svg>',
    body: [
      sec('what', 'ما هي تحصين', 'What Tahsin is', P('أداة مجانية تعمل داخل المتصفح. تقرأ مخرجات ماسحات التشفير، وتصنّف كل أصل تشفيري بحسب مقاومته للحوسبة الكمّية، وتصدر تقرير أولويات وخطة هجرة أولية بالعربية والإنجليزية.', 'A free tool that runs in your browser. It reads cryptography scanner output, classifies each cryptographic asset by how exposed it is to quantum computing, and produces a priority report with a draft migration plan in Arabic and English.') + P('هي أداة تخطيط. ليست تدقيقًا ولا شهادة امتثال ولا استشارة قانونية.', 'It is a planning aid. It is not an audit, a compliance certificate or legal advice.')),
      sec('inputs', 'المدخلات المدعومة', 'Supported inputs', UL([
        ['CycloneDX CBOM بصيغة JSON (الإصدارات 1.6 و1.7 اختُبرت على ملفات حقيقية).', 'CycloneDX CBOM as JSON (versions 1.6 and 1.7, tested on real files).'],
        ['مخرجات openssl s_client -showcerts.', 'openssl s_client -showcerts output.'],
        ['مخرجات testssl.sh بصيغة JSON أو نص.', 'testssl.sh output as JSON or text.'],
        ['قائمة نصية بأسماء الخوارزميات والبروتوكولات.', 'A plain text list of algorithm and protocol names.'],
        ['الحد الأقصى 2 ميغابايت للملف و20 ألف عنصر.', 'Limit: 2 MB per file and 20,000 items.']]) + P('لم أختبر مخرجات sslscan ولا عينات Open Quantum Safe. قد يعمل الإدخال النصي معها، لكن لا أضمن ذلك.', 'sslscan output and Open Quantum Safe samples were not tested. The plain text input may work with them, but this is not guaranteed.')),
      sec('steps', 'الخطوات الثلاث', 'The three steps', `<ol><li>${B('<b>المصادر:</b> اسحب الملفات أو الصق المحتوى. يمكنك إضافة عدة مصادر وإعطاء كل واحد عمر بيانات بالسنوات.', '<b>Sources:</b> drop files or paste content. Add several sources and give each a data lifetime in years.')}</li><li>${B('<b>الافتراضات:</b> Y هو زمن الهجرة، وZ هو الزمن المتوقع حتى حاسوب كمّي قادر على الكسر. لدينا ثلاثة سيناريوهات (محافظ، أساسي، متفائل). القيم قابلة للتعديل وهي افتراضات وليست تنبؤات.', '<b>Assumptions:</b> Y is the migration time and Z is the assumed time until a quantum computer can break the algorithm. There are three scenarios (conservative, base, optimistic). The values are editable assumptions, not forecasts.')}</li><li>${B('<b>النتائج:</b> أولويات P0 إلى P3، ونسبة التقدم نحو التشفير المقاوم للكمّي، ومسودة خطة وتقدير جهد، وربط باللوائح، وتصدير CSV وJSON وتقرير قابل للطباعة.', '<b>Results:</b> priorities P0 to P3, a progress-toward-PQC percentage, a draft plan with effort estimate, regulation mapping, CSV and JSON export, and a printable report.')}</li></ol>`),
      sec('classes', 'كيف تُصنَّف الأصول', 'How assets are classified', UL([
        ['<b>معرّض للكمّي:</b> RSA وECDSA وECDH وDH وDSA ومجموعات الشفرات ذات تبادل المفاتيح الكلاسيكي أو RSA الثابت.', '<b>Quantum-vulnerable:</b> RSA, ECDSA, ECDH, DH, DSA and cipher suites with classical or static-RSA key exchange.'],
        ['<b>ضعيف أصلًا:</b> SSLv2 وSSLv3 وMD5 وSHA-1 وRC4 وDES وما شابه، حتى بدون الكمّي.', '<b>Weak already:</b> SSLv2, SSLv3, MD5, SHA-1, RC4, DES and similar, quantum or not.'],
        ['<b>هجين أو مقاوم:</b> ML-KEM وML-DSA وSLH-DSA وX25519MLKEM768 وما يشبهها.', '<b>Hybrid or PQC:</b> ML-KEM, ML-DSA, SLH-DSA, X25519MLKEM768 and similar.'],
        ['<b>مراجعة:</b> ما لا تستطيع الأداة الحكم عليه. لا تُحسب ضمن التقدم.', '<b>Review:</b> what the tool cannot judge. Not counted toward progress.'],
        ['AES-256 وSHA-256 وTLS 1.3 كلاسيكية ولا تُحتسب تقدمًا نحو PQC.', 'AES-256, SHA-256 and TLS 1.3 are classical and are not counted as PQC progress.']])),
      sec('regs', 'ربط اللوائح', 'Regulation mapping', P('تغطي الأداة السعودية والإمارات والكويت وقطر والبحرين وعُمان ومصر. لكل بند حالة: <b>محقَّق</b> فقط إذا قرأتُ النص الرسمي، و<b>جزئي</b> أو <b>غير موثّق</b> غير ذلك. آخر تحقق: ' + DATE + '. لا تعتمد على الأداة وحدها في الامتثال.', 'Covers Saudi Arabia, the UAE, Kuwait, Qatar, Bahrain, Oman and Egypt. Each item has a status: <b>verified</b> only when the official text was read, otherwise <b>partial</b> or <b>unverified</b>. Last checked: ' + DATE + '. Do not rely on the tool alone for compliance.')),
      sec('limits', 'حدود الأداة', 'Limits', UL([
        ['لا تكتشف الأصول بنفسها. تعتمد على ما تدخله.', 'It does not discover assets. It depends on what you give it.'],
        ['الأعداد في مخرجات testssl قد تتضخم بسبب التكرار (IPv4 وIPv6).', 'Counts from testssl output can be inflated by repeats (IPv4 and IPv6).'],
        ['تقدير الجهد افتراضي وقابل للتعديل.', 'The effort estimate is an editable assumption.'],
        ['الأداة لا تختبر الخوارزميات ولا تثبت الامتثال.', 'The tool does not test algorithms and does not prove compliance.']])),
      sec('help', 'مساعدة', 'Help', P('للأسئلة والأخطاء افتح بلاغًا على GitHub: <a href="' + REPO + '/issues">' + REPO.replace('https://', '') + '/issues</a>.', 'For questions and bugs open an issue on GitHub: <a href="' + REPO + '/issues">' + REPO.replace('https://', '') + '/issues</a>.'))
    ]
  },
  'api.html': {
    t: ['واجهة البرمجة', 'API'], lead: ['لا يوجد خادم ولا واجهة HTTP. هذه صفحة لما يمكن استدعاؤه من المتصفح ومن سطر الأوامر.', 'There is no server and no HTTP API. This page covers what you can call from the browser and the command line.'],
    icon: '<svg viewBox="0 0 24 24" width="26" height="26" fill="none" stroke="#ff9a5a" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M19 5l-2 2M7 17l-2 2"/></svg>',
    body: [
      sec('none', 'لا واجهة HTTP', 'No HTTP API', P('تحصين موقع ثابت. لا توجد نقاط نهاية ولا مفاتيح API ولا حسابات. كل المعالجة داخل متصفحك أو على جهازك عند استخدام سطر الأوامر.', 'Tahsin is a static site. There are no endpoints, API keys or accounts. All processing happens in your browser, or on your machine when you use the command line.')),
      sec('cli', 'سطر الأوامر', 'Command line', P('يتطلب Node.js 18 أو أحدث. لا توجد اعتمادات خارجية.', 'Requires Node.js 18 or newer. No dependencies.') + code('git clone ' + REPO + '.git\ncd tahsin\nnode cli.js scan.json --lang both --format md > report.md\nnode cli.js scan.txt --lang en --format html > report.html') + UL([['<code dir="ltr">--lang</code>: ar أو en أو both (الافتراضي both).', '<code dir="ltr">--lang</code>: ar, en or both (default both).'], ['<code dir="ltr">--format</code>: md أو html (الافتراضي md).', '<code dir="ltr">--format</code>: md or html (default md).']])),
      sec('node', 'من Node.js', 'From Node.js', code("const P = require('./src/core.js');\nconst res = P.analyze(fs.readFileSync('scan.json', 'utf8'));\nconsole.log(P.reportMD(res, 'en', '2026-11-30'));") + P('<code dir="ltr">analyze(text)</code> يعيد قائمة الأصول المصنّفة وعدّادات. <code dir="ltr">reportMD</code> و<code dir="ltr">reportHTML</code> يأخذان النتيجة واللغة والتاريخ.', '<code dir="ltr">analyze(text)</code> returns the classified asset list and counts. <code dir="ltr">reportMD</code> and <code dir="ltr">reportHTML</code> take the result, a language and a date.')),
      sec('browser', 'في المتصفح', 'In the browser', P('الصفحة الرئيسية تعرّف الكائن العام <code dir="ltr">PQCM</code> بالوحدات التالية. هذه واجهة داخلية وقد تتغير بين الإصدارات.', 'The main page defines a global <code dir="ltr">PQCM</code> object with the modules below. This is an internal interface and may change between versions.') + `<div class="tw"><table dir="ltr"><thead><tr><th>Module</th><th>Main functions</th></tr></thead><tbody>
<tr><td>PQCM.parsers</td><td>parseSource(text), validateCbom, checkFile, textScan</td></tr>
<tr><td>PQCM.analyze</td><td>analyze(settings), defaults(), sanitize(s)</td></tr>
<tr><td>PQCM.report</td><td>report(analysis, lang, date), issueText(code, lang)</td></tr>
<tr><td>PQCM.exporter</td><td>toCSV(analysis), toJSON(analysis, date)</td></tr>
<tr><td>PQCM.regs</td><td>REG (regulation items), NIST, CHECKED</td></tr>
<tr><td>PQCM.solutions</td><td>relevant(analysis), mailto(analysis, lang, date)</td></tr>
<tr><td>PQCM.history</td><td>load(), save(analysis, date), clear()</td></tr></tbody></table></div>` + code("const a = PQCM.analyze.analyze({\n  juris: ['SA', 'EG'],\n  sources: [{ label: 'scan', text: scanText, life: 10 }]\n});\nconsole.log(a.counts); // totals, vulnerable, weak, hybrid, P0..P3")),
      sec('json', 'تصدير JSON', 'JSON export', P('زر التصدير يكتب الأصول والأولويات والافتراضات. أعمدة CSV: asset, type, class, family, status, usage_role, source, count, priority, data_lifetime_years, sensitivity, effort_person_days, locations. الخلايا محمية من حقن صيغ Excel.', 'The export button writes assets, priorities and assumptions. CSV columns: asset, type, class, family, status, usage_role, source, count, priority, data_lifetime_years, sensitivity, effort_person_days, locations. Cells are guarded against spreadsheet formula injection.')),
      sec('stable', 'الاستقرار', 'Stability', P('لا يوجد إصدار مستقر للواجهة الداخلية بعد. اعتمد على الإصدار الذي ثبّتَّه من المستودع.', 'The internal interface has no stability promise yet. Pin the version you take from the repository.'))
    ]
  },
  'privacy.html': {
    t: ['سياسة الخصوصية', 'Privacy policy'], lead: ['تحصين أداة تعمل في متصفحك. هذه الصفحة تصف بالضبط ما يحدث لبياناتك.', 'Tahsin runs in your browser. This page describes exactly what happens to your data.'],
    icon: '<svg viewBox="0 0 24 24" width="26" height="26" fill="none" stroke="#ff9a5a" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg>',
    body: [
      sec('summary', 'باختصار', 'In short', UL([['الملفات والنصوص التي تحللها لا تُرسل إلى أي خادم تابع لنا. لا يوجد خادم لنا.', 'The files and text you analyse are not sent to any server of ours. We run no server.'], ['لا حسابات ولا تسجيل دخول ولا ملفات تعريف ارتباط للتتبع ولا أدوات تحليلات.', 'No accounts, no sign-in, no tracking cookies and no analytics tools.']])),
      sec('local', 'ما يُحفظ على جهازك', 'What is stored on your device', P('يستخدم الموقع التخزين المحلي للمتصفح (localStorage) لمفتاحين فقط:', 'The site uses your browser local storage (localStorage) for two keys only:') + UL([['<code dir="ltr">tahsin.lang</code>: لغتك المفضلة.', '<code dir="ltr">tahsin.lang</code>: your language choice.'], ['<code dir="ltr">tahsin.history.v1</code>: سجل آخر 20 تحليلًا يحتوي على أرقام مجمعة (العدد الكلي والأولويات) واسم الجهة إن كتبته (حتى 60 حرفًا) والتاريخ. لا يحتوي على أسماء الأصول ولا على ملفاتك.', '<code dir="ltr">tahsin.history.v1</code>: a history of your last 20 analyses with aggregate numbers (totals and priorities), the organisation name if you typed one (up to 60 characters) and the date. It does not contain asset names or your files.']]) + P('يمكنك مسحه من الموقع أو من إعدادات المتصفح. لا يغادر جهازك.', 'You can clear it from the site or from your browser settings. It never leaves your device.')),
      sec('third', 'طلبات لجهات خارجية', 'Requests to third parties', P('الصفحات تحمّل الخطوط من Google Fonts (fonts.googleapis.com وfonts.gstatic.com). عند التحميل يرى Google عنوان IP ومعلومات المتصفح كما في أي طلب ويب. لا نرسل لهم بياناتك التحليلية. إن أردت تجنب ذلك فاستخدم نسخة محلية من المستودع بخطوط النظام، أو احجب هذه النطاقات: ستعمل الأداة بخطوط بديلة.', 'The pages load fonts from Google Fonts (fonts.googleapis.com and fonts.gstatic.com). When they load, Google sees your IP address and browser details, as with any web request. We do not send them your analysis data. To avoid this, use a local copy of the repository or block those domains: the tool works with fallback fonts.') + P('الموقع مستضاف على GitHub Pages، وقد يسجل GitHub سجلات الطلبات حسب سياساته.', 'The site is hosted on GitHub Pages. GitHub may log requests under its own policies.')),
      sec('mail', 'زر الاستشارة', 'The consultation button', P('الزر يفتح تطبيق البريد لديك برسالة جاهزة (رابط mailto) فيها أرقام مجمعة فقط. لا يُرسل شيء حتى تضغط إرسال بنفسك، وتستطيع تعديل الرسالة أو حذفها قبل ذلك. الرسالة التي ترسلها تخضع لمزود بريدك.', 'The button opens your mail app with a prepared message (a mailto link) containing aggregate numbers only. Nothing is sent until you press send yourself, and you can edit or delete the message first. Once sent, the message is handled by your mail provider.')),
      sec('uploads', 'ملفاتك', 'Your files', P('الملفات تُقرأ داخل صفحتك بواسطة المتصفح ولا تُرفع. التقارير والتصدير تُنشأ على جهازك. أسماء الأصول وأسماء الخوادم في ملفاتك قد تكون حساسة: تحقق مما تشاركه من التقارير.', 'Files are read inside your page by the browser and are not uploaded. Reports and exports are created on your device. Asset names and hostnames in your files can be sensitive: check what you share from the reports.')),
      sec('kids', 'الأطفال وحقوقك', 'Children and your rights', P('لا نجمع بيانات شخصية، فلا يوجد ما نصل إليه أو نصححه أو نحذفه. بياناتك الوحيدة هي التخزين المحلي على جهازك وأنت تتحكم فيه.', 'We do not collect personal data, so there is nothing for us to access, correct or delete. The only data is local storage on your device, and you control it.')),
      sec('changes', 'التغييرات والتواصل', 'Changes and contact', P('قد نحدّث هذه الصفحة عند تغيير الأداة. آخر تحديث: ' + DATE + '. للأسئلة افتح بلاغًا: <a href="' + REPO + '/issues">GitHub Issues</a>.', 'We may update this page when the tool changes. Last updated: ' + DATE + '. For questions open an issue: <a href="' + REPO + '/issues">GitHub Issues</a>.') + P('هذه الصفحة وصف تقني لسلوك الأداة وليست استشارة قانونية.', 'This page is a technical description of how the tool behaves. It is not legal advice.'))
    ]
  },
  'terms.html': {
    t: ['شروط الاستخدام', 'Terms of use'], lead: ['شروط بسيطة لأداة مجانية ومفتوحة المصدر تعمل في المتصفح.', 'Plain terms for a free, open source, browser-based tool.'],
    icon: '<svg viewBox="0 0 24 24" width="26" height="26" fill="none" stroke="#ff9a5a" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M6 3h8l4 4v14H6z"/><path d="M14 3v4h4M9 12h6M9 16h6"/></svg>',
    body: [
      sec('use', 'الاستخدام', 'Use', P('تحصين مجانية للاستخدام الشخصي والمهني وفق ترخيص MIT للشيفرة. باستخدامك الموقع فأنت توافق على هذه الشروط.', 'Tahsin is free for personal and professional use under the MIT license for the code. By using the site you agree to these terms.')),
      sec('aid', 'أداة تخطيط فقط', 'A planning aid only', UL([['النتائج مساعدة على التخطيط وليست تدقيقًا ولا شهادة امتثال ولا استشارة قانونية أو أمنية.', 'Results help with planning. They are not an audit, a compliance certificate, or legal or security advice.'], ['التصنيف يعتمد على ما تدخله وعلى قواعد قد تخطئ أو تفوتها عناصر.', 'Classification depends on what you provide and on rules that can be wrong or miss items.'], ['افتراضات Y وZ وتقدير الجهد قيم قابلة للتعديل وليست تنبؤات.', 'The Y and Z assumptions and the effort estimate are editable values, not forecasts.']])),
      sec('regs', 'اللوائح', 'Regulations', P('ملخصات اللوائح معلومات للتوجيه فقط، ولكل بند حالة تحقق. اللوائح تتغير. ارجع دائمًا إلى النص الرسمي الحالي ومستشارك القانوني قبل أي قرار امتثال.', 'Regulation summaries are for orientation only, and each carries a verification status. Regulations change. Always check the current official text and your legal adviser before any compliance decision.')),
      sec('asis', 'بدون ضمان', 'No warranty', P('الأداة والموقع مقدمان "كما هما" بدون أي ضمان صريح أو ضمني، بما في ذلك الدقة أو الاكتمال أو الملاءمة لغرض معين. حسب الحد الذي يسمح به القانون، لا يتحمل مطورو الأداة مسؤولية أي خسارة تنتج عن استخدامها أو الاعتماد على نتائجها.', 'The tool and the site are provided "as is" without warranty of any kind, express or implied, including accuracy, completeness or fitness for a particular purpose. To the extent the law allows, the developers are not liable for any loss arising from use of the tool or reliance on its results.')),
      sec('yours', 'مسؤوليتك', 'Your responsibility', UL([['أنت المسؤول عن حق استخدامك للملفات التي تحللها وعن حماية معلومات حساسة فيها.', 'You are responsible for your right to analyse the files you load and for protecting sensitive information in them.'], ['لا تستخدم الأداة لانتهاك القانون أو لاستهداف أنظمة لا تملك إذنًا بفحصها.', 'Do not use the tool to break the law or to target systems you have no permission to assess.']])),
      sec('third', 'روابط ومواد من أطراف أخرى', 'Third-party links and material', P('الروابط الخارجية والملفات النموذجية تعود لأصحابها وتخضع لشروطهم. راجع صفحة حقوق النشر.', 'External links and sample files belong to their owners and follow their terms. See the Copyright page.')),
      sec('changes', 'التغييرات', 'Changes', P('قد تتغير هذه الشروط. آخر تحديث: ' + DATE + '. الاستمرار في الاستخدام يعني قبول النسخة الحالية. لم تُراجع هذه الشروط من محامٍ.', 'These terms may change. Last updated: ' + DATE + '. Continued use means you accept the current version. These terms have not been reviewed by a lawyer.'))
    ]
  },
  'copyright.html': {
    t: ['حقوق النشر والتراخيص', 'Copyright and licenses'], lead: ['من يملك ماذا، وتحت أي ترخيص تأتي الشيفرة والملفات النموذجية.', 'Who owns what, and under which license the code and sample files come.'],
    icon: '<svg viewBox="0 0 24 24" width="26" height="26" fill="none" stroke="#ff9a5a" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M15 9.5a4 4 0 1 0 0 5"/></svg>',
    body: [
      sec('code', 'شيفرة تحصين', 'Tahsin code', P('شيفرة تحصين مرخّصة بترخيص MIT كما هو مذكور في ملف package.json، ونصه الكامل في ملف LICENSE في المستودع. صاحب الحقوق: مطورو تحصين (The Tahsin authors).', 'The Tahsin code is licensed under the MIT license, as declared in package.json, with the full text in the LICENSE file in the repository. Rights holder: The Tahsin authors.')),
      sec('name', 'الاسم والشعار', 'Name and logo', P('الاسم "تحصين / Tahsin" والشعار من تصميم المشروع. لا تدّعِ أن مشروعك صادر عن تحصين أو معتمد منها. لا توجد علامة تجارية مسجلة.', 'The name "Tahsin / تحصين" and the logo belong to the project. Do not imply your work is published or endorsed by Tahsin. No trademark is registered.')),
      sec('fixtures', 'الملفات النموذجية للاختبار', 'Test sample files', `<div class="tw"><table><thead><tr><th>${B('الملفات', 'Files')}</th><th>${B('المصدر', 'Source')}</th><th>${B('الترخيص', 'License')}</th></tr></thead><tbody>
<tr><td>cdx-valid-cryptography-*.json</td><td><a href="https://github.com/CycloneDX/specification">CycloneDX/specification</a></td><td>Apache-2.0</td></tr>
<tr><td>cbomkit-flick / kafka / keycloak</td><td><a href="https://github.com/PQCA/cbomkit">PQCA/cbomkit</a></td><td>Apache-2.0</td></tr>
<tr><td>openssl-sclient-example.com.txt</td><td>${B('مخرجات حقيقية شغّلناها بـ OpenSSL 3.0.2', 'Real output we produced with OpenSSL 3.0.2')}</td><td>${B('بيانات مخرجات، لا نص برمجي', 'Output data, no program code')}</td></tr>
<tr><td>testssl-example.com.json / .txt</td><td>${B('مخرجات شغّلناها بـ testssl.sh 3.3dev (أداة GPLv2)', 'Output we produced with testssl.sh 3.3dev (a GPLv2 tool)')}</td><td>${B('بيانات مخرجات', 'Output data')}</td></tr></tbody></table></div>` + P('هذه الملفات محفوظة في مجلد tests/fixtures مع ملف SOURCES.md. تحتفظ بحقوق أصحابها وشروط ترخيصها.', 'These files live in tests/fixtures with a SOURCES.md. They keep their owners rights and license terms.')),
      sec('refs', 'مراجع ومعايير', 'References and standards', P('الإشارات إلى معايير NIST وFIPS 203/204/205 وCycloneDX ولوائح الجهات الرسمية هي إشارات وصفية. الوثائق الأصلية ملك لأصحابها، ولم نعِد نشرها.', 'References to NIST, FIPS 203/204/205, CycloneDX and the official regulators documents are descriptive. The original documents belong to their owners and we do not republish them.') + P('الخطوط: IBM Plex Sans Arabic وInter وNoto Naskh Arabic وSource Serif 4، وكلها بترخيص SIL Open Font License وتُحمَّل من Google Fonts.', 'Fonts: IBM Plex Sans Arabic, Inter, Noto Naskh Arabic and Source Serif 4, all under the SIL Open Font License, loaded from Google Fonts.')),
      sec('report', 'الإبلاغ عن مشكلة', 'Reporting a problem', P('إن رأيت مادة تعتقد أنها تنتهك حقوقك، افتح بلاغًا على <a href="' + REPO + '/issues">GitHub Issues</a> مع التفاصيل وسنراجعها.', 'If you believe material infringes your rights, open an issue on <a href="' + REPO + '/issues">GitHub Issues</a> with details and we will review it.'))
    ]
  }
};

const CSS = `:root{--navy:#0b1220;--navy2:#111b30;--acc:#f26a1b;--acc2:#c9510c;--ink:#1c2230;--mut:#5d6677;--bg:#f4f6fa;--line:#e1e6ef;--r:18px}
*{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;font:16px/1.75 "IBM Plex Sans Arabic","Segoe UI",Tahoma,Arial,sans-serif;background:var(--bg);color:var(--ink)}
body[data-lang=en]{font-family:Inter,"Segoe UI",system-ui,Arial,sans-serif;line-height:1.65}
body[data-lang=en] .ar,body[data-lang=ar] .en{display:none!important}
a{color:var(--acc2)}h1,h2{font-family:"Noto Naskh Arabic","Source Serif 4",Georgia,serif;margin:0}
body[data-lang=en] h1,body[data-lang=en] h2{font-family:Inter,"Segoe UI",system-ui,sans-serif;letter-spacing:-.01em}
.wrap{max-width:1000px;margin:0 auto;padding:0 20px}
nav{position:sticky;top:0;z-index:20;background:rgba(11,18,32,.92);backdrop-filter:blur(10px);border-bottom:1px solid rgba(255,255,255,.08)}
nav .wrap{display:flex;align-items:center;gap:6px;min-height:62px;flex-wrap:wrap;padding-top:6px;padding-bottom:6px}
.logo{display:flex;align-items:center;gap:10px;color:#fff;text-decoration:none;font-weight:700;margin-inline-end:14px}.logo svg{width:30px;height:30px}.logo small{display:block;font-weight:400;font-size:.68rem;color:#9fb0cc;line-height:1}
nav a.l{color:#b9c6dd;text-decoration:none;font-size:.9rem;padding:7px 11px;border-radius:10px}nav a.l:hover{color:#fff;background:rgba(255,255,255,.07)}nav a.l.on{color:#fff;background:rgba(242,106,27,.22)}
.sp{flex:1}.lang{display:flex;border:1px solid rgba(255,255,255,.18);border-radius:11px;overflow:hidden}.lang button{background:transparent;color:#b9c6dd;border:0;padding:6px 13px;font:inherit;font-size:.82rem;cursor:pointer}
body[data-lang=ar] .lba,body[data-lang=en] .lbe{background:var(--acc);color:#fff;font-weight:600}
header.hero{background:radial-gradient(900px 380px at 80% -20%,rgba(242,106,27,.28),transparent 60%),linear-gradient(180deg,var(--navy),var(--navy2));color:#fff;padding:56px 0 64px;position:relative;overflow:hidden}
header.hero:after{content:"";position:absolute;inset:0;background-image:linear-gradient(rgba(255,255,255,.04) 1px,transparent 1px),linear-gradient(90deg,rgba(255,255,255,.04) 1px,transparent 1px);background-size:44px 44px;mask-image:linear-gradient(180deg,#000,transparent 85%);pointer-events:none}
.hero .wrap{position:relative;z-index:1}.ic{width:54px;height:54px;border-radius:16px;background:rgba(242,106,27,.18);border:1px solid rgba(242,106,27,.4);display:grid;place-items:center;font-size:1.5rem;margin-bottom:18px}
.hero h1{font-size:clamp(2rem,5vw,3rem);line-height:1.25;margin-bottom:12px}.hero p{color:#b9c6dd;max-width:640px;margin:0;font-size:1.08rem}
.layout{display:grid;grid-template-columns:210px 1fr;gap:28px;margin-top:-30px;position:relative;z-index:2;padding-bottom:60px}
.toc{position:sticky;top:78px;align-self:start;background:#fff;border:1px solid var(--line);border-radius:var(--r);padding:14px;box-shadow:0 8px 24px -14px rgba(11,18,32,.25)}
.toc b{display:block;font-size:.78rem;color:var(--mut);margin-bottom:6px;text-transform:uppercase;letter-spacing:.06em}.toc a{display:block;color:var(--ink);text-decoration:none;font-size:.9rem;padding:5px 8px;border-radius:8px}.toc a:hover{background:#fff3ea;color:var(--acc2)}
main{display:grid;gap:18px}.card{background:#fff;border:1px solid var(--line);border-radius:var(--r);padding:26px 28px;box-shadow:0 8px 24px -16px rgba(11,18,32,.25);scroll-margin-top:84px}
.card h2{font-size:1.4rem;margin-bottom:12px;display:flex;align-items:center;gap:10px}.card h2:before{content:"";width:6px;height:22px;border-radius:4px;background:var(--acc);flex:none}
.card p{margin:0 0 12px;color:#2c3446}.card ul,.card ol{margin:0 0 12px;padding-inline-start:22px;color:#2c3446}.card li{margin:5px 0}
code{background:#eef1f7;border-radius:6px;padding:1px 6px;font:.88em ui-monospace,Menlo,Consolas,monospace}
pre{background:var(--navy);color:#dbe6ff;border-radius:14px;padding:16px 18px;overflow:auto;font-size:.85rem;line-height:1.6;margin:12px 0;direction:ltr;text-align:left}pre code{background:none;padding:0;color:inherit}
.tw{overflow:auto;margin:12px 0}table{border-collapse:collapse;width:100%;font-size:.9rem}th,td{border-bottom:1px solid var(--line);padding:9px 12px;text-align:start;vertical-align:top}th{background:#f4f6fa;font-weight:600}
footer{background:var(--navy);color:#9fb0cc;padding:28px 0;font-size:.9rem}footer a{color:#ffb98a}footer .wrap{display:flex;flex-wrap:wrap;gap:8px 20px;align-items:center}footer .sp{flex:1}
@media(max-width:820px){.layout{grid-template-columns:1fr;margin-top:-24px}.toc{position:static;display:none}.card{padding:20px 18px}nav a.l{padding:6px 8px;font-size:.84rem}.logo small{display:none}}
@media print{nav,.toc,footer{display:none}header.hero{background:none;color:#000;padding:10px 0}.hero p{color:#333}.layout{margin:0;display:block}.card{box-shadow:none;break-inside:avoid}}`;

const JS = `(function(){var l='ar';try{var v=localStorage.getItem('tahsin.lang');l=(v==='ar'||v==='en')?v:(/^ar/i.test((navigator.languages&&navigator.languages[0])||navigator.language||'')?'ar':'en')}catch(e){}
function set(x,s){document.documentElement.lang=x;document.documentElement.dir=x==='ar'?'rtl':'ltr';document.body.dataset.lang=x;document.title=document.body.getAttribute('data-t-'+x);if(s)try{localStorage.setItem('tahsin.lang',x)}catch(e){}}
set(l,false);document.querySelectorAll('.lang button').forEach(function(b){b.onclick=function(){set(b.dataset.l,true)}})})();`;

function page(file, p) {
  const nav = NAV.map(n => `<a class="l${n[0] === file ? ' on' : ''}" href="${n[0]}">${B(n[1], n[2])}</a>`).join('');
  const toc = p.body.map(s => { const id = /id="([^"]+)"/.exec(s)[1], h = /<h2>(.*?)<\/h2>/.exec(s)[1]; return `<a href="#${id}">${h}</a>`; }).join('');
  return `<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${p.t[0]} | تحصين</title>
<meta name="description" content="${p.lead[1]}"><link rel="icon" href="data:image/svg+xml,%3Csvg viewBox='0 0 64 64' xmlns='http://www.w3.org/2000/svg'%3E%3Cpath d='M32 3.5 56 12v18.5C56 45 46 56 32 61 18 56 8 45 8 30.5V12z' fill='%23f26a1b'/%3E%3C/svg%3E">
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin><link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Sans+Arabic:wght@400;500;600&family=Inter:wght@400;500;600&family=Noto+Naskh+Arabic:wght@500;700&family=Source+Serif+4:wght@600;700&display=swap" rel="stylesheet">
<style>${CSS}</style></head><body data-lang="ar" data-t-ar="${p.t[0]} | تحصين" data-t-en="${p.t[1]} | Tahsin">
<nav><div class="wrap"><a class="logo" href="index.html">${MARK}<span>Tahsin · تحصين<small>${B('جاهزية التشفير الكمّي', 'Quantum readiness')}</small></span></a>${nav}<span class="sp"></span><div class="lang"><button class="lba" data-l="ar">عربي</button><button class="lbe" data-l="en">English</button></div></div></nav>
<header class="hero"><div class="wrap"><div class="ic" aria-hidden="true">${p.icon}</div><h1>${B(p.t[0], p.t[1])}</h1><p>${B(p.lead[0], p.lead[1])}</p></div></header>
<div class="wrap layout"><aside class="toc"><b>${B('في هذه الصفحة', 'On this page')}</b>${toc}</aside><main>${p.body.join('')}</main></div>
<footer><div class="wrap"><span>Tahsin · تحصين</span><span>${B('أداة مجانية مفتوحة المصدر. كل المعالجة في متصفحك.', 'Free and open source. All processing in your browser.')}</span><span class="sp"></span><a href="${REPO}">GitHub</a></div></footer>
<script>${JS}</script></body></html>`;
}
for (const f of Object.keys(PAGES)) fs.writeFileSync(f, page(f, PAGES[f]));
console.log('generated', Object.keys(PAGES).join(', '));
