// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The path: five questions in order, rendered as one section on the front page.
//
// This is a way in, not a summary. A reader should be able to follow what breaks first, then the
// blast radius, then the rehearsal, then the evidence, without leaving the page, and each step opens
// the page that goes deeper. Nothing here is computed: the only figure on the section is the corpus
// count, and that is counted from the corpus record at build time so it cannot drift from the files
// it describes. The number a bank asks about is the number of organisations, and the section says so
// in the same sentence rather than letting a file count stand in for it.
const fs = require('fs'), path = require('path');
const root = require('path').join(__dirname, '..');

function corpus() {
  try {
    const files = JSON.parse(fs.readFileSync(path.join(root, 'tests/corpus/cbom/corpus.json'), 'utf8')).files;
    const real = files.filter(x => !x.built);
    const projects = new Set(real.map(x => {
      const m = /^https:\/\/github\.com\/([^/]+\/[^/]+)\//.exec(x.url || '');
      return m ? m[1].toLowerCase() : null;
    }).filter(Boolean));
    return { files: real.length, projects: projects.size, withExpected: files.filter(x => x.expected).length };
  } catch (e) { return null; }
}

// Strings are registered with the site's language layer the same way the page generators register
// them, so the English lives in i18n/en.json and the page carries the key: the site has one language
// mechanism and this section uses it rather than inventing a second.
const lib = require('../i18n-lib.js');
const B = (ar, en) => { const k = lib.addPair(ar, en); return `<span class="ar" data-i18n="${k}">${ar}</span>`; };
const P = (ar, en) => `<p>${B(ar, en)}</p>`;
const GO = (href, ar, en) => `<a class="go" href="${href}">${B(ar + ' ←', en + ' →')}</a>`;

const STEPS = [
  {
    id: 'q1',
    ar: ['ما عندنا؟', 'الجرد'],
    en: ['What do we have?', 'The inventory'],
    body: P('كل خوارزمية ومفتاح وشهادة وبروتوكول في نطاقك، مع مكان كل واحد منها. ابدأ من مخرجات ماسح تملكه أنت، لا من قائمة تُكتب بيد.',
      'Every algorithm, key, certificate and protocol in scope, with where each one lives. Start from scanner output you already own, not from a list typed by hand.') +
      P('تحتاجه قبل أن تبدأ: ملف واحد على الأقل من ماسحك، وعمر البيانات لكل نظام تهمّه.',
        'What you need before you start: at least one file from your scanner, and the data lifetime for each system that matters.'),
    links: [['index.html#tool', 'افتح الأداة', 'Open the tool'], ['readiness-map.html', 'خريطة الجاهزية', 'Readiness map']]
  },
  {
    id: 'q2',
    ar: ['ما الذي ينكسر أولًا؟', 'الأولويات'],
    en: ['What breaks first?', 'The order'],
    body: P('الترتيب من P0 إلى P3 ومعه سبب كل ترتيب: مكسور اليوم، أو معرّض أمام الكمّي، أو توقيع يحتاج ترحيلًا. الترتيب خطة عمل، وليس حكمًا على الخوارزمية.',
      'The P0 to P3 order with the reason behind each rank: broken today, quantum-vulnerable, or a signature that needs its own migration. The order is a work plan, not a verdict on the algorithm.') +
      P('كل رقم يعتمد على ثلاثة مدخلات تختارها أنت: عمر سرّية البيانات، وزمن الانتقال، والسنوات حتى الحاسوب الكمّي. الصفحة تطبعها بجانب كل سطر يعتمد عليها، وتقول إنها افتراضات لا تنبؤات.',
        'Every figure rests on three inputs you choose: the years your data must stay secret, your migration time, and the years until a quantum computer. The page prints them beside every line that depends on them, and says they are assumptions, not forecasts.'),
    links: [['risk.html', 'كيف تُقرأ الأولوية', 'How the ranking is read'], ['reports.html', 'التقرير', 'The report']]
  },
  {
    id: 'q3',
    ar: ['ما نطاق التأثير؟', 'ما يتأثر بالتغيير'],
    en: ['What is the blast radius?', 'What a change touches'],
    body: P('اختر تغييرًا واحدًا، مثل إسقاط RSA-1024 أو 3DES أو الانتقال إلى ML-KEM-768، واعرف كل ما يتأثر به: أي خدمة، وأي طرف ثالث، وأي شهادة.',
      'Pick one change, such as dropping RSA-1024 or 3DES, or moving to ML-KEM-768, and see everything it touches: which service, which third party, which certificate.') +
      P('الحواف في هذا الرسم لا تُخترع: تأتي من بيانات فحص حقيقية فقط، وما لا تعرفه الأداة لا ترسمه.',
        'The edges in that graph are not invented: they come only from real scan data, and what the tool does not know it does not draw.'),
    links: [['blast.html', 'افتح نطاق التأثير', 'Open the blast radius'], ['migration-plan.html', 'خطة الترحيل', 'Migration plan']]
  },
  {
    id: 'q4',
    ar: ['كيف نجرّب الانتقال؟', 'البروفة'],
    en: ['How do we rehearse it?', 'The rehearsal'],
    body: P('لكل خطوة ترحيل ستة فحوص: دعم الخوارزمية، وسلسلة الثقة، والأطراف المتصلة، والخدمات المتأثرة، والتراجع، والأداء. تُحاكى على بياناتك أنت، وسجلّها مربوط بالهاش.',
      'Every migration step gets six checks: algorithm support, trust chain, connected parties, affected services, rollback and performance. They are simulated on your own data, and the log is hash-chained.') +
      P('البروفة لا تفحص خدمات حقيقية: تقول لك ما سينكسر ومتى، قبل أن ينكسر.',
        'The rehearsal does not test real services: it tells you what would break and when, before it breaks.'),
    links: [['rehearsal.html', 'افتح البروفة', 'Open the rehearsal']]
  },
  {
    id: 'q5',
    ar: ['ما الدليل؟', 'ما يقف أمام طرف ثالث'],
    en: ['What is the evidence?', 'What stands in front of a third party'],
    body: P('تقرير قابل للطباعة، وحزمة أدلة، وبصمة لكل ملف مُدخل، وتوقيع يمكن التحقق منه دون الثقة بالأداة.',
      'A printable report, an evidence pack, a fingerprint for every input file, and a signature that can be verified without trusting the tool.') +
      P('والأهم أن تعرف ما لا يقوله المستند: كم سؤالًا يجيب عنه الملف، وكم حقلًا لم يفهمه القارئ، وموضع كل إجابة في الملف لتفتحه وتتحقق بنفسك.',
        'And most important, know what the document does not say: how many questions a file answers, how many of its fields the reader did not understand, and where each answer sits in the file so you can open it and check for yourself.'),
    links: [['evidence-pack.html', 'حزمة الأدلة', 'Evidence pack'], ['verify.html', 'تحقّق من الإصدار', 'Verify the release']]
  }
];

function html() {
  const C = corpus();
  const cards = STEPS.map((s, i) => `<div class="mod"><span class="n">0${i + 1}</span><h3>${B(s.ar[0], s.en[0])}<br><small class="muted">${B(s.ar[1], s.en[1])}</small></h3>${s.body}<p class="pathlinks">${s.links.map(l => GO(l[0], l[1], l[2])).join(' ')}</p></div>`).join('');
  const proof = C
    ? `<p class="lead">${B(
      `القارئ مُختبر على ${C.files} ملف CBOM حقيقيًا من ${C.projects} مشاريع عامة، ولكل ملف عدد أصول متوقع مسجَّل قبل تشغيل الأداة عليه. هذه ملفات من مشاريع مفتوحة، وليست ${C.files} مؤسسة: العدد الذي يهم البنك هو عدد المؤسسات، وهو ${C.projects}.`,
      `The reader is tested against ${C.files} real CBOM files from ${C.projects} public projects, each with an expected asset count recorded before the tool was run on it. These are files from open projects, not ${C.files} organisations: the number a bank will ask about is the number of organisations, and that is ${C.projects}.`
    )}</p>`
    : '';
  lib.flush();
  return `<style>#path .mods{display:flex;flex-wrap:wrap;justify-content:center;gap:14px}#path .mod{flex:1 1 100%;display:flex;flex-direction:column}#path .mod .go{margin-top:auto;display:inline-block}#path .pathlinks{margin-top:auto;padding-top:10px}@media(min-width:700px){#path .mod{flex:1 1 46%}}@media(min-width:1000px){#path .mod{flex:0 1 31%}}
/* On a phone the tool comes first: the section follows the input box, so a visitor reaches it after
   they have seen what the product is. On a wide screen there is room for both in one view, and the
   path sits directly under the hero, where a stranger arrives. Same content, one DOM order, the
   order changed by width rather than by rendering it twice. */
@media(min-width:1000px){main#main.home{display:flex;flex-direction:column}#path{order:-1}}
/* One quiet line beside the run button, for the phone, where the section sits after the whole tool
   block. Above 1000px the section is already above the tool, so the link would point at something
   the reader has just scrolled past: it is hidden there rather than left to confuse. */
.pathlink{margin:10px 0 0;font-size:.9rem;opacity:.9}
.pathlink a{text-decoration:underline;white-space:nowrap}
@media(min-width:1000px){.pathlink{display:none}}
</style>
<section class="blk" id="path" style="background:var(--bg2)"><div class="wrap">
<h2 class="t">${B('المسار: خمسة أسئلة بالترتيب', 'The path: five questions, in order')}</h2>
<p class="lead">${B('من الجرد إلى الدليل على صفحة واحدة. كل خطوة تفتح الصفحة التي تعمّقها، وهذه الصفحة لا تحسب شيئًا بنفسها: لا نسبة جاهزية ولا رقم بلا مدخلاته.',
    'From inventory to evidence in one page. Each step opens the page that goes deeper, and this page computes nothing itself: no readiness percentage, and no figure without its inputs.')}</p>
<div class="mods">${cards}</div>
${proof}
</div></section>`;
}

module.exports = { html, corpus, STEPS };
