// Builds /verify: the page that checks this site's own signature in the browser.
// Kept out of gen-pages.js because it carries the seal, the file checks and the verifier bundle.
const fs = require('fs');
const B = (ar, en) => `<span class="ar">${ar}</span><span class="en">${en}</span>`;
const P = (ar, en) => `<p>${B(ar, en)}</p>`;

const proof = f => JSON.parse(fs.readFileSync('proof/' + f, 'utf8'));
const readLog = () => fs.readFileSync('proof/log.jsonl', 'utf8').trim().split('\n').filter(Boolean).map(JSON.parse);

// The seal: one annular segment per published file, drawn here so the page is meaningful with
// JavaScript off. JS only closes segments; it never draws the seal.
function seal(count) {
  const cx = 210, cy = 210, rOut = 176, rIn = 132, gap = 1.6;
  const pt = (r, a) => [cx + r * Math.cos((a * Math.PI) / 180), cy + r * Math.sin((a * Math.PI) / 180)];
  const segs = [];
  for (let i = 0; i < count; i++) {
    const a0 = -90 + (i * 360) / count + gap / 2, a1 = -90 + ((i + 1) * 360) / count - gap / 2;
    const [x0, y0] = pt(rOut, a0), [x1, y1] = pt(rOut, a1), [x2, y2] = pt(rIn, a1), [x3, y3] = pt(rIn, a0);
    const d = `M${x0.toFixed(2)} ${y0.toFixed(2)} A${rOut} ${rOut} 0 0 1 ${x1.toFixed(2)} ${y1.toFixed(2)} L${x2.toFixed(2)} ${y2.toFixed(2)} A${rIn} ${rIn} 0 0 0 ${x3.toFixed(2)} ${y3.toFixed(2)} Z`;
    segs.push(`<g class="seg" data-i="${i}"><path d="${d}"/></g>`);
  }
  // The tear is one shape, rotated to the segment that failed; it stays where it landed.
  const rs = [193, 179, 165, 151, 137, 121], jit = [0, 4.5, -3.2, 5, -3.6, 0], w = [16, 14, 11.5, 9, 6.5, 3.6];
  const out = rs.map((r, i) => [cx + r, cy + jit[i] - w[i] / 2]);
  const inn = rs.map((r, i) => [cx + r, cy + jit[i] + w[i] / 2]).reverse();
  const poly = out.concat(inn).map(p => p.map(v => v.toFixed(1)).join(',')).join(' ');
  const lipA = 'M' + out.map(p => p.map(v => v.toFixed(1)).join(' ')).join(' L');
  const lipB = 'M' + inn.map(p => p.map(v => v.toFixed(1)).join(' ')).join(' L');
  return `<svg class="seal" id="seal" viewBox="0 0 420 420" role="img" aria-labelledby="sealtitle">
<desc id="sealtitle">${'الختم: قطعة لكل ملف منشور'}</desc>
<circle class="ring" cx="210" cy="210" r="196"/>
<g id="segs">${segs.join('')}</g>
<g class="tear" id="tear" transform="rotate(0 210 210)"><polygon class="cut" points="${poly}"/><path class="lip" d="${lipA}"/><path class="lip" d="${lipB}"/></g>
<g class="fp" id="fp"><text x="210" y="198" text-anchor="middle" id="fpline">${'—'}</text><text class="lbl" x="210" y="220" text-anchor="middle">${'موقّع آليًا من المستودع'}</text><text class="lbl" x="210" y="236" text-anchor="middle" id="fpsub">${'signed automatically by the repository'}</text></g>
</svg>`;
}

const M = proof('manifest.json'), S = proof('signature.json'), K = proof('public-key.json'), LOG = readLog();
const bundle = fs.readFileSync('vendor/noble/tahsin-dsa.bundle.js', 'utf8');

const body = [
  `<section class="card" id="sealcard"><h2>${B('الختم', 'The seal')}</h2>
<div class="stage">
<div class="sealbox">${seal(M.files.length)}</div>
<div class="panel">
<p class="en" dir="ltr">Each segment is one file this release publishes. It closes only when that file has actually been hashed here, in your browser.</p>
<div class="state">
<div><em>${B('الملفات التي تحققت', 'files checked')}</em><b id="n" dir="ltr">0 / ${M.files.length}</b></div>
<div><em>${B('التوقيع', 'signature')}</em><b id="sig">…</b></div>
<div><em>${B('السجل', 'log')}</em><b id="log">…</b></div>
<div><em>${B('الجذر', 'manifest root')}</em><b id="root" dir="ltr">…</b></div>
</div>
<button id="pick" type="button" class="pick">${B('اختر الملفات', 'Choose files')}</button>
<label class="drop" id="drop"><input type="file" id="file" multiple hidden>
<span>${B('أعطِ الصفحة ملفات هذا الموقع هنا، أو اخترها، فيكتمل الختم', 'Hand the page this site\'s files here, or choose them, and the seal fills')}</span></label>
<p class="hint">${B('أسرع طريق: نزّل <a href="verify-bundle.json" download>verify-bundle.json</a>، وهو ملف واحد فيه كل الملفات المنشورة، وأعطه الصفحة فيُغلق الختم كله.', 'Fastest route: download <a href="verify-bundle.json" download>verify-bundle.json</a>, one file holding every published file; hand it to the page and the whole seal closes.')}</p>
<div class="hint">${B('الملفات تُقرأ داخل المتصفح فقط ولا تُرسل إلى أي مكان.', 'Files are read in the browser only and are never sent anywhere.')}</div>
<div class="hint" id="note" aria-live="polite"></div>
<div class="log" id="log2" aria-live="polite"></div>
<div class="warn" id="webview" hidden>
<b>${B('أنت تفتح هذه الصفحة داخل متصفح تطبيق، وهو كثيرًا ما يمنع اختيار الملفات.', 'You are reading this inside an app\'s built-in browser, which often blocks file picking.')}</b>
<span>${B('افتح الصفحة في متصفح هاتفك: في واتساب اضغط ⋯ ثم «فتح في المتصفح»؛ في إنستغرام أو فيسبوك اضغط ⋮ ثم «فتح في متصفح النظام»؛ في تيليجرام اضغط ⋮ ثم «فتح في المتصفح». وإن لم يظهر الخيار، انسخ الرابط وافتحه في متصفحك.', 'Open it in your phone\'s browser: WhatsApp, tap ⋯ then "Open in browser"; Instagram or Facebook, tap ⋮ then "Open in system browser"; Telegram, tap ⋮ then "Open in browser". If the option is missing, copy the address and open it in your browser.')}</span>
</div>
<details class="alt" id="alt">
<summary>${B('لا يفتح منتقي الملفات؟ تحقّق بالنسخ واللصق', 'The file picker does not open? Check by copying and pasting')}</summary>
<div class="altbody">
<label class="lbl2" for="paste">${B('الصق محتوى ملف منشور، ويُحسب كما هو', 'Paste the contents of a published file, hashed as pasted')}</label>
<textarea id="paste" rows="4" dir="ltr" spellcheck="false" placeholder="<!doctype html>…"></textarea>
<button id="pasteGo" type="button">${B('تحقّق من النص', 'Check the text')}</button> <span id="pasteOut" class="out" aria-live="polite"></span>
<label class="lbl2" for="hashIn">${B('أو الصق بصمة SHA-256 كما هي (64 حرفًا)', 'Or paste a SHA-256 hash (64 hex characters)')}</label>
<input id="hashIn" dir="ltr" spellcheck="false" placeholder="3d36affb…">
<button id="hashGo" type="button">${B('تحقّق من البصمة', 'Check the hash')}</button> <span id="hashOut" class="out" aria-live="polite"></span>
<p class="hint">${B('اللصق لا يعمل إلا على الملفات النصية، ويُحسب النص كما لصقته تمامًا؛ فإن أضاف محرّرك سطرًا أو غيّر نهايات الأسطر فلن يطابق. البصمة وحدها لا تتأثر بذلك.', 'Pasting works for text files only, and the text is hashed exactly as pasted; if your editor adds a line or changes line endings it will not match. The hash alone is unaffected.')}</p>
</div></details>
</div></div>
<p class="muted">${B('الختم يبدأ مفتوحًا: أعطِ الصفحة ملفات الموقع، فيُغلق كل ملف تتحقق منه قطعته، وحين تُفحص السبعة عشر يُغلق كاملًا. والملف الذي تغيّر يكسر الختم عند موضعه ويبقى مكسورًا.', 'The seal starts open. Hand the page this site\'s files: each one it checks closes its segment, and when all 17 are checked it closes whole. A file that changed breaks the seal at its place and it stays broken.')}</p></section>`,
  `<section class="card" id="what"><h2>${B('ما تفحصه هذه الصفحة', 'What this page checks')}</h2>
<ul>
<li>${B('<b>التوقيع:</b> توقيع ML-DSA-65 على قائمة الملفات، يُتحقق منه هنا في متصفحك بالشيفرة نفسها المنشورة في المستودع.', '<b>The signature:</b> an ML-DSA-65 signature over the file list, verified here in your browser with the same code the repository publishes.')}</li>
<li>${B('<b>الجذر:</b> يُعاد حساب بصمة قائمة الملفات من الملف نفسه، ويُقارن بالجذر الذي وقّعه المستودع.', '<b>The root:</b> the hash of the file list is recomputed from the list itself and compared with the root the repository signed.')}</li>
<li>${B('<b>السجل:</b> يُعاد حساب بصمة كل سطر من حقوله وتُقارن بما سُجّل فيه، ويجب أن يشير كل سطر إلى الذي قبله، وأن يطابق آخر سطر القائمة والتوقيع المنشورين هنا.', '<b>The log:</b> the hash of each line is recomputed from its own fields and compared with the one recorded, each line must point at the one before it, and the last line must match the manifest and signature published here.')}</li>
<li>${B('<b>الملفات:</b> كل ملف تعطيه للصفحة تُحسب بصمته ويُقارن بالبصمة المنشورة.', '<b>The files:</b> every file you hand the page is hashed and compared with the published hash.')}</li>
</ul></section>`,
  `<section class="card" id="limits"><h2>${B('الحدود', 'The limits')}</h2>
${P('التوقيع يعني أن هذه البايتات نشرتها أتمتة هذا المستودع ولم تتغير بعده. ولا يعني أن شخصًا باسمه وقّع، ولا أن التحليل صحيح. ومن يستطيع تغيير إعدادات المستودع يستطيع استبدال المفتاح، ولهذا يُنشر معرّف المفتاح في التوقيع وفي ملف المفتاح العام. والتوقيع لا يغطي السجل: من يعيد كتابة السجل كله بشكل متسق لا تكشفه هذه الصفحة ولا أمر التحقق اليوم.', 'The signature means these bytes were published by this repository\'s automation and have not changed since. It does not mean a named person signed, and it does not mean the analysis is right. Whoever can change the repository\'s settings can replace the key, which is why the key id is published in the signature and in the public key file. The signature does not cover the log: a consistent rewrite of the whole log is not caught by this page or by the command line today.')}
${P('هذه الصفحة تتحقق من الملفات التي تعطيها لها. ولا تحمّل إلا ملفات هذا الموقع نفسه: الخطوط وأيقونات الموقع، ولا شيء من نطاق آخر. وملفات الخطوط والأيقونات غير مثبّتة ببصمة، وما عداها في الصفحة نفسها.', 'This page checks the files you give it. It loads only the files of this site itself: the fonts and the site icons, nothing from another domain. The font files and icons are not pinned by a hash; everything else is in the page itself.')}
${P('هذه الصفحة نفسها ليست في القائمة الموقّعة: الصفحة لا تستطيع أن تحسب بصمة نفسها. ملفها محفوظ في تاريخ المستودع وفي وسم الإصدار.', 'This page itself is not in the signed list: a page cannot hash its own bytes. Its file is kept by the repository history and the release tag.')}
${P('حقل <code dir="ltr">commit</code> في القائمة هو الالتزام الذي بُنيت منه الملفات، قبل التزام التوقيع نفسه، فلا يطابق وسم الإصدار حرفيًا.', 'The <code dir="ltr">commit</code> field in the manifest is the commit the files were built from, before the signing commit itself, so it does not equal the release tag\'s commit.')}
<p class="muted" dir="ltr">key id <code dir="ltr">${K.key_id}</code> · release <code dir="ltr">${M.release}</code></p></section>`,
].join('');

const script = bundle + '\n' + fs.readFileSync('verify-page.js.txt', 'utf8')
  .replace('"__MANIFEST__"', JSON.stringify(M))
  .replace('"__SIGNATURE__"', JSON.stringify(S))
  .replace('"__PUBKEY__"', JSON.stringify(K))
  .replace('"__LOG__"', JSON.stringify(LOG));

module.exports = {
  t: ['التحقق من التوقيع', 'Verify the signature'],
  lead: ['افحص توقيع هذا الموقع بنفسك: التوقيع، وجذر القائمة، وسلسلة السجل، وبصمة أي ملف تعطيه للصفحة. كل شيء داخل متصفحك.',
    'Check this site\'s signature yourself: the signature, the manifest root, the log chain, and the hash of any file you hand it. Everything happens in your browser.'],
  icon: '<svg viewBox="0 0 24 24" width="26" height="26" fill="none" stroke="#ff9a5a" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="10" r="6"/><path d="M9 15.5 8 22l4-2 4 2-1-6.5"/></svg>',
  body,
  script,
};
