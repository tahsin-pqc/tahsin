// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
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
<desc id="sealtitle">${'الختم: قطعة لكل ملف في مجموعة الإصدار'}</desc>
<circle class="ring" cx="210" cy="210" r="196"/>
<g id="segs">${segs.join('')}</g>
<g class="tear" id="tear" transform="rotate(0 210 210)"><polygon class="cut" points="${poly}"/><path class="lip" d="${lipA}"/><path class="lip" d="${lipB}"/></g>
<g class="fp" id="fp"><text x="210" y="198" text-anchor="middle" id="fpline">${'—'}</text><text class="lbl" x="210" y="220" text-anchor="middle" id="fpar">${'موقّع آليًا من المستودع'}</text><text class="lbl" x="210" y="236" text-anchor="middle" id="fpsub">${'signed automatically by the repository'}</text></g>
</svg>`;
}

const M = proof('manifest.json'), S = proof('signature.json'), K = proof('public-key.json'), LOG = readLog();
// The tree's own version, from package.json. It is not the release the signature covers, and the page
// says both numbers instead of letting a reader assume they are the same: this tree is unsigned until
// the owner signs it, and a signature over an older release says nothing about newer files.
const TREE = JSON.parse(fs.readFileSync('package.json', 'utf8')).version;
// The release the published signature covers, read from the bytes it signs: the message is
// `<schema>|<release>|<root>|<head>`, or `<schema>|<release>|<root>` in the first format, so the
// second field is the release. It is not M.release: the manifest in this tree is staged for the next
// release, so M.release names what this tree builds, not what was signed.
const SIGNED_RELEASE = (() => {
  try {
    const f = fs.readFileSync('proof/message.txt', 'utf8').trim().split('|');
    return /^v\d+\.\d+\.\d+$/.test(f[1] || '') ? f[1] : '';
  } catch { return ''; }
})();
// One definition of "this tree is signed", and every reader of it uses this one: this page, the
// verifier section it includes, gen-pages.js (which requires this module for stampManifestFacts) and
// the tests that hold these sentences. The signature is made over a root, so the tree counts as
// signed only when a signature file exists and the message it signs names this manifest's root.
// Before the owner signs that is false and every sentence below says so; after it is true, with no
// edit to any page in between.
const signedNow = (() => {
  try {
    const msg = fs.readFileSync('proof/message.txt', 'utf8');
    return fs.existsSync('proof/signature.b64') && msg.includes(M.root);
  } catch { return false; }
})();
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
<div class="hint">${B('الملفات تُقرأ داخل المتصفح فقط ولا تُرسل إلى أي مكان.', 'Files are read in the browser only and are never sent anywhere.')}</div>
<button id="reset" type="button" class="pick">${B('ابدأ من جديد', 'Start over')}</button>
<div class="hint" id="note" aria-live="polite"></div>
<div class="log" id="log2" aria-live="polite"></div>
<details class="alt" id="alt">
<summary>${B('لا يفتح منتقي الملفات؟ تحقّق بالنسخ واللصق', 'The file picker does not open? Check by copying and pasting')}</summary>
<div class="altbody">
<label class="lbl2" for="paste">${B('الصق محتوى ملف منشور، ويُحسب كما هو', 'Paste the contents of a published file, hashed as pasted')}</label>
<textarea id="paste" rows="4" dir="ltr" spellcheck="false" placeholder="<!doctype html>…"></textarea>
<button id="pasteGo" type="button">${B('تحقّق من النص', 'Check the text')}</button> <span id="pasteOut" class="out" aria-live="polite"></span>
<label class="lbl2" for="hashIn">${B('أو الصق بصمة SHA-256 كما هي (64 حرفًا)', 'Or paste a SHA-256 hash (64 hex characters)')}</label>
<input id="hashIn" dir="ltr" spellcheck="false" placeholder="3d36affb…">
<button id="hashGo" type="button">${B('تحقّق من البصمة', 'Check the hash')}</button> <span id="hashOut" class="out" aria-live="polite"></span>
<p class="hint">${B('بديل بلا منتقي ملفات: افتح «التحقّق بالنسخ واللصق» أدناه والصق نص ملف أو بصمته، فيُقارن بقائمة هذه النسخة الموقّعة.', 'No file picker? Open “check by copying and pasting” below and paste a file\'s text or its hash; it is compared with this release\'s signed manifest.')}</p>
<p class="hint">${B('اللصق لا يعمل إلا على الملفات النصية، ويُحسب النص كما لصقته تمامًا؛ فإن أضاف محرّرك سطرًا أو غيّر نهايات الأسطر فلن يطابق. البصمة وحدها لا تتأثر بذلك.', 'Pasting works for text files only, and the text is hashed exactly as pasted; if your editor adds a line or changes line endings it will not match. The hash alone is unaffected.')}</p>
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
<desc id="sealtitle">${'الختم: قطعة لكل ملف في مجموعة الإصدار'}</desc>
<circle class="ring" cx="210" cy="210" r="196"/>
<g id="segs">${segs.join('')}</g>
<g class="tear" id="tear" transform="rotate(0 210 210)"><polygon class="cut" points="${poly}"/><path class="lip" d="${lipA}"/><path class="lip" d="${lipB}"/></g>
<g class="fp" id="fp"><text x="210" y="198" text-anchor="middle" id="fpline">${'—'}</text><text class="lbl" x="210" y="220" text-anchor="middle" id="fpar">${'موقّع آليًا من المستودع'}</text><text class="lbl" x="210" y="236" text-anchor="middle" id="fpsub">${'signed automatically by the repository'}</text></g>
</svg>`;
}

const M = proof('manifest.json'), S = proof('signature.json'), K = proof('public-key.json'), LOG = readLog();
// The tree's own version, from package.json. It is not the release the signature covers, and the page
// says both numbers instead of letting a reader assume they are the same: this tree is unsigned until
// the owner signs it, and a signature over an older release says nothing about newer files.
const TREE = JSON.parse(fs.readFileSync('package.json', 'utf8')).version;
// The release the published signature covers, read from the bytes it signs: the message is
// `<schema>|<release>|<root>|<head>`, or `<schema>|<release>|<root>` in the first format, so the
// second field is the release. It is not M.release: the manifest in this tree is staged for the next
// release, so M.release names what this tree builds, not what was signed.
const SIGNED_RELEASE = (() => {
  try {
    const f = fs.readFileSync('proof/message.txt', 'utf8').trim().split('|');
    return /^v\d+\.\d+\.\d+$/.test(f[1] || '') ? f[1] : '';
  } catch { return ''; }
})();
// One definition of "this tree is signed", and every reader of it uses this one: this page, the
// verifier section it includes, gen-pages.js (which requires this module for stampManifestFacts) and
// the tests that hold these sentences. The signature is made over a root, so the tree counts as
// signed only when a signature file exists and the message it signs names this manifest's root.
// Before the owner signs that is false and every sentence below says so; after it is true, with no
// edit to any page in between.
const signedNow = (() => {
  try {
    const msg = fs.readFileSync('proof/message.txt', 'utf8');
    return fs.existsSync('proof/signature.b64') && msg.includes(M.root);
  } catch { return false; }
})();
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
<div class="hint">${B('الملفات تُقرأ داخل المتصفح فقط ولا تُرسل إلى أي مكان.', 'Files are read in the browser only and are never sent anywhere.')}</div>
<button id="reset" type="button" class="pick">${B('ابدأ من جديد', 'Start over')}</button>
<div class="hint" id="note" aria-live="polite"></div>
<div class="log" id="log2" aria-live="polite"></div>
<details class="alt" id="alt">
<summary>${B('لا يفتح منتقي الملفات؟ تحقّق بالنسخ واللصق', 'The file picker does not open? Check by copying and pasting')}</summary>
<div class="altbody">
<label class="lbl2" for="paste">${B('الصق محتوى ملف منشور، ويُحسب كما هو', 'Paste the contents of a published file, hashed as pasted')}</label>
<textarea id="paste" rows="4" dir="ltr" spellcheck="false" placeholder="<!doctype html>…"></textarea>
<button id="pasteGo" type="button">${B('تحقّق من النص', 'Check the text')}</button> <span id="pasteOut" class="out" aria-live="polite"></span>
<label class="lbl2" for="hashIn">${B('أو الصق بصمة SHA-256 كما هي (64 حرفًا)', 'Or paste a SHA-256 hash (64 hex characters)')}</label>
<input id="hashIn" dir="ltr" spellcheck="false" placeholder="3d36affb…">
<button id="hashGo" type="button">${B('تحقّق من البصمة', 'Check the hash')}</button> <span id="hashOut" class="out" aria-live="polite"></span>
<p class="hint">${B('بديل بلا منتقي ملفات: افتح «التحقّق بالنسخ واللصق» أدناه والصق نص ملف أو بصمته، فيُقارن بقائمة هذه النسخة الموقّعة.', 'No file picker? Open “check by copying and pasting” below and paste a file\'s text or its hash; it is compared with this release\'s signed manifest.')}</p>
<p class="hint">${B('اللصق لا يعمل إلا على الملفات النصية، ويُحسب النص كما لصقته تمامًا؛ فإن أضاف محرّرك سطرًا أو غيّر نهايات الأسطر فلن يطابق. البصمة وحدها لا تتأثر بذلك.', 'Pasting works for text files only, and the text is hashed exactly as pasted; if your editor adds a line or changes line endings it will not match. The hash alone is unaffected.')}</p>
</div></details>
</div></div>
</section>`,
  `<section class="card" id="what"><h2>${B('ما تفحصه هذه الصفحة', 'What this page checks')}</h2>
<ul>
<li>${B('<b>التوقيع:</b> توقيع ML-DSA-65 على قائمة الملفات، يُتحقق منه هنا في متصفحك بالشيفرة نفسها المنشورة في المستودع.', '<b>The signature:</b> an ML-DSA-65 signature over the file list, verified here in your browser with the same code the repository publishes.')}</li>
<li>${B('<b>الجذر:</b> يُعاد حساب بصمة قائمة الملفات من الملف نفسه، ويُقارن بالجذر الذي وقّعه المستودع.', '<b>The root:</b> the hash of the file list is recomputed from the list itself and compared with the root the repository signed.')}</li>
<li>${B('<b>السجل:</b> يُعاد حساب بصمة كل سطر من حقوله وتُقارن بما سُجّل فيه، ويجب أن يشير كل سطر إلى الذي قبله، وأن يطابق آخر سطر القائمة والتوقيع المنشورين هنا. والتوقيع نفسه يحمل بصمة آخر سطر سبقه (رأس السجل)، فتُتحقق أن السطر الجديد يبني عليه.', '<b>The log:</b> the hash of each line is recomputed from its own fields and compared with the one recorded, each line must point at the one before it, and the last line must match the manifest and signature published here. The signature itself names the hash of the last line before it (the log head), and the page checks that the new line extends it.')}</li>
<li>${B('<b>الملفات:</b> كل ملف تعطيه للصفحة تُحسب بصمته ويُقارن بالبصمة المنشورة.', '<b>The files:</b> every file you hand the page is hashed and compared with the published hash.')}</li>
</ul></section>`,
  `<section class="card" id="outside"><h2>${B('ما هو خارج المجموعة الموقّعة', 'What is outside the signed set')}</h2>
${P('المجموعة الموقّعة هي الصفحات المنشورة والشيفرات والأنماط التي تحمّلها والوحدة التي تعمل عليها الأداة وكل ملف تحت vendor/، وهي ما تعدّه هذه الصفحة. والموقع يخدم غيرها، وهذه هي، ولماذا هي خارجه:', 'The signed set is the published pages, the scripts and stylesheets they load, the module the tool runs, and every file under vendor/, the ones this page counts. The site serves other files too; these are they, and why they are outside it:')}
<p class="muted">${B('عدد الملفات في مجموعة الإصدار', 'files in the release set')}: <b dir="ltr">${M.files.length}</b></p>
<ul>
<li>${B('<b>هذه الصفحة نفسها:</b> <code dir="ltr">verify.html</code> والشيفرة التي تشغّلها <code dir="ltr">verify-page.js</code> و<code dir="ltr">verify-page.js.txt</code>. الصفحة لا تستطيع أن تحسب بصمة نفسها، وملفها محفوظ في تاريخ المستودع وفي وسم الإصدار.', '<b>This page itself:</b> <code dir="ltr">verify.html</code> and the code it runs, <code dir="ltr">verify-page.js</code> and <code dir="ltr">verify-page.js.txt</code>. A page cannot hash its own bytes; its file is kept by the repository history and the release tag.')}</li>
<li>${B('<b>أدوات الإثبات نفسها:</b> <code dir="ltr">proof/manifest.json</code> و<code dir="ltr">proof/signature.json</code> و<code dir="ltr">proof/public-key.json</code> و<code dir="ltr">proof/log.jsonl</code>. القائمة لا تحمل بصمة نفسها، والتوقيع والسجل هما ما تتحقق منه الصفحة، لا ما تُثبّته القائمة.', '<b>The proof files themselves:</b> <code dir="ltr">proof/manifest.json</code>, <code dir="ltr">proof/signature.json</code>, <code dir="ltr">proof/public-key.json</code> and <code dir="ltr">proof/log.jsonl</code>. The list cannot carry its own hash, and the signature and the log are what the page checks against, not what the list pins.')}</li>
<li>${B('<b>الملف الواحد:</b> <code dir="ltr">verify-bundle.json</code> صورة موقّعة عند الإصدار، وليست قراءة حية للملفات المخدومة الآن. فتحها هنا يثبت أن الصورة تطابق التوقيع، لا أن الملف على الموقع لم يتغيّر بعدها. لتعرف أن الملف المخدوم نفسه هو الموقّع، حمّل الملف واحسب <code dir="ltr">sha256sum</code> وقارنه ببصمته في القائمة المنشورة لهذا الإصدار.', '<b>The single file:</b> <code dir="ltr">verify-bundle.json</code> is the snapshot taken at release, not a live read of the files served now. Opening it here proves the snapshot matches the signature, not that the file on the site has not changed since. To know a served file itself is the signed one, download it, run <code dir="ltr">sha256sum</code>, and compare it with that file\'s hash in this release\'s published manifest.')}</li>
<li>${B('<b>الخطوط والأيقونات:</b> <code dir="ltr">fonts/fonts.css</code> وملفات الخطوط العشرة، و<code dir="ltr">favicon.svg</code> و<code dir="ltr">favicon-32.png</code> و<code dir="ltr">apple-touch-icon.png</code>: كلها في المجموعة الموقّعة، و<code dir="ltr">fonts/fonts.css</code> مثبّت أيضًا ببصمة sha384 في كل صفحة. أما <code dir="ltr">og.png</code>، وهي صورة المعاينة في الشبكات الاجتماعية، فخارجها.', '<b>The fonts and icons:</b> <code dir="ltr">fonts/fonts.css</code> and its ten font files, plus <code dir="ltr">favicon.svg</code>, <code dir="ltr">favicon-32.png</code> and <code dir="ltr">apple-touch-icon.png</code>, are all in the signed set; <code dir="ltr">fonts/fonts.css</code> is also pinned by a sha384 hash in every page. <code dir="ltr">og.png</code>, the social preview image, is outside it.')}</li>
<li>${B('<b>ملفات نموذجية:</b> <code dir="ltr">sample-cbom.json</code> و<code dir="ltr">sample-scan.txt</code>. أما وحدات المطوّر من <code dir="ltr">tahsin-0.4.0.mjs</code> حتى آخر إصدار فهي في المجموعة الموقّعة، لأن مواقع أخرى تستوردها من عناوينها المنشورة.', '<b>Samples:</b> <code dir="ltr">sample-cbom.json</code> and <code dir="ltr">sample-scan.txt</code>. The developer modules, <code dir="ltr">tahsin-0.4.0.mjs</code> through the current release, are in the signed set, because other sites import them from the URLs we published.')}</li>
<li>${B('<b>ملفات المستودع المصدرية والبناء:</b> <code dir="ltr">style.css</code> و<code dir="ltr">ui.css</code> (يُدمجان في الصفحات عند البناء) و<code dir="ltr">integrity.js</code> و<code dir="ltr">csp.js</code> و<code dir="ltr">gen-pages.js</code> و<code dir="ltr">learn-pages.js</code> و<code dir="ltr">hash-assets.js</code> و<code dir="ltr">build.js</code> و<code dir="ltr">cli.js</code> و<code dir="ltr">README.md</code> و<code dir="ltr">LICENSE</code>، ومجلدات <code dir="ltr">src/</code> و<code dir="ltr">core/</code> و<code dir="ltr">scripts/</code> و<code dir="ltr">tests/</code> و<code dir="ltr">docs/</code>. تُخدم لأن الموقع يُنشر من جذر المستودع.', '<b>The repository\'s own source and build files:</b> <code dir="ltr">style.css</code> and <code dir="ltr">ui.css</code> (inlined into the pages at build time), <code dir="ltr">integrity.js</code>, <code dir="ltr">csp.js</code>, <code dir="ltr">gen-pages.js</code>, <code dir="ltr">learn-pages.js</code>, <code dir="ltr">hash-assets.js</code>, <code dir="ltr">build.js</code>, <code dir="ltr">cli.js</code>, <code dir="ltr">README.md</code>, <code dir="ltr">LICENSE</code>, and the <code dir="ltr">src/</code>, <code dir="ltr">core/</code>, <code dir="ltr">scripts/</code>, <code dir="ltr">tests/</code> and <code dir="ltr">docs/</code> folders. They are served because the site is published from the repository root.')}</li>
</ul>
${P('وما كان من هذه خارج المجموعة، فالصفحة لا تصادق عليه: إن أعطيتها أحدها قالت إنه ليس من ملفات هذه النسخة وأعطتك بصمته، لا أن الملف سليم.', 'For any of these the page vouches for nothing: hand it one and it says the file is not one of this release\'s files and shows you its hash, not that the file is sound.')}</section>`,
  `<section class="card" id="limits"><h2>${B('الحدود', 'The limits')}</h2>
${P('التوقيع يعني أن هذه البايتات نشرتها أتمتة هذا المستودع ولم تتغير بعده. ولا يعني أن شخصًا باسمه وقّع، ولا أن التحليل صحيح. ومن يستطيع تغيير إعدادات المستودع يستطيع استبدال المفتاح، ولهذا يُنشر معرّف المفتاح في التوقيع وفي ملف المفتاح العام. والتوقيع يحمل رأس السجل: بصمة آخر سطر يبني عليه، فمن يعيد كتابة سطر في السجل لا يطابق توقيعه. وما لا تكشفه هذه الصفحة هو إعادة كتابة السجل كله مع توقيع جديد، وهذا يحتاج مفتاح التوقيع نفسه: الحدّ هو المفتاح لا السجل. والإصدارات التي سبقت v1.20.9 وُقّعت بالصيغة الأولى التي لم تحمل رأس السجل، وما زالت تتحقق بالصيغتين.','The signature means these bytes were published by this repository\'s automation and have not changed since. It does not mean a named person signed, and it does not mean the analysis is right. Whoever can change the repository\'s settings can replace the key, which is why the key id is published in the signature and in the public key file. The signature names the log head: the hash of the last line it extends, so a rewritten line no longer matches its signature. What this page cannot catch is a rewrite of the whole log together with a new signature, which needs the signing key itself: the boundary is the key, not the log. Releases before v1.20.9 were signed in the first format, without the head, and they still verify in both formats.')}
${P('وإن أردت أن توقّع أنت على تقييمك بدل أن تقرأ توقيع هذا الموقع، فصفحة <a href="attestation/">شهادة الجاهزية</a> تولّد مفتاحًا في متصفحك وتوقّع شهادة تحمل تاريخًا، وتسلمها لغيرك ليتحقق منها عنده. والتوقيع يثبت الملف لا صحة ما فيه.', 'If you want to sign an assessment of your own rather than read this site\'s signature, the <a href="attestation/">readiness attestation</a> page generates a key in your browser and signs a dated attestation you can hand to someone else to check on their side. The signature proves the file, not that what it says is true.')}
${P('هذه الصفحة تتحقق من الملفات التي تعطيها لها. ولا تحمّل إلا ملفات هذا الموقع نفسه: الخطوط وأيقونات الموقع، ولا شيء من نطاق آخر. وملفات الخطوط والأيقونات غير مثبّتة ببصمة، وما عداها في الصفحة نفسها.', 'This page checks the files you give it. It loads only the files of this site itself: the fonts and the site icons, nothing from another domain. The font files and icons are not pinned by a hash; everything else is in the page itself.')}
${P('حقل <code dir="ltr">commit</code> في القائمة هو الالتزام الذي بُنيت منه الملفات، قبل التزام التوقيع نفسه، فلا يطابق وسم الإصدار حرفيًا.', 'The <code dir="ltr">commit</code> field in the manifest is the commit the files were built from, before the signing commit itself, so it does not equal the release tag\'s commit.')}
${P('التوقيع المنشور على هذه الصفحة يغطي الإصدار المذكور في السطر أدناه، ولا يغطي أي ملف أُضيف بعد توقيعه. فلا تقرأ توقيعًا على إصدار أقدم كأنه توقيع على هذه الشجرة.', 'The signature published on this page covers the release named on the line below, and no file added after it was signed. Do not read a signature over an older release as a signature over this tree.')}
<p class="muted" dir="ltr">key id <code dir="ltr">${K.key_id}</code> · ${signedNow ? 'signed release <code dir="ltr">' + M.release + '</code>' : 'staged, not signed: <code dir="ltr">' + M.release + '</code> · last signed release <code dir="ltr">' + (SIGNED_RELEASE || 'earlier') + '</code>'} · tree <code dir="ltr">${TREE}</code></p></section>`,
  require('./verify-offline.js')(signedNow),
  // Five strings the page no longer renders (the picker, the drop zone, the bundle line, the in-app
  // warning and the paragraph under the seal) were retired tonight. i18n/en.json and i18n/ar.json are
  // inside the signed set, so their keys stay named here, the way island.html names its runtime keys,
  // until a release can drop them without touching a signed file. Nothing reads this block.
  '<script type="application/json" id="kmap">' + JSON.stringify({"retired1": "kDP9DqxprQ5hP", "retired2": "kgSKri0aajBMJ", "retired3": "kjhtmfRf-3pQF", "retired4": "kr8pn6ZYc4Wm-", "retired5": "kx9_ARes41Wan"}) + '</script>',
].join('');

const script = bundle + '\n' + fs.readFileSync('verify-page.js.txt', 'utf8')
  .replace('"__MANIFEST__"', JSON.stringify(M))
  .replace('"__SIGNATURE__"', JSON.stringify(S))
  .replace('"__PUBKEY__"', JSON.stringify(K))
  .replace('"__LOG__"', JSON.stringify(LOG))
  // The page loads no external script, so the print helper is inlined here from the shared file: the
  // paste box sits inside a closed panel, and when it is open the pasted text must print whole under
  // the input label instead of the four lines that fitted the control.
  + '\n' + fs.readFileSync('print-input.js', 'utf8');

module.exports = {
  t: ['التحقق من التوقيع', 'Verify the signature'],
  lead: ['افحص توقيع هذا الموقع بنفسك: التوقيع، وجذر القائمة، وسلسلة السجل، وبصمة أي ملف تعطيه للصفحة. كل شيء داخل متصفحك.',
    'Check this site\'s signature yourself: the signature, the manifest root, the log chain, and the hash of any file you hand it. Everything happens in your browser.'],
  signedNow,
  icon: '<svg viewBox="0 0 24 24" width="26" height="26" fill="none" stroke="#ff9a5a" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="10" r="6"/><path d="M9 15.5 8 22l4-2 4 2-1-6.5"/></svg>',
  body,
  script,
};
