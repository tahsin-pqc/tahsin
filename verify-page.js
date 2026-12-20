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
// "Signed for its own version" is a narrower question than signedNow, and it is the one the pending
// category turns on. signedNow says a signature file exists and its message names this manifest's root,
// which stays true while a tree adds files for the next release: adding a published file does not move
// the root of a manifest that has not been rebuilt. The release named in the signed message is what
// moves, so a tree is signed for its own version only when that release is the version this tree builds.
// While it is not, a published file the signature does not cover is expected and named as pending; once
// it is, the same file is a failure. Bumping the version is therefore part of preparing a release, and
// v1.29.50 is the first one that carries this rule.
const signedForThisVersion = signedNow && SIGNED_RELEASE === 'v' + TREE;
// What the site serves, and what sits outside the signed set, both computed from the tree when this page
// is built. The served set is every path this repository publishes: _config.yml says which paths GitHub
// Pages drops, and the two Jekyll rules below (dot-paths and underscore-paths are skipped unless the
// include list names them) are the rest of what Pages does. The signed set is the manifest beside this
// page. Every number on the card is the length of the list it introduces, so a release that adds a file
// cannot leave a stale count behind, and a served file that fits no category fails this build instead of
// going unlisted.
function yamlList(name) {
  const out = [];
  let on = false;
  for (const line of fs.readFileSync('_config.yml', 'utf8').split('\n')) {
    if (new RegExp('^' + name + ':\\s*$').test(line)) { on = true; continue; }
    if (on && /^\S/.test(line)) break;
    if (on) { const m = /^\s*-\s*"?([^"\s]+)"?\s*$/.exec(line); if (m) out.push(m[1].replace(/\/$/, '')); }
  }
  return out;
}
const EXCLUDED = yamlList('exclude'), INCLUDED = yamlList('include');
function servedPaths() {
  // Two published files are generated at release time, so a copy of this tree can be missing them: the
  // reproducibility check leaves both out because of their size. The site serves them either way, so they
  // are named here and the count does not move with whether this particular copy holds them.
  const all = ['classify.wasm'];
  (function walk(dir) {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      // dist/ is build output and is not committed, so the site never serves it: the bundle that used
      // to live in the tree is built there and attached to the release instead.
      if (e.name === '.git' || e.name === 'node_modules' || e.name === 'dist' || e.name === 'target') continue;
      const p = dir + '/' + e.name;
      if (e.isDirectory()) walk(p); else all.push(p);
    }
  })('.');
  const listed = (list, p) => list.some(x => p === x || p.startsWith(x + '/'));
  const named = (list, p) => listed(list, p) || list.includes(p.split('/').pop());
  // The version-pinned module for the version this tree is preparing is written by build-esm.js at
  // release time, and the signing run is what adds it to proof/manifest.json. A copy of the tree can
  // hold it before the manifest does, so it is counted only once the manifest names it: otherwise the
  // three numbers on the card would move with whether this copy had run the build, and a file the
  // coming release signs would be listed as outside the set it is about to join.
  const preparing = 'tahsin-' + require('./package.json').version + '.mjs';
  const inManifest = name => M.files.some(f => (typeof f === 'string' ? f : f.path) === name);
  return [...new Set(all.map(p => p.replace(/^\.\//, '')))].filter(p => {
    if (p === '_config.yml') return false;              // Jekyll never publishes its own configuration
    // The version-pinned module for the version this tree is preparing is served as soon as it is
    // built. While the manifest does not name it yet, it is a pending file like any other path this
    // tree publishes before the next signing covers it: outside the signed set, present in
    // SHA256SUMS.txt, and counted. Dropping it here left it in neither set, which the tree-shape test
    // reads as an undeclared path.
    if (listed(EXCLUDED, p)) return false;
    const segs = p.split('/');
    if (segs.some(s => s.startsWith('.') || s.startsWith('_')) && !named(INCLUDED, p)) return false;
    return true;
  }).sort();
}
// The categories below are the whole of the outside set. A path that fits none of them throws, so a new
// file cannot join the served set without someone saying which category it belongs to and why.
const STRUCTURAL = ['verify.html', 'proof/manifest.json', 'proof/signature.json', 'proof/public-key.json', 'proof/log.jsonl', 'tahsin.cdx.json'];
const PROOF_EXTRA = ['proof/message.txt', 'proof/public-key.pem', 'proof/signature.b64'];
const SOURCE_DIRS = ['daemon', 'docs', 'src', 'verify-offline', 'data', 'examples', 'shahed', 'scanner', 'attestation/demo', 'brand', 'rust'];
const SOURCE_FILES = ['.well-known/security.txt', 'fonts/README.txt'];
// robots.txt is a crawler file: no page loads it, and a signature over it would say nothing a
// reader of the page could check. It is served because a crawler looks for it by convention.
const ROOT_FILES = ['robots.txt', 'favicon.ico', 'README.md', 'LICENSE', 'AUTHORS', 'CODE_OF_CONDUCT.md', 'CONTRIBUTING.md', 'SECURITY.md', 'SECURITY-ADVISORY-2026-01-local-tls-key.md', 'VENDORED.md', 'classify.wasm', 'sample-cbom.json', 'sample-scan.txt', 'RUST-CORE-NOTES.md'];
// The last decision over the outside set: a served path that no category claims is either waiting for
// the next signing or a failure, and which one depends on the tree, never on what the reader would like
// it to be. While this tree is unsigned, a path the published hash list carries is expected: it was added
// after the last signed release and the next signing covers it, so it is named as pending. Once the tree
// is signed, that same path is a failure, because a published file the signature does not cover is not
// vouched for by this page, and a category that quietly listed it would remove the guard that caught real
// defects. Both halves are held by tests/claims.test.js.
function outsideResidual({ outside, claimed, sums, signed }) {
  const pending = signed ? [] : outside.filter(p => !claimed.has(p) && sums.has(p));
  const uncovered = outside.filter(p => !claimed.has(p) && !pending.includes(p));
  if (uncovered.length) {
    throw new Error(signed
      ? 'verify page: this tree is signed and the signature does not cover ' + uncovered.join(', ')
      : 'verify page: no category for ' + uncovered.join(', '));
  }
  return { pending, uncovered };
}
const OUTSIDE = (() => {
  const served = servedPaths();
  const signed = new Set(M.files.map(f => (typeof f === 'string' ? f : f.path)));
  const outside = served.filter(p => !signed.has(p));
  const pick = pred => outside.filter(pred);
  const structural = pick(p => STRUCTURAL.includes(p));
  const proofMaterial = pick(p => p.startsWith('proof/examples/') || PROOF_EXTRA.includes(p));
  const source = pick(p => SOURCE_DIRS.some(d => p.startsWith(d + '/')) || SOURCE_FILES.includes(p));
  const root = pick(p => ROOT_FILES.includes(p));
  const claimed = new Set([].concat(structural, proofMaterial, source, root));
  // A file this tree publishes that the last signature does not cover yet: a page or a script added
  // after the previous release. It is in SHA256SUMS.txt and the next signing covers it, so on a tree
  // that is still unsigned it is named as pending rather than dropped from the counts. On a tree the
  // signature does cover, the same file is a failure: outsideResidual decides, from the tree's own
  // state, and this comment is not the rule. Nothing is listed by hand either way: the moment the file
  // joins the signed set it stops being outside and the line goes with it.
  const sums = new Set(fs.readFileSync('SHA256SUMS.txt', 'utf8')
    .split('\n').filter(l => l && !l.startsWith('#')).map(l => l.split(/\s+/)[1]));
  const { pending } = outsideResidual({ outside, claimed, sums, signed: signedForThisVersion });
  return { served, signed, outside, structural, proofMaterial, source, root, pending };
})();
const joinAr = a => (a.length < 2 ? a.join('') : a.slice(0, -1).join('، و') + '، و' + a[a.length - 1]);
const joinEn = a => (a.length < 2 ? a.join('') : a.slice(0, -1).join(', ') + ' and ' + a[a.length - 1]);
// The one list item that only exists before a release is signed: the files this tree publishes that
// the last signature does not cover. Built here, outside the page template, so the template stays a
// template. It disappears on its own once those files join the signed set, and outsideResidual throws
// instead if a signed tree ever finds one.
//
// It is a kept region, not a keyed sentence, for the reason the i18n layer has that marker at all: this
// item changes at the signature, and the rebuild after signing would otherwise leave i18n/en.json and
// i18n/ar.json different from the bytes that were signed, which is the failure v1.29.44 was. The pair
// inside is switched by the language CSS like any other, and verify.html is outside the signed set, so
// the item is free to change there.
const PENDING_LI = !OUTSIDE.pending.length ? '' : '<!--i18n-keep--><li>' + B(
  '<b>منشور في هذا الشجر ولم يغطّه التوقيع بعد، ' + OUTSIDE.pending.length + ':</b> ' +
  joinAr(OUTSIDE.pending.map(p => '<code dir="ltr">' + p + '</code>')) +
  '. أُضيف بعد الإصدار الموقّع الأخير، فهو في قائمة البصمات المنشورة، والتوقيع القادم يغطيه؛ وحتى ذلك الحين لا تصادق عليه هذه الصفحة.',
  '<b>Published in this tree and not covered by the last signature yet, ' + OUTSIDE.pending.length + ':</b> ' +
  joinEn(OUTSIDE.pending.map(p => '<code dir="ltr">' + p + '</code>')) +
  '. Added after the last signed release, so it is in the published hash list and the next signing covers it; until then this page does not vouch for it.') + '</li><!--/i18n-keep-->';
const srcCount = d => OUTSIDE.source.filter(p => p.startsWith(d + '/')).length;
const exampleCount = OUTSIDE.proofMaterial.filter(p => p.startsWith('proof/examples/')).length;
const bundle = fs.readFileSync('vendor/noble/tahsin-dsa.bundle.js', 'utf8');
// The verify bundle ships as a release asset, not as a file on this site: the site path 404s, so the
// sentence that used to point at "verify-bundle.json" was retired instead of fixed. It comes back here
// against the release asset, built from the release this page covers, so it follows the release and
// cannot drift the way the install documents' URLs did.
// The URL names the release this tree builds, which is the release being signed. It must not be
// taken from the signature: proof.yml generates the pages before the sign step and rebuilds them
// after it, so a sentence that changes at the signature rewrites i18n/en.json and i18n/ar.json,
// both inside the signed set, after they were signed, and the flow refuses the tree (v1.29.44).
const BUNDLE_URL = 'https://github.com/tahsin-pqc/tahsin/releases/download/v' + TREE + '/verify-bundle.json';

const body = [
  `<section class="card" id="sealcard"><h2>${B('الختم', 'The seal')}</h2>
<div class="stage">
<div class="sealbox">${seal(M.files.length)}</div>
<div class="panel">
<p>${B('كل جزء هو ملف واحد ينشره هذا الإصدار، ولا يُغلق الختم إلا بعد أن تُحسب بصمة ذلك الملف هنا، في متصفحك.', 'Each segment is one file this release publishes. It closes only when that file has actually been hashed here, in your browser.')}</p>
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
<summary>${B('أو الصق نص ملف أو بصمته', "Or paste a file's text or its hash")}</summary>
<div class="altbody">
<label class="lbl2" for="paste">${B('الصق محتوى ملف منشور، ويُحسب كما هو', 'Paste the contents of a published file, hashed as pasted')}</label>
<textarea id="paste" rows="4" dir="ltr" spellcheck="false" placeholder="<!doctype html>…"></textarea>
<button id="pasteGo" type="button">${B('تحقّق من النص', 'Check the text')}</button> <span id="pasteOut" class="out" aria-live="polite"></span>
<label class="lbl2" for="hashIn">${B('أو الصق بصمة SHA-256 كما هي (64 حرفًا)', 'Or paste a SHA-256 hash (64 hex characters)')}</label>
<input id="hashIn" dir="ltr" spellcheck="false" placeholder="3d36affb…">
<button id="hashGo" type="button">${B('تحقّق من البصمة', 'Check the hash')}</button> <span id="hashOut" class="out" aria-live="polite"></span>
<p class="hint">${B('اللصق بديل كامل: افتح «التحقّق بالنسخ واللصق» أدناه والصق نص ملف أو بصمته، فيُقارن بقائمة هذه النسخة الموقّعة.', 'Pasting is a full alternative: open “check by copying and pasting” below and paste a file\'s text or its hash; it is compared with this release\'s signed manifest.')}</p>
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
</ul>
${P('أسرع طريق: نزّل <a href="' + BUNDLE_URL + '" download>verify-bundle.json</a> من صفحة الإصدار، وهو ملف واحد يحمل كل الملفات المنشورة. أعطه الصفحة فتفحص كل مدخل فيه مقابل القائمة الموقّعة، وتسمّي أي ملف ناقص أو زائد، ولا تُغلق الختم إلا إذا طابق العدد والمسارات والبصمات. الملف كبير (عشرات الميغابايت)، فعلى شبكة الجوال استعمل واي فاي أو أعطِ الصفحة ملفات قليلة بدل ذلك.', 'Fastest route: download <a href="' + BUNDLE_URL + '" download>verify-bundle.json</a> from the release page, one file that holds every published file. Hand it to the page and it checks each entry against the signed list, names any file that is missing or extra, and closes the seal only when the count, the paths and the hashes all match. It is large (tens of megabytes), so on a mobile connection use Wi-Fi, or hand the page a few files instead.')}
</section>`,
  `<section class="card" id="outside"><h2>${B('ما هو خارج المجموعة الموقّعة', 'What is outside the signed set')}</h2>
${P('المجموعة الموقّعة هي الصفحات المنشورة والشيفرات والأنماط التي تحمّلها، وملفات الخطوط العشرة وأيقونات الموقع، والوحدة التي تعمل عليها الأداة، وكل ملف تحت vendor/، وهي ما تعدّه هذه الصفحة. والموقع يخدم غيرها، وهذه هي، ولماذا هي خارجه:', 'The signed set is the published pages, the scripts and stylesheets they load, the ten font files and the site icons, the module the tool runs, and every file under vendor/, the ones this page counts. The site serves other files too; these are they, and why they are outside it:')}
<p class="muted">${B('عدد الملفات في مجموعة الإصدار', 'files in the release set')}: <b dir="ltr">${M.files.length}</b></p>
<p class="muted">${B('ما يخدمه الموقع','files the site serves')}: <b dir="ltr">${OUTSIDE.served.length}</b> · ${B('في المجموعة الموقّعة','in the signed set')}: <b dir="ltr">${OUTSIDE.signed.size}</b> · ${B('خارجها','outside it')}: <b dir="ltr">${OUTSIDE.outside.length}</b></p>
${P('العدد. الأعداد أعلاه تُحسب عند بناء هذه الصفحة، من القائمة الموقّعة التي بجانبها ومن المسارات التي ينشرها هذا المستودع، فلا تُكتب هنا بيد، ولا تتخلّف عن الشجرة.', 'The count. The numbers above are computed when this page is built, from the signed manifest beside it and the paths this repository publishes, so they move with the tree instead of being typed here.')}
<ul>
<li>${B(`<b>خارج المجموعة بالبنية لا بالإغفال، ${OUTSIDE.structural.length}:</b> <code dir="ltr">verify.html</code>، فالصفحة لا تحسب بصمة نفسها؛ و<code dir="ltr">proof/manifest.json</code> و<code dir="ltr">proof/signature.json</code> و<code dir="ltr">proof/public-key.json</code> و<code dir="ltr">proof/log.jsonl</code>، فالقائمة لا تحمل بصمة نفسها، والتوقيع والسجل هما ما تتحقق منه الصفحة؛ و<code dir="ltr">tahsin.cdx.json</code>، وهي قائمة مكوّنات البرمجيات التي يبنيها هذا الشجر عند القطع، والإصدار يرفق البايتات نفسها بهذا الاسم، فما ينزّله القارئ هو ما يخدمه الموقع؛ ومسح سير عمل سلسلة التوريد الخاص به يُرفق بجانبه باسم <code dir="ltr">tahsin-build.cdx.json</code>.`, `<b>Outside the signed set by structure, not by omission, ${OUTSIDE.structural.length}:</b> <code dir="ltr">verify.html</code>, because a page cannot hash its own bytes; <code dir="ltr">proof/manifest.json</code>, <code dir="ltr">proof/signature.json</code>, <code dir="ltr">proof/public-key.json</code> and <code dir="ltr">proof/log.jsonl</code>, because the list cannot carry its own hash and the signature and the log are what the page checks against; and <code dir="ltr">tahsin.cdx.json</code>, the software bill of materials this tree builds when the release is cut: the release attaches those same bytes under that name, so what a reader downloads is the file the site serves; its supply-chain workflow's own syft scan is attached beside it as <code dir="ltr">tahsin-build.cdx.json</code>.`)}</li>
<li>${B(`<b>مواد الإثبات، ${OUTSIDE.proofMaterial.length}:</b> <code dir="ltr">proof/examples/</code> (${exampleCount}) تُظهر شكل الالتزام والإفصاح وتوقيعهما، ليقرأ القارئ الشكل، لا ليُصدّق ملفًا بعينه؛ و<code dir="ltr">proof/message.txt</code> و<code dir="ltr">proof/public-key.pem</code> و<code dir="ltr">proof/signature.b64</code>، وهي البايتات التي وُقّعت، والمفتاح، والتوقيع، بالصيغ التي تقرأها أداة قياسية، بينما تتحقق هذه الصفحة من صورتها JSON.`, `<b>The proof material, ${OUTSIDE.proofMaterial.length}:</b> the ${exampleCount} files under <code dir="ltr">proof/examples/</code>, which show the shape of a commitment and a disclosure and their signature, there to show the form, not to vouch for any one file; and <code dir="ltr">proof/message.txt</code>, <code dir="ltr">proof/public-key.pem</code> and <code dir="ltr">proof/signature.b64</code>, the bytes that were signed, the key, and the signature in the formats a standard tool reads, while this page checks their JSON forms.`)}</li>
<li>${B(`<b>المصدر والتوثيق والبيانات، ${OUTSIDE.source.length}:</b> ${joinAr([].concat(SOURCE_DIRS.map(d => `<code dir="ltr">${d}/</code> (${srcCount(d)})`), SOURCE_FILES.map(f => `<code dir="ltr">${f}</code>`)))}. تُخدم لأن الموقع يُنشر من جذر المستودع؛ أما <code dir="ltr">style.css</code> و<code dir="ltr">ui.css</code> و<code dir="ltr">cli.js</code> و<code dir="ltr">scripts/</code> و<code dir="ltr">tests/</code> فمستبعدة في <code dir="ltr">_config.yml</code> ولا تُخدم أصلًا.`, `<b>Source, documentation and data, ${OUTSIDE.source.length}:</b> ${joinEn([].concat(SOURCE_DIRS.map(d => `<code dir="ltr">${d}/</code> (${srcCount(d)})`), SOURCE_FILES.map(f => `<code dir="ltr">${f}</code>`)))}. They are served because the site is published from the repository root; <code dir="ltr">style.css</code>, <code dir="ltr">ui.css</code>, <code dir="ltr">cli.js</code>, <code dir="ltr">scripts/</code> and <code dir="ltr">tests/</code> are excluded in <code dir="ltr">_config.yml</code> and are not served at all.`)}</li>
<li>${B(`<b>ملفات في جذر المستودع، ${OUTSIDE.root.length}:</b> <code dir="ltr">robots.txt</code> و<code dir="ltr">favicon.ico</code> و<code dir="ltr">README.md</code> و<code dir="ltr">LICENSE</code> و<code dir="ltr">AUTHORS</code> و<code dir="ltr">CODE_OF_CONDUCT.md</code> و<code dir="ltr">CONTRIBUTING.md</code> و<code dir="ltr">SECURITY.md</code> و<code dir="ltr">SECURITY-ADVISORY-2026-01-local-tls-key.md</code> و<code dir="ltr">VENDORED.md</code> و<code dir="ltr">classify.wasm</code> و<code dir="ltr">sample-cbom.json</code> و<code dir="ltr">sample-scan.txt</code>. و<code dir="ltr">robots.txt</code> يعلن سياسة الزحف ويشير إلى <code dir="ltr">sitemap.xml</code>، و<code dir="ltr">favicon.ico</code> أيقونة يطلبها العميل باسمها حين يتجاهل روابط الصفحة. والنموذجان الآخران مثالان، لا ملفان يستعملهما الموقع.`, `<b>Files at the repository root, ${OUTSIDE.root.length}:</b> <code dir="ltr">robots.txt</code>, <code dir="ltr">favicon.ico</code>, <code dir="ltr">README.md</code>, <code dir="ltr">LICENSE</code>, <code dir="ltr">AUTHORS</code>, <code dir="ltr">CODE_OF_CONDUCT.md</code>, <code dir="ltr">CONTRIBUTING.md</code>, <code dir="ltr">SECURITY.md</code>, <code dir="ltr">SECURITY-ADVISORY-2026-01-local-tls-key.md</code>, <code dir="ltr">VENDORED.md</code>, <code dir="ltr">classify.wasm</code>, <code dir="ltr">sample-cbom.json</code> and <code dir="ltr">sample-scan.txt</code>. <code dir="ltr">robots.txt</code> states the crawler policy and points at the sitemap, and <code dir="ltr">favicon.ico</code> is the icon a client asks for by name when it ignores the links the page declares. The last two are samples, not files the site uses.`)}</li>
${PENDING_LI}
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
  signedForThisVersion,
  // The card's own lists, so a test can hold the numbers it prints to the files they count.
  outsideSets: OUTSIDE,
  // And the decision behind the pending category, so a test can hold both halves of it: named on an
  // unsigned tree, refused on a signed one.
  outsideResidual,
  icon: '<svg viewBox="0 0 24 24" width="26" height="26" fill="none" stroke="#ff9a5a" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="10" r="6"/><path d="M9 15.5 8 22l4-2 4 2-1-6.5"/></svg>',
  body,
  script,
};
