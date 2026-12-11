// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Builds commitment.html and disclosure.html. Usage: node commit-build.js
// The style block is copied from dashboard.html so both pages match it. The menu and the footer come
// from nav.js, the same source every other page renders them from, so the language layer keys them
// once and these two pages cannot drift from the rest of the site.
// commit-core.js and commit-ui.js are inlined unchanged; csp.js adds the script hashes.
const fs = require('fs'), path = require('path'), addCsp = require('./csp.js');
const { execFileSync } = require('child_process');
const rd = f => fs.readFileSync(path.join(__dirname, f), 'utf8');
const dash = rd('dashboard.html');
const between = (s, a, b) => { const i = s.indexOf(a); return s.slice(i + a.length, s.indexOf(b, i + a.length)); };
const baseCss = (() => { const i = dash.indexOf('<style>'), j = dash.indexOf('</style>'); return i >= 0 && j > i ? dash.slice(i + 7, j) : ''; })();
const { navHtml, footerHtml } = require('./nav.js');
const extraCss = rd('commit-page.css');
const core = rd('commit-core.js'), ui = rd('commit-ui.js');
const MAX_RECORDS = require('./commit-core.js').MAX_RECORDS; // the prose below prints this, not a typed number

const T = (ar, en) => '<span class="ar">' + ar + '</span><span class="en">' + en + '</span>';
const toc = items => '<aside class="toc"><b>' + T('في هذه الصفحة', 'On this page') + '</b>' + items.map(i => '<a href="#' + i[0] + '">' + T(i[1], i[2]) + '</a>').join('') + '</aside>';
const sib = (href, ar, en, dar, den) => '<a class="sibling" href="' + href + '"><span><b>' + T(ar, en) + '</b><small>' + T(dar, den) + '</small></span><i aria-hidden="true">' + T('←', '→') + '</i></a>';

const limitsCard = `<section class="card" id="limits"><h2>${T('الافتراضات وما لا تفعله', 'Assumptions and what this does not do')}</h2><ul>
<li>${T('<b>سجلاتك كما لصقتها.</b> الأداة لا تتحقق من أنها صحيحة أو كاملة أو حديثة.', '<b>Your records, as pasted.</b> The tool does not check that they are true, complete or current.')}</li>
<li>${T('<b>التجزئة:</b> SHA-256 من WebCrypto في متصفحك، بفصل نطاقات بين الأوراق (0x00) والعقد (0x01) وربط عدد السجلات بالجذر (0x02). لكل سجل ملح عشوائي من 16 بايت، فلا يمكن تخمين سجل قصير من بصمته. ملف الأملاح هو <b>الحزمة الخاصة</b>: بدونه لا يستطيع أحد، ولا أنت، إصدار دليل.', '<b>Hashing:</b> SHA-256 from your browser\'s WebCrypto, with separate prefixes for leaves (0x00), nodes (0x01) and the record count bound into the root (0x02). Each record has a random 16-byte salt, so a short record cannot be guessed from its hash. The salts live in the <b>private bundle</b>: without it nobody, you included, can issue a proof.')}</li>
<li>${T('<b>توقيعان على نفس البايتات:</b> ECDSA على P-256، ومعه ML-DSA-65 (FIPS 204) وهو توقيع مقاوم للكمّ. مفتاح ML-DSA يُولَّد في هذه الصفحة ولا يُرسل ولا يُحفظ. التوقيع يثبت أن حامل المفتاح وقّع هذه البايتات، لا من هو. مكتبة ML-DSA مفتوحة المصدر وقابلة للتدقيق، ولم تخضع لتدقيق طرف ثالث مستقل. الجذر نفسه يعتمد على SHA-256 فقط.', '<b>Two signatures over the same bytes:</b> ECDSA on P-256, and ML-DSA-65 (FIPS 204), which is post-quantum. The ML-DSA key is generated in this page, never sent and never stored. A signature shows that a key holder signed these bytes, not who that is. The ML-DSA library is open source and auditable; it has not had an independent third-party audit. The root itself relies on SHA-256 only.')}</li>
<li>${T('<b>التاريخ</b> في الالتزام هو ساعة جهازك. لم يشهد عليه أحد، والتوقيع لا يثبت متى وُقّع. قارن معرّف المفتاح عبر قناة تثق بها.', '<b>The date</b> in the commitment is your device clock. Nobody witnessed it, and the signature does not prove when it was signed. Compare the key ID over a channel you trust.')}</li>
<li>${T('<b>الأعداد المجمّعة</b> موقّعة مع الجذر لكن الجذر لا يثبتها: لا يستطيع إثباتها إلا من يرى كل السجلات. وأي مجموعة أقل من 3 قد تدل على أصل بعينه.', '<b>Aggregate counts</b> are signed with the root but the root does not prove them: only someone who sees every record could. A group smaller than 3 can point at one asset.')}</li>
<li>${T('<b>ليس تدقيقًا ولا شهادة ولا دليل امتثال ولا ختمًا زمنيًا.</b> هو التزام تشفيري بقائمة وتوقيع عليه، لا أكثر.', '<b>This is not an audit, a certification, compliance evidence or a trusted timestamp.</b> It is a cryptographic commitment to a list and a signature on it, nothing more.')}</li>
<li>${T('<b>لا شيء يُحفظ.</b> السجلات والمفاتيح تبقى في ذاكرة هذه الصفحة فقط وتختفي بإغلاقها. يتذكر المتصفح اختيار اللغة فقط. لا طلبات شبكة، ولا رفع، ولا حساب.', '<b>Nothing is stored.</b> Records and keys stay in this page\'s memory and are gone when you close it. The browser remembers the language choice only. No network requests, no upload, no account.')}</li>
</ul></section>`;

const head = (file, ar, en, desc, ddesc) => `<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="author" content="Osama Mohamed"><title>${ar} | تحصين</title>
<meta name="description" content="${desc}"><link rel="canonical" href="https://tahsin-pqc.github.io/tahsin/${file}"><link rel="icon" href="favicon.svg" type="image/svg+xml"><link rel="icon" href="favicon-32.png" sizes="32x32" type="image/png"><link rel="icon" href="favicon.ico" sizes="any" type="image/x-icon"><link rel="apple-touch-icon" href="apple-touch-icon.png"><meta name="theme-color" content="#0b1626">
<meta property="og:type" content="website"><meta property="og:site_name" content="Tahsin | تحصين"><meta property="og:title" content="${en} | Tahsin · ${ar} | تحصين"><meta property="og:description" content="${desc} ${ddesc}"><meta property="og:url" content="https://tahsin-pqc.github.io/tahsin/${file}"><meta property="og:image" content="https://tahsin-pqc.github.io/tahsin/og.png"><meta property="og:image:width" content="1200"><meta property="og:image:height" content="630"><meta property="og:image:alt" content="Tahsin | تحصين: post-quantum cryptography readiness tool"><meta property="og:locale" content="ar_AR"><meta property="og:locale:alternate" content="en_US">
<meta name="twitter:card" content="summary_large_image"><meta name="twitter:title" content="${en} | Tahsin · ${ar} | تحصين"><meta name="twitter:description" content="${desc} ${ddesc}"><meta name="twitter:image" content="https://tahsin-pqc.github.io/tahsin/og.png">
<link rel="stylesheet" href="fonts/fonts.css" integrity="sha384-RzNiu+JLTNuD87ZVy7OEb1UXRORvNHq3Vw/3wWbt2AAmmeDlkBwQSNWi03FTglK7">
<style>${baseCss}${extraCss}</style></head><body data-lang="ar" data-t-ar="${ar} | تحصين" data-t-en="${en} | Tahsin">
${navHtml(file)}`;
const hero = (icon, ar, en, dar, den) => `<header class="hero"><div class="wrap"><div class="ic" aria-hidden="true">${icon}</div><h1>${T(ar, en)}</h1><p>${T(dar, den)}</p></div></header>`;
const svg = p => '<svg viewBox="0 0 24 24" width="26" height="26" fill="none" stroke="#ff9a5a" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">' + p + '</svg>';
const icoTree = svg('<circle cx="12" cy="4.5" r="2"/><circle cx="6" cy="12" r="2"/><circle cx="18" cy="12" r="2"/><circle cx="3.5" cy="19.5" r="1.8"/><circle cx="8.5" cy="19.5" r="1.8"/><path d="M11 6.2 7 10.3M13 6.2l4 4.1M5 13.8l-1 4M7 13.8l1 4"/>');
const icoEye = svg('<path d="M2 12s3.6-6.5 10-6.5S22 12 22 12s-3.6 6.5-10 6.5S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>');
const pqBundle = rd('vendor/noble/tahsin-dsa.bundle.js'), pqsign = rd('pqsign.js');
// The ML-DSA code is inlined for the same reason as everything else here: the pages make no network
// request and the CSP pins each inline script by hash. It is the same bundle /verify uses.
// The language switch is the shared one from the runtime i18n-lib.js inlines into <head>; these pages
// no longer carry a private copy of it.
// The print helper, inlined here rather than loaded from print-input.js: a signing page must load no
// external script, so the file cannot be shared with it. The block is copied out of print-input.js at
// build time, so these two pages cannot drift from it; tests/print-inline.test.js checks the pages that
// are hand-written and have to carry their own copy.
const PRINT_INLINE = (() => {
  const B = '/* print-input-inline:begin */', E = '/* print-input-inline:end */';
  const src = rd('print-input.js'), i = src.indexOf(B), j = src.indexOf(E);
  if (i < 0 || j < i) throw new Error('print-input.js: no marked block to inline');
  return src.slice(i, j + E.length);
})();
const tail = (js) => `<script>${pqBundle}</script><script>${pqsign}</script><script>${core}</script><script>${ui}\n${js}</script><script>${PRINT_INLINE}</script></body></html>`;
const cryptoErr = '<div id="cryptoerr" class="msg err" hidden></div>';

// ---------------- Signed commitment ----------------
const commitment = head('commitment.html', 'الالتزام الموقّع', 'Signed commitment',
  'Build a Merkle tree over your asset records in the browser, publish only the root and counts, and sign the root with a key you hold. No records leave the browser.',
  'ابنِ شجرة Merkle على سجلات أصولك في المتصفح، وانشر الجذر والأعداد فقط، ووقّع الجذر بمفتاح تملكه. لا تغادر السجلات متصفحك.') +
  hero(icoTree, 'الالتزام الموقّع', 'Signed commitment', 'التزم بقائمة أصولك دون نشرها: تُنشر بصمة واحدة (الجذر) وأعداد مجمّعة، وتوقّعها بمفتاحك. كل شيء يجري في متصفحك.', 'Commit to your asset list without publishing it: you publish one fingerprint (the root) and aggregate counts, and sign it with your own key. Everything happens in your browser.') +
  `<div class="wrap layout">${toc([['what', 'ما الذي يحدث', 'What happens'], ['records', '1 · السجلات', '1 · Records'], ['treecard', '2 · الالتزام', '2 · Commitment'], ['signcard', '3 · التوقيع', '3 · Sign'], ['check', '4 · تحقق من ملف', '4 · Check a file'], ['limits', 'الافتراضات', 'Assumptions']])}<main id="main">
<section class="card" id="what"><h2>${T('ما الذي يحدث', 'What happens')}</h2>${cryptoErr}
<ul><li>${T('تضع سجلات أصولك (CSV أو JSON). تُبنى <b>شجرة Merkle</b> هنا في الصفحة: بصمة لكل سجل، ثم بصمة لكل زوج، حتى جذر واحد من 64 خانة.', 'You provide your asset records (CSV or JSON). A <b>Merkle tree</b> is built here in the page: a hash for each record, then a hash for each pair, up to one 64-character root.')}</li>
<li>${T('<b>ما تنشره:</b> الجذر، وعدد السجلات، وأعدادًا مجمّعة تختارها (مثل عدد الأصول لكل أولوية)، وتوقيعك على ذلك. <b>ما لا يُنشر:</b> أي سجل.', '<b>What you publish:</b> the root, the record count, aggregate counts you pick (for example assets per priority), and your signature on them. <b>What you do not publish:</b> any record.')}</li>
<li>${T('بعد ذلك تستطيع في <a href="disclosure.html">الإفصاح الانتقائي</a> أن تثبت أصلًا واحدًا أمام هذا الجذر دون كشف الباقي.', 'Later, in <a href="disclosure.html">Selective disclosure</a>, you can prove one asset against this root without revealing the rest.')}</li></ul></section>
<section class="card" id="records"><h2>${T('1 · السجلات', '1 · Records')}</h2>
<p>${T('الصق السجلات أو افتح ملفًا. CSV بصف عناوين، أو JSON مصفوفة كائنات. يُقصّ النص ويُطبَّع إلى Unicode NFC، وتُحذف الصفوف الفارغة والمكررة. الحد الأقصى ' + MAX_RECORDS.toLocaleString('en-US') + ' سجل.', 'Paste records or open a file. CSV with a header row, or a JSON array of objects. Text is trimmed and normalised to Unicode NFC; empty and duplicate rows are dropped. Limit: ' + MAX_RECORDS.toLocaleString('en-US') + ' records.')}</p>
<span class="sample" id="samplenote" hidden>${T('بيانات نموذجية للتجربة، ليست جردًا حقيقيًا لأحد.', 'Sample data for trying the tool, not a real inventory.')}</span>
<label class="fl" for="inp">${T('السجلات', 'Records')}</label><textarea id="inp" class="in" rows="9" dir="ltr" spellcheck="false" placeholder="asset,algorithm,priority&#10;host-1.example,RSA-2048,P1"></textarea>
<div class="row"><label class="qb ghost filebtn" for="file">${T('فتح ملف…', 'Open a file…')}</label><input id="file" type="file" accept=".csv,.json,.txt,.tsv,text/csv,application/json,text/plain" class="vh"><button class="qb ghost" id="sample" type="button">${T('تحميل بيانات نموذجية', 'Load sample data')}</button></div>
<div id="pstat" class="msg" hidden></div>
<div class="fgrp"><b>${T('الأعداد المجمّعة المنشورة', 'Aggregate counts to publish')}</b><p class="muted">${T('اختر الحقول التي يُنشر عدد القيم فيها. الحقول التي لكل سجل فيها قيمة مختلفة لا تظهر هنا.', 'Pick the fields whose value counts get published. Fields where every record differs are not offered.')}</p><div id="fields" class="fields"></div></div>
<label class="fl" for="label">${T('تسمية (اختيارية، تُنشر كما هي)', 'Label (optional, published as typed)')}</label><input id="label" type="text" class="in" maxlength="120" dir="auto" autocomplete="off">
<div class="row"><button class="qb" id="build" type="button" disabled>${T('ابنِ الشجرة', 'Build the tree')}</button></div></section>
<section class="card" id="treecard" hidden><h2>${T('2 · الالتزام', '2 · The commitment')}</h2>
<div class="kpis"><div class="kpi"><span class="k">${T('السجلات', 'Records')}</span><b id="k_n">0</b><span class="u">${T('أوراق الشجرة', 'leaves in the tree')}</span></div><div class="kpi"><span class="k">${T('ارتفاع الشجرة', 'Tree height')}</span><b id="k_h">0</b><span class="u">${T('أقصى عدد خطوات في الدليل', 'most steps in a proof')}</span></div><div class="kpi hot"><span class="k">SHA-256</span><b dir="ltr">256-bit</b><span class="u">${T('طول الجذر', 'root length')}</span></div></div>
<b>${T('الجذر (هذا ما تنشره)', 'Root (this is what you publish)')}</b><div class="hash" id="root" dir="ltr"></div>
<div id="agg"></div><div id="small" class="msg warn" hidden>${T('بعض المجموعات أقل من 3 سجلات، وقد تدل على أصل بعينه. فكّر قبل نشرها.', 'Some groups have fewer than 3 records and can point at one asset. Think before publishing them.')}</div></section>
<section class="card" id="signcard" hidden><h2>${T('3 · التوقيع', '3 · Sign the root')}</h2>
<p>${T('التوقيع ينفَّذ داخل المتصفح: ECDSA على P-256، ومعه ML-DSA-65 المقاوم للكمّ على البايتات نفسها. المفتاحان لا يُرسلان ولا يُحفظان.', 'Signing happens inside the browser: ECDSA on P-256, plus ML-DSA-65, which is post-quantum, over the same bytes. Neither key is sent or stored.')}</p>
<div class="radios"><label class="chk"><input type="radio" name="km" value="gen" checked> ${T('أنشئ مفتاحًا جديدًا الآن', 'Generate a new key now')}</label><label class="chk"><input type="radio" name="km" value="own"> ${T('استخدم مفتاحًا أملكه', 'Use a key I hold')}</label></div>
<div id="own" hidden><label class="fl" for="keyin">${T('مفتاح P-256 خاص: PKCS#8 PEM أو JWK', 'P-256 private key: PKCS#8 PEM or JWK')}</label><textarea id="keyin" class="in" rows="5" dir="ltr" spellcheck="false" autocomplete="off" placeholder="-----BEGIN PRIVATE KEY-----"></textarea><p class="muted">${T('مثال لإنشائه: openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256. ألصقه هنا فقط على جهاز تثق به. يُفرَّغ الحقل بعد التوقيع.', 'To make one: <code>openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256</code>. Paste it only on a device you trust. The field is cleared after signing.')}</p></div>
<label class="chk"><input type="checkbox" id="pqon" checked> ${T('أضف توقيع ML-DSA-65 المقاوم للكمّ (FIPS 204)', 'Also sign with ML-DSA-65 (FIPS 204), a post-quantum signature')}</label>
<p class="muted">${T('مفتاح ML-DSA يُولَّد في هذه الصفحة أيضًا. معرّفه يظهر بعد التوقيع، ويمكنك تنزيل المفتاح للاحتفاظ به.', 'The ML-DSA key is generated in this page as well. Its ID is shown after signing, and you can download the key to keep it.')}</p>
<div class="row"><button class="qb" id="sign" type="button">${T('وقّع الجذر', 'Sign the root')}</button></div><div id="signmsg" class="msg" hidden></div>
<div id="signout" hidden><b>${T('معرّف المفتاح (SHA-256 للمفتاح العام)', 'Key ID (SHA-256 of the public key)')}</b><div class="hash" id="kid" dir="ltr"></div><p class="muted">${T('انشر هذا المعرّف عبر قناة موثوقة منفصلة، ليتحقق منه من يتلقى التزامك.', 'Publish this ID over a separate, trusted channel so recipients can check it.')}</p>
<div id="pqout" hidden><b>${T('معرّف مفتاح ML-DSA-65 (SHA-256 للمفتاح العام بصيغة DER)', 'ML-DSA-65 key ID (SHA-256 of the DER public key)')}</b><div class="hash" id="pqkid" dir="ltr"></div>
<p class="muted">${T('التوقيعان يغطيان البايتات نفسها، ومن يتحقق يحتاج أن ينجح عنده الاثنان. المفتاح العام بصيغة PEM يمكن تحميله بمكتبات OpenSSL وBouncyCastle وpython-cryptography.', 'Both signatures cover the same bytes, and a verifier needs both to pass. The public key is also offered as PEM, which OpenSSL, BouncyCastle and python-cryptography can load.')}</p>
<div class="row"><button class="qb ghost" id="dlpq" type="button">${T('تنزيل مفتاح ML-DSA', 'Download ML-DSA key')}</button><button class="qb ghost" id="dlart" type="button">${T('تنزيل للتحقق خارج المتصفح', 'Download for an outside verifier')}</button></div>
<p class="muted">${T('الزر الثاني ينزّل ثلاثة ملفات: البيان الموقّع، والتوقيع، والمفتاح العام. تحققنا من ترميز المفتاح والتوقيع بمكتبة OpenSSL مستقلة خارج هذا الموقع، والأمر التالي هو الطريق الموثّق في OpenSSL 3.5 أو أحدث:', 'The second button downloads three files: the signed statement, the signature and the public key. The encoding of that key and signature was checked with an independent OpenSSL library outside this site, and the command below is the documented route in OpenSSL 3.5 or later:')} <code dir="ltr">openssl pkeyutl -verify -in statement.bin -inkey public-key.pem -sigfile signature.bin</code></p></div>
<label class="fl" for="signedjson">${T('الالتزام الموقّع (هذا ما تنشره)', 'Signed commitment (this is what you publish)')}</label><textarea id="signedjson" class="in" rows="12" dir="ltr" readonly></textarea>
<div class="row"><button class="qb" id="dlc" type="button">${T('تنزيل الالتزام الموقّع', 'Download signed commitment')}</button><button class="qb ghost" id="cpc" type="button">${T('نسخ', 'Copy')}</button></div>
<div class="private"><b>${T('ملفات خاصة. لا تنشرها.', 'Private files. Do not publish them.')}</b><p>${T('<b>الحزمة الخاصة</b> فيها كل سجل وملحه، وتحتاجها لإصدار أي دليل لاحقًا. <b>المفتاح</b> يحتاجه من يريد التوقيع باسمك.', 'The <b>private bundle</b> holds every record and its salt, and you need it to issue any proof later. The <b>key</b> lets anyone sign as you.')}</p><div class="row"><button class="qb ghost" id="dlb" type="button">${T('تنزيل الحزمة الخاصة', 'Download private bundle')}</button><button class="qb ghost" id="dlkey" type="button" hidden>${T('تنزيل المفتاح الخاص (PEM)', 'Download private key (PEM)')}</button></div></div>
${sib('disclosure.html', 'التالي: الإفصاح الانتقائي', 'Next: Selective disclosure', 'أثبت أصلًا واحدًا أمام هذا الجذر.', 'Prove one asset against this root.')}</div></section>
<section class="card" id="check"><h2>${T('4 · تحقّق من التزام موقّع', '4 · Check a signed commitment')}</h2>
<p>${T('هذا ما يفعله من يتلقى التزامك، ولا يحتاج شيئًا غير الملف: لا سجلات، ولا مفاتيح، ولا شبكة. يفحص الشكل والاتساق الداخلي ومعرّف المفتاح والتوقيع، ويعرض البايتات الموقّعة بالضبط وبصمتها، وينزّل معها توقيعًا بصيغة DER ومفتاحًا عامًا بصيغة PEM لتتحقق منها بـ openssl خارج هذه الصفحة.', 'This is what a recipient does, and it needs nothing but the file: no records, no keys, no network. It checks the shape, the internal consistency, the key ID and the signature, shows the exact signed bytes and their fingerprint, and offers the signature as DER and the public key as PEM so they can be checked with openssl outside this page.')}</p>
<div class="row"><label class="qb ghost filebtn" for="kfile">${T('فتح ملف الالتزام…', 'Open commitment file…')}</label><input id="kfile" type="file" accept=".json,application/json,text/plain" class="vh"><span class="fname"><span class="ar">لم يتم اختيار ملف</span><span class="en">No file chosen</span></span></div>
<label class="fl" for="kdoc">${T('الالتزام الموقّع', 'Signed commitment')}</label><textarea id="kdoc" class="in" rows="8" dir="ltr" spellcheck="false"></textarea>
<label class="fl" for="kkid">${T('معرّف المفتاح المتوقع (اختياري، من قناة موثوقة)', 'Expected key ID (optional, from a trusted channel)')}</label><input id="kkid" type="text" class="in" dir="ltr" autocomplete="off" spellcheck="false">
<div class="row"><button class="qb" id="kgo" type="button">${T('تحقّق من الملف', 'Check the file')}</button><button class="qb ghost" id="kuse" type="button" hidden>${T('استخدم ما وقّعته للتو', 'Use what I just signed')}</button></div>
<div id="kmsg" class="msg" hidden></div><div id="kout" hidden></div></section>
${limitsCard}</main></div>` + footerHtml('commitment.html') + tail(rd('commit-page.js'));

// ---------------- Selective disclosure ----------------
const disclosure = head('disclosure.html', 'الإفصاح الانتقائي', 'Selective disclosure',
  'Prove one asset against a published root without revealing the rest of the tree, and check a proof against the root, all in the browser.',
  'أثبت أصلًا واحدًا أمام جذر منشور دون كشف بقية الشجرة، وتحقق من الدليل مقابل الجذر، كل ذلك في المتصفح.') +
  hero(icoEye, 'الإفصاح الانتقائي', 'Selective disclosure', 'أثبت أن أصلًا واحدًا ضمن ما التزمتَ به دون كشف الباقي، وليتحقق الطرف الآخر منه مقابل الجذر المنشور.', 'Prove that one asset was among what you committed to, without revealing the rest, and let the other side check it against the published root.') +
  `<div class="wrap layout">${toc([['what', 'ما الذي يحدث', 'What happens'], ['prove', '1 · أثبت أصلًا', '1 · Prove an asset'], ['verifycard', '2 · تحقق من دليل', '2 · Check a proof'], ['limits', 'الافتراضات', 'Assumptions']])}<main id="main">
<section class="card" id="what"><h2>${T('ما الذي يحدث', 'What happens')}</h2>${cryptoErr}
<ul><li>${T('الدليل هو السجل المكشوف وملحه وعدد من البصمات (واحدة لكل مستوى من الشجرة). من يملك الجذر المنشور يعيد حساب الطريق من السجل إلى الجذر.', 'A proof is the disclosed record, its salt and a short list of hashes (one per level of the tree). Whoever holds the published root recomputes the path from the record up to the root.')}</li>
<li>${T('<b>يكشف الدليل:</b> السجل المختار كاملًا، والعدد الكلي للسجلات، وموضعه في الشجرة. <b>لا يكشف:</b> أي سجل آخر. البصمات المرفقة مملّحة، فلا يمكن تخمين السجلات المجاورة منها.', '<b>A proof reveals:</b> the chosen record in full, the total record count, and its position in the tree. <b>It does not reveal:</b> any other record. The attached hashes are salted, so neighbouring records cannot be guessed from them.')}</li>
<li>${T('تحتاج <b>الحزمة الخاصة</b> من <a href="commitment.html">الالتزام الموقّع</a> لإصدار دليل. فحص الدليل (القسم 2) لا يحتاج إلا إلى الدليل والجذر.', 'To issue a proof you need the <b>private bundle</b> from <a href="commitment.html">Signed commitment</a>. Checking a proof (section 2) needs only the proof and the root.')}</li></ul></section>
<section class="card" id="prove"><h2>${T('1 · أثبت أصلًا', '1 · Prove one asset')}</h2>
<p>${T('افتح ملف الحزمة الخاصة (tahsin-commitment-private.json). تُعاد الشجرة وتُقارن بالجذر المكتوب.', 'Open the private bundle file (tahsin-commitment-private.json). The tree is rebuilt and compared with the root written in it.')}</p>
<div class="row"><label class="qb ghost filebtn" for="bfile">${T('فتح الحزمة الخاصة…', 'Open private bundle…')}</label><input id="bfile" type="file" accept=".json,application/json,text/plain" class="vh"><span class="fname"><span class="ar">لم يتم اختيار ملف</span><span class="en">No file chosen</span></span></div>
<details class="gd"><summary>${T('أو الصق محتواها', 'Or paste its contents')}</summary><textarea id="bin" class="in" rows="6" dir="ltr" spellcheck="false" aria-label="محتوى الحزمة الخاصة، ملصوقًا / pasted private bundle contents"></textarea><div class="row"><button class="qb ghost" id="bload" type="button">${T('حمّل', 'Load')}</button></div></details>
<div id="bmsg" class="msg" hidden></div>
<div id="pick" hidden><div class="kpis"><div class="kpi"><span class="k">${T('السجلات', 'Records')}</span><b id="b_n">0</b></div></div><b>${T('الجذر المعاد حسابه', 'Recomputed root')}</b><div class="hash" id="b_root" dir="ltr"></div>
<label class="fl" for="q">${T('ابحث عن الأصل', 'Find the asset')}</label><input id="q" type="text" class="in" dir="ltr" autocomplete="off"><div class="muted" id="lcount"></div>
<label class="fl" for="sel">${T('اختر أصلًا واحدًا', 'Choose one asset')}</label><select id="sel" class="in" size="6" dir="ltr"></select>
<b>${T('هذا ما سيُكشف', 'This is what will be disclosed')}</b><pre class="code" id="recshow" dir="ltr"></pre>
<div class="row"><button class="qb" id="mk" type="button">${T('أنشئ الدليل', 'Make the proof')}</button></div><div id="pmsg" class="msg" hidden></div>
<div id="proofout" hidden><div class="kpis"><div class="kpi"><span class="k">${T('خطوات الدليل', 'Proof steps')}</span><b id="p_len">0</b></div><div class="kpi"><span class="k">${T('العدد الكلي المكشوف', 'Total count disclosed')}</span><b id="p_n">0</b></div></div>
<label class="fl" for="proofjson">${T('الدليل (هذا ما ترسله)', 'Proof (this is what you send)')}</label><textarea id="proofjson" class="in" rows="12" dir="ltr" readonly></textarea>
<div class="row"><button class="qb" id="dlp" type="button">${T('تنزيل الدليل', 'Download proof')}</button><button class="qb ghost" id="cpp" type="button">${T('نسخ', 'Copy')}</button><button class="qb ghost" id="usep" type="button">${T('جرّبه في القسم 2', 'Try it in section 2')}</button></div>
<p class="muted">${T('أرسل مع الدليل الالتزام الموقّع المنشور ليتحقق المستلم من التوقيع أيضًا. لا ترسل الحزمة الخاصة.', 'Send the published signed commitment along with the proof so the recipient can check the signature too. Do not send the private bundle.')}</p></div></div></section>
<section class="card" id="verifycard"><h2>${T('2 · تحقق من دليل', '2 · Check a proof')}</h2>
<p>${T('لمن يتلقى الدليل. أدخل الجذر الذي حصلت عليه <b>من مصدر آخر تثق به</b>، لا الجذر المكتوب داخل الدليل.', 'For whoever receives a proof. Enter the root you got <b>from another source you trust</b>, not the root written inside the proof.')}</p>
<div class="row"><label class="qb ghost filebtn" for="vfile">${T('فتح ملف الدليل…', 'Open proof file…')}</label><input id="vfile" type="file" accept=".json,application/json,text/plain" class="vh"><span class="fname"><span class="ar">لم يتم اختيار ملف</span><span class="en">No file chosen</span></span></div>
<label class="fl" for="vproof">${T('الدليل', 'Proof')}</label><textarea id="vproof" class="in" rows="8" dir="ltr" spellcheck="false"></textarea>
<label class="fl" for="vroot">${T('الجذر المنشور (64 خانة سداسية عشرية)', 'Published root (64 hex characters)')}</label><input id="vroot" type="text" class="in" dir="ltr" spellcheck="false" autocomplete="off">
<details class="gd"><summary>${T('اختياري: فحص التوقيع', 'Optional: check the signature')}</summary><div class="row"><label class="qb ghost filebtn" for="vdfile">${T('فتح الالتزام الموقّع…', 'Open signed commitment…')}</label><input id="vdfile" type="file" accept=".json,application/json,text/plain" class="vh"><span class="fname"><span class="ar">لم يتم اختيار ملف</span><span class="en">No file chosen</span></span></div>
<label class="fl" for="vdoc">${T('الالتزام الموقّع', 'Signed commitment')}</label><textarea id="vdoc" class="in" rows="6" dir="ltr" spellcheck="false"></textarea>
<label class="fl" for="vkid">${T('معرّف المفتاح المتوقع (من قناة موثوقة)', 'Expected key ID (from a trusted channel)')}</label><input id="vkid" type="text" class="in" dir="ltr" spellcheck="false" autocomplete="off"></details>
<label class="chk long" for="vconf"><input type="checkbox" id="vconf"> ${T('أؤكد أن هذا الجذر جاء من مصدر مستقل: الالتزام الموقّع المنشور أو قناة أخرى، لا من الدليل نفسه.', 'I confirm this root came from an independent source: the published signed commitment or another channel, not from the proof itself.')}</label>
<div class="row"><button class="qb" id="vgo" type="button">${T('تحقق', 'Check')}</button></div><div id="vmsg" class="msg" hidden></div><div id="vout" hidden></div>
${sib('commitment.html', 'السابق: الالتزام الموقّع', 'Previous: Signed commitment', 'ابنِ الشجرة ووقّع الجذر.', 'Build the tree and sign the root.')}</section>
${limitsCard}</main></div>` + footerHtml('disclosure.html') + tail(rd('disclosure-page.js'));

fs.writeFileSync(path.join(__dirname, 'commitment.html'), addCsp(commitment));
fs.writeFileSync(path.join(__dirname, 'disclosure.html'), addCsp(disclosure));
console.log('built commitment.html disclosure.html');

// The CSP has to be stamped after the design pass, not before: apply-design.js injects the shared nav,
// which brings its own inline scripts, so a hash list stamped first blocks them and the menu never opens.
// Running the design pass here and re-stamping makes `node commit-build.js` enough on its own.
execFileSync(process.execPath, [path.join(__dirname, 'scripts/apply-design.js'), 'commitment.html', 'disclosure.html'], { cwd: __dirname, stdio: 'inherit' });
const crypto = require('crypto');
for (const f of ['commitment.html', 'disclosure.html']) {
  const file = path.join(__dirname, f);
  let html = fs.readFileSync(file, 'utf8');
  const hashes = [];
  html.replace(/<script(?![^>]*\ssrc=)(?:\s[^>]*)?>([\s\S]*?)<\/script>/g, (m, body) => {
    const h = "'sha256-" + crypto.createHash('sha256').update(body, 'utf8').digest('base64') + "'";
    if (hashes.indexOf(h) < 0) hashes.push(h);
    return m;
  });
  if (!/script-src [^;"]*/.test(html)) throw new Error(f + ': no CSP script-src to re-stamp');
  // These two pages carry every line of their code inline and must load no external script at all: a
  // signing page that loads a file can be changed by changing that file. A src here is an error.
  if (/<script[^>]*\ssrc=/.test(html)) throw new Error(f + ': a signing page must load no external script');
  html = html.replace(/script-src [^;"]*/, () => 'script-src ' + hashes.join(' '));
  fs.writeFileSync(file, html);
  console.log('re-stamped the CSP in ' + f + ' (' + hashes.length + ' inline scripts)');
}
