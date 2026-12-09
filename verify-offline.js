// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The "check it without this page" section of /verify: the exact bytes, the commands, and a worked
// example per artefact that a reviewer can reproduce with openssl and coreutils only.
// Every value printed here is read from the published files at build time, so nothing goes stale
// silently: if a signature, a key or an example changes, this section changes with it.
const fs = require('fs');
const crypto = require('crypto');
// The files the verifier section lists, and the day they were last published. Both the hashes and
// the sizes are read from the files at build time; only the date is typed, and it changes with them
// in the same commit. The set is the two implementations, the table that pins them and the README;
// the anchor example is listed too, because it is what a reader checks a release against first.
// The files the table below lists. The anchor example is deliberately not among them: it pins this
// page, so a page that printed its hash would be a cycle with no fixed point (regenerate the anchor
// and the page goes stale; regenerate the page and the anchor does). The anchor is pinned by the core
// line instead, and a test holds the page, the tree and the anchor to each other.
const VERIFIER_FILES = ['tahsin-verify.mjs', 'tahsin-verify.py', 'DEPS.tsv', 'README.md'];
const VERIFIER_PUBLISHED = '2026-12-07';
const B = (ar, en) => `<span class="ar">${ar}</span><span class="en">${en}</span>`;
// Sections 6 and 7 are owned by this generator and sit in an i18n-keep region, so the page-level
// i18n pass leaves them alone. They still have to name keys like every other string, or a language
// added later cannot translate them: keyPair() rewrites each pair to the key the language files
// already hold and throws if one is missing, so the build never writes i18n/*.json (a signed file)
// and never ships an unkeyed pair.
const { keyFor, store } = require('./i18n-lib.js');
const keyPair = html => html.replace(/<span class="ar">([\s\S]*?)<\/span><span class="en">([\s\S]*?)<\/span>/g, (m, a, e) => {
  const k = keyFor(e);
  const { en, ar } = store();
  if (en.strings[k] !== e || ar.strings[k] !== a) throw new Error('i18n key missing for keep-region string: ' + e.slice(0, 60));
  return '<span class="ar" data-i18n="' + k + '">' + a + '</span>';
});
const P = (ar, en) => `<p>${B(ar, en)}</p>`;
const esc = s => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const pre = s => `<pre dir="ltr"><code>${esc(s)}</code></pre>`;
const read = f => fs.readFileSync(f, 'utf8');
const json = f => JSON.parse(read(f));

module.exports = function offline(signedNow) {
  const sig = json('proof/signature.json');
  const pub = json('proof/public-key.json');
  const message = read('proof/message.txt');
  const disc = json('proof/examples/disclosure.json');
  const commit = json('proof/examples/commitment.json');

  const manifest = json('proof/manifest.json');
  const leaf0 = disc.leaves[0];
  // The table in section 7 is computed from the files themselves, so it cannot drift from what it
  // describes: change one of them and the page changes with it. The core value printed above the
  // table is computed the same way the verifiers compute it, from DEPS.tsv and the files it names.
  const depsRows = fs.readFileSync('verify-offline/DEPS.tsv', 'utf8').split('\n')
    .filter(l => l.trim() && !l.startsWith('#')).slice(1).map(l => l.split('\t'));
  const coreRows = ['DEPS.tsv ' + crypto.createHash('sha256').update(fs.readFileSync('verify-offline/DEPS.tsv')).digest('hex')]
    .concat(depsRows.map(([p, , h]) => p + ' ' + h)).sort();
  const core = crypto.createHash('sha256').update(coreRows.join('\n')).digest('hex');
  const fileTable = VERIFIER_FILES.map(f => {
    const bytes = fs.readFileSync('verify-offline/' + f);
    return crypto.createHash('sha256').update(bytes).digest('hex') + '   ' + String(bytes.length).padStart(5) + '  ' + f;
  }).join('\n');

  // Sections 6 and 7: the file set, and the verifier that runs on the reader's own machine.
  // Their text lives here, in the generator, so no rebuild can drop it. It sits in an i18n-keep
  // region because both languages ship inline in the page: keying it would add strings to
  // i18n/*.json, a file inside the signed set, during the proof rebuild.
  const sec6 = keyPair(`<!--i18n-keep--><p><span class="ar"><code dir="ltr">sha256sum -c SHA256SUMS.txt</code> يتحقق من كل ملف تسرده هذه الشجرة مقابل البصمة المكتوبة بجانبه في القائمة، ولا يحتاج شيئًا منا. والقائمة نفسها موقّعة فقط عندما تكون هذه الشجرة موقّعة: وما دام البيان مُهيّأً لإصدار لم يُوقّع بعد، فالتوقيع المنشور ما زال يسمّي الإصدار السابق، والصفحة تقول أي إصدار هو. والصفحات التي نُشرت بعد آخر إصدار موقّع ليست في هذه القائمة ولا تحمل بصمة، فغياب الصفحة منها يعني أنها غير موقّعة، لا أنها مُتلاعب بها. أما <code dir="ltr">verify-bundle.json</code> فهو صورة عند بناء الشجرة وليست قراءة حية للملفات المخدومة، ولا تحمل بصمتها بنفسها لأنها تحتوي قائمة البصمات. لتعرف أن الملف المخدوم هو الذي تسمّيه القائمة، نزّله واحسب بصمته وقارنها بسطره في القائمة. وهذه الصفحة هي الملف المنشور الوحيد الذي لا يمكن أن يكون في القائمة التي تسردها، لأنها الصفحة التي تُعرض عليها القائمة: فلا يمكن أن يوجد سطر في القائمة لبصمتها هي. والمرساة المعمولة من هذه الشجرة تثبّت بايتاتها في سطر <code dir="ltr">page:</code>، وهو الطريق الوحيد لمن عنده مرساة أن يفحص الصفحة نفسها.</span><span class="en"><code dir="ltr">sha256sum -c SHA256SUMS.txt</code> checks every file this tree lists against the hash beside it in that list, and needs nothing from us. The list itself is signed only when this tree is: while the manifest is staged for a release that has not been signed yet, the published signature still names the previous release, and this page says which one that is. Pages published after the last signed release are not in this list and carry no hash, so a page missing from it is unsigned, not tampered with. <code dir="ltr">verify-bundle.json</code> is a snapshot taken when the tree was built, not a live read of the served files, and it carries no hash of itself because it contains the hash list. To know a served file is the one this list names, download it, hash it, and compare with its line in the list. This page is the one published file that cannot be in the list it prints, because it is the page the list is shown on: no manifest entry can exist for its own bytes. An anchor made from this tree pins them in its <code dir="ltr">page:</code> line, which is the one way a reader who already holds an anchor can check the page itself.</span></p><!--/i18n-keep-->`);
  const sec7 = keyPair(`<!--i18n-keep--><h3><span class="ar">7. المدقق الذي يعمل على جهازك</span><span class="en">7. The verifier that runs on your machine</span></h3>
<p><span class="ar">هذه هي الأداة التي تفحص شجرة إصدار كاملة مقابل مرساة: كل ملف موقّع ببصمته، وجذر القائمة، وسلسلة السجل، وتوقيع ML-DSA-65، وقائمة الاعتماديات المثبّتة. الملفات نفسها منشورة كما هي، بلا صفحة وبلا شبكة:</span><span class="en">This is the tool that checks a whole release tree against an anchor: every signed file against its hash, the manifest root, the log chain, the ML-DSA-65 signature, and the pinned dependency list. The files themselves are published as they are, with no page and no network:</span></p>
<ul>
<li><a href="verify-offline/tahsin-verify.mjs" download>verify-offline/tahsin-verify.mjs</a> <span class="ar">(المدقق، Node 20 أو أحدث، بلا حزم خارجية)</span><span class="en">(the verifier, Node 20 or later, no outside packages)</span></li>
<li><a href="verify-offline/tahsin-verify.py" download>verify-offline/tahsin-verify.py</a> <span class="ar">(التنفيذ الثاني لنفس القواعد، Python 3 بمكتبته القياسية وحدها، وفيه تحقق ML-DSA-65 مكتوب من FIPS 204 لا مستعارًا من المكتبة المضمّنة)</span><span class="en">(the second implementation of the same rules, Python 3 standard library only, with ML-DSA-65 verification written from FIPS 204 rather than called from the vendored library)</span></li>
<li><a href="verify-offline/DEPS.tsv" download>verify-offline/DEPS.tsv</a> <span class="ar">(قائمة مجموعة التحقق كلها ببصماتها: التنفيذان وهذا الملف وهذا الشرح والاعتماديات الثلاث عشرة)</span><span class="en">(the whole verification set with its hashes: both implementations, this README, and the thirteen pinned files)</span></li>
<li><a href="verify-offline/README.md" download>verify-offline/README.md</a> <span class="ar">(ما يفعله، وكيف تشغّله، وما لا يثبته)</span><span class="en">(what it does, how to run it, what it does not prove)</span></li>
<li><a href="verify-offline/anchor-example.txt" download>verify-offline/anchor-example.txt</a> <span class="ar">(مثال مرساة: اقرأ الصيغة ثم افحص ذلك الإصدار)</span><span class="en">(an anchor example: read the format, then check that release)</span></li>
</ul>
<pre dir="ltr"><code># where these five files are, measured 2026-12-09, because it is not the same place in every release:
#   every release's source archive, tahsin-&lt;version&gt;.tar.gz, carries all five under verify-offline/
#   as separate release assets: v1.29.32 and v1.29.33 attach DEPS.tsv, README.md and anchor-example.txt
#     but not the two verifier scripts, and v1.29.34 attaches none of the five
# so take them from this page or from the source archive, not from a release's asset list
# a release archive needs no flag: its file set is the published one
node tahsin-verify.mjs --tree &lt;unpacked release&gt; --anchor anchor-example.txt
# on a release archive that ends: VERDICT GREEN, then exit 0
# a source checkout needs --allow-extra, because it carries files the manifest does not list:
# a clean v1.29.33 checkout has 444 of them, and without the flag the verifier refuses them
node tahsin-verify.mjs --tree &lt;source checkout&gt; --anchor anchor-example.txt --allow-extra
# without --allow-extra it ends: FAIL [REFUSED] unrecorded files — 444 file(s) the manifest does not
#   list: …, then VERDICT REFUSED, exit 3
# a release archive needs no flag: its file set is the published one
# exit 3 means REFUSED: the release failed a check, and one FAIL line says which
# exit 2 means UNTRUSTED: the anchor cannot be used: it cannot be read, it is missing a field,
#   or it names another key or another verifier
# exit 1 means the command line is wrong

# the second implementation, same rules, same tree
python3 tahsin-verify.py --tree &lt;unpacked release&gt; --anchor anchor-example.txt
# either one runs the other and refuses if the two disagree
node tahsin-verify.mjs --tree &lt;unpacked release&gt; --anchor anchor-example.txt --cross-check

# write your own anchor from a tree that passes every check
node tahsin-verify.mjs --tree &lt;unpacked release&gt; --make-anchor my-anchor.txt</code></pre>
<p><span class="ar">وهو يرفض بدل أن ينهار: ملف اعتمادية ناقص أو معدّل، وقائمة أو توقيع مقطوع، وسطر سجل غير مقروء، ومسار في القائمة يخرج من جذر الإصدار، وملف من مجموعة التحقق تغيّر — كلها خروج 3 مع سبب مكتوب، ولا يُحسب بصمة ملف خارج الشجرة. وهذه الملفات الخمسة خارج المجموعة الموقّعة: تُنزَّل من هنا، ولا توقّع الصفحة عليها، لكنها تنشر بصمة أربعة منها وحجمها في القائمة تحتها، فتقارن ما نزّلته بها. والخامس، مثال المرساة، ليس في تلك القائمة لأنه هو الذي يثبّت هذه الصفحة: يُفحص بسطر الـcore بدلًا منها. وبصمة على الصفحة نفسها فحص بين نسختين، وليست توقيعًا.</span><span class="en">And it refuses instead of crashing: a dependency file missing or changed, a truncated manifest or signature, an unreadable log line, a manifest path that leaves the release root, a file of the verification set that changed — each of these exits 3 with a written reason, and no file outside the tree is ever hashed. These five files are outside the signed set: they are downloaded from here, the page signs none of them, and it publishes the SHA-256 and the size of four of them in the list below, so you can compare what you downloaded with it. The fifth, the anchor example, is not in that list because it pins this page: it is checked against the core line instead. A hash on the same page is a check between two copies, not a signature.</span></p>
<p><span class="ar">والملفان المدققان لا يشهد أحدهما لنفسه: كل واحد منهما مثبّت في <code dir="ltr">DEPS.tsv</code>، والـ<code dir="ltr">DEPS.tsv</code> نفسه مثبّت في سطر <code dir="ltr">core:</code> بالمرساة التي تحتفظ بها. فمن عدّل نسخته من المدقق، أو نسخة الشجرة، أو الجدول، أو هذا الشرح، تغيّرت البصمة أو رُفض الملف. وأي من التنفيذين يقبل <code dir="ltr">--cross-check</code> فيشغّل الآخر ويرفض إن اختلف الحكمان. و<b>ما لا يوقّعه شيء هنا</b>: التوقيع يغطي جذر القائمة ورأس السجل، ولا يغطي هذين الملفين ولا الجدول ولا هذا الشرح. فمن أخذ الإصدار والمدققين والمرساة من موضع واحد لا يملك قيمة مستقلة يقارن بها، ومجموعة معاد كتابتها مع مرساة جديدة تمرّ خضراء. وإغلاق ذلك يحتاج توقيعًا على مجموعة التحقق، ومفتاح التوقيع سر في المستودع، فالقائمة لا تُوسَّع لتغطيتها من هنا.</span><span class="en">Neither verifier vouches for itself: each is pinned in <code dir="ltr">DEPS.tsv</code>, and <code dir="ltr">DEPS.tsv</code> is pinned by the <code dir="ltr">core:</code> line of the anchor you hold. Edit your copy of a verifier, or the tree's copy, or the table, or this README, and either the set hash changes or the file is refused. Either implementation takes <code dir="ltr">--cross-check</code>, which runs the other and refuses when the two verdicts differ. <b>What nothing here signs:</b> the signature covers the manifest root and the log head, not these two files, not the table, not this README. A reader who takes the release, both verifiers and the anchor from one place has no independent value to compare, and a rewritten set with a freshly made anchor verifies green. Closing that needs a signature over the verification set; the signing key is a repository secret, so the manifest cannot be extended to cover it here.</span></p>
<pre dir="ltr"><code># the verification set: core ${core}
# an anchor that pins another core refuses this set as UNTRUSTED
# sha256, bytes, file. Published ${VERIFIER_PUBLISHED}, outside the signed set
${fileTable}</code></pre>
<p><span class="ar">ما لا يثبته: أنه لا يوجد مفتاح آخر يستطيع التوقيع. المدقق يفحص أن هذه البايتات هي التي وُقّعت بهذا المفتاح المنشور، لا أن المفتاح المنشور هو الوحيد في العالم. وحقل <code dir="ltr">commit</code> و<code dir="ltr">built_at</code> في القائمة خارج ما يغطيه التوقيع، فقائمة يعيد المهاجم بناء جذرها ويوقّعها بمفتاحه تمرّ خضراء عند من لا يقارن معرّف المفتاح بقناة أخرى. ووسم الإصدار غير موقّع.</span><span class="en">What it does not prove: that no other key could sign. The verifier checks that these bytes are what this published key signed, not that the published key is the only one in the world. The <code dir="ltr">commit</code> and <code dir="ltr">built_at</code> fields of the manifest are outside what the signature covers, so a manifest an attacker rebuilds the root of and signs with their own key passes green for anyone who does not compare the key id over another channel. The release tag is not signed.</span></p>
<!--/i18n-keep-->`);
  return `<section class="card" id="offline"><h2>${B('تحقّق منها بدون هذه الصفحة', 'Check it without this page')}</h2>
${P('كل ما تحقّق منه هذه الصفحة يمكن تحقّقه بأدوات عادية على جهازك: openssl وsha256sum وbase64. هذا القسم يعطيك البايتات التي وُقّعت بالحرف، والملفات المنشورة، والأوامر، ومثالًا معمولًا لكل نوع. لا يحتاج إلى شيفرتنا ولا إلى شبكة.', 'Everything this page checks can be checked with ordinary tools on your own machine: openssl, sha256sum and base64. This section gives you the exact bytes that were signed, the published files, the commands, and one worked example per artefact. It needs none of our code and no network.')}
<div class="warn">${B('<b>إصدار OpenSSL:</b> توقيع الإصدار ML-DSA-65 (FIPS 204)، وأُضيف إلى OpenSSL في 3.5.0. مع 3.0.x لن يتعرف على المفتاح أصلًا. أما ECDSA P-256 في مثال الالتزام والإفصاح فيعمل مع 1.1.1 وما بعده. وإن لم يكن عندك 3.5، استخدم سطر Node في نهاية الجزء الأول. وقد تُحقّق من ترميز المفتاح والتوقيع بتنفيذ مستقل، python-cryptography على OpenSSL 4.0.3، خارج هذا الموقع؛ أما سطر الأوامر أدناه فلم يُشغَّل في بناء هذا الإصدار.', '<b>OpenSSL version:</b> the release signature is ML-DSA-65 (FIPS 204), which OpenSSL added in 3.5.0. On 3.0.x it does not recognise the key at all. The ECDSA P-256 examples for the commitment and the disclosure work on 1.1.1 and later. If you do not have 3.5, use the Node line at the end of part one. The key and signature encoding was checked with an independent implementation, python-cryptography on OpenSSL 4.0.3, outside this site; the command line below was not run in this build.')}</div>

<h3>${B('1. توقيع الإصدار', '1. The release signature')}</h3>
${P('التوقيع على سلسلة واحدة، بالبايت، بلا سطر جديد في آخرها. هذه هي بالحرف:', 'The signature is over one string, byte for byte, with no trailing newline. This is it, exactly:')}
${pre(message)}
${P('الملفات: <a href="proof/message.txt" download>proof/message.txt</a> (البايتات)، <a href="proof/signature.b64" download>proof/signature.b64</a> (التوقيع base64)، <a href="proof/public-key.pem" download>proof/public-key.pem</a> (المفتاح العام PEM)، <a href="SHA256SUMS.txt" download>SHA256SUMS.txt</a> (بصمات الملفات المنشورة).', 'Files: <a href="proof/message.txt" download>proof/message.txt</a> (the bytes), <a href="proof/signature.b64" download>proof/signature.b64</a> (the signature, base64), <a href="proof/public-key.pem" download>proof/public-key.pem</a> (the public key, PEM), <a href="SHA256SUMS.txt" download>SHA256SUMS.txt</a> (hashes of the published files).')}
${pre(`# 1. ${signedNow ? 'every file in the signed release set matches its published hash' : 'every file this tree lists matches the hash beside it in SHA256SUMS.txt, which is not signed yet'}
sha256sum -c SHA256SUMS.txt

# 2. the key you have is the key that signed: its id is the SHA-256 of the raw key
jq -r .public_key proof/public-key.json | base64 -d | sha256sum
# expect ${pub.key_id}

# 3. verify the signature over the exact bytes (OpenSSL 3.5 or later)
base64 -d proof/signature.b64 > sig.bin
openssl pkeyutl -verify -rawin -pubin -inkey proof/public-key.pem \\
  -in proof/message.txt -sigfile sig.bin
# expect: Signature Verified Successfully`)}
${P('وبدون OpenSSL 3.5، هذا السطر يشغّل نفس الكود الذي تشغّله هذه الصفحة، من الملفات المنشورة وحدها، بلا شبكة:', 'Without OpenSSL 3.5, this line runs the same code this page runs, from the published files only, with no network:')}
${pre(`node -e "const fs=require('fs'),vm=require('vm'),c={TextEncoder,TextDecoder,Uint8Array,console,crypto:require('crypto').webcrypto};c.globalThis=c;vm.createContext(c);vm.runInContext(fs.readFileSync('vendor/noble/tahsin-dsa.bundle.js','utf8'),c);const s=Buffer.from(fs.readFileSync('proof/signature.b64','utf8').trim(),'base64'),p=Buffer.from(JSON.parse(fs.readFileSync('proof/public-key.json','utf8')).public_key,'base64');console.log(c.TAHSIN_DSA.verify(new Uint8Array(s),new Uint8Array(fs.readFileSync('proof/message.txt')),new Uint8Array(p)))"`)}
${P('ما لا يثبته: أن المفتاح يخص شخصًا باسمه. معرّف المفتاح منشور هنا وفي التوقيع وفي ملف المفتاح، فتقارنه بقناة أخرى. ومن يستطيع تغيير إعدادات المستودع يستطيع استبدال المفتاح، وهذا مكتوب في قسم الحدود أعلاه.', 'What it does not prove: that the key belongs to a named person. The key id is published here, in the signature and in the key file, so compare it over another channel. Whoever can change the repository settings can replace the key; the limits section above says so.')}

<h3>${B('2. الالتزام الموقّع', '2. The signed commitment')}</h3>
${P('التوقيع ECDSA P-256 مع SHA-256 على شكل JSON قانوني: مفاتيح مرتّبة، ونص مطبَّع NFC، وبلا مسافات. الملف <code dir="ltr">commitment-statement.json</code> هو هذه البايتات بالحرف، و<code dir="ltr">commitment.sig.der</code> هو التوقيع بصيغة DER التي يقرأها openssl (الصفحة تصدّره r||s، والتحويل تغليف كل نصف في INTEGER داخل SEQUENCE).', 'The signature is ECDSA P-256 with SHA-256 over canonical JSON: sorted keys, NFC-normalised text, no whitespace. <code dir="ltr">commitment-statement.json</code> is exactly those bytes, and <code dir="ltr">commitment.sig.der</code> is the same signature in the DER form openssl reads (the page exports r||s; converting wraps each half in an INTEGER inside a SEQUENCE).')}
${pre(`openssl dgst -sha256 -verify proof/examples/commitment-pub.pem \\
  -signature proof/examples/commitment.sig.der \\
  proof/examples/commitment-statement.json
# expect: Verified OK`)}
${P('المثال أربعة سجلات وجذره <code dir="ltr">' + esc(commit.root.slice(0, 16)) + '…</code>، ومفتاحه العام منشور في <a href="proof/examples/commitment-pub.pem" download>commitment-pub.pem</a>، ومفتاحه الخاص أُتلف بعد إنشاء المثال. التعهد الكامل في <a href="proof/examples/commitment.json" download>commitment.json</a>.', 'The example is four records with root <code dir="ltr">' + esc(commit.root.slice(0, 16)) + '…</code>; its public key is published in <a href="proof/examples/commitment-pub.pem" download>commitment-pub.pem</a> and its private key was destroyed after the example was made. The full document is <a href="proof/examples/commitment.json" download>commitment.json</a>.')}
${P('ما لا يثبته: من يملك المفتاح. قارن <code dir="ltr">key_id</code> خارج القناة. وتغيير أي حقل في التعهد يغيّر البايتات فيفشل التحقق، وهذا هو الغرض.', 'What it does not prove: who holds the key. Compare <code dir="ltr">key_id</code> out of band. Changing any field of the commitment changes the bytes and the check fails; that is the point.')}

<h3>${B('3. الإفصاح الانتقائي', '3. Selective disclosure')}</h3>
${P('ثلاث قواعد فقط، وكلها SHA-256 عادي: ورقة = <code dir="ltr">SHA256(0x00 || salt[16] || UTF-8(canonical JSON))</code>، عقدة = <code dir="ltr">SHA256(0x01 || left || right)</code>، جذر = <code dir="ltr">SHA256(0x02 || count كـ8 بايت big-endian || tree hash)</code>. المثال المنشور فيه البايتات الأولية لكل ورقة وعقدة بالنظام السادس عشري، فتحسبها كما هي.', 'Three rules, all plain SHA-256: leaf = <code dir="ltr">SHA256(0x00 || salt[16] || UTF-8(canonical JSON))</code>, node = <code dir="ltr">SHA256(0x01 || left || right)</code>, root = <code dir="ltr">SHA256(0x02 || count as 8-byte big-endian || tree hash)</code>. The published example carries the preimage bytes of every leaf and node as hex, so you hash them as they are.')}
${pre(`D=proof/examples/disclosure.json
# leaf 0, from its preimage
jq -r '.leaves[0].preimage_hex' $D | xxd -r -p | openssl dgst -sha256
# expect ${leaf0.leaf}

# the proof for leaf 1: sibling, then sibling, then the count binding
L=$(jq -r '.leaves[1].leaf' $D)
A=$(jq -r '.proof.path[0]' $D)
H=$(printf '01%s%s' "$A" "$L" | xxd -r -p | openssl dgst -sha256 | sed 's/^.*= //')
B2=$(jq -r '.proof.path[1]' $D)
T=$(printf '01%s%s' "$H" "$B2" | xxd -r -p | openssl dgst -sha256 | sed 's/^.*= //')
# expect tree hash ${disc.treeRoot}
printf '02%016x%s' ${disc.count} "$T" | xxd -r -p | openssl dgst -sha256
# expect root ${disc.root}`)}
${P('المثال: <a href="proof/examples/disclosure.json" download>disclosure.json</a>. ما يحمي بقية السجلات هو الملح في كل ورقة، وليس سرًا في الصفحة.', 'Example: <a href="proof/examples/disclosure.json" download>disclosure.json</a>. What hides the other records is the per-leaf salt, not a secret in the page.')}

<h3>${B('4. حزمة الأدلة', '4. The evidence pack')}</h3>
${P('الحزمة تُوقَّع بنفس مخطط الالتزام: ECDSA P-256 مع SHA-256 على JSON قانوني. الفرق أنها تحمل مفتاحها العام بصيغة JWK لا PEM، وopenssl لا يقرأ JWK. لذلك لا نعطي هنا أمرًا لا يعمل: تحويل JWK إلى PEM خطوة غير منشورة بعد، وهي من البنود المفتوحة في قائمة العمل. حتى تُنشر، تحقق من الحزمة بالسطور أعلاه بعد تحويل المفتاح، أو تحقق من بصمات الملفات داخلها بـ sha256sum.', 'The pack is signed with the same scheme as the commitment: ECDSA P-256 with SHA-256 over canonical JSON. The difference is that it carries its public key as a JWK rather than PEM, and openssl does not read JWK. So we do not print a command here that would not work: converting a JWK to PEM is not published yet, and it is on the open list. Until it is, check the pack with the lines above once the key is converted, or check the file hashes inside it with sha256sum.')}

<h3>${B('5. شارة الجاهزية', '5. The readiness badge')}</h3>
${P('الشارة ليست موقّعة، ولا تدّعي ذلك. هي صورة SVG فيها عدد الأصول وتاريخ التقييم وبصمة التقرير. الشيء الوحيد القابل للتحقق فيها أن بصمة التقرير تطابق حزمة أعطاها لك صاحبها؛ وبدون الحزمة هي ادعاء بلا إثبات. لا يوجد اليوم توقيع على الشارة، وهذا مكتوب هنا بدلًا من تركه للاستنتاج.', 'The badge is not signed and does not claim to be. It is an SVG carrying the asset count, the assessment date and the report hash. The only checkable part is that the report hash matches a pack its holder gave you; without the pack it is a claim with no proof. There is no signature on the badge today, and this paragraph says so instead of leaving it to be inferred.')}

<h3>${B('6. مجموعة الملفات', '6. The file set')}</h3>
${sec6}
${sec7}
</section>`;
};
