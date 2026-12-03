// The "check it without this page" section of /verify: the exact bytes, the commands, and a worked
// example per artefact that a reviewer can reproduce with openssl and coreutils only.
// Every value printed here is read from the published files at build time, so nothing goes stale
// silently: if a signature, a key or an example changes, this section changes with it.
const fs = require('fs');
const B = (ar, en) => `<span class="ar">${ar}</span><span class="en">${en}</span>`;
const P = (ar, en) => `<p>${B(ar, en)}</p>`;
const esc = s => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const pre = s => `<pre dir="ltr"><code>${esc(s)}</code></pre>`;
const read = f => fs.readFileSync(f, 'utf8');
const json = f => JSON.parse(read(f));

module.exports = function offline() {
  const sig = json('proof/signature.json');
  const pub = json('proof/public-key.json');
  const message = read('proof/message.txt');
  const disc = json('proof/examples/disclosure.json');
  const commit = json('proof/examples/commitment.json');

  const leaf0 = disc.leaves[0];

  return `<section class="card" id="offline"><h2>${B('تحقّق منها بدون هذه الصفحة', 'Check it without this page')}</h2>
${P('كل ما تحقّق منه هذه الصفحة يمكن تحقّقه بأدوات عادية على جهازك: openssl وsha256sum وbase64. هذا القسم يعطيك البايتات التي وُقّعت بالحرف، والملفات المنشورة، والأوامر، ومثالًا معمولًا لكل نوع. لا يحتاج إلى شيفرتنا ولا إلى شبكة.', 'Everything this page checks can be checked with ordinary tools on your own machine: openssl, sha256sum and base64. This section gives you the exact bytes that were signed, the published files, the commands, and one worked example per artefact. It needs none of our code and no network.')}
<div class="warn">${B('<b>إصدار OpenSSL:</b> توقيع الإصدار ML-DSA-65 (FIPS 204)، وأُضيف إلى OpenSSL في 3.5.0. مع 3.0.x لن يتعرف على المفتاح أصلًا. أما ECDSA P-256 في مثال الالتزام والإفصاح فيعمل مع 1.1.1 وما بعده. وإن لم يكن عندك 3.5، استخدم سطر Node في نهاية الجزء الأول. وقد تُحقّق من ترميز المفتاح والتوقيع بتنفيذ مستقل، python-cryptography على OpenSSL 4.0.3، خارج هذا الموقع؛ أما سطر الأوامر أدناه فلم يُشغَّل في بناء هذا الإصدار.', '<b>OpenSSL version:</b> the release signature is ML-DSA-65 (FIPS 204), which OpenSSL added in 3.5.0. On 3.0.x it does not recognise the key at all. The ECDSA P-256 examples for the commitment and the disclosure work on 1.1.1 and later. If you do not have 3.5, use the Node line at the end of part one. The key and signature encoding was checked with an independent implementation, python-cryptography on OpenSSL 4.0.3, outside this site; the command line below was not run in this build.')}</div>

<h3>${B('١. توقيع الإصدار', '1. The release signature')}</h3>
${P('التوقيع على سلسلة واحدة، بالبايت، بلا سطر جديد في آخرها. هذه هي بالحرف:', 'The signature is over one string, byte for byte, with no trailing newline. This is it, exactly:')}
${pre(message)}
${P('الملفات: <a href="proof/message.txt" download>proof/message.txt</a> (البايتات)، <a href="proof/signature.b64" download>proof/signature.b64</a> (التوقيع base64)، <a href="proof/public-key.pem" download>proof/public-key.pem</a> (المفتاح العام PEM)، <a href="SHA256SUMS.txt" download>SHA256SUMS.txt</a> (بصمات الملفات المنشورة).', 'Files: <a href="proof/message.txt" download>proof/message.txt</a> (the bytes), <a href="proof/signature.b64" download>proof/signature.b64</a> (the signature, base64), <a href="proof/public-key.pem" download>proof/public-key.pem</a> (the public key, PEM), <a href="SHA256SUMS.txt" download>SHA256SUMS.txt</a> (hashes of the published files).')}
${pre(`# 1. every published file matches its published hash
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
${P('ما لا يثبته: أن المفتاح يخص شخصًا باسمه. معرّف المفتاح <code dir="ltr">' + esc(pub.key_id.slice(0, 16)) + '…</code> منشور هنا وفي التوقيع وفي ملف المفتاح، فتقارنه بقناة أخرى. ومن يستطيع تغيير إعدادات المستودع يستطيع استبدال المفتاح، وهذا مكتوب في قسم الحدود أعلاه.', 'What it does not prove: that the key belongs to a named person. The key id <code dir="ltr">' + esc(pub.key_id.slice(0, 16)) + '…</code> is published here, in the signature and in the key file, so compare it over another channel. Whoever can change the repository settings can replace the key; the limits section above says so.')}

<h3>${B('٢. الالتزام الموقّع', '2. The signed commitment')}</h3>
${P('التوقيع ECDSA P-256 مع SHA-256 على شكل JSON قانوني: مفاتيح مرتّبة، ونص مطبَّع NFC، وبلا مسافات. الملف <code dir="ltr">commitment-statement.json</code> هو هذه البايتات بالحرف، و<code dir="ltr">commitment.sig.der</code> هو التوقيع بصيغة DER التي يقرأها openssl (الصفحة تصدّره r||s، والتحويل تغليف كل نصف في INTEGER داخل SEQUENCE).', 'The signature is ECDSA P-256 with SHA-256 over canonical JSON: sorted keys, NFC-normalised text, no whitespace. <code dir="ltr">commitment-statement.json</code> is exactly those bytes, and <code dir="ltr">commitment.sig.der</code> is the same signature in the DER form openssl reads (the page exports r||s; converting wraps each half in an INTEGER inside a SEQUENCE).')}
${pre(`openssl dgst -sha256 -verify proof/examples/commitment-pub.pem \\
  -signature proof/examples/commitment.sig.der \\
  proof/examples/commitment-statement.json
# expect: Verified OK`)}
${P('المثال أربعة سجلات وجذره <code dir="ltr">' + esc(commit.root.slice(0, 16)) + '…</code>، ومفتاحه العام منشور في <a href="proof/examples/commitment-pub.pem" download>commitment-pub.pem</a>، ومفتاحه الخاص أُتلف بعد إنشاء المثال. التعهد الكامل في <a href="proof/examples/commitment.json" download>commitment.json</a>.', 'The example is four records with root <code dir="ltr">' + esc(commit.root.slice(0, 16)) + '…</code>; its public key is published in <a href="proof/examples/commitment-pub.pem" download>commitment-pub.pem</a> and its private key was destroyed after the example was made. The full document is <a href="proof/examples/commitment.json" download>commitment.json</a>.')}
${P('ما لا يثبته: من يملك المفتاح. قارن <code dir="ltr">key_id</code> خارج القناة. وتغيير أي حقل في التعهد يغيّر البايتات فيفشل التحقق، وهذا هو الغرض.', 'What it does not prove: who holds the key. Compare <code dir="ltr">key_id</code> out of band. Changing any field of the commitment changes the bytes and the check fails; that is the point.')}

<h3>${B('٣. الإفصاح الانتقائي', '3. Selective disclosure')}</h3>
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

<h3>${B('٤. حزمة الأدلة', '4. The evidence pack')}</h3>
${P('الحزمة تُوقَّع بنفس مخطط الالتزام: ECDSA P-256 مع SHA-256 على JSON قانوني. الفرق أنها تحمل مفتاحها العام بصيغة JWK لا PEM، وopenssl لا يقرأ JWK. لذلك لا نعطي هنا أمرًا لا يعمل: تحويل JWK إلى PEM خطوة غير منشورة بعد، وهي من البنود المفتوحة في قائمة العمل. حتى تُنشر، تحقق من الحزمة بالسطور أعلاه بعد تحويل المفتاح، أو تحقق من بصمات الملفات داخلها بـ sha256sum.', 'The pack is signed with the same scheme as the commitment: ECDSA P-256 with SHA-256 over canonical JSON. The difference is that it carries its public key as a JWK rather than PEM, and openssl does not read JWK. So we do not print a command here that would not work: converting a JWK to PEM is not published yet, and it is on the open list. Until it is, check the pack with the lines above once the key is converted, or check the file hashes inside it with sha256sum.')}

<h3>${B('٥. شارة الجاهزية', '5. The readiness badge')}</h3>
${P('الشارة ليست موقّعة، ولا تدّعي ذلك. هي صورة SVG فيها عدد الأصول وتاريخ التقييم وبصمة التقرير. الشيء الوحيد القابل للتحقق فيها أن بصمة التقرير تطابق حزمة أعطاها لك صاحبها؛ وبدون الحزمة هي ادعاء بلا إثبات. لا يوجد اليوم توقيع على الشارة، وهذا مكتوب هنا بدلًا من تركه للاستنتاج.', 'The badge is not signed and does not claim to be. It is an SVG carrying the asset count, the assessment date and the report hash. The only checkable part is that the report hash matches a pack its holder gave you; without the pack it is a claim with no proof. There is no signature on the badge today, and this paragraph says so instead of leaving it to be inferred.')}

<h3>${B('٦. مجموعة الملفات', '6. The file set')}</h3>
${P('<code dir="ltr">sha256sum -c SHA256SUMS.txt</code> يتحقق من كل ملف منشور ولا يحتاج شيئًا منا. أما <code dir="ltr">verify-bundle.json</code> فهو صورة موقّعة عند الإصدار وليست قراءة حية للملفات المخدومة، ولا تحمل بصمتها بنفسها لأنها تحتوي قائمة البصمات. لتعرف أن الملف المخدوم هو الموقّع، نزّله واحسب بصمته وقارنها بالبصمة المنشورة له في القائمة نفسها.', '<code dir="ltr">sha256sum -c SHA256SUMS.txt</code> checks every published file and needs nothing from us. <code dir="ltr">verify-bundle.json</code> is the signed snapshot taken at release, not a live read of the served files, and it carries no hash of itself because it contains the hash list. To know a served file is the signed one, download it, hash it, and compare with that file\'s published hash in the list.')}
</section>`;
};
