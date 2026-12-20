// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// PQC Readiness core: classify cryptographic assets, score, build bilingual report.
(function (root) {
  const SEV = { 0: 'ok', 1: 'info', 2: 'medium', 3: 'high', 4: 'critical' };
  // Each rule: id, re (on normalized text), kind, sev, uses(en/ar), fix(en/ar)
  const R = [
    { id: 'rsa', re: /((^|[^a-z])rsa|withrsa)/, kind: 'vuln', sev: 3, name: 'RSA',
      why: ['Broken by Shor\'s algorithm on a large quantum computer. Data captured today can be decrypted later.', 'يمكن كسرها بخوارزمية شور على حاسوب كمّي كبير. والبيانات المُلتقطة اليوم قد تُفك لاحقًا.'],
      fix: ['Key exchange/encryption: ML-KEM (FIPS 203). Signatures: ML-DSA (FIPS 204) or SLH-DSA (FIPS 205). Use hybrid during transition.', 'تبادل المفاتيح/التشفير: ML-KEM (FIPS 203). التوقيعات: ML-DSA (FIPS 204) أو SLH-DSA (FIPS 205). استخدم الوضع الهجين أثناء الانتقال.'] },
    { id: 'ecc', re: /(ecdsa|ecdh|ecdhe|eddsa|ed25519|ed448|x25519|x448|curve25519|curve448|sm2|secp\d|prime256|nist-?p|(^|[^a-z])p-?(256|384|521)|brainpool|ecpublickey|(^|[^a-z])ec(-|$| ))/, kind: 'vuln', sev: 3, name: 'ECC',
      why: ['Elliptic-curve math is broken by Shor\'s algorithm. Same harvest-now-decrypt-later risk as RSA.', 'رياضيات المنحنيات الإهليلجية تُكسر بخوارزمية شور. نفس خطر "الجمع الآن وفك التشفير لاحقًا" مثل RSA.'],
      fix: ['ML-KEM (FIPS 203) for key exchange, ML-DSA (FIPS 204) for signatures; hybrid (e.g. X25519+ML-KEM-768) first.', 'ML-KEM (FIPS 203) لتبادل المفاتيح وML-DSA (FIPS 204) للتوقيع؛ ابدأ بالوضع الهجين مثل X25519+ML-KEM-768.'] },
    { id: 'dh', re: /(^|[^a-z])(dhe?|ffdhe\d*|diffie)([^a-z]|$)/, kind: 'vuln', sev: 3, name: 'Diffie-Hellman',
      why: ['Finite-field Diffie-Hellman is broken by Shor\'s algorithm.', 'تبادل ديفي-هيلمان يُكسر بخوارزمية شور.'],
      fix: ['Replace with ML-KEM (FIPS 203), hybrid first.', 'استبدله بـ ML-KEM (FIPS 203) مع البدء بالوضع الهجين.'] },
    { id: 'elgamal', re: /(elgamal|ecies)/, kind: 'vuln', sev: 3, name: 'ElGamal/ECIES',
      why: ['Based on discrete logarithm or elliptic-curve problems, both broken by Shor\'s algorithm.', 'تعتمد على اللوغاريتم المنفصل أو المنحنيات الإهليلجية وكلاهما يُكسر بخوارزمية شور.'],
      fix: ['ML-KEM (FIPS 203) for key establishment, hybrid first.', 'ML-KEM (FIPS 203) لإنشاء المفاتيح، مع البدء بالوضع الهجين.'] },
    { id: 'dsa', re: /(^|[^a-z-])dsa([^a-z]|$)/, kind: 'vuln', sev: 3, name: 'DSA',
      why: ['DSA is quantum-vulnerable and already deprecated for new signatures by NIST.', 'DSA ضعيفة أمام الكمّي وNIST أوقفت استخدامها لتوقيعات جديدة.'],
      fix: ['ML-DSA (FIPS 204) or SLH-DSA (FIPS 205).', 'ML-DSA (FIPS 204) أو SLH-DSA (FIPS 205).'] },
    { id: 'hmacmd5', re: /hmac[-_ ]?md-?5/, kind: 'weak', sev: 4, name: 'HMAC-MD5',
      why: ['HMAC-MD5 is a message authentication code, not a hash used for signatures. RFC 6151 (https://www.rfc-editor.org/rfc/rfc6151) says the collision attacks on MD5 do not break HMAC-MD5 and that replacing it is not urgent; what is deprecated is the hash underneath it. A broken MAC is not a forged signature: what an attacker gains is the ability to fake a message that the MAC accepts, and even that is not practical against HMAC-MD5 today.', 'HMAC-MD5 رمز مصادقة رسالة (MAC) لا تجزئة تُستعمل في التوقيعات. RFC 6151 (https://www.rfc-editor.org/rfc/rfc6151) يقول إن هجمات التصادم على MD5 لا تكسر HMAC-MD5 وإن استبدالها ليس عاجلًا؛ المتقادم هو التجزئة تحتها. المصادقة المكسورة ليست توقيعًا مزوّرًا: ما يكسبه المهاجم هو تزوير رسالة يقبلها الرمز، وهذا نفسه غير عملي على HMAC-MD5 اليوم.'],
      fix: ['Move to HMAC-SHA-256 when convenient. Not urgent, and not a reason to stop other work.', 'انتقل إلى HMAC-SHA-256 عند الإمكان. ليس عاجلًا وليس سببًا لإيقاف عمل آخر.'] },
    { id: 'md5', re: /(^|[^a-z])md-?[245]([^0-9]|$)/, kind: 'weak', sev: 4, name: 'MD5/MD4/MD2',
      why: ['Broken today, no quantum computer needed.', 'مكسورة اليوم دون حاجة لحاسوب كمّي.'],
      fix: ['SHA-256 or SHA-3.', 'استخدم SHA-256 أو SHA-3.'] },
    { id: 'hmacsha1', re: /hmac[-_ ]?sha-?1(?!\d)/, kind: 'weak', sev: 4, name: 'HMAC-SHA1',
      why: ['HMAC-SHA1 is a message authentication code, not a signature. SHA-1\'s collision attacks do not break HMAC-SHA1 the way they break signatures: the reason to move is deprecation and margin, not a demonstrated attack on the MAC.', 'HMAC-SHA1 رمز مصادقة رسالة لا توقيع. هجمات التصادم على SHA-1 لا تكسر HMAC-SHA1 كما تكسر التوقيعات: سبب الانتقال هو التقادم وهامش الأمان، لا هجوم مُثبت على الرمز.'],
      fix: ['Move to HMAC-SHA-256 where the protocol allows it. Deprecated, not broken today.', 'انتقل إلى HMAC-SHA-256 حيث يسمح البروتوكول. متقادم وليس مكسورًا اليوم.'] },
    { id: 'sha1', re: /(^|[^a-z])sha-?1([^0-9]|$)/, kind: 'weak', sev: 4, name: 'SHA-1',
      why: ['Collisions are practical today. Not safe for signatures.', 'التصادمات عملية اليوم. غير آمنة للتوقيعات.'],
      fix: ['SHA-256/384 or SHA-3.', 'SHA-256/384 أو SHA-3.'] },
    { id: 'sshrsa', re: /(^|[^a-z])ssh-rsa([^a-z]|$)/, kind: 'weak', sev: 4, name: 'ssh-rsa (RSA/SHA-1)',
      why: ['ssh-rsa means the ssh-rsa signature algorithm, which hashes with SHA-1. RFC 8332 defines the rsa-sha2-256/512 replacements, OpenSSH 8.8 (2021) disabled ssh-rsa by default, and NIST SP 800-131A Rev.2 disallows SHA-1 for digital signatures. A classical weakness, not a quantum one.', 'ssh-rsa يعني خوارزمية التوقيع ssh-rsa التي تستخدم SHA-1. RFC 8332 يعرّف البديلين rsa-sha2-256/512، وOpenSSH 8.8 (2021) عطّل ssh-rsa افتراضيًا، وNIST SP 800-131A Rev.2 تمنع SHA-1 في التوقيعات الرقمية. ضعف كلاسيكي وليس كمّيًا.'],
      fix: ['Enable rsa-sha2-256/512, ssh-ed25519 or ECDSA host and user keys instead; plan for ML-DSA signatures when OpenSSH supports them.', 'فعّل rsa-sha2-256/512 أو مفاتيح ssh-ed25519 أو ECDSA بدلًا منها؛ وخطط لتوقيعات ML-DSA عندما يدعمها OpenSSH.'] },
    { id: 'sshdss', re: /(^|[^a-z])ssh-dss([^a-z]|$)/, kind: 'weak', sev: 4, name: 'ssh-dss (1024-bit DSA/SHA-1)',
      why: ['ssh-dss is fixed at 1024-bit DSA with SHA-1; OpenSSH disabled it by default in 2015 (release 7.0). Broken classically, and DSA is also quantum-vulnerable.', 'ssh-dss ثابت على DSA بحجم 1024 بت مع SHA-1؛ عطّله OpenSSH افتراضيًا عام 2015 (الإصدار 7.0). مكسور كلاسيكيًا، وDSA أيضًا ضعيف كمّيًا.'],
      fix: ['Replace with ssh-ed25519 or ECDSA keys.', 'استبدلها بمفاتيح ssh-ed25519 أو ECDSA.'] },
    { id: 'jwtnone', re: /jwt[^a-z]none|(^|[^a-z])none[^a-z]jwt/, kind: 'weak', sev: 4, name: 'JWT alg none',
      why: ['The token accepts "alg": "none": the signature is not verified, so anyone can forge it. Broken by design, not a quantum issue.', 'الرمز يقبل "alg": "none": لا يتحقق من التوقيع، فيمكن لأي شخص تزويره. مكسور بالتصميم وليس قضية كمّية.'],
      fix: ['Reject "none" and pin the allowed algorithms (ES256/EdDSA now; ML-DSA once the libraries support it).', 'ارفض "none" وقيّد الخوارزميات المسموحة (ES256/EdDSA الآن، وML-DSA عندما تدعمه المكتبات).'] },
    { id: 'des3', re: /(3des|tdea|triple-?des|des-?ede|cbc3)/, kind: 'weak', sev: 4, name: '3DES',
      why: ['3DES is deprecated, not broken: its 64-bit block allows the Sweet32 birthday attack on long-lived sessions and NIST SP 800-131A Rev.2 disallows it after 2023, but no practical key recovery exists. Where it is used decides the priority: in a signature or a TLS connection it goes now.', '3DES متقادمة لا مكسورة: كتلتها 64 بت تسمح بهجوم Sweet32 على الجلسات الطويلة، وNIST SP 800-131A Rev.2 تمنعها بعد 2023، لكن لا يوجد استرجاع عملي للمفتاح. مكان الاستخدام يحدد الأولوية: في توقيع أو اتصال TLS تُعالَج الآن.'],
      fix: ['AES-256-GCM or ChaCha20-Poly1305.', 'AES-256-GCM أو ChaCha20-Poly1305.'] },
    { id: 'des', re: /(^|[^a-z])(des|rc4|rc2|arcfour|blowfish)([^a-z]|$)/, kind: 'weak', sev: 4, name: 'DES/RC4/Blowfish',
      why: ['Weak or retired cipher, unsafe today.', 'خوارزمية ضعيفة أو متقاعدة وغير آمنة اليوم.'],
      fix: ['AES-256-GCM or ChaCha20-Poly1305.', 'AES-256-GCM أو ChaCha20-Poly1305.'] },
    { id: 'tlsold', re: /(ssl[- ]?v?[23]([^0-9]|$)|tls[- ]?v?1(\.[01])?([^0-9.]|$))/, kind: 'weak', sev: 4, name: 'SSL/TLS 1.0-1.1',
      why: ['Obsolete protocol version.', 'إصدار بروتوكول قديم ومتقادم.'],
      fix: ['TLS 1.3 (with hybrid PQC groups when your stack supports them).', 'TLS 1.3 (مع المجموعات الهجينة PQC عندما يدعمها نظامك).'] },
    { id: 'hmacsha2', re: /hmac[-_ ]?sha-?(?:2[-_ ]?)?(256|384|512)/, kind: 'ok', sev: 0, name: 'HMAC-SHA-2',
      why: ['HMAC-SHA-256 is a message authentication code over SHA-2: no practical attack today, and the SHA-1 collisions do not apply to it.', 'HMAC-SHA-256 رمز مصادقة رسالة على SHA-2: لا هجوم عملي اليوم، وتصادمات SHA-1 لا تنطبق عليه.'], fix: ['No action.', 'لا إجراء.'] },
    { id: 'aes128', re: /aes[- ]?128/, kind: 'ok', sev: 1, name: 'AES-128',
      why: ['Grover halves the generic key-search margin of AES-128, and NIST still approves AES-128. That margin does not shrink with how long the data is stored: the search happens when the machine exists, not while the ciphertext sits on disk, so the harvest-now-decrypt-later clock does not apply to a symmetric cipher. It applies to RSA and ECC, whose keys are recovered after the fact.', 'خوارزمية جروفر تُنصّف هامش البحث الشامل عن مفتاح AES-128، وNIST ما زالت تقبل AES-128. هذا الهامش لا يتقلّص بطول مدة التخزين: البحث يحدث حين يوجد الحاسوب لا أثناء جلوس النص المشفّر على القرص، فساعة «الجمع الآن وفك التشفير لاحقًا» لا تنطبق على شيفرة متناظرة. تنطبق على RSA وECC التي تُستعاد مفاتيحها بعد التقاطها.'],
      fix: ['AES-256 as defence in depth, and where a policy or CNSA 2.0 requires it. Long storage is not the reason: AES-128 is not made weaker by it.', 'AES-256 كاحتياط مضاعف، وحيث تفرضه سياسة أو CNSA 2.0. طول التخزين ليس السبب: AES-128 لا تصبح أضعف به.'] },
    { id: 'aes', re: /(aes[- ]?(192|256)|chacha20|mgf1|[a-z0-9]kdf|kdf[0-9-]|sha-?(256|384|512)|sha-?3|sha3|hmac|hkdf|argon2|pbkdf2|shake)/, kind: 'ok', sev: 0, name: 'Symmetric/hash',
      why: ['Considered quantum-resistant at this size.', 'تُعتبر مقاومة للكمّي بهذا الحجم.'], fix: ['No action.', 'لا إجراء.'] },
    { id: 'tls', re: /tls[- ]?v?1\.[23]/, kind: 'ok', sev: 0, name: 'TLS 1.2/1.3',
      why: ['Modern protocol version. Key exchange inside it is assessed separately.', 'إصدار بروتوكول حديث. تبادل المفاتيح بداخله يُقيَّم بشكل منفصل.'], fix: ['No action.', 'لا إجراء.'] },
    { id: 'pqcpre', re: /(kyber|dilithium|sphincs)/, kind: 'pre', sev: 2, name: 'Pre-standard PQC name (Kyber/Dilithium/SPHINCS+)',
      why: ['Kyber, Dilithium and SPHINCS+ are the round-3 candidates, not the final standards. Kyber512 is not a FIPS 203 parameter set and is not what NIST standardized, and the repository says so in its algorithm notes. A system that offers Kyber only has not finished migrating.', 'Kyber وDilithium وSPHINCS+ أسماء المرحلة الثالثة لا المعايير النهائية. Kyber512 ليست مجموعة معاملات في FIPS 203 وليست ما اعتمدته NIST، والمستودع يقول ذلك في ملاحظات الخوارزميات. النظام الذي يقدّم Kyber فقط لم يُكمل الترحيل.'],
      fix: ['Move to the final standard: ML-KEM-768 (FIPS 203) for key exchange, ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205) for signatures, or a hybrid that includes them.', 'انتقل إلى المعيار النهائي: ML-KEM-768 (FIPS 203) لتبادل المفاتيح، وML-DSA-65 (FIPS 204) أو SLH-DSA (FIPS 205) للتوقيعات، أو وضع هجين يضمها.'] },
    { id: 'pqc', re: /(ml-?kem|ml-?dsa|slh-?dsa|xmss|hss[\/_ -]?lms|lms[\/_ -]?(sha|m32)|hss[\/_ -]?(sha|lms)|falcon|fn-?dsa|hqc|sntrup)/, kind: 'pqc', sev: 0, name: 'Post-quantum',
      why: ['NIST post-quantum standard or hash-based signature.', 'معيار NIST للتشفير المقاوم للكمّي أو توقيع قائم على الهاش.'], fix: ['No action.', 'لا إجراء.'] }
  ];
  const norm = s => String(s || '').toLowerCase().replace(/_/g, '-');

  // RSA modulus size from the text. Only adjacent forms count ("rsa-1024", "1024 bit", "pke 1024", "rsaencryption 1024"),
  // so "RSA-OAEP-SHA512" is not read as a 512-bit key. Any size below 2048 is weak.
  function rsaSize(t) {
    const m = t.match(/rsa[-_ ]?(\d{3,5})(?![0-9])/) || t.match(/(\d{3,5})[- ]?bit/) || t.match(/(?:pke|rsaencryption|key)[ -]{1,3}(\d{3,5})(?![0-9])/);
    const n = m ? +m[1] : 0; return n >= 384 && n <= 16384 ? n : 0;
  }
  function weakRsaSize(t) { const n = rsaSize(t); return n && n < 2048 ? n : 0; }
  // Known hybrid constructs (classical + PQC combined in one named mechanism), not just two names in one string.
  const HYBRID = /(x25519|x448|secp\d+r1|p-?256|p-?384|p-?521|curve25519|sntrup\d*|ed25519|ecdsa|rsa)[-_ ]?(ml-?kem|mlkem|kyber|ml-?dsa|mldsa|dilithium)|(ml-?kem|mlkem|kyber)\d*[-_ ]?(x25519|x448|secp\d+r1|p-?256|p-?384|ecdh)|mlkem\d+x25519|sntrup\d+x25519/;

  // A rule that matches a short token also matches it inside a longer name: "3DES" contains "DES",
  // "HMAC-MD5" contains "MD5", so the broken-ciphers rule and the MD5 rule used to fire on assets
  // that are neither broken DES nor a bare MD5, and the report then showed the broken sentence and
  // the remove-it fix for a 3DES suite. Fold those longer names to one token before the rules run:
  // the 3DES rule and the HMAC-MD5 rule still match it, and the shorter rules no longer do.
  const SOFT3 = /2-?key-?3des|3des|tdea|triple[-_ ]?des|des[-_ ]?ede3?|des[-_ ]?cbc3/g;
  const maskLonger = t => t.replace(/hmac[-_ ]?md-?5/g, 'hmacmd5').replace(/hmac[-_ ]?sha-?1(?!\d)/g, 'hmacsha1').replace(SOFT3, 'tripledes');
  function classify0(text) {
    const t = norm(text);
    const hits = R.filter(r => r.re.test(maskLonger(t)));
    if (!hits.length) return { status: 'review', sev: 2, rules: [], name: text };
    const hasPqc = hits.some(h => h.kind === 'pqc');
    const vuln = hits.filter(h => h.kind === 'vuln'), weak = hits.filter(h => h.kind === 'weak');
    const preStd = hits.filter(h => h.kind === 'pre');
    // A hybrid built on a pre-standard name (X25519Kyber768) is still a hybrid, not a plain
    // quantum-vulnerable asset: the classical half is there and the PQC half is real, just not final.
    if ((hasPqc || preStd.length) && vuln.length) {
      if (HYBRID.test(t)) return { status: 'hybrid', sev: 1, rules: hits, name: text };
      return { status: 'review', sev: 2, rules: [], mixed: true, name: text };
    }
    if (weak.length) return { status: 'weak', sev: 4, rules: [...weak, ...vuln], name: text };
    const ws = weakRsaSize(t);
    if (vuln.length) return { status: ws ? 'weak' : 'vulnerable', sev: ws ? 4 : 3, rules: vuln, weakRsa: ws, name: text };
    // A pre-standard name (Kyber/Dilithium/SPHINCS+) is not a finished migration: it is never counted
    // as pqc, so it cannot report an asset as done or raise the readiness percentage.
    const pre = preStd;
    if (pre.length && !hasPqc) return { status: 'review', sev: 2, rules: pre, preStandard: true, name: text };
    if (hasPqc) return { status: 'pqc', sev: 0, rules: hits.filter(h => h.kind === 'pqc'), name: text };
    const info = hits.find(h => h.sev === 1);
    if (info) return { status: 'ok', sev: 1, rules: [info], name: text };
    return { status: 'ok', sev: 0, rules: hits, name: text };
  }


  // Algorithm database metadata: class, standard and deprecation per rule id. Reviewed 2026-11-30 against NIST IR 8547 / FIPS 203-205 pages.
  const META = {
    rsa: ['quantum-vulnerable', 'public-key', 'NIST IR 8547 (final, Oct 2026; https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf): NIST-approved use deprecated after 2030 and disallowed after 2035. These are NIST dates, not legal deadlines for Gulf or Egyptian firms'],
    ecc: ['quantum-vulnerable', 'public-key', 'NIST IR 8547 (final, Oct 2026; https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf): NIST-approved use deprecated after 2030 and disallowed after 2035. These are NIST dates, not legal deadlines for Gulf or Egyptian firms'],
    dh: ['quantum-vulnerable', 'public-key', 'NIST IR 8547 (final, Oct 2026; https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf): NIST-approved use deprecated after 2030 and disallowed after 2035. These are NIST dates, not legal deadlines for Gulf or Egyptian firms'],
    dsa: ['quantum-vulnerable', 'public-key', 'FIPS 186-5 (https://csrc.nist.gov/pubs/fips/186-5/final) no longer approves DSA for new signatures; see also NIST IR 8547'],
    md5: ['broken', 'hash', 'Collisions practical; do not use. RFC 6151 (https://www.rfc-editor.org/rfc/rfc6151)'],
    hmacsha1: ['deprecated', 'hash', 'FIPS 198-1 (https://csrc.nist.gov/pubs/fips/198-1/final) is the current HMAC standard; NIST has proposed withdrawing it in favour of SP 800-224 (https://csrc.nist.gov/pubs/sp/800/224/ipd), which is still an initial public draft. RFC 6151 and NIST SP 800-131A Rev.2: HMAC-SHA1 does not rely on collision resistance, and SP 800-131A Rev.2 disallows SHA-1 for digital signatures, not for HMAC. Deprecated for margin, not broken'],
    hmacsha2: ['classical', 'hash', 'HMAC with SHA-2 under FIPS 198-1 (https://csrc.nist.gov/pubs/fips/198-1/final), the current HMAC standard; a withdrawal has been proposed and its replacement SP 800-224 is in initial public draft. No practical attack, and the SHA-1 collisions do not apply to it'],
    sha1: ['deprecated', 'hash', 'Collisions demonstrated. NIST SP 800-131A Rev.2 (https://csrc.nist.gov/pubs/sp/800/131/a/r2/final) disallows SHA-1 for digital signatures; HMAC-SHA1 is a different use (FIPS 198-1)'],
    des: ['broken', 'symmetric', 'DES and RC4 are broken. Blowfish has a 64-bit block (Sweet32); see NIST SP 800-131A Rev.2 (https://csrc.nist.gov/pubs/sp/800/131/a/r2/final)'],
    des3: ['deprecated', 'symmetric', '3DES is deprecated, not broken: 64-bit block (Sweet32) and NIST SP 800-131A Rev.2 disallows it after 2023. No practical key recovery'],
    hmacmd5: ['deprecated', 'hash', 'RFC 6151 (https://www.rfc-editor.org/rfc/rfc6151): the MD5 collision attacks do not break HMAC-MD5, and replacing it is not urgent. A MAC is not a signature'],
    pqcpre: ['classical', 'public-key', 'Pre-standard names (Kyber/Dilithium/SPHINCS+) predate FIPS 203-205; the final standards are ML-KEM, ML-DSA and SLH-DSA'],
    tlsold: ['deprecated', 'protocol', 'RFC 8996 (https://www.rfc-editor.org/rfc/rfc8996) deprecates TLS 1.0 and 1.1; SSL 2.0 and 3.0 are older and also prohibited'],
    aes128: ['classical', 'symmetric', 'Grover\'s algorithm reduces the generic key-search margin of AES-128. NIST still accepts AES-128; NSA CNSA 2.0 requires AES-256 for national security systems'],
    aes: ['classical', 'symmetric', 'Symmetric/hash at 256-bit class: no known quantum break; still needs correct implementation and key management'],
    tls: ['classical', 'protocol', 'RFC 8446 (https://www.rfc-editor.org/rfc/rfc8446). TLS 1.2/1.3 protocol version only; key exchange and certificates are assessed separately'],
    pqc: ['pqc', 'public-key', 'NIST FIPS 203 (ML-KEM), 204 (ML-DSA), 205 (SLH-DSA), Aug 2024 (https://csrc.nist.gov/pubs/fips/203/final). A name match does not show the asset was migrated correctly; XMSS/LMS/HSS are NIST SP 800-208 stateful signatures (key-state risk)']
  };
  function family(t) {
    if (/(^|[^a-z])(tls|ssl)/.test(t)) return 'protocol';
    if (/(ml-?kem|kyber|ml-?dsa|dilithium|slh-?dsa|sphincs|falcon|hqc|sntrup|rsa|ecdsa|ecdh|ed25519|ed448|(^|[^a-z])ec([^a-z]|$)|(^|[^a-z])dh|dsa|x25519|x448|secp|prime256|p-?(256|384|521)|brainpool)/.test(t) && !/(^|[^a-z0-9])(des|3des)-cbc3/.test(t)) return 'public-key';
    if (/(^|[^a-z0-9])(3des|des)([^a-z]|$)|des-cbc3|(^|[^a-z])(aes|chacha|rc[24]|camellia|blowfish)/.test(t) && !/(hmac|hkdf)/.test(t)) return 'symmetric';
    if (/(sha|md[245]|hmac|hkdf|shake|blake|pbkdf|argon)/.test(t)) return 'hash';
    if (/(aes|chacha|des|rc[24]|blowfish|camellia)/.test(t)) return 'symmetric';
    return 'unknown';
  }
  function classify(text) {
    // OpenSSL names without ECDHE/DHE (AES128-SHA, AES256-GCM-SHA384, CAMELLIA128-SHA) are static-RSA key exchange suites.
    if (/^[ \t\r\n\f\v]*(aes|camellia|aria|seed)[0-9]*(-gcm)?-sha[0-9]*[ \t\r\n\f\v]*$/i.test(String(text))) text = 'RSA key exchange ' + text;
    const c = classify0(text), t = norm(text), r = c.rules && c.rules[0];
    const m = r && META[r.id];
    let cls = ({ vulnerable: 'quantum-vulnerable', pqc: 'pqc', hybrid: 'hybrid', review: 'unknown', ok: 'classical', weak: 'broken' })[c.status];
    if (c.status === 'weak' && c.weakRsa) cls = 'deprecated';
    if (c.status === 'weak' && m && !c.weakRsa) cls = m[0];
    let std = m ? m[2] : '', pq = null;
    // PQC naming status. Does not change the readiness class; only labels the name. FIPS 203-205 are final (Aug 2024).
    if (c.status === 'pqc' || c.status === 'hybrid') {
      const stateful = /xmss|hss[\/_ -]?lms|lms[\/_ -]?(sha|m32)|hss[\/_ -]?(sha|lms)/.test(t);
      const fin = /(ml-?kem|mlkem|ml-?dsa|mldsa|slh-?dsa)/.test(t);
      if (stateful) pq = 'stateful';
      else if (/draft|kyber|dilithium|sphincs/.test(t) && !fin) pq = 'pre-standard';
      else if (/falcon|fn-?dsa|hqc|sntrup/.test(t) && !fin) pq = 'not-final';
      else if (fin) pq = 'final';
      if (pq === 'stateful') std = 'NIST SP 800-208 stateful hash-based signatures (XMSS/LMS/HSS). Approved for narrow uses where the private key state can be managed; not FIPS 203/204/205 and not a stateless signature. https://csrc.nist.gov/pubs/sp/800/208/final';
      else if (pq === 'pre-standard') std = 'Pre-standard name (Kyber/Dilithium/SPHINCS+ or a draft hybrid). The final NIST standards are ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205); plan a migration to those. https://csrc.nist.gov/pubs/fips/203/final';
      else if (pq === 'not-final') std = 'Not one of the final FIPS 203-205 algorithms. FN-DSA (Falcon, planned FIPS 206, no draft published yet) and HQC (planned FIPS 207, no draft published yet) were not published as final standards when last checked; sntrup is not a NIST standard. Check https://csrc.nist.gov/projects/post-quantum-cryptography before relying on it.';
    }
    if (c.preStandard) {
      // Quantum-resistant in kind, but not a final standard: classed classical, never pqc.
      cls = 'classical'; pq = 'pre-standard';
      std = 'Pre-standard name (Kyber/Dilithium/SPHINCS+): not a FIPS 203-205 parameter set. The final standards are ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205). https://csrc.nist.gov/pubs/fips/203/final';
    }
    return Object.assign(c, { cls, family: family(t), standard: std, pqStatus: pq, lastReviewed: '2026-11-30' });
  }

  // ---- the older IBM CBOM dialect -------------------------------------------------------------
  // github.com/IBM/CBOM published this as a CycloneDX 1.4 extension before CycloneDX 1.6 took crypto
  // properties into the specification. Same idea, different field names: the algorithm is named by
  // algorithmProperties.variant, key material is assetType "relatedCryptoMaterial" with
  // relatedCryptoMaterialType, cipher suites are plain strings, a certificate names its two algorithms
  // inline instead of pointing at bom-refs, and the location is cryptoProperties.detectionContext[]
  // .filePath. Normalising in the reader is what makes an IBM document produce the same asset list as
  // the CycloneDX one: the classifier and the report only ever see one shape.
  const ibmAssetType = t => String(t == null ? '' : t) === 'relatedCryptoMaterial' ? 'related-crypto-material' : String(t == null ? '' : t);
  // The same concept, spelled two ways: the IBM schema writes key material types in camelCase
  // (publicKey, initializationVector) and CycloneDX writes them in kebab-case (public-key,
  // initialization-vector). Folded to the CycloneDX spelling so the two dialects name an asset the
  // same way and the report groups them together instead of listing one key twice.
  const ibmKeyType = t => String(t == null ? '' : t).replace(/([a-z0-9])([A-Z])/g, '$1-$2').toLowerCase();
  const ibmLocation = cp => {
    const d = cp && Array.isArray(cp.detectionContext) ? cp.detectionContext[0] : null;
    return d && typeof d === 'object' && !Array.isArray(d) && typeof d.filePath === 'string' ? d.filePath : '';
  };
  // "AES" with variant "AES-128-GCM" is AES-128-GCM, not "AES AES-128-GCM": the variant is the full
  // designation. When the variant does not carry the name, both are kept, the way a CycloneDX
  // parameter set is kept beside its algorithm.
  function ibmAlgorithmName(name, variant) {
    const n = String(name == null ? '' : name).trim(), v = String(variant == null ? '' : variant).trim();
    if (!v) return n;
    if (!n || v.toLowerCase().indexOf(n.toLowerCase()) > -1) return v;
    return n + ' ' + v;
  }
  // IBM writes the protocol version into the name ("tlsv12", "TLS 1.2") and has no version field, so
  // the name is normalised to the shape the CycloneDX reader composes (type + version) and to what the
  // classifier reads. A name that is not a TLS/SSL version is left exactly as the document wrote it.
  function ibmProtocolName(name) {
    const m = /^\s*(tls|ssl)[-_ ]?v?(\d{1,2})(?:[._](\d{1,2}))?\s*$/i.exec(String(name == null ? '' : name));
    if (!m) return '';
    const fam = m[1].toUpperCase();
    let maj = +m[2], min = m[3] === undefined ? 0 : +m[3];
    if (m[3] === undefined && m[2].length === 2) { maj = +m[2][0]; min = +m[2][1]; }
    return fam === 'SSL' ? fam + ' ' + maj : fam + ' ' + maj + '.' + min;
  }

  // Parse CycloneDX CBOM JSON, or plain text (one asset per line: "name[, location]").
  // opts.dialect = '1.4-cbom-1.0' reads the older IBM dialect through the same walk.
  function parse(input, opts) {
    const ibm = !!(opts && opts.dialect === '1.4-cbom-1.0');
    const items = [];
    let data = null, jsonFailed = false;
    try { data = JSON.parse(input); } catch (e) { jsonFailed = true; }
    // A document that declares itself JSON or XML and does not parse is refused, never re-read as a
    // list of lines. Reading it as lines invented assets out of punctuation: a truncated CBOM produced
    // eight "assets" ("{", "\"bomFormat\": \"CycloneDX\"") and a Critical 0% readiness, with no
    // notice that the file had failed to parse. This file has no XML reader, so XML is refused by name
    // instead of being turned into a list of tag fragments.
    if (jsonFailed && /^\s*[\[{]/.test(String(input))) { const bad = []; bad.parseError = 'invalid-json'; return bad; }
    if (/^\s*</.test(String(input))) { const bad = []; bad.parseError = 'xml-not-supported'; return bad; }
    // A JSON array of names (["RSA-2048","AES-256-GCM"]) is a plain list, read the same way the web
    // parser reads it. It is not a document, so it is not refused as one.
    if (Array.isArray(data) && data.length && data.every(x => typeof x === 'string' || typeof x === 'number')) {
      return data.slice(0, 20000).map(x => ({ text: String(x).trim(), type: 'asset', where: '' }));
    }
    if (data && typeof data === 'object') {
      const arr = x => Array.isArray(x) ? x : [], isObj = x => x !== null && typeof x === 'object' && !Array.isArray(x), MAXD = 50;
      const comps = arr(data.components).concat(arr(data.services));
      // bom-ref index so certificates and keys can resolve the algorithm they point to
      // A display label says each thing once: a part already written into the name is not repeated
      // ("TLS" + type "tls" + version "1.2" is "TLS 1.2", not "TLS tls 1.2"; "RSA-2048" + 2048 stays "RSA-2048").
      const label = (base, ...parts) => {
        let out = String(base == null ? '' : base).trim();
        for (const raw of parts) {
          const v = String(raw == null ? '' : raw).trim(); if (!v) continue;
          // A value the name already carries is not repeated: "SHA512withRSA" already says 512 and
          // "TLSv1.2" already says 1.2, and appending the parameter size to either produced
          // "SHA512withRSA 512" and "TLSv1.2 TLS 1.2". The substring test, not a word-boundary one,
          // is what catches a size written inside a longer token. The appended copy also used to be
          // read back as an RSA key size: "RSA 512" out of a SHA-512 signature ranked a certificate
          // P0 "broken today".
          if (out && out.toLowerCase().includes(v.toLowerCase())) continue;
          out = out ? out + ' ' + v : v;
        }
        return out;
      };
      const refs = Object.create(null); let tooDeep = false;
      const index = (c, d) => { if (!isObj(c)) return; if (d > MAXD) { tooDeep = true; return; } if (c['bom-ref']) refs[String(c['bom-ref'])] = c; arr(c.components).forEach(x => index(x, d + 1)); };
      comps.forEach(x => index(x, 0));
      const refName = (r, depth) => {
        const t = r && refs[r]; if (!t) return ''; const cp = t.cryptoProperties || {}, ap = cp.algorithmProperties || {}, kp = cp.relatedCryptoMaterialProperties || {};
        if (cp.assetType === 'related-crypto-material') { const inner = (depth || 0) < 2 ? refName(kp.algorithmRef, (depth || 0) + 1) : ''; return inner ? label(inner, kp.size ? String(kp.size) : '') : (isNamedKey(t) ? label(t.name, kp.size ? String(kp.size) : '') : ''); }
        return label(t.name, ap.parameterSetIdentifier, ap.curve);
      };
      const isNamedKey = t => { const kp = ((t.cryptoProperties || {}).relatedCryptoMaterialProperties) || {}; return !/secret/.test(String((ibm ? ibmKeyType(kp.relatedCryptoMaterialType) : kp.type) || '')) && !/@|[0-9a-f]{8}-[0-9a-f]{4}-/i.test(String(t.name || '')); };
      let skipped = 0, nonCrypto = 0; const unparsed = [];
      const walk = (c, d) => {
        if (!isObj(c)) return;
        if (d > MAXD) { tooDeep = true; return; }
        const cp = isObj(c.cryptoProperties) ? c.cryptoProperties : null;
        if (cp) {
          const o = x => isObj(x) ? x : {}; const ap = o(cp.algorithmProperties), pp = o(cp.protocolProperties), cert = o(cp.certificateProperties), kp = o(cp.relatedCryptoMaterialProperties);
          // An IBM document records the file a scanner found the asset in; a CycloneDX one records it as
          // an evidence occurrence. Both end up in the same `where`, which the report prints.
          const loc = (ibm ? ibmLocation(cp) : (c.evidence && c.evidence.occurrences && c.evidence.occurrences[0] && (c.evidence.occurrences[0].location))) || c['bom-ref'] || '';
          const at = ibm ? ibmAssetType(cp.assetType) : cp.assetType;
          if (at === 'protocol') {
            const suites = ibm
              ? arr(pp.tlsCipherSuites).map(s => typeof s === 'string' ? s.trim() : '').filter(Boolean)
              : arr(pp.cipherSuites).map(s => s && typeof s.name === 'string' && s.name).filter(Boolean);
            const pname = ibm ? (ibmProtocolName(c.name) || String(c.name == null ? '' : c.name).trim()) : label(c.name, pp.type ? String(pp.type).toUpperCase() : '', pp.version);
            items.push({ text: pname, type: 'protocol', where: loc });
            suites.forEach(s => items.push({ text: s, type: 'cipher suite', where: loc }));
          } else if (at === 'certificate') {
            // CycloneDX points at the two algorithm components; IBM writes their names inline, in the
            // same order (signature algorithm, then the subject public key algorithm).
            const rel = ibm ? [] : arr(cert.relatedCryptographicAssets).map(x => refName(x && x.ref)).filter(Boolean);
            const cname = (ibm
              ? [String(cert.certificateSignatureAlgorithm == null ? '' : cert.certificateSignatureAlgorithm).trim(), String(cert.certificateAlgorithm == null ? '' : cert.certificateAlgorithm).trim()]
              : [refName(cert.signatureAlgorithmRef), refName(cert.subjectPublicKeyRef)]).concat(rel).filter(Boolean).filter((v, i, a) => a.indexOf(v) === i).join(' ');
            if (cname) items.push({ text: [c.name, cname].filter(Boolean).join(' '), cname, type: 'certificate', where: loc, roleHint: 'sig' });
            else items.push({ text: c.name || 'certificate', type: 'certificate', where: loc, roleHint: 'sig' });
          } else if (at === 'related-crypto-material') {
            // IBM key material never points at an algorithm component, so the only key that can be named
            // here is one whose own name identifies it. A secret key with a random id is skipped and
            // counted, exactly as a CycloneDX one is: neither can be classified without an algorithm.
            const ktype = String((ibm ? ibmKeyType(kp.relatedCryptoMaterialType) : kp.type) == null ? '' : (ibm ? ibmKeyType(kp.relatedCryptoMaterialType) : kp.type)).trim();
            const rn = ibm ? '' : refName(kp.algorithmRef);
            // The size is joined through label(), so a key whose algorithm name already carries it
            // (RSA-2048) does not print it twice ("RSA-2048 2048").
            const rns = rn ? label(rn, kp.size ? String(kp.size) : '') : '';
            if (rn) items.push({ text: [c.name, ktype].filter(Boolean).join(' ') + ' (' + rns + ')', cname: rns, type: 'key', where: loc, sizeKnown: !!kp.size });
            else if (isNamedKey(c)) items.push({ text: [c.name, ktype].filter(Boolean).join(' '), cname: [c.name, kp.size].filter(Boolean).join(' '), type: 'key', where: loc, sizeKnown: !!kp.size });
            else { skipped++; if (unparsed.length < 200) unparsed.push({ name: String(c.name || c['bom-ref'] || '').slice(0, 80), type: 'key material', reason: 'no-algorithm' }); }
          } else {
            const prim = String(ap.primitive || '').toLowerCase(), fns = [].concat(ap.cryptoFunctions || []).map(x => String(x).toLowerCase());
            let roleHint = '';
            // A MAC is not a signature. HMAC assets declare primitive "mac" with the functions
            // sign/verify (that is what an HMAC call is), and reading those functions as a signature
            // put "signature" beside every HMAC in the report.
            if (prim === 'mac') roleHint = '';
            else if (prim === 'signature' || fns.some(f => /sign|verify/.test(f))) roleHint = 'sig';
            else if (/^(kem|key-?agree|key-?exchange|pke)$/.test(prim) || fns.some(f => /encapsulate|decapsulate|encrypt|decrypt|keyagree/.test(f))) roleHint = 'conf';
            const cname = ibm ? ibmAlgorithmName(c.name, ap.variant) : label(c.name, ap.parameterSetIdentifier, ap.curve);
            // sizeKnown is what the document itself stated: a parameter set, a curve, or a key size.
            // Confidence is computed from facts like this one and never from a guess about them.
            const sizeKnown = !!(ap.parameterSetIdentifier || ap.curve || ap.parameterSet);
            items.push({ text: cname, cname, type: at || 'algorithm', where: loc, roleHint, sizeKnown });
          }
        }
        else nonCrypto++;
        arr(c.components).forEach(x => walk(x, d + 1));
      };
      comps.forEach(x => walk(x, 0));
      items.skipped = skipped; items.unparsed = unparsed; items.nonCrypto = nonCrypto; if (tooDeep) items.tooDeep = true;
      if (items.length || data.bomFormat) return items;
      // Valid JSON that is not a CycloneDX document at all: a package.json, a config file, an empty
      // object, an array of records. This reader can tell that much (no bomFormat, no components, no
      // services), so it says so instead of printing an empty report that reads as "no crypto found".
      const notCbom = []; notCbom.parseError = 'not-a-cbom'; return notCbom;
    }
    String(input).split(/\r?\n/).map(l => l.trim()).filter(l => l && !l.startsWith('#')).forEach(l => {
      const [a, ...rest] = l.split(/[,;\t]/);
      items.push({ text: a.trim(), type: 'asset', where: rest.join(' ').trim() });
    });
    return items;
  }

  function analyze(input) {
    const parsed = parse(input);
    // A refused document is reported as refused, with no counts at all: an empty list would read as
    // "this scan found nothing", which is the opposite answer.
    if (parsed.parseError) {
      return { items: [], list: [], counts: { total: 0, vulnerable: 0, weak: 0, review: 0, ok: 0, pqc: 0, hybrid: 0 }, ready: null, level: 'none', maxSev: 0, error: parsed.parseError };
    }
    const items = parsed.map(i => Object.assign({}, i, classify(i.text)));
    // group identical (name+status) for compact report. The map has no prototype: a component named
    // "__proto__" used to be written onto Object.prototype (polluting every object in the page) and
    // then vanish from the report, and a component named "constructor" produced an empty row.
    const groups = Object.create(null);
    items.forEach(i => {
      const k = i.text.trim().toLowerCase();
      (groups[k] = groups[k] || Object.assign({}, i, { count: 0, wheres: [] })).count++;
      if (i.where && groups[k].wheres.length < 3) groups[k].wheres.push(i.where);
    });
    const list = Object.values(groups).sort((a, b) => b.sev - a.sev || b.count - a.count);
    const n = items.length;
    const c = s => items.filter(i => i.status === s).length;
    const counts = { total: n, vulnerable: c('vulnerable'), weak: c('weak'), review: c('review'), ok: c('ok'), pqc: c('pqc'), hybrid: c('hybrid') };
    // Same formula as the web engine (src/analyze.js): migrated assets over assets that need
    // migration, one denominator for every number shown. A hybrid asset is in transition, not
    // migrated, and is reported on its own line; symmetric/hash/TLS-version assets are not counted.
    const need = counts.vulnerable + counts.weak + counts.pqc + counts.hybrid;
    const ready = need ? Math.round(100 * counts.pqc / need) : null;
    const maxSev = items.reduce((m, i) => Math.max(m, i.sev), 0);
    const level = !n ? 'none' : (counts.weak || items.some(i => i.sev === 4)) ? 'critical' : counts.vulnerable ? 'high' : counts.review ? 'medium' : 'low';
    return { items, list, counts, ready, level, maxSev };
  }

  const T = {
    en: {
      dir: 'ltr', title: 'Post-Quantum Cryptography Readiness Report', gen: 'Generated', score: 'Quantum readiness', assets: 'Crypto assets found',
      level: 'Overall risk', levels: { none: 'No data', low: 'Low', medium: 'Needs review', high: 'High', critical: 'Critical' },
      st: { vulnerable: 'Quantum-vulnerable', weak: 'Broken/obsolete today', review: 'Unknown, review', ok: 'OK', pqc: 'Post-quantum', hybrid: 'Hybrid' },
      sum: 'Summary', find: 'Findings', cols: ['Asset', 'Type', 'Count', 'Status', 'Why it matters', 'Recommended replacement'],
      plan: 'Migration plan', ref: 'Regulatory and standards context', caveat: 'Limits of this report',
      phases: [
        ['Phase 0: Inventory (now)', 'Complete the cryptographic inventory: every system, library, certificate, key and protocol. This report covers only what the input file listed.'],
        ['Phase 1: Fix what is broken today', 'Remove MD5, SHA-1, DES/3DES, RC4, SSL/TLS 1.0-1.1 and RSA keys under 2048 bits. This is needed regardless of quantum computers.'],
        ['Phase 2: Prioritise by data lifetime', 'Start with key exchange and encryption that protects data which must stay secret for 10+ years (harvest-now-decrypt-later). Then long-lived signatures: root CAs, firmware signing, code signing.'],
        ['Phase 3: Pilot hybrid', 'Enable hybrid key exchange (for example X25519+ML-KEM-768) on TLS endpoints that support it, then test on one non-critical service. Check vendor roadmaps for HSMs, VPNs and payment systems.'],
        ['Phase 4: Roll out and retire', 'Move to ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205). Plan to retire RSA/ECC following NIST IR 8547 (deprecated 2030, disallowed 2035).']
      ],
      refs: [
        'NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA): final post-quantum standards, August 2024.',
        'NIST IR 8547 (final, Oct 2026): transition timeline. NIST-approved use of RSA/ECC is deprecated after 2030 and disallowed after 2035 (federal key-establishment target 31 Dec 2030, signatures 31 Dec 2031). These are NIST and US-federal dates, not legal deadlines for Gulf or Egyptian firms. https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf',
        'SAMA circular 482021280 (27 Aug 2026): enterprise quantum-risk assessment by end of Q1 2027 and cryptographic asset identification and classification by end of Q4 2026 (quarter-end, not a specific day). Read from the SAMA rulebook English text, which is a translated document: https://www.rulebook.sama.gov.sa/en/enhancement-operational-resilience-address-quantum-computing-risks'
      ],
      cav: ['Automated rule-based classification by algorithm name. It is not an audit and not legal or compliance advice.', 'Unknown algorithms are marked "review", not "safe".', 'It does not detect crypto that your scanner missed. Garbage in, garbage out.', 'Readiness % is an internal indicator, not an official standard or certified score: (post-quantum + half of hybrid) divided by the public-key assets that need migration (vulnerable, broken, post-quantum, hybrid). AES, SHA and TLS-version lines are not counted. A post-quantum name match does not show the asset was migrated correctly.'],
      noitems: 'No cryptographic assets were found in the input.',
      refusedTitle: 'This input was not read',
      refused: {
        'invalid-json': 'The input looks like JSON (it starts with { or [) but does not parse: it is truncated, corrupt, or not JSON at all. Nothing was analysed, and no asset list is shown, because a partly-read document would have produced assets invented from punctuation.',
        'xml-not-supported': 'The input is XML. This reader handles CycloneDX CBOM JSON and text scanner output only; use the site, which reads nmap XML, or pqcheck. Nothing was analysed.',
        'not-a-cbom': 'The input is valid JSON, but it is not a CycloneDX CBOM: it has no bomFormat, components or services. Nothing was analysed. This reader can tell that much and stops there; it cannot tell whether the file was meant to be an inventory in another format, so check what produced it.'
      }
    },
    ar: {
      dir: 'rtl', title: 'تقرير جاهزية التشفير المقاوم للكمّي (PQC)', gen: 'تاريخ الإنشاء', score: 'الجاهزية الكمّية', assets: 'عدد الأصول التشفيرية',
      level: 'مستوى الخطر العام', levels: { none: 'لا بيانات', low: 'منخفض', medium: 'يحتاج مراجعة', high: 'مرتفع', critical: 'حرج' },
      st: { vulnerable: 'ضعيف أمام الكمّي', weak: 'مكسور/متقادم اليوم', review: 'غير معروف، يُراجَع', ok: 'سليم', pqc: 'مقاوم للكمّي', hybrid: 'هجين' },
      sum: 'الملخص', find: 'النتائج', cols: ['الأصل', 'النوع', 'العدد', 'الحالة', 'سبب الأهمية', 'البديل المقترح'],
      plan: 'خطة الانتقال', ref: 'السياق التنظيمي والمعايير', caveat: 'حدود هذا التقرير',
      phases: [
        ['المرحلة 0: الجرد (الآن)', 'أكمل جرد التشفير: كل الأنظمة والمكتبات والشهادات والمفاتيح والبروتوكولات. هذا التقرير يغطي فقط ما ورد في ملف الإدخال.'],
        ['المرحلة 1: إصلاح المكسور اليوم', 'أزل MD5 وSHA-1 وDES/3DES وRC4 وSSL/TLS 1.0-1.1 ومفاتيح RSA أقل من 2048 بت. هذا مطلوب بغض النظر عن الحواسيب الكمّية.'],
        ['المرحلة 2: الأولوية حسب عمر البيانات', 'ابدأ بتبادل المفاتيح والتشفير الذي يحمي بيانات يجب أن تبقى سرّية 10 سنوات أو أكثر (خطر الجمع الآن وفك التشفير لاحقًا). ثم التوقيعات طويلة الأمد: الشهادات الجذرية وتوقيع البرمجيات.'],
        ['المرحلة 3: تجربة الوضع الهجين', 'فعّل تبادل المفاتيح الهجين (مثل X25519+ML-KEM-768) على نقاط TLS التي تدعمه، وجرّبه على خدمة غير حرجة. راجع خطط الموردين لأجهزة HSM وشبكات VPN وأنظمة الدفع.'],
        ['المرحلة 4: التعميم والإيقاف', 'انتقل إلى ML-KEM (FIPS 203) وML-DSA (FIPS 204) وSLH-DSA (FIPS 205). خطّط لإيقاف RSA/ECC وفق NIST IR 8547 (إيقاف الاستحسان 2030، والمنع 2035).']
      ],
      refs: [
        'معايير NIST النهائية: FIPS 203 (ML-KEM) وFIPS 204 (ML-DSA) وFIPS 205 (SLH-DSA)، أغسطس 2024.',
        'NIST IR 8547 (نسخة نهائية، أكتوبر 2026): الجدول الزمني للانتقال. الاستخدام المعتمد من NIST لـ RSA/ECC يُوقف استحسانه بعد 2030 ويُمنع بعد 2035. هذه تواريخ NIST والحكومة الأمريكية وليست مواعيد قانونية على الجهات الخليجية أو المصرية. https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf',
        'تعميم ساما رقم 482021280 (27 أغسطس 2026): تقييم مؤسسي لمخاطر الحوسبة الكمّية بنهاية الربع الأول 2027، وتحديد وتصنيف الأصول التشفيرية بنهاية الربع الرابع 2026 (نهاية الربع وليس يومًا محددًا). مأخوذ من النص الإنجليزي في دليل ساما وهو نص مترجم: https://www.rulebook.sama.gov.sa/en/enhancement-operational-resilience-address-quantum-computing-risks'
      ],
      cav: ['تصنيف آلي مبني على قواعد واسم الخوارزمية. ليس تدقيقًا وليس استشارة قانونية أو امتثال.', 'الخوارزميات غير المعروفة تُصنَّف "للمراجعة" وليست "آمنة".', 'لا يكتشف التشفير الذي فاته الماسح الأصلي. جودة النتيجة من جودة الإدخال.', 'نسبة الجاهزية مؤشر داخلي وليست معيارًا رسميًا ولا درجة معتمدة: (الأصول المقاومة للكمّي + نصف الهجين) مقسومة على أصول المفتاح العام التي تحتاج انتقالًا (المعرضة والمكسورة والمقاومة والهجينة). لا تُحتسب أسطر AES وSHA وإصدار TLS. وتطابق اسم خوارزمية مقاومة للكمّي لا يثبت أن الأصل انتُقل إليه بشكل صحيح.'],
      noitems: 'لم يتم العثور على أصول تشفيرية في الإدخال.',
      refusedTitle: 'لم تتم قراءة هذا الإدخال',
      refused: {
        'invalid-json': 'الإدخال يبدو JSON (يبدأ بـ { أو [) لكنه لا يُحلَّل: مقطوع أو تالف أو ليس JSON أصلًا. لم يُحلَّل شيء ولم تُعرض قائمة أصول، لأن قراءة ملف نصف مقروء كانت ستنتج أصولًا مُختلقة من علامات الترقيم.',
        'xml-not-supported': 'الإدخال XML. هذا القارئ يتعامل مع CycloneDX CBOM بصيغة JSON ومع مخرجات الماسحات النصية فقط؛ استخدم الموقع (يقرأ nmap XML) أو pqcheck. لم يُحلَّل شيء.',
        'not-a-cbom': 'الإدخال JSON صالح لكنه ليس CycloneDX CBOM: لا يحوي bomFormat ولا components ولا services. لم يُحلَّل شيء. القارئ يستطيع تمييز هذا الحد ويتوقف عنده؛ ولا يستطيع أن يعرف هل الملف كان جردًا بصيغة أخرى، فراجع الأداة التي أنتجته.'
      }
    }
  };
  const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  const li = lang => lang === 'ar' ? 1 : 0;

  function reasonFix(g, lang) {
    const r = g.rules[0];
    if (!r) return [lang === 'ar' ? 'الخوارزمية غير موجودة في قواعد الأداة.' : 'Algorithm not in this tool\'s rules.', lang === 'ar' ? 'تحقق يدويًا من خبير تشفير.' : 'Check manually with a cryptography expert.'];
    let why = r.why[li(lang)];
    if (g.weakRsa) why = (lang === 'ar' ? `مفتاح RSA بحجم ${g.weakRsa} بت ضعيف حتى اليوم. ` : `RSA key of ${g.weakRsa} bits is weak even today. `) + why;
    if (g.status === 'hybrid') why = lang === 'ar' ? 'يجمع خوارزمية كلاسيكية مع PQC. جيد للانتقال.' : 'Combines a classical and a PQC algorithm. Good for transition.';
    return [why, r.fix[li(lang)]];
  }

  function reportHTML(a, lang, date) {
    const t = T[lang], c = a.counts;
    const col = { critical: '#b3261e', high: '#c2570c', medium: '#8a6f00', low: '#2e7d32', none: '#666' }[a.level];
    const stc = { vulnerable: '#c2570c', weak: '#b3261e', review: '#8a6f00', ok: '#2e7d32', pqc: '#1b6ec2', hybrid: '#1b6ec2' };
    let h = `<div class="rep" dir="${t.dir}" lang="${lang}"><h1>${t.title}</h1><p class="muted">${t.gen}: ${esc(date)}</p>`;
    // A refused document gets a refusal, not a report with zero assets.
    if (a.error) return h + `<div class="alert err" role="alert" style="border:1px solid #b3261e;border-radius:10px;padding:12px 14px"><h2 style="margin:0 0 6px;color:#b3261e">${esc(t.refusedTitle)}</h2><p style="margin:0">${esc(t.refused[a.error] || a.error)}</p></div></div>`;
    h += `<div class="cards"><div class="card"><b style="color:${col}">${a.ready == null ? '—' : a.ready + '%'}</b><span>${t.score}</span></div><div class="card"><b>${c.total}</b><span>${t.assets}</span></div><div class="card"><b style="color:${col}">${t.levels[a.level]}</b><span>${t.level}</span></div></div>`;
    h += `<h2>${t.sum}</h2><ul>` + ['vulnerable', 'weak', 'review', 'hybrid', 'pqc', 'ok'].map(s => `<li><span class="dot" style="background:${stc[s]}"></span>${t.st[s]}: <b>${c[s]}</b></li>`).join('') + '</ul>';
    h += `<h2>${t.find}</h2>`;
    if (!a.list.length) h += `<p>${t.noitems}</p>`;
    else {
      h += `<div class="tw"><table><thead><tr>${t.cols.map(x => `<th>${x}</th>`).join('')}</tr></thead><tbody>`;
      a.list.forEach(g => { const [why, fix] = reasonFix(g, lang); h += `<tr><td dir="ltr" class="mono">${esc(g.text)}${g.wheres.length ? `<br><small>${esc(g.wheres.join(' | '))}</small>` : ''}</td><td>${esc(g.type)}</td><td>${g.count}</td><td><span class="pill" style="background:${stc[g.status]}">${t.st[g.status]}</span></td><td>${esc(why)}</td><td>${esc(fix)}</td></tr>`; });
      h += '</tbody></table></div>';
    }
    h += `<h2>${t.plan}</h2><ol>` + t.phases.map(p => `<li><b>${p[0]}</b><br>${p[1]}</li>`).join('') + '</ol>';
    h += `<h2>${t.ref}</h2><ul>` + t.refs.map(x => `<li>${esc(x)}</li>`).join('') + '</ul>';
    h += `<h2>${t.caveat}</h2><ul>` + t.cav.map(x => `<li>${esc(x)}</li>`).join('') + '</ul></div>';
    return h;
  }

  function reportMD(a, lang, date) {
    const t = T[lang], c = a.counts;
    if (a.error) return `# ${t.title}\n\n${t.gen}: ${date}\n\n## ${t.refusedTitle}\n\n${t.refused[a.error] || a.error}\n`;
    let m = `# ${t.title}\n\n${t.gen}: ${date}\n\n`;
    m += `- ${t.score}: **${a.ready == null ? '—' : a.ready + '%'}**\n- ${t.assets}: **${c.total}**\n- ${t.level}: **${t.levels[a.level]}**\n\n## ${t.sum}\n\n`;
    ['vulnerable', 'weak', 'review', 'hybrid', 'pqc', 'ok'].forEach(s => m += `- ${t.st[s]}: ${c[s]}\n`);
    m += `\n## ${t.find}\n\n`;
    if (!a.list.length) m += t.noitems + '\n';
    else {
      m += `| ${t.cols.join(' | ')} |\n|${t.cols.map(() => '---').join('|')}|\n`;
      a.list.forEach(g => { const [why, fix] = reasonFix(g, lang); m += `| ${g.text.replace(/\|/g, '/')} | ${g.type} | ${g.count} | ${t.st[g.status]} | ${why} | ${fix} |\n`; });
    }
    m += `\n## ${t.plan}\n\n` + t.phases.map((p, i) => `${i + 1}. **${p[0]}**: ${p[1]}`).join('\n');
    m += `\n\n## ${t.ref}\n\n` + t.refs.map(x => `- ${x}`).join('\n');
    m += `\n\n## ${t.caveat}\n\n` + t.cav.map(x => `- ${x}`).join('\n') + '\n';
    return m;
  }

  // The one default assumption set. Every page that shows a number derived from these settings reads
  // them here, so the tool, the dashboard and the scan-diff page cannot drift apart. Z is not a
  // forecast and there is no consensus on it: the three Z values are editable scenarios, and the
  // analyzer's input fields, board.js and the report all start from this object.
  // Every number Tahsin uses to plan rather than to measure, in one table. Nothing in it is a
  // measurement: each row says where its value came from and what changes when it changes, and the
  // tool prints the source beside every number it produces from these rows. A constant added to
  // DEFAULTS without a row here fails tests/planning-constants.test.js, so a new assumption cannot
  // ship unlabelled. Z is not a forecast and there is no consensus on it: the three Z values are
  // editable scenarios.
  const PLANNING = Object.freeze([
    { key: 'Z', value: 15, source: 'assumption',
      ar: 'Z المركزي: السنوات حتى يُكسر RSA/ECC', en: 'Central Z: years until RSA/ECC can be broken',
      effectAr: 'يحدد أي أصل تبادل مفاتيح يُعدّ معرّضًا اليوم', effectEn: 'decides which key-exchange assets count as exposed today' },
    { key: 'Zopt', value: 25, source: 'assumption',
      ar: 'Z المتفائل: حاسوب كمّي متأخر', en: 'Optimistic Z: a late quantum computer',
      effectAr: 'حدّ السيناريو المتفائل في جدول التعرّض', effectEn: 'the upper bound in the exposure scenario table' },
    { key: 'Zcons', value: 10, source: 'assumption',
      ar: 'Z المتحفظ: حاسوب كمّي مبكر', en: 'Conservative Z: an early quantum computer',
      effectAr: 'حدّ السيناريو المتحفظ في جدول التعرّض', effectEn: 'the lower bound in the exposure scenario table' },
    { key: 'Y', value: 5, source: 'assumption',
      ar: 'Y: سنوات الانتقال', en: 'Y: years you need to migrate',
      effectAr: 'يُجمع مع عمر البيانات في معادلة موسكا', effectEn: 'added to the data lifetime in the Mosca inequality' },
    { key: 'team', value: 2, source: 'assumption',
      ar: 'حجم الفريق الهندسي', en: 'Engineers on the migration team',
      effectAr: 'يحوّل أيام-فرد إلى أشهر وأسابيع', effectEn: 'turns person-days into months and weeks' },
    { key: 'daysPerMonth', value: 18, source: 'assumption',
      ar: 'أيام إنتاجية في الشهر لكل مهندس', en: 'Productive days per month per engineer',
      effectAr: 'يحوّل أيام-فرد إلى أشهر، والشهر يُقرّب إلى نصف شهر أعلى', effectEn: 'turns person-days into months, each month rounded up to the next half' },
    { key: 'rate', value: 0, source: 'your input',
      ar: 'سعر يوم العمل (فارغ يعني لا تُعرض تكلفة)', en: 'Day rate (empty means no cost is shown)',
      effectAr: 'يضرب أيام-فرد فيُنتج التكلفة التقريبية', effectEn: 'multiplied by person-days to give the indicative cost' },
    { key: 'units.tls', value: 3, source: 'assumption',
      ar: 'أيام لكل نقطة TLS أو حزمة تشفير', en: 'Days per TLS endpoint or cipher suite',
      effectAr: 'يحدد أيام-فرد لكل أصل من هذا النوع', effectEn: 'sets the person-days for each asset of this kind' },
    { key: 'units.cert', value: 4, source: 'assumption',
      ar: 'أيام لكل شهادة أو مفتاح', en: 'Days per certificate or key',
      effectAr: 'يحدد أيام-فرد لكل أصل من هذا النوع', effectEn: 'sets the person-days for each asset of this kind' },
    { key: 'units.code', value: 6, source: 'assumption',
      ar: 'أيام لكل خوارزمية في الشيفرة أو المكتبات', en: 'Days per algorithm in code or libraries',
      effectAr: 'يحدد أيام-فرد لكل أصل من هذا النوع', effectEn: 'sets the person-days for each asset of this kind' },
    { key: 'units.other', value: 5, source: 'assumption',
      ar: 'أيام لكل أصل آخر', en: 'Days per other asset',
      effectAr: 'يحدد أيام-فرد لكل أصل من هذا النوع', effectEn: 'sets the person-days for each asset of this kind' },
    { key: 'units.weak', value: 2, source: 'assumption',
      ar: 'أيام لإصلاح أصل مكسور اليوم', en: 'Days to fix a broken-today asset',
      effectAr: 'يحدد أيام-فرد لكل أصل من هذا النوع', effectEn: 'sets the person-days for each asset of this kind' },
  ]);
  const DEFAULTS = (() => {
    const o = { units: {} };
    PLANNING.forEach(r => { if (r.key.indexOf('units.') === 0) o.units[r.key.slice(6)] = r.value; else o[r.key] = r.value; });
    return Object.freeze(Object.assign(o, { units: Object.freeze(o.units) }));
  })();
  // The words the tool prints beside an assumption. One table, so the command line, the dashboard,
  // the rendered report and the web page cannot describe the same number differently.
  const SRC = { assumption: { ar: 'افتراض', en: 'assumption' }, 'your input': { ar: 'مدخلك', en: 'your input' } };
  const planningRows = lang => PLANNING.map(r => ({ key: r.key, value: r.value, source: r.source, sourceWord: (SRC[r.source] || SRC.assumption)[lang === 'ar' ? 'ar' : 'en'], label: lang === 'ar' ? r.ar : r.en, effect: lang === 'ar' ? r.effectAr : r.effectEn }));

  root.PQCM = root.PQCM || {};
  const api = { analyze, classify, parse, rsaSize, META, RULES: R, reportHTML, reportMD, T, DEFAULTS, PLANNING, planningRows, SRC };
  root.PQCM.core = api;
  if (typeof module !== 'undefined') module.exports = api; else root.PQC = api;
})(typeof window !== "undefined" ? window : globalThis);
