// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Per-algorithm analysis shown next to every asset: the primitive and its size, how a quantum computer threatens it,
// the NIST status with the citation and the date it stops being allowed, and the concrete replacement.
// Every status, citation and date here is the one already recorded in src/core.js (META), reviewed 2026-11-30 against
// the cited pages. Nothing in this file is inferred: a rule with no source gets no NIST line.
(function (root) {
  const M = root.PQCM = root.PQCM || {};
  const REVIEWED = '2026-11-30';

  const IR = { label: 'NIST IR 8547 (final, Oct 2026)', url: 'https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf' };
  const F186 = { label: 'NIST FIPS 186-5', url: 'https://csrc.nist.gov/pubs/fips/186-5/final' };
  const SP131 = { label: 'NIST SP 800-131A Rev.2', url: 'https://csrc.nist.gov/pubs/sp/800/131/a/r2/final' };
  const FIPS198 = { label: 'NIST FIPS 198-1 (HMAC)', url: 'https://csrc.nist.gov/pubs/fips/198-1/final' };
  const RFC6151 = { label: 'RFC 6151', url: 'https://www.rfc-editor.org/rfc/rfc6151' };
  const RFC9142 = { label: 'RFC 9142', url: 'https://www.rfc-editor.org/rfc/rfc9142' };
  const RFC8996 = { label: 'RFC 8996', url: 'https://www.rfc-editor.org/rfc/rfc8996' };
  const RFC8446 = { label: 'RFC 8446', url: 'https://www.rfc-editor.org/rfc/rfc8446' };
  const F203 = { label: 'NIST FIPS 203 (ML-KEM)', url: 'https://csrc.nist.gov/pubs/fips/203/final' };
  const F204 = { label: 'NIST FIPS 204 (ML-DSA)', url: 'https://csrc.nist.gov/pubs/fips/204/final' };
  const F205 = { label: 'NIST FIPS 205 (SLH-DSA)', url: 'https://csrc.nist.gov/pubs/fips/205/final' };
  const SP208 = { label: 'NIST SP 800-208 (stateful hash-based signatures)', url: 'https://csrc.nist.gov/pubs/sp/800/208/final' };
  const RFC8332 = { label: 'RFC 8332', url: 'https://www.rfc-editor.org/rfc/rfc8332' };

  // status: 'dep2030-dis2035' | 'not-approved-new' | 'disallowed-sig' | 'not-approved' | 'approved'
  //       | 'rfc-deprecated' | 'final-standard' | 'no-algorithm'
  const A = {
    rsa: {
      primitive: ['توقيع وتبادل مفاتيح بمفتاح عام (RSA)', 'public-key signature and key establishment (RSA)'],
      quantum: 'shor', nist: { status: 'dep2030-dis2035', cite: IR, disallow: '2035' },
      replace: ['ML-KEM-768 (FIPS 203) لتبادل المفاتيح وML-DSA-65 (FIPS 204) للتوقيع، هجينًا أثناء الانتقال', 'ML-KEM-768 (FIPS 203) for key establishment and ML-DSA-65 (FIPS 204) for signatures, hybrid during the transition']
    },
    ecc: {
      primitive: ['توقيع أو تبادل مفاتيح على منحنى إهليلجي (ECC)', 'signature or key establishment on an elliptic curve (ECC)'],
      quantum: 'shor', nist: { status: 'dep2030-dis2035', cite: IR, disallow: '2035' },
      replace: ['ML-KEM-768 (FIPS 203) لتبادل المفاتيح وML-DSA-65 (FIPS 204) للتوقيع، مثل X25519+ML-KEM-768 أولًا', 'ML-KEM-768 (FIPS 203) for key establishment and ML-DSA-65 (FIPS 204) for signatures, e.g. X25519+ML-KEM-768 first']
    },
    dh: {
      primitive: ['تبادل مفاتيح بمفتاح عام (Diffie-Hellman)', 'public-key key establishment (Diffie-Hellman)'],
      quantum: 'shor', nist: { status: 'dep2030-dis2035', cite: IR, disallow: '2035' },
      replace: ['ML-KEM-768 (FIPS 203)، هجينًا أولًا', 'ML-KEM-768 (FIPS 203), hybrid first']
    },
    elgamal: {
      primitive: ['تشفير أو تبادل مفاتيح بمفتاح عام (ElGamal/ECIES)', 'public-key encryption or key establishment (ElGamal/ECIES)'],
      quantum: 'shor', nist: { status: 'dep2030-dis2035', cite: IR, disallow: '2035' },
      replace: ['ML-KEM-768 (FIPS 203)', 'ML-KEM-768 (FIPS 203)']
    },
    dsa: {
      primitive: ['توقيع بمفتاح عام (DSA)', 'public-key signature (DSA)'],
      quantum: 'shor', nist: { status: 'not-approved-new', cite: F186, disallow: '' },
      replace: ['ML-DSA-65 (FIPS 204) أو SLH-DSA (FIPS 205)', 'ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205)']
    },
    md5: {
      primitive: ['دالة هاش (MD2/MD4/MD5)', 'hash function (MD2/MD4/MD5)'],
      quantum: 'none', nist: { status: 'not-approved', cite: RFC6151, disallow: '' },
      replace: ['SHA-256 أو SHA-3', 'SHA-256 or SHA-3']
    },
    sha1: {
      primitive: ['دالة هاش (SHA-1)', 'hash function (SHA-1)'],
      quantum: 'none', nist: { status: 'disallowed-sig', cite: SP131, disallow: '' },
      replace: ['SHA-256/384 أو SHA-3 للتوقيعات', 'SHA-256/384 or SHA-3 for signatures']
    },
    sshrsa: {
      primitive: ['توقيع SSH (RSA/SHA-1)', 'SSH signature (RSA/SHA-1)'],
      quantum: 'none', nist: { status: 'rfc-must-not', cite: RFC9142, disallow: '' },
      replace: ['rsa-sha2-256/512 أو ssh-ed25519، ثم ML-DSA عندما يدعمه OpenSSH', 'rsa-sha2-256/512 or ssh-ed25519, then ML-DSA when OpenSSH supports it']
    },
    sshdss: {
      primitive: ['توقيع SSH (DSA/SHA-1 بحجم 1024 بت ثابت)', 'SSH signature (1024-bit DSA/SHA-1, fixed size)'],
      quantum: 'shor', nist: { status: 'not-approved-new', cite: F186, disallow: '' },
      replace: ['ssh-ed25519 أو مفاتيح ECDSA', 'ssh-ed25519 or ECDSA keys']
    },
    jwtnone: {
      primitive: ['رمز JWT بلا توقيع', 'JWT with no signature'],
      quantum: 'none', nist: { status: 'no-algorithm', cite: null, disallow: '' },
      replace: ['ارفض alg=none وقيّد الخوارزميات (ES256/EdDSA الآن)', 'Reject alg=none and pin the allowed algorithms (ES256/EdDSA now)']
    },
    des: {
      primitive: ['تشفير متناظر (DES/3DES/RC4/Blowfish)', 'symmetric encryption (DES/3DES/RC4/Blowfish)'],
      quantum: 'none', nist: { status: 'not-approved', cite: SP131, disallow: '' },
      replace: ['AES-256-GCM أو ChaCha20-Poly1305', 'AES-256-GCM or ChaCha20-Poly1305']
    },
    des3: {
      primitive: ['تشفير متناظر (3DES)', 'symmetric encryption (3DES)'],
      quantum: 'sweet32', nist: { status: 'not-approved', cite: SP131, disallow: '' },
      replace: ['AES-256-GCM أو ChaCha20-Poly1305', 'AES-256-GCM or ChaCha20-Poly1305']
    },
    hmacmd5: {
      primitive: ['رمز مصادقة رسالة (HMAC-MD5)', 'message authentication code (HMAC-MD5)'],
      quantum: 'none', nist: { status: 'hmac-md5', cite: RFC6151, disallow: '' },
      replace: ['HMAC-SHA-256 عند الإمكان؛ الأمر ليس عاجلًا، والمصادقة ليست توقيعًا', 'HMAC-SHA-256 when convenient; not urgent, and a MAC is not a signature']
    },
    hmacsha1: {
      primitive: ['رمز مصادقة رسالة (HMAC-SHA1)', 'message authentication code (HMAC-SHA1)'],
      quantum: 'none', nist: { status: 'hmac-sha1', cite: FIPS198, disallow: '' },
      replace: ['HMAC-SHA-256 حيث يسمح البروتوكول؛ متقادم وليس مكسورًا اليوم', 'HMAC-SHA-256 where the protocol allows it; deprecated, not broken today']
    },
    hmacsha2: {
      primitive: ['رمز مصادقة رسالة (HMAC-SHA-2)', 'message authentication code (HMAC-SHA-2)'],
      quantum: 'none', nist: { status: 'hmac-sha2', cite: FIPS198, disallow: '' },
      replace: ['لا إجراء', 'No action']
    },
    pqcpre: {
      primitive: ['اسم مقاوم للكمّي قبل المعيار النهائي (Kyber/Dilithium/SPHINCS+)', 'pre-standard post-quantum name (Kyber/Dilithium/SPHINCS+)'],
      quantum: 'none', nist: { status: 'pre-standard', cite: F203, disallow: '' },
      replace: ['ML-KEM-768 (FIPS 203) لتبادل المفاتيح وML-DSA-65 (FIPS 204) أو SLH-DSA (FIPS 205) للتوقيع', 'ML-KEM-768 (FIPS 203) for key establishment and ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205) for signatures']
    },
    tlsold: {
      primitive: ['إصدار بروتوكول (SSL 2/3 وTLS 1.0/1.1)', 'protocol version (SSL 2/3 and TLS 1.0/1.1)'],
      quantum: 'proto', nist: { status: 'rfc-deprecated', cite: RFC8996, disallow: '' },
      replace: ['TLS 1.3', 'TLS 1.3']
    },
    aes128: {
      primitive: ['تشفير متناظر (AES-128)', 'symmetric encryption (AES-128)'],
      quantum: 'grover', nist: { status: 'approved', cite: null, disallow: '' },
      replace: ['AES-256 احتياط مضاعف، وحيث تفرضه سياسة أو CNSA 2.0؛ طول التخزين لا يضعف AES-128', 'AES-256 as defence in depth, and where a policy or CNSA 2.0 requires it; long storage does not weaken AES-128']
    },
    aes: {
      primitive: ['تشفير متناظر أو هاش بحجم 256 بت', 'symmetric encryption or hash at 256-bit class'],
      quantum: 'none', nist: { status: 'approved', cite: null, disallow: '' },
      replace: ['لا إجراء كمّي؛ يبقى تنفيذ صحيح وإدارة مفاتيح', 'No quantum action; correct implementation and key management still apply']
    },
    tls: {
      primitive: ['إصدار بروتوكول (TLS 1.2/1.3)', 'protocol version (TLS 1.2/1.3)'],
      quantum: 'proto', nist: { status: 'approved', cite: RFC8446, disallow: '' },
      replace: ['TLS 1.3 بمجموعات هجينة؛ تبادل المفاتيح والشهادة يُقيَّمان منفصلين', 'TLS 1.3 with hybrid groups; key exchange and certificates are assessed separately']
    },
    pqc: {
      primitive: ['توقيع أو تبادل مفاتيح مقاوم للكمّي', 'post-quantum signature or key establishment'],
      quantum: 'none', nist: { status: 'final-standard', cite: F203, disallow: '' },
      replace: ['تحقق من أن الاسم هو معيار نهائي: ML-KEM (FIPS 203) وML-DSA (FIPS 204) وSLH-DSA (FIPS 205)', 'Check the name is a final standard: ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205)']
    }
  };

  const QUANTUM = {
    shor: ['مكسور أمام حاسوب كمّي كبير (خوارزمية Shor)، والبيانات الملتقطة اليوم تُفك لاحقًا', 'broken by a large quantum computer (Shor), so data captured today can be decrypted later'],
    shorsig: ['مكسور أمام حاسوب كمّي كبير (خوارزمية Shor): الخطر تزوير التوقيع ما دام المفتاح موثوقًا، وليس فك بيانات التُقطت اليوم (HNDL يخص تبادل المفاتيح، NIST IR 8547 §3)', 'broken by a large quantum computer (Shor): the risk is forgery while the key is still trusted, not decryption of data captured today (HNDL applies to key establishment, NIST IR 8547 §3)'],
    grover: ['تنخفض هامش القوة إلى النصف (Grover) ولا يُكسر', 'Grover halves the strength margin; it is not broken'],
    none: ['لا كسر كمّي معروف عند هذا الحجم', 'no known quantum break at this size'],
    proto: ['إصدار بروتوكول؛ تبادل المفاتيح والشهادة يُقيَّمان منفصلين', 'a protocol version; key exchange and certificates are assessed separately'],
    hybrid: ['يجمع مكوّنًا كلاسيكيًا مع PQC، ويبقى آمنًا ما دام أحد المكوّنين آمنًا (NIST IR 8547 §3.2.1)؛ يُخطَّط لانتقال ثانٍ إلى PQC وحده', 'combines a classical component with PQC and stays secure while at least one component is secure (NIST IR 8547 §3.2.1); plan a second transition to PQC-only'],
    stateful: ['توقيع قائم على الهاش بحالة مفتاح: مقاوم للكمّي، وخطر التشغيل هو إعادة استخدام حالة المفتاح الخاص', 'hash-based signature with key state: quantum-resistant, and its operational risk is private-key state reuse'],
    sweet32: ['3DES له بلوك 64 بت: هجوم Sweet32 يكسر الجلسات الطويلة، وهو متقادم وممنوع بعد 2023 في معايير NIST؛ ليس مكسورًا بالطريقة نفسها التي كُسر بها DES وRC4', '3DES has a 64-bit block: the Sweet32 birthday attack breaks long-lived sessions; it is deprecated and disallowed after 2023 in NIST standards, and it is not broken in the same way DES and RC4 are']
  };

  function nistLine(nist) {
    const s = nist && nist.status;
    if (s === 'dep2030-dis2035') return ['NIST IR 8547: يُوقف استحسان الاستخدام بعد 2030 ويُمنع بعد 2035 (تواريخ NIST وليست مواعيد قانونية خليجية)', 'NIST IR 8547: deprecated after 2030 and disallowed after 2035 (NIST dates, not Gulf legal deadlines)'];
    if (s === 'not-approved-new') return ['FIPS 186-5 لم تعد تعتمد DSA لتوقيعات جديدة', 'FIPS 186-5 no longer approves DSA for new signatures'];
    if (s === 'disallowed-sig') return ['NIST SP 800-131A Rev.2 تمنع SHA-1 في التوقيعات الرقمية (HMAC-SHA1 استخدام مختلف)', 'NIST SP 800-131A Rev.2 disallows SHA-1 for digital signatures (HMAC-SHA1 is a different use)'];
    if (s === 'not-approved') return ['غير معتمدة لدى NIST', 'not NIST-approved'];
    if (s === 'approved') return ['معتمدة لدى NIST اليوم', 'NIST-approved today'];
    if (s === 'rfc-deprecated') return ['RFC 8996 أعلن إهمال TLS 1.0 و1.1', 'RFC 8996 deprecates TLS 1.0 and 1.1'];
    if (s === 'final-standard') return ['معيار نهائي منشور من NIST (FIPS 203/204/205، أغسطس 2024)', 'published final NIST standard (FIPS 203/204/205, August 2024)'];
    if (s === 'stateful-standard') return ['NIST SP 800-208: توقيعات حالة (XMSS/LMS/HSS) معتمدة لاستخدامات محدودة تشترط إدارة حالة المفتاح؛ ليست FIPS 203/204/205', 'NIST SP 800-208 stateful hash-based signatures (XMSS/LMS/HSS): approved for narrow uses that require key-state management; not FIPS 203/204/205'];
    if (s === 'pre-standard') return ['اسم ما قبل المعيار: Kyber وDilithium وSPHINCS+ تغيّرت أسماؤها ومقاييسها قبل النشر؛ المعايير النهائية هي ML-KEM (FIPS 203) وML-DSA (FIPS 204) وSLH-DSA (FIPS 205)', 'pre-standard name: Kyber, Dilithium and SPHINCS+ changed before publication; the final standards are ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205)'];
    if (s === 'not-final') return ['ليس معيارًا نهائيًا: Falcon هو FN-DSA (FIPS 206، قيد الإعداد ولم تُنشر مسودته بعد)، وHQC اختير للتوحيد وسيصدر في FIPS 207 ولم تُنشر مسودته بعد، وsntrup ليس خطة NIST', 'not a final standard: Falcon is FN-DSA (FIPS 206, in development and no draft published yet), HQC was selected for standardization and will be FIPS 207 (no draft published yet), and sntrup is not a NIST scheme'];
    if (s === 'hybrid-composite') return ['NIST IR 8547 §3.2.1: التركيب الهجين مسموح حتى لو كان أحد المدخلين غير معتمد، ويبقى آمنًا ما دام أحد المكوّنين آمنًا؛ ويُخطَّط لانتقال ثانٍ إلى PQC وحده', 'NIST IR 8547 §3.2.1: the composite is allowed even if one input is not approved, and stays secure while at least one component is secure; plan a second transition to PQC-only'];
    if (s === 'no-nist-date') return ['NIST IR 8547 لا يعطي تاريخًا لهذه الخوارزمية (جداوله تذكر ECDH/MQV وRSA)؛ هي مكسورة أمام Shor بلا موعد رسمي', 'NIST IR 8547 gives no transition date for this algorithm (its tables cover ECDH/MQV and RSA); it is broken by Shor with no official date'];
    if (s === 'hmac-sha1') return ['FIPS 198-1 هو معيار HMAC الحالي، وقد اقترحت NIST سحبه لصالح SP 800-224 الذي ما زال مسودة أولى؛ وNIST SP 800-131A Rev.2 تمنع SHA-1 في التوقيعات الرقمية وليس في HMAC: لا هجوم عملي، والانتقال للمهامش والتقادم', 'FIPS 198-1 is the current HMAC standard, and NIST has proposed withdrawing it in favour of SP 800-224, which is still an initial public draft; NIST SP 800-131A Rev.2 disallows SHA-1 for digital signatures, not for HMAC: no practical attack, and the move is about margin and deprecation'];
    if (s === 'hmac-sha2') return ['FIPS 198-1 (الحالي؛ اقترحت NIST سحبه لصالح SP 800-224 في مسودة أولى): HMAC مع SHA-2 معتمد ولا هجوم عملي عليه', 'FIPS 198-1 (current; NIST has proposed withdrawing it in favour of SP 800-224, in initial public draft): HMAC with SHA-2 is approved and has no practical attack'];
    if (s === 'hmac-md5') return ['RFC 6151 §2: ليس عاجلًا التوقف عن MD5 في HMAC-MD5، لكن التصاميم الجديدة يجب ألا تستخدمه (وMD5 ممنوع في التوقيعات)', 'RFC 6151 §2: it is not urgent to stop using MD5 in HMAC-MD5, but new protocol designs should not employ it (and MD5 must not be used for signatures)'];
    if (s === 'ssh-rsa-sha1') return ['RFC 8332 يعرّف rsa-sha2-256/512، وOpenSSH 8.8 (2021) عطّل ssh-rsa افتراضيًا، وSP 800-131A Rev.2 تمنع SHA-1 في التوقيعات', 'RFC 8332 defines rsa-sha2-256/512, OpenSSH 8.8 (2021) disabled ssh-rsa by default, and SP 800-131A Rev.2 disallows SHA-1 for signatures'];
    if (s === 'no-algorithm') return ['لا خوارزمية أصلًا: التوقيع لا يُتحقق منه', 'no algorithm at all: the signature is not verified'];
    return null;
  }

  // Size in bits, only when the asset text itself states it. Never guessed from a name.
  function sizeOf(text, id) {
    const t = String(text || '').toLowerCase();
    if (id === 'rsa') { const n = M.core.rsaSize(t); return n ? n + '-bit' : ''; }
    let m = /aes[- ]?(\d{3})/.exec(t); if (m) return m[1] + '-bit';
    m = /sha-?(\d{3})/.exec(t); if (m) return m[1] + '-bit';
    if (/chacha(12|20)/.test(t)) return '256-bit'; // ChaCha takes a 256-bit key; 12/20 is the round count, not the size
    m = /(p-?|secp|prime)(256|384|521)/.exec(t); if (m) return m[2] + '-bit curve';
    m = /(ed25519|x25519)/.test(t) ? '25519' : ''; if (m) return '255-bit curve';
    return '';
  }

  const STATE = /xmss|hss[\/_ -]?lms|lms[\/_ -]?(sha|m32)|hss[\/_ -]?(sha|lms)/;
  const SOFT3 = /(3des|tdea|triple-?des|des-?ede|cbc3)/;

  // NIST status for a PQC name comes from core's pqStatus, never from the rule id.
  function pqcNist(c, t) {
    if (STATE.test(t)) return { status: 'stateful-standard', cite: SP208, disallow: '' };
    if (c.pqStatus === 'pre-standard') return { status: 'pre-standard', cite: F203, disallow: '' };
    if (c.pqStatus === 'not-final') return { status: 'not-final', cite: null, disallow: '' };
    if (c.pqStatus === 'final') return { status: 'final-standard', cite: F203, disallow: '' };
    return { status: 'not-final', cite: null, disallow: '' };
  }

  function hybridInfo(c, role) {
    return {
      id: 'hybrid',
      primitive: ['تركيب هجين: خوارزمية كلاسيكية مع خوارزمية مقاومة للكمّي', 'hybrid: a classical algorithm combined with a post-quantum one'],
      quantum: 'hybrid',
      nist: { status: 'hybrid-composite', cite: IR, disallow: '' },
      replace: ['أبقِ الهجين كخطوة انتقال، ثم انتقل إلى PQC وحده (ML-KEM للتشفير وML-DSA أو SLH-DSA للتوقيع) عندما يدعمه الطرفان', 'Keep the hybrid as the transition step, then move to PQC-only (ML-KEM for key establishment, ML-DSA or SLH-DSA for signatures) once both ends support it'],
      size: '', cls: c.cls, status: c.status, role: role || ''
    };
  }

  function infoFor(text, role) {
    const c = M.core.classify(text);
    const t = String(text || '').toLowerCase();
    if (c.status === 'hybrid') return hybridInfo(c, role);
    const id = (c.rules && c.rules[0] && c.rules[0].id) || '';
    const a = A[id];
    if (!a) return null;
    let nist = a.nist, quantum = a.quantum, primitive = a.primitive, replace = a.replace;
    if (id === 'pqc') {
      nist = pqcNist(c, t);
      if (nist.status === 'stateful-standard') {
        quantum = 'stateful';
        replace = ['أبقِه حيث يمكن إدارة حالة المفتاح الخاص؛ ليس بديلًا عامًا عن التوقيعات عديمة الحالة (ML-DSA/SLH-DSA)', 'Keep it where private-key state can be managed; it is not a general replacement for stateless signatures (ML-DSA/SLH-DSA)'];
      }
      if (nist.status === 'pre-standard') replace = ['انتقل إلى المعيار النهائي: ML-KEM (FIPS 203) لتبادل المفاتيح، وML-DSA (FIPS 204) أو SLH-DSA (FIPS 205) للتوقيع', 'Move to the final standard: ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for signatures'];
      if (nist.status === 'not-final') replace = ['لا تعتمد عليه كمعيار نهائي؛ استخدم ML-KEM أو ML-DSA أو SLH-DSA، وتحقّق من حالة التوحيد قبل أي التزام', 'Do not treat it as a final standard; use ML-KEM, ML-DSA or SLH-DSA and check the standardization status before committing'];
    }
    if (id === 'elgamal') nist = { status: 'no-nist-date', cite: null, disallow: '' };
    if (id === 'md5' && /hmac/.test(t)) { nist = { status: 'hmac-md5', cite: RFC6151, disallow: '' }; quantum = 'none'; }
    if (id === 'sshrsa') nist = { status: 'ssh-rsa-sha1', cite: RFC8332, disallow: '' };
    if (id === 'des' && SOFT3.test(t)) {
      quantum = 'sweet32';
      primitive = ['تشفير متناظر (3DES)', 'symmetric encryption (3DES)'];
    }
    return { id: id, primitive: primitive, quantum: quantum, nist: nist, replace: replace, size: sizeOf(text, id), cls: c.cls, status: c.status, role: role || '' };
  }

  // One reasoning line per asset, in the requested language, plus the citation to link.
  // role: 'sig' | 'conf' | 'unknown' as the report uses it, so the sentence matches the risk model.
  function why(text, lang, role) {
    const i = lang === 'ar' ? 0 : 1;
    const info = infoFor(text, role);
    if (!info) return null;
    const nl = nistLine(info.nist);
    const q = info.quantum === 'shor' && role === 'sig' ? QUANTUM.shorsig : QUANTUM[info.quantum];
    const parts = [];
    parts.push(info.primitive[i] + (info.size ? ' ' + info.size : ''));
    if (q) parts.push(q[i]);
    if (nl) parts.push(nl[i]);
    parts.push((i === 0 ? 'البديل: ' : 'Replace with: ') + info.replace[i]);
    return { id: info.id, text: parts.join(' · '), cite: info.nist.cite, reviewed: REVIEWED };
  }

  M.algoinfo = { why: why, infoFor: infoFor, table: A, sizeOf: sizeOf, nistLine: nistLine, pqcNist: pqcNist, REVIEWED: REVIEWED };
  if (typeof module !== 'undefined') module.exports = M.algoinfo;
})(typeof window !== 'undefined' ? window : globalThis);
