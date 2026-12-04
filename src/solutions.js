// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Remediation guides: steps, config examples and sources. Only guides relevant to the findings are shown.
(function (root) {
  const M = root.PQCM = root.PQCM || {};
  const NGX_CLASSIC = 'ssl_protocols TLSv1.2 TLSv1.3;\nssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;\nssl_prefer_server_ciphers off;';
  const G = [
    { id: 'tls-hardening', rules: ['des', 'tlsold', 'md5'], title: ['إصلاح البروتوكولات وحزم التشفير المكسورة (TLS)', 'Fix broken protocols and cipher suites (TLS)'],
      steps: [['عطّل SSLv3 وTLS 1.0 وTLS 1.1 والحزم التي تستخدم DES/3DES/RC4/MD5.', 'Disable SSLv3, TLS 1.0, TLS 1.1 and suites using DES/3DES/RC4/MD5.'], ['استخدم قائمة حزم حديثة (مثال أدناه، أعد توليدها لإصدارات خوادمك من مولّد Mozilla).', 'Use a modern suite list (example below; regenerate it for your server versions from the Mozilla generator).'], ['أعد الفحص بـ testssl.sh أو sslscan وتأكد أن P0 اختفت.', 'Re-scan with testssl.sh or sslscan and confirm P0 is gone.']],
      code: [['nginx', NGX_CLASSIC], ['apache', 'SSLProtocol -all +TLSv1.2 +TLSv1.3\nSSLHonorCipherOrder off'], ['verify', 'openssl s_client -connect example.com:443 -tls1_1   # should fail\ntestssl.sh --protocols --ciphers example.com:443']],
      sources: ['https://ssl-config.mozilla.org/', 'https://www.rfc-editor.org/rfc/rfc8996'], caveat: ['القائمة مثال بصيغة ملف Mozilla المتوسط وقد لا تناسب عملاءك القدامى. اختبر قبل النشر.', 'The list is an example in the style of the Mozilla intermediate profile and may not suit your oldest clients. Test before deploying.'] },
    { id: 'weak-keys', rules: ['sha1', 'rsa'], when: it => it.weakRsa || /sha-?1/i.test(it.text), title: ['إعادة إصدار الشهادات والمفاتيح الضعيفة (RSA أقل من 2048 أو توقيع SHA-1)', 'Re-issue weak keys and certificates (RSA below 2048 or SHA-1 signature)'],
      steps: [['ولّد مفتاحًا جديدًا (RSA 3072 كحل مؤقت، أو ECDSA P-256) وأصدر طلب شهادة بـ SHA-256.', 'Generate a new key (RSA 3072 as an interim, or ECDSA P-256) and a CSR signed with SHA-256.'], ['ما زال RSA وECDSA ضعيفين أمام الكمّي: هذه خطوة لإصلاح الضعف الحالي فقط.', 'RSA and ECDSA are still quantum-vulnerable: this only fixes the weakness that exists today.'], ['احمِ المفتاح الخاص ولا تُدخله في ملفات الجرد أو هذه الأداة.', 'Protect the private key and never put it in inventory files or this tool.']],
      code: [['openssl', 'openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out key.pem\nopenssl req -new -key key.pem -sha256 -out request.csr']], sources: ['https://www.openssl.org/docs/manmaster/man1/openssl-genpkey.html', 'https://csrc.nist.gov/pubs/sp/800/131/a/r2/final'], caveat: ['تحقق من توثيق إصدار OpenSSL لديك.', 'Check the documentation for your OpenSSL version.'] },
    { id: 'hybrid-tls', rules: ['rsa', 'ecc', 'dh', 'dsa'], when: it => it.role !== 'sig', title: ['تجربة تبادل مفاتيح هجين في TLS (للبيانات طويلة العمر)', 'Pilot hybrid key exchange in TLS (for long-lived data)'],
      steps: [['تأكد أن الخادم مبني على OpenSSL 3.5 أو أحدث: مجموعات KEM الهجينة تظهر افتراضيًا فيه.', 'Make sure the server is built with OpenSSL 3.5 or newer: hybrid KEM groups are in its default list.'], ['فعّل TLS 1.3 (الهجين لا يعمل مع TLS 1.2) وحدّد المجموعات إن أردت.', 'Enable TLS 1.3 (hybrid does not apply to TLS 1.2) and set the groups if you want to.'], ['اختبر بعملاء حقيقيين: بعض العملاء والأجهزة الوسيطة قد تفشل مع ClientHello أكبر.', 'Test with real clients: some clients and middleboxes may fail with the larger ClientHello.']],
      code: [['nginx', 'ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519;'], ['verify', 'openssl s_client -groups X25519MLKEM768 -tls1_3 -connect example.com:443\n# look for: Negotiated TLS1.3 group: X25519MLKEM768']],
      sources: ['https://docs.nginx.com/app-delivery/google/quickstart/pqc/', 'https://blog.nginx.org/blog/pqc-nginx', 'https://openssl-library.org/news/openssl-3.5-notes/'], caveat: ['الهجين يحمي سرّية الجلسة من الجمع ثم الفك لاحقًا، لكنه لا يغيّر شهادات الخادم أو توقيعاتها. تقييد nginx على TLS 1.3 فقط يُسقط عملاء TLS 1.2.', 'Hybrid protects session confidentiality against harvest-now-decrypt-later; it does not change server certificates or signatures. Restricting nginx to TLS 1.3 drops TLS 1.2-only clients.'] },
    { id: 'ssh', rules: ['rsa', 'ecc', 'dh'], when: it => it.role !== 'sig', title: ['SSH: تبادل مفاتيح مقاوم للكمّي', 'SSH: post-quantum key exchange'],
      steps: [['OpenSSH 10.0 فما فوق يستخدم mlkem768x25519-sha256 افتراضيًا. في الإصدارات الأقدم (9.9 فما فوق) يمكن تفعيله.', 'OpenSSH 10.0 and later uses mlkem768x25519-sha256 by default. Older releases (9.9 and later) can enable it.'], ['حدّث OpenSSH على الخوادم والعملاء.', 'Update OpenSSH on servers and clients.']],
      code: [['sshd_config', 'KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256']], sources: ['https://www.openssh.org/pq.html'], caveat: ['هذا يخص تبادل المفاتيح فقط، أما مفاتيح الهوية (توقيعات المضيف والمستخدم) فما زالت كلاسيكية.', 'This covers key exchange only; host and user identity keys (signatures) are still classical.'] },
    { id: 'signatures', rules: ['rsa', 'ecc', 'dsa'], when: it => it.role === 'sig', title: ['التوقيعات والشهادات: خطة لا إصلاح فوري', 'Signatures and certificates: plan, not an immediate fix'],
      steps: [['حدّد التوقيعات التي يجب أن تبقى صالحة سنوات (برمجيات، شهادات جذر، مستندات).', 'Identify signatures that must stay valid for years (firmware, root CAs, documents).'], ['اسأل مزوّد الشهادات والـHSM ومورّد البرمجيات عن دعم ML-DSA (FIPS 204) وSLH-DSA (FIPS 205) وموعده.', 'Ask your CA, HSM and software vendors about ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) support and timing.'], ['اجعل أنظمتك مرنة تشفيريًا: خوارزمية قابلة للتبديل دون إعادة بناء.', 'Make systems crypto-agile: an algorithm you can swap without a rebuild.']],
      code: [], sources: ['https://csrc.nist.gov/pubs/fips/204/final', 'https://csrc.nist.gov/pubs/fips/205/final'], caveat: ['لم أتحقق من توفّر شهادات PQC موثوقة علنًا لدى مزودي الشهادات.', 'I did not verify whether publicly trusted PQC certificates are available from CAs.'] }
  ];
  function relevant(a) {
    const out = [];
    G.forEach(g => {
      const hit = a.list.some(x => x.rules && x.rules.some(r => g.rules.includes(r.id)) && (x.status === 'weak' || x.status === 'vulnerable') && (!g.when || g.when(x)));
      if (hit) out.push(g);
    });
    return out;
  }
  // Service requests go by email to the published address. The GitHub form is the fallback.
  const REQUEST_EMAIL = 'tahsin.pqc@gmail.com';
  const CONSULT = 'https://github.com/tahsin-pqc/tahsin/issues/new';
  function requestBody(a, lang, date) {
    const ar = lang === 'ar', c = a.counts;
    return ar
      ? `مرحبًا،\n\nأرغب في استشارة بخصوص جاهزية التشفير المقاوم للكمّي.\nملخص التقرير (${date}): ${c.total} أصل، ${c.atRisk} معرّض أو مكسور، P0=${c.P0}، P1=${c.P1}، مستوى الخطر: ${a.level}.\n\nالاسم:\nالجهة:\nطريقة التواصل المفضلة:\nما يشمله العمل عندنا:\nالموعد الذي تحتاجه:\nتفاصيل إضافية:\n`
      : `Hello,\n\nI would like to ask for a consultation about post-quantum cryptography readiness.\nReport summary (${date}): ${c.total} assets, ${c.atRisk} at-risk or broken, P0=${c.P0}, P1=${c.P1}, risk level: ${a.level}.\n\nName:\nOrganisation:\nPreferred contact:\nWhat it would cover on our side:\nWhen you need it:\nAdditional details:\n`;
  }
  function requestSubject(lang) {
    return lang === 'ar' ? 'طلب استشارة - تحصين' : 'Consultation request - Tahsin';
  }
  function mailto(a, lang, date) {
    return 'mailto:' + REQUEST_EMAIL + '?subject=' + encodeURIComponent(requestSubject(lang)) + '&body=' + encodeURIComponent(requestBody(a, lang, date));
  }
  function githubFallback(a, lang, date) {
    return CONSULT + '?template=feedback.yml&title=' + encodeURIComponent(requestSubject(lang)) + '&what=' + encodeURIComponent(requestBody(a, lang, date));
  }
  M.solutions = { GUIDES: G, relevant, mailto, githubFallback, REQUEST_EMAIL, CONSULT };
})(typeof window !== 'undefined' ? window : globalThis);
