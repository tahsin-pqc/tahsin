// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Crypto-agility self-assessment (roadmap phase 2.6). Questions + score + recommendations.
// Honest label: a self-assessment checklist, not an audit and not a certification.
(function (root) {
  const M = root.PQCM = root.PQCM || {};
  // Each question: id, q (ar/en), help (ar/en), rec (ar/en shown when the answer is not "yes").
  const QUESTIONS = [
    { id: 'inventory',
      q: ['هل لديك جرد حديث بأماكن استخدام التشفير (شهادات، مفاتيح، بروتوكولات، مكتبات)؟', 'Do you have a current inventory of where cryptography is used (certificates, keys, protocols, libraries)?'],
      help: ['ملف CBOM أو قائمة موثقة. هذه الأداة تبنيه من مخرجات ماسحاتك.', 'A CBOM or a documented list. This tool builds one from your scanner outputs.'],
      rec: ['ابدأ بجرد تشفيري: شغّل testssl وnmap على نطاقاتك وارفع النتائج هنا لبناء CBOM أولي.', 'Start with a crypto inventory: run testssl and nmap on your domains and upload the outputs here to build an initial CBOM.'] },
    { id: 'config',
      q: ['هل يمكن تغيير الخوارزميات من الإعدادات دون تعديل الشيفرة؟', 'Can algorithms be changed from configuration without code changes?'],
      help: ['مثال: تعديل ssl_ciphers في nginx بدل خوارزمية مكتوبة داخل التطبيق.', 'Example: editing ssl_ciphers in nginx instead of an algorithm hardcoded in the app.'],
      rec: ['انقل اختيار الخوارزميات إلى ملفات الإعداد أو طبقة تجريد مركزية، وحدّد الأماكن التي تحوي خوارزميات مكتوبة في الشيفرة.', 'Move algorithm selection into config files or a central abstraction layer, and list the places with hardcoded algorithms.'] },
    { id: 'library',
      q: ['هل تعتمد على مكتبات تشفير محدَّثة ومدعومة بدل تنفيذ خاص بك؟', 'Do you rely on maintained crypto libraries instead of your own implementations?'],
      help: ['مكتبة محدثة تُضاف لها خوارزميات PQC بتحديث، لا بإعادة كتابة.', 'A maintained library gains PQC algorithms with an update, not a rewrite.'],
      rec: ['وحّد التشفير في مكتبات مدعومة (OpenSSL 3.5+، BoringSSL، مكتبات PQC المعروفة) وتتبع إصداراتها.', 'Consolidate crypto in supported libraries (OpenSSL 3.5+, BoringSSL, known PQC libraries) and track their versions.'] },
    { id: 'tls13',
      q: ['هل نقاط TLS لديك تدعم TLS 1.3؟', 'Do your TLS endpoints support TLS 1.3?'],
      help: ['TLS 1.3 هو أساس تبادل المفاتيح الهجين (مثل X25519MLKEM768) أثناء الانتقال.', 'TLS 1.3 is the base for hybrid key exchange (e.g. X25519MLKEM768) during the transition.'],
      rec: ['فعّل TLS 1.3 على كل نقاطك، وتابع دعم مكتبتك لتبادل المفاتيح الهجين ML-KEM.', 'Enable TLS 1.3 on all endpoints, and track your library\'s support for hybrid ML-KEM key exchange.'] },
    { id: 'rotation',
      q: ['هل يمكنك إصدار الشهادات وتدوير المفاتيح بسرعة (آليًا)؟', 'Can you issue certificates and rotate keys quickly (automated)?'],
      help: ['أتمتة مثل ACME أو خط أنابيب داخلي؛ التدوير اليدوي البطيء يوقف أي انتقال.', 'Automation such as ACME or an internal pipeline; slow manual rotation blocks any migration.'],
      rec: ['أتمت إصدار الشهادات وتدويرها (ACME أو CA داخلية مؤتمتة) وقِس الزمن الفعلي للتدوير.', 'Automate certificate issuance and rotation (ACME or an automated internal CA) and measure the real rotation time.'] },
    { id: 'vendors',
      q: ['هل تعرف أي الموردين والمكتبات يجب أن يصدروا تحديثات PQC، وهل تتابع خططهم؟', 'Do you know which vendors and libraries must ship PQC updates, and do you track their roadmaps?'],
      help: ['HSM، بوابات الدفع، مكتبات التوقيع، أنظمة التشغيل والمتصفحات.', 'HSMs, payment gateways, signing libraries, operating systems and browsers.'],
      rec: ['اسأل كل مورد عن خارطة طريق PQC الخاصة به (مواعيد ML-KEM/ML-DSA) وسجّل الإجابات كمخاطر.', 'Ask every vendor for their PQC roadmap (ML-KEM/ML-DSA dates) and record the answers as risks.'] },
    { id: 'testing',
      q: ['هل لديك بيئة اختبار تجرّب فيها خوارزمية جديدة قبل الإنتاج؟', 'Do you have a staging environment to try a new algorithm before production?'],
      help: ['الانتقال بلا اختبار يعطل التوافق مع العملاء والشركاء.', 'Migrating without testing breaks interoperability with clients and partners.'],
      rec: ['جهّز بيئة اختبار فيها خوارزميات هجينة، واختبر التوافق مع أهم عملائك قبل أي تغيير إنتاجي.', 'Set up a staging environment with hybrid algorithms, and test interoperability with your key clients before any production change.'] },
    { id: 'longlived',
      q: ['هل تعرف أي البيانات والتوقيعات يجب أن تبقى صالحة أكثر من 10 سنوات؟', 'Do you know which data and signatures must stay valid for more than 10 years?'],
      help: ['هذا هو مدخل X في معادلة موسكا داخل التقرير.', 'This is the X input of the Mosca inequality in the report.'],
      rec: ['حدّد البيانات طويلة العمر والتوقيعات القانونية، وأدخل أعمارها الفعلية في حقول "عمر البيانات" لكل مصدر.', 'Identify long-lived data and legal signatures, and enter their real lifetimes in the "data lifetime" field of each source.'] }
  ];
  const ANSWERS = ['no', 'partial', 'yes'];
  const ANSWER_TXT = { no: ['لا', 'No'], partial: ['جزئيًا', 'Partly'], yes: ['نعم', 'Yes'] };
  // ans: {id: 'no'|'partial'|'yes'}. Score 0-100; grade bands; recs for every non-yes answer.
  function assess(ans) {
    ans = ans || {};
    let pts = 0; const recs = [];
    QUESTIONS.forEach(q => {
      const a = ANSWERS.includes(ans[q.id]) ? ans[q.id] : 'no';
      pts += { no: 0, partial: 1, yes: 2 }[a];
      if (a !== 'yes') recs.push({ id: q.id, answer: a, rec: q.rec });
    });
    const score = Math.round(100 * pts / (2 * QUESTIONS.length));
    const grade = score >= 70 ? 'high' : score >= 40 ? 'medium' : 'low';
    return { score, grade, recs, total: QUESTIONS.length };
  }
  const GRADE_TXT = { low: ['منخفضة', 'Low'], medium: ['متوسطة', 'Medium'], high: ['عالية', 'High'] };
  M.agility = { QUESTIONS, ANSWERS, ANSWER_TXT, GRADE_TXT, assess };
})(typeof window !== 'undefined' ? window : globalThis);
