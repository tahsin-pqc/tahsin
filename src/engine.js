// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// UNUSED / LEGACY: not loaded by build.js, index.js or the tests. Kept only for history; the site uses src/core.js + src/report.js. Do not rely on this file.
// Multi-source analysis, priority, effort, regulatory mapping, bilingual report. Depends on core.js (PQC).
(function (root) {
  const P = typeof module !== 'undefined' ? require('./core.js') : root.PQC;
  const esc = s => String(s == null ? '' : s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));

  // ---------- input parsing ----------
  const TOK = /TLS_[A-Z0-9_]+|(?:ECDHE|DHE|ECDH|DH)-[A-Z0-9-]+|DES-CBC3-SHA|[A-Za-z0-9]{1,64}WithRSA\w{0,32}|ecdsa-with-SHA\d+|rsaEncryption|id-ecPublicKey|TLSv?1\.\d|SSLv\d|X25519\w*|secp\d+r1|prime256v1|ML-?KEM-?\d*|Kyber\d*|ML-?DSA-?\d*|Dilithium\d*|Ed25519|AES[-_]?\d{3}[-_A-Z0-9]*|3DES|RC4|MD5|SHA-?1\b|RSA[- ]?\d{3,5}/gi;
  function textScan(input) {
    const out = []; let lastRsa = null;
    String(input).split(/\r?\n/).forEach(line => {
      const pk = line.match(/Public-Key:\s*\((\d+)\s*bit\)/i);
      if (pk && lastRsa) { lastRsa.text += ' ' + pk[1]; lastRsa = null; return; }
      (line.match(TOK) || []).forEach(m => {
        const it = { text: m, type: /^tls_|-/i.test(m) && /cbc|gcm|sha|chacha/i.test(m) ? 'cipher suite' : /^(tls|ssl)v?\d/i.test(m) ? 'protocol' : /with|encryption|publickey/i.test(m) ? 'certificate' : 'algorithm', where: '' };
        out.push(it); lastRsa = /^rsaencryption$/i.test(m) ? it : null;
      });
    });
    return out;
  }
  function parseSource(input) {
    let data = null; try { data = JSON.parse(input); } catch (e) {}
    if (data && typeof data === 'object') return { mode: 'cbom', items: P.parse(input) };
    if (/(Signature Algorithm|Public Key Algorithm|Public-Key|Accepted|Preferred|Cipher|TLSv|SSLv|Protocol|testssl|sslscan|Certificate)/i.test(input)) return { mode: 'scan', items: textScan(input) };
    return { mode: 'list', items: P.parse(input) };
  }

  // ---------- roles, priority ----------
  function role(text) {
    const t = String(text).toLowerCase().replace(/_/g, '-');
    if (/(ecdh|ffdh|(^|[^a-z])dhe?([^a-z]|$)|kem|kex|exchange|ecies|oaep)/.test(t)) return 'conf';
    if (/(with-?(rsa|ecdsa)|sig|dsa|eddsa|ed25519|ed448|pss|cert)/.test(t)) return 'sig';
    if (/(encrypt|pke|rsaes)/.test(t)) return 'conf';
    return 'unknown';
  }
  const defaults = () => ({ Z: 15, Y: 5, team: 2, units: { tls: 3, cert: 4, code: 6, other: 5, weak: 2 }, org: '', juris: ['SA', 'AE'], sources: [] });
  function unitKey(it) { if (it.status === 'weak') return 'weak'; if (/protocol|cipher/.test(it.type)) return 'tls'; if (/certificate|key/.test(it.type)) return 'cert'; if (/algorithm/.test(it.type)) return 'code'; return 'other'; }

  function analyze(settings) {
    const st = Object.assign(defaults(), settings); st.units = Object.assign(defaults().units, settings.units || {});
    const all = [];
    const srcInfo = st.sources.map((s, si) => {
      const ps = parseSource(s.text || '');
      const life = +s.life || 0, sens = s.sens || 'high';
      const items = ps.items.map(i => {
        const c = P.classify(i.text); const it = Object.assign({}, i, c, { src: s.label || ('#' + (si + 1)), life, sens, longSig: !!s.longSig, role: role(i.text) });
        const atRisk = life + st.Y > st.Z; it.atRisk = atRisk;
        let pr = 'none';
        if (it.status === 'weak') pr = 'P0';
        else if (it.status === 'vulnerable') {
          if (it.role === 'sig') pr = it.longSig ? 'P2' : 'P3';
          else pr = atRisk ? 'P1' : 'P2';
          if (sens === 'low' && pr !== 'P3') pr = 'P' + (+pr[1] + 1);
        } else if (it.status === 'review') pr = 'R';
        it.pr = pr; it.days = (it.status === 'weak' || it.status === 'vulnerable') ? st.units[unitKey(it)] : 0;
        return it;
      });
      all.push(...items);
      return { label: s.label || ('#' + (si + 1)), mode: ps.mode, n: items.length, life, sens };
    });
    const groups = {};
    all.forEach(i => { const k = (i.text + '|' + i.src).toLowerCase(); const g = groups[k] = groups[k] || Object.assign({}, i, { count: 0, wheres: [], days: 0 }); g.count++; g.days += i.days; if (i.where && g.wheres.length < 3 && !g.wheres.includes(i.where)) g.wheres.push(i.where); });
    const order = { P0: 0, P1: 1, P2: 2, P3: 3, R: 4, none: 5 };
    const list = Object.values(groups).sort((a, b) => order[a.pr] - order[b.pr] || b.count - a.count);
    const c = s => all.filter(i => i.status === s).length, p = s => all.filter(i => i.pr === s).length;
    const n = all.length;
    const counts = { total: n, vulnerable: c('vulnerable'), weak: c('weak'), review: c('review'), ok: c('ok'), pqc: c('pqc'), hybrid: c('hybrid'), P0: p('P0'), P1: p('P1'), P2: p('P2'), P3: p('P3') };
    const ready = n ? Math.round(100 * (counts.ok + counts.pqc + 0.5 * counts.hybrid) / n) : 0;
    const level = !n ? 'none' : counts.P0 ? 'critical' : counts.P1 ? 'high' : (counts.P2 || counts.P3 || counts.review) ? 'medium' : 'low';
    const days = all.reduce((a, i) => a + i.days, 0);
    const byType = {}; all.forEach(i => { if (i.days) { const k = unitKey(i); (byType[k] = byType[k] || { n: 0, days: 0 }); byType[k].n++; byType[k].days += i.days; } });
    const months = days ? Math.ceil(2 * days / (Math.max(1, st.team) * 18)) / 2 : 0;
    const confLives = all.filter(i => i.status === 'vulnerable' && i.role !== 'sig').map(i => i.life);
    const maxX = confLives.length ? Math.max(...confLives) : 0;
    const mosca = { X: maxX, Y: st.Y, Z: st.Z, exposed: maxX + st.Y > st.Z, threshold: st.Z - st.Y };
    return { st, srcInfo, items: all, list, counts, ready, level, days, months, byType, mosca };
  }

  // ---------- regulation data (checked 2026-11-30) ----------
  const CHECKED = '2026-11-30';
  const REG = [
    { id: 'SA', flag: 'SA', st: 'verified', name: ['السعودية: تعميم ساما رقم 482021280 (27 أغسطس 2026)', 'Saudi Arabia: SAMA circular 482021280 (27 Aug 2026)'],
      scope: ['المؤسسات المالية الخاضعة لرقابة البنك المركزي السعودي. حالة التعميم: ساري.', 'Financial institutions supervised by SAMA. Circular status: In-Force.'],
      facts: [['أولًا: تقييم مؤسسي لمخاطر الحوسبة الكمّية (تشغيلية وقانونية وتنظيمية واستراتيجية وبشرية) وخطط معالجة، بنهاية الربع الأول 2027.', 'First: enterprise-level quantum risk assessment (operational, legal, regulatory, strategic, HR) with action plans, by end of Q1 2027.'],
        ['ثانيًا: ضمان دقة وشمولية إجراءات تحديد وتصنيف كل الأصول التشفيرية، بنهاية الربع الرابع 2026، مع ربط البيانات والأنظمة بالأصول وتصنيفها بحسب الحساسية وأولوية الانتقال، وتقييم مرونة الأصول ذات الأولوية والاعتماد على أطراف ثالثة.', 'Second: accurate and comprehensive procedures to identify and classify all cryptographic assets by end of Q4 2026: link data/systems/services to assets, classify by sensitivity and migration priority, assess resilience of priority assets and third-party dependencies.'],
        ['ثالثًا: خطط ومبادرات للوصول إلى المرونة التشفيرية المطلوبة أو حلول بديلة لكل الأصول ذات الأولوية.', 'Third: plans and initiatives to reach the required cryptographic resilience, or alternatives, for all priority assets.'],
        ['رابعًا: إدراج مخاطر الكمّي بندًا دائمًا في لجنة أمن المعلومات ولجنة المخاطر، ورفع التحديات والتوصيات لمجلس الإدارة.', 'Fourth: make quantum risk a standing item for the information security and risk committees and report to the Board.']],
      tool: [['يغطي جزئيًا: يجمع مدخلات الماسحات ويصنّف حساسية الأصول وأولويتها (P0-P3) لكنه لا يفحص شبكة بنفسه (الاكتشاف يقرأ سجلات عامة لنطاق تكتبه) ولا يقيّم المخاطر القانونية والبشرية.', 'Partial: merges scanner inputs and classifies priority (P0-P3). It does not scan a network itself (discovery reads public records for a domain you type) and does not assess legal or HR risk.'],
        ['يغطي جزئيًا: يعطي مسودة خطة هجرة وتقدير جهد، ولا يحل محل خطة المؤسسة.', 'Partial: gives a draft migration plan and effort estimate, not a substitute for the institution\'s plan.'],
        ['يغطي: ملخص تنفيذي قابل للطباعة يصلح مدخلًا للجان.', 'Supports: a printable executive summary usable as committee input.']],
      urls: ['https://www.rulebook.sama.gov.sa/en/enhancement-operational-resilience-address-quantum-computing-risks'],
      note: ['تم التحقق من النص الرسمي بتاريخ 30 نوفمبر 2026. النص يقول "بنهاية الربع" وليس تاريخًا محددًا.', 'Verified against the official text on 30 Nov 2026. The text says "by the end of the quarter", not a specific day.'] },
    { id: 'SA2', flag: 'SA', st: 'partial', name: ['السعودية: المعايير الوطنية للتشفير NCS-1:2020 (الهيئة الوطنية للأمن السيبراني)', 'Saudi Arabia: National Cryptographic Standards NCS (NCA)'],
      scope: ['الجهات الوطنية، للاستخدامات المدنية والتجارية. مستويان: متوسط ومتقدم.', 'National entities, civilian and commercial use. Two levels: MODERATE and ADVANCED.'],
      facts: [['صفحة الهيئة تذكر أن الوثيقة تتضمن ملحقًا عن التشفير ما بعد الكمّي، وتتطلب من كل جهة اختيار المستوى المناسب لحساسية بياناتها.', 'The NCA page says the document includes an appendix on post-quantum cryptography and that each entity must pick the level suited to its data sensitivity.']],
      tool: [['لا يربط الأداة بنصوص الوثيقة. لم أقرأ نص الوثيقة نفسه.', 'The tool does not map to the document\'s clauses. I did not read the document text itself.']],
      urls: ['https://cdn.nca.gov.sa/ar/ncs_en.pdf', 'https://cdn.nca.gov.sa/api/files/public/upload/22ec7618-3d9a-4f04-994e-9ff77f5d1146_NCS-2-ar---Copy.pdf', 'https://nca.gov.sa/en/regulatory-documents/frameworks-and-standard-list/ncs/'],
      note: ['تحقق جزئي: صفحة رسمية فقط.', 'Partly verified: official landing page only.'] },
    { id: 'AE', flag: 'AE', st: 'unverified', name: ['الإمارات: سياسة التشفير الوطنية (مجلس الأمن السيبراني)', 'UAE: National Encryption Policy (Cyber Security Council)'],
      scope: ['الجهات داخل الدولة التي تتعامل مع بيانات حرجة وشخصية. حسب الصفحة الرسمية.', 'Organisations in the UAE dealing with critical and personal data, per the official page.'],
      facts: [['نص السياسة منشور على بوابة التشريعات الرسمية uaelegislation.gov.ae بتاريخ إصدار 17 سبتمبر 2025: تحدد «ضوابط تشفير إلزامية» تُطبّقها الجهات، وتضع متطلبات إدارة المفاتيح، وتذكر «Post Quantum Cryptography» عنصرًا ضمن إدارة المفاتيح، وتقول إنها تمهّد للحوسبة الآمنة كميًا. قُرئ نص السياسة المنشور على البوابة، ولم تُقرأ الوثيقة كاملة ولا مرفقاتها.', 'The policy text is published on the official legislation portal uaelegislation.gov.ae with an issue date of 17 Sep 2025: it sets mandatory encryption controls the entities shall apply, defines key management requirements, lists Post Quantum Cryptography as a component under key management, and says the policy paves the way for quantum-safe computing. The policy text published on the portal was read; the whole document and its annexes were not.'],
        ['الصفحة الرسمية على u.ae (تاريخ 2 يوليو 2026) تقول إن السياسة تحدد متطلبات إدارة المفاتيح والتشفير ما بعد الكمّي والتنفيذ والمراقبة.', 'The official u.ae page (dated 2 Jul 2026) says the policy defines requirements for key management, post-quantum cryptography, implementation and monitoring.'],
        ['غير موثّق: مقالات تقول إن البنوك الإماراتية يجب أن تقدم خطة هجرة معتمدة من مجلس الإدارة خلال 180 يومًا، أو تكون لها خرائط طريق بحلول مطلع 2027. لم أجد نصًا رسميًا من مصرف الإمارات المركزي يؤكد ذلك.', 'UNVERIFIED: articles say UAE banks must file a board-approved migration plan within 180 days or have roadmaps by early 2027. I found no official CBUAE text confirming it.', 'ملف السياسة نفسه منشور على csc.gov.ae باسم National Encryption Policy v1.0.pdf، والصفحة الرسمية على u.ae تحيل إليه. لم يُقرأ: المضيف csc.gov.ae يرفض الاتصال من جهتنا (ERR_CONNECTION_CLOSED من المتصفح، وخطأ وكيل الخروج من مسار آخر)، ونص السياسة قُرئ من بوابة التشريعات بدلًا منه.,The policy file itself is published on csc.gov.ae as National Encryption Policy v1.0.pdf, and the official u.ae page links to it. It was not read: the host csc.gov.ae refuses connections from our side (ERR_CONNECTION_CLOSED in the browser, an egress proxy error on another route), the policy text was read from the legislation portal instead.']],
      tool: [['الأداة تعطي مسودة خطة هجرة وجردًا مصنّفًا يصلح كمدخل. لا تثبت الامتثال لأي بند.', 'The tool gives a draft migration plan and a classified inventory as input. It does not prove compliance with any clause.']],
      urls: ['https://uaelegislation.gov.ae/en/policy/details/national-encryption-policy', 'https://u.ae/en/about-the-uae/strategies-initiatives-and-awards/policies/cyber-activities/National-Encryption-Policy'],
      note: ['لم يُقرأ ملف السياسة (PDF): مضيفه csc.gov.ae يرفض الاتصال من جهتنا. الصفحة الرسمية على u.ae قُرئت. تواريخ البنوك غير موثقة.', 'The policy PDF was not read: its host csc.gov.ae refuses connections from our side. The official u.ae page was read. Bank dates are unverified.'] },
    { id: 'KW', flag: 'KW', st: 'unverified', name: ['الكويت: إطار المرونة السيبرانية والتشغيلية (بنك الكويت المركزي)', 'Kuwait: Cyber & Operational Resilience Framework, CORF (Central Bank of Kuwait)'],
      scope: ['البنوك والمؤسسات المالية المحلية الخاضعة لبنك الكويت المركزي.', 'Local banks and financial institutions supervised by CBK.'],
      facts: [['الإطار موجود على موقع البنك المركزي وتذكر نسخته الإنجليزية الحوسبة الكمّية ضمن محركات التحول التقني.', 'The framework is published on the CBK site and its English text mentions quantum computing among technology drivers.'],
        ['غير موثّق: مصدر ثانوي يقول إن البند 7.1.4 يلزم المؤسسات بوضع استراتيجية جاهزية كمّية دون موعد محدد. لم أتمكن من قراءة هذا البند في الملف الرسمي (القراءة اقتطعت الملف).', 'UNVERIFIED: a secondary source says clause 7.1.4 requires a quantum readiness strategy with no deadline. I could not read that clause in the official PDF (my fetch truncated the file).']],
      tool: [['إن صح البند، تفيد الأداة في جرد الأصول وتحديد الأولويات كمدخل للاستراتيجية.', 'If the clause is as described, the tool helps as inventory and prioritisation input to the strategy.']],
      urls: ['https://www.cbk.gov.kw/en/images/corf-170113_v10_tcm10-170113.pdf'],
      note: ['غير موثّق من النص الرسمي. راجع البند 7.1.4 بنفسك.', 'Unverified from official text. Check clause 7.1.4 yourself.'] },
    { id: 'QA', flag: 'QA', st: 'partial', name: ['قطر: معيار ضمان المعلومات الوطني NIA الإصدار 2.1 (مايو 2023) — الهيئة الوطنية للأمن السيبراني', 'Qatar: National Information Assurance Standard NIA v2.1 (May 2023), NCSA'],
      scope: ['الجهات داخل قطر الخاضعة لمعيار NIA. الوثيقة مصنّفة «عام».', 'Entities in Qatar under the NIA standard. The document is classified Public.'],
      facts: [['قُرئ النص الرسمي كاملًا (54 صفحة، IAP-NAT-INFA، الإصدار 2.1، مايو 2023) من موقع الهيئة في 5 ديسمبر 2026. لفظ quantum لا يرد في الملف كله (صفر مرة)، ولا يوجد متطلب ما بعد كمّي.', 'The official text was read in full (54 pages, IAP-NAT-INFA, v2.1, May 2023) from the agency own site on 5 Dec 2026. The word quantum appears zero times in the whole file, and there is no post-quantum requirement.'],
        ['القسم 10 «Cryptographic Security [CY]» (الصفحتان 31-32 من الترقيم المطبوع): البند CY 1 يشترط أن تتوافق الخوارزميات وأنظمة إدارة المفاتيح والتوقيعات مع «Approved Encryption/Cryptographic Algorithms» التي تحددها الجهة المختصة وفق قانون 16/2010.', 'Section 10, Cryptographic Security [CY] (printed pages 31-32): control CY 1 requires algorithms, key management systems and signatures to comply with the Approved Encryption/Cryptographic Algorithms specified by the competent authority under Law No. 16 of 2010.'],
        ['البند CY 5 يحيل الخوارزميات المعتمدة إلى «Qatar National Cryptographic Standard - English v1.0 (or higher)». لم يُقرأ هذا المعيار. فُحصت في 5 ديسمبر 2026 كل أقسام منشورات الهيئة (القوانين، الاستراتيجيات، السياسات، المعايير والأطر، الأدلة والنماذج، العروض) ولا نسخة منه فيها، وبوابة الاعتماد qcert.ncsa.gov.qa لم تُجب فحصنا في 5 ديسمبر 2026: عبر http انتهت المهلة، وعبر https أُعيد تصفير الاتصال بعد المصافحة. ومسار جلب آخر أعاد دليل TLS الإصدار 1.0 وتغذية الإشعارات، فيبدو أن المضيف يجيب بعض المصادر ولا يجيب غيرها. فلا يُعرف إن كان يشترط ما بعد الكمّي.', 'Control CY 5 refers approved algorithms to the Qatar National Cryptographic Standard - English v1.0 (or higher). That standard was not read. Every category of the agency publications was checked on 5 Dec 2026 (laws, strategies, policies, standards and frameworks, guidelines and forms, presentations) and holds no copy. The certification portal qcert.ncsa.gov.qa did not answer our check on 5 Dec 2026: over http it timed out, and over https the connection was reset after the handshake. A different fetch path did return its TLS Guideline v1.0 and its advisory feed, so the host appears to answer some origins and not others. Whether it requires post-quantum is unknown.']],
      tool: [['الأداة تعطي جردًا مصنّفًا وأولويات تصلح كمدخل للبندين CY 3 وCY 4، ولا تثبت الامتثال.', 'The tool gives a classified inventory and priorities that serve as input to controls CY 3 and CY 4; it does not prove compliance.']],
      urls: ['https://ncsa.gov.qa/shared/document_library/94787172324409/33000/9727/1.0~c6f84b60-72b0-40cc-b6cd-052aefab50e1?mimetype=application/pdf&filename=NCSA_CSGA_%20National_Information_Assurance_Standard_En_V2.1%20(3).pdf'],
      note: ['تحقق جزئي: المعيار نفسه قُرئ كاملًا ولا يتضمن متطلبًا كمّيًا. المعيار التشفيري القطري الذي يحيل إليه لم يُقرأ، فمتطلب الخوارزميات الفعلي غير مؤكد.', 'Partly verified: the standard itself was read in full and carries no quantum requirement. The Qatari cryptographic standard it refers to was not read, so the actual algorithm requirement is unconfirmed.'] },
    { id: 'BH', flag: 'BH', st: 'unverified', name: ['البحرين: المركز الوطني للأمن السيبراني ومصرف البحرين المركزي', 'Bahrain: National Cyber Security Center and Central Bank of Bahrain'],
      scope: ['—', '—'],
      facts: [['المركز الوطني للأمن السيبراني أعلن في يناير 2026 شراكة مع SandboxAQ لتحديث الأمن السيبراني نحو اقتصاد آمن كمّيًا. هذه مبادرة وليست التزامًا على المؤسسات.', 'The NCSC announced a partnership with SandboxAQ in Jan 2026 toward a quantum-safe economy. A government initiative, not an obligation on firms.'],
        ['لم أجد لائحة ملزمة من مصرف البحرين المركزي حول الكمّي (مصدر ثانوي، أكتوبر 2026).', 'No binding CBB quantum rule found (secondary source, Oct 2026).']],
      tool: [['لا يوجد بند لربط الأداة به.', 'No clause to map to.']],
      urls: ['https://www.ncsc.gov.bh/en/media-center/news/179.html', 'https://www.cbb.gov.bh/wp-content/uploads/2022/11/Financial-Cybersecurity-Controls-Document.pdf'],
      note: ['غير موثّق من لائحة رسمية.', 'No official rule verified.'] },
    { id: 'OM', flag: 'OM', st: 'partial', name: ['عُمان: تعميم البنك المركزي العُماني BM 1194 (31 يوليو 2023) — إطار الأمن السيبراني والمرونة', 'Oman: Central Bank of Oman circular BM 1194 (31 July 2023), Cyber Security & Resilience Framework'],
      scope: ['البنوك المرخّصة، ومزودو خدمات الدفع، وشركات التمويل والتأجير، وشركات الصرافة في سلطنة عُمان.', 'Licensed banks, payment service providers, finance and leasing companies, and money exchange establishments in Oman.'],
      facts: [['قُرئ التعميم نفسه (صفحتان، صورة ممسوحة قُرئت بالـOCR) من موقع البنك المركزي في 5 ديسمبر 2026: يصدر «Cyber Security & Resilience Framework (CS&RF) Version 1.0» بموجب قانون البنوك 114/2000 وقانون أنظمة الدفع الوطنية 8/2018.', 'The circular itself was read (two pages, a scanned image read by OCR) from the central bank own site on 5 Dec 2026: it issues the Cyber Security & Resilience Framework (CS&RF) Version 1.0 under Banking Law 114/2000 and the National Payment Systems Law 8/2018.'],
        ['التعميم بتاريخ 31 يوليو 2023، ويقول إن الإطار يسري من تاريخ إصداره، مع مهلة حتى 31 يوليو 2024 للامتثال الكامل.', 'The circular is dated 31 July 2023 and states the framework takes effect from its date of issue, with time until 31 July 2024 for full compliance.'],
        ['نص الإطار (المرفق CS&RF v1.0) غير منشور على الموقع: رابط «الملحق» في صفحة التعميمات يؤدي إلى التعميم نفسه (صفحتان)، ولم أجده في صفحة الأطر الرقابية. فلا يُعرف ما إذا كان يشترط ما بعد الكمّي.', 'The framework text itself (the CS&RF v1.0 enclosure) is not published on the site: the Annexure link on the circulars page leads to the circular itself (two pages), and it is not on the supervisory framework page. Whether it requires post-quantum is unknown.']],
      tool: [['لا بند مقروء لربط الأداة به. استخدم الجرد والأولويات كمدخل.', 'No clause read to map to. Use the inventory and priorities as input.']],
      urls: ['https://cbo.gov.om/pages/viewCircular.aspx?file=/sites/assets/Documents/English/Circulars/2023/2023-07-31%20%20BM%201194%20-%20Cyber%20Security%20%26%20Resilience%20Framework.pdf&Title=BM%201194%20-%20Cyber%20Security%20%26%20Resilience%20Framework'],
      note: ['تحقق جزئي: التعميم قُرئ. الإطار المرفق لم يُنشر، فمتطلباته غير مقروءة.', 'Partly verified: the circular was read. The enclosed framework is not published, so its requirements are unread.'] },
    { id: 'EG', flag: 'EG', st: 'unverified', name: ['مصر: الإطار المصري للأمن السيبراني بالقطاع المالي EG-FinCSF الإصدار 2', 'Egypt: EG-FinCSF v2.0 (Central Bank of Egypt)'],
      scope: ['البنوك والمؤسسات المالية الخاضعة للبنك المركزي المصري.', 'Banks and financial institutions supervised by CBE.'],
      facts: [['خبر صحفي (9 نوفمبر 2026) يقول إن الإصدار الثاني فيه 38 معيارًا و8 نماذج إرشادية لتقنيات حديثة منها الذكاء الاصطناعي والحوسبة الكمّية.', 'A press report (9 Nov 2026) says v2.0 has 38 standards and 8 guidance models for new technologies including AI and quantum computing.'],
        ['لم أقرأ نص الإطار ولا أعرف إن كان يحدد مواعيد أو متطلبات تشفير ما بعد الكمّي.', 'I did not read the framework text and do not know whether it sets PQC dates or requirements.']],
      tool: [['لا يمكن الربط ببنود قبل قراءة النص.', 'Cannot map to clauses before reading the text.']],
      urls: ['https://www.cbe.org.eg/-/media/project/cbe/page-content/rich-text/cybersecurity/cbe_eg-fincsf-v2%2C-d-%2C0_-2026.pdf', 'https://www.cbe.org.eg/en/cybersecurity'],
      note: ['غير موثّق من النص الرسمي.', 'Unverified from official text.'] }
  ];
  const NIST = { st: 'partial', name: ['مرجع دولي: NIST IR 8547 ومعايير FIPS 203/204/205', 'International reference: NIST IR 8547 and FIPS 203/204/205'],
    facts: [['NIST IR 8547 (نسخة نهائية 27 أكتوبر 2026 حسب مصدر ثانوي): الخوارزميات العامة الضعيفة أمام الكمّي يُوقف استحسانها بعد 2030 وتُمنع بعد 2035 في معايير NIST. التقرير إرشادي ولا يفرض التزامات بنفسه. مواعيد الأمر التنفيذي الأمريكي (2030/2031) تخص الجهات الاتحادية الأمريكية فقط وليست ملزمة في الخليج.', 'NIST IR 8547 (final 27 Oct 2026 per a secondary source): quantum-vulnerable public-key algorithms deprecated after 2030 and disallowed after 2035 in NIST standards. Informative; it imposes no requirements itself. US executive-order dates (2030/2031) apply to US federal systems only, not to Gulf entities.'],
      ['FIPS 203 (ML-KEM) و204 (ML-DSA) و205 (SLH-DSA): معايير نهائية منشورة أغسطس 2024 (من معرفتي العامة، تحقق من csrc.nist.gov).', 'FIPS 203 (ML-KEM), 204 (ML-DSA), 205 (SLH-DSA): final standards published August 2024 (from background knowledge, verify at csrc.nist.gov).']],
    urls: ['https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf', 'https://www.nist.gov/news-events/news/2026/10/nist-report-provides-guidelines-transition-post-quantum-cryptography'],
    note: ['تحقق جزئي: التواريخ من مصدر ثانوي وصفحة NIST الإخبارية، ولم أقرأ التقرير نفسه.', 'Partly verified: dates from a secondary source plus NIST news page; I did not read the report itself.'] };

  // ---------- report ----------
  const ST = { verified: ['موثّق من النص الرسمي', 'Verified from official text', '#2e7d32'], partial: ['موثّق جزئيًا', 'Partly verified', '#8a6f00'], unverified: ['غير موثّق', 'Unverified', '#b3261e'] };
  const SRCT = { vulnerable: ['ضعيف أمام الكمّي', 'Quantum-vulnerable', '#c2570c'], weak: ['مكسور/متقادم اليوم', 'Broken/obsolete today', '#b3261e'], review: ['للمراجعة', 'Needs review', '#8a6f00'], ok: ['سليم', 'OK', '#2e7d32'], pqc: ['مقاوم للكمّي', 'Post-quantum', '#1b6ec2'], hybrid: ['هجين', 'Hybrid', '#1b6ec2'] };
  const PRN = { P0: ['P0 الآن', 'P0 Now', '#b3261e'], P1: ['P1 عاجل', 'P1 Urgent', '#c2570c'], P2: ['P2 مخطط', 'P2 Planned', '#8a6f00'], P3: ['P3 لاحقًا', 'P3 Later', '#6b6b6b'], R: ['مراجعة', 'Review', '#8a6f00'], none: ['—', '—', '#999'] };

  function report(a, lang, date) {
    const ar = lang === 'ar', T = (x, y) => ar ? x : y, I = k => ar ? 0 : 1; const st = a.st, c = a.counts, m = a.mosca;
    const col = { critical: '#b3261e', high: '#c2570c', medium: '#8a6f00', low: '#2e7d32', none: '#666' }[a.level];
    const lv = { none: T('لا بيانات', 'No data'), low: T('منخفض', 'Low'), medium: T('متوسط', 'Medium'), high: T('مرتفع', 'High'), critical: T('حرج', 'Critical') }[a.level];
    const pill = (arr) => `<span class="pill" style="background:${arr[2]}">${arr[I()]}</span>`;
    let h = `<article class="rep" dir="${ar ? 'rtl' : 'ltr'}" lang="${lang}">`;
    h += `<header class="rh"><h1>${T('تقرير جاهزية التشفير المقاوم للكمّي (PQC)', 'Post-Quantum Cryptography Readiness Report')}</h1><p class="muted">${st.org ? esc(st.org) + ' · ' : ''}${T('تاريخ الإنشاء', 'Generated')}: ${esc(date)} · ${T('أداة مساعدة للتخطيط وليست تدقيقًا', 'Planning aid, not an audit')}</p></header>`;
    h += `<div class="cards"><div class="card"><b>${a.migrated == null || a.need == null ? '—' : '<bdi dir="ltr">' + a.migrated + ' / ' + a.need + '</bdi>'}</b><span>${T('انتُقل / يحتاج انتقالًا (مؤشر داخلي)', 'Migrated / need migration (internal indicator)')}</span></div><div class="card"><b>${c.total}</b><span>${T('أصول تشفيرية', 'Crypto assets')}</span></div><div class="card"><b style="color:${col}">${lv}</b><span>${T('مستوى الخطر', 'Overall risk')}</span></div><div class="card"><b>${c.P0} / ${c.P1}</b><span>${T('P0 الآن / P1 عاجل', 'P0 now / P1 urgent')}</span></div><div class="card"><b>${a.days}</b><span>${T('أيام-فرد تقديرية', 'Est. person-days')} (≈${a.months} ${T('شهر', 'months')})<br><small>${T(`فريق ${st.team} · 18 يومًا إنتاجيًا في الشهر`, `team ${st.team} · 18 productive days/mo`)}</small></span></div></div>`;
    // HNDL
    h += `<section><h2>${T('خطر "الجمع الآن وفك التشفير لاحقًا"', 'Harvest-now-decrypt-later exposure')}</h2>`;
    h += `<p>${T('القاعدة (معادلة موسكا): إذا كان عمر سرّية البيانات X + زمن الانتقال Y أكبر من الزمن Z حتى يظهر حاسوب كمّي قادر على كسر RSA/ECC، فالبيانات معرّضة الآن.', 'Rule (Mosca inequality): if the years data must stay secret (X) plus your migration time (Y) exceed the years until a quantum computer can break RSA/ECC (Z), the data is exposed today.')}</p>`;
    h += `<p dir="ltr" class="mono" style="text-align:center;font-size:1.05rem;background:#f3f7fa;border-radius:10px;padding:10px">X + Y = ${m.X} + ${m.Y} = ${m.X + m.Y} ${m.exposed ? '&gt;' : '&le;'} Z = ${m.Z}</p><p><b style="color:${m.exposed ? '#b3261e' : '#2e7d32'}">${m.X ? (m.exposed ? T('معرّض', 'EXPOSED') : T('غير معرّض ضمن هذه الفرضيات', 'Not exposed under these assumptions')) : T('لا أصول ضعيفة لتبادل المفاتيح', 'No vulnerable key-exchange assets')}</b> · X ${T('= أطول عمر بيانات بين أصول التبادل/التشفير الضعيفة؛ الأصول ذات العمر الأقصر تُحسب بعمرها هي في جدول السيناريوهات أدناه', '= longest data lifetime among the vulnerable key-exchange/encryption assets; assets with a shorter lifetime use their own value in the scenario table below')}, Y ${T('= زمن الانتقال', '= migration time')}, Z ${T('= السنوات حتى كسر RSA/ECC (افتراض)', '= years until RSA/ECC is breakable (assumption)')}</p>`;
    h += `<p class="muted">${T(`أي بيانات يجب أن تبقى سرّية أكثر من ${m.threshold} سنة تحتاج انتقالًا عاجلًا. Z افتراض يحدده المستخدم وليس توقعًا علميًا: لا أحد يعرف موعد ظهور هذا الحاسوب. جرّب قيمًا مختلفة.`, `Data that must stay secret longer than ${m.threshold} years needs urgent migration. Z is a user assumption, not a prediction: nobody knows when such a computer will exist. Try several values.`)}</p></section>`;
    // sources
    h += `<section><h2>${T('المصادر', 'Input sources')}</h2><div class="tw"><table><thead><tr><th>${T('المصدر', 'Source')}</th><th>${T('النوع المُكتشف', 'Detected format')}</th><th>${T('الأصول', 'Assets')}</th><th>${T('عمر البيانات (سنة)', 'Data lifetime (yrs)')}</th><th>${T('الحساسية', 'Sensitivity')}</th></tr></thead><tbody>`;
    const modeN = { cbom: 'CycloneDX CBOM', scan: T('مخرجات ماسح نصية (openssl/testssl/sslscan)', 'Text scan output (openssl/testssl/sslscan)'), list: T('قائمة نصية', 'Plain list'), ct: T('شفافية الشهادات (سجلات عامة)', 'Certificate Transparency (public records)'), error: T('لم يُقرأ', 'Not read') }, sensN = { high: T('عالية', 'High'), medium: T('متوسطة', 'Medium'), low: T('منخفضة', 'Low') };
    a.srcInfo.forEach(s => h += `<tr><td>${esc(s.label)}</td><td>${modeN[s.mode] || esc(String(s.mode || '—'))}</td><td>${s.n}</td><td>${s.life}</td><td>${sensN[s.sens]}</td></tr>`);
    h += `</tbody></table></div></section>`;
    // findings
    h += `<section><h2>${T('النتائج حسب الأولوية', 'Findings by priority')}</h2>`;
    if (!a.list.length) h += `<p>${T('لم يتم العثور على أصول تشفيرية في المدخلات.', 'No cryptographic assets found in the inputs.')}</p>`;
    else {
      h += `<div class="tw"><table><thead><tr><th>${T('الأولوية', 'Priority')}</th><th>${T('الأصل', 'Asset')}</th><th>${T('المصدر', 'Source')}</th><th>${T('العدد', 'Count')}</th><th>${T('الحالة', 'Status')}</th><th>${T('السبب', 'Why')}</th><th>${T('البديل', 'Replacement')}</th><th>${T('أيام', 'Days')}</th></tr></thead><tbody>`;
      a.list.forEach(g => {
        const r = g.rules[0]; let why = r ? r.why[ar ? 1 : 0] : T('خوارزمية خارج قواعد الأداة. راجعها يدويًا.', 'Not in this tool\'s rules. Check manually.'), fix = r ? r.fix[ar ? 1 : 0] : T('استشر خبير تشفير.', 'Ask a cryptography expert.');
        if (g.weakRsa) why = T(`مفتاح RSA بحجم ${g.weakRsa} بت ضعيف اليوم. `, `RSA key of ${g.weakRsa} bits is weak today. `) + why;
        if (g.status === 'hybrid') why = T('يجمع خوارزمية كلاسيكية مع PQC. جيد للانتقال.', 'Classical plus PQC. Good for transition.');
        if (g.status === 'vulnerable') why += g.role === 'sig' ? T(' (توقيع: الخطر عند تزوير مستقبلي، وأهم للتوقيعات طويلة الأمد.)', ' (Signature: risk is future forgery; matters most for long-lived signatures.)') : (g.role === 'unknown' ? T(' (الدور غير واضح: عُوملت كتبادل مفاتيح/تشفير احتياطًا.)', ' (Role unclear: treated as key exchange/encryption to be safe.)') : '');
        h += `<tr><td>${pill(PRN[g.pr])}</td><td dir="ltr" class="mono">${esc(g.text)}${g.wheres.length ? `<br><small>${esc(g.wheres.join(' | '))}</small>` : ''}</td><td>${esc(g.src)}</td><td>${g.count}</td><td>${pill(SRCT[g.status])}</td><td>${esc(why)}</td><td>${esc(fix)}</td><td>${g.days || '—'}</td></tr>`;
      });
      h += `</tbody></table></div>`;
    }
    h += `</section>`;
    // effort
    h += `<section><h2>${T('تقدير الجهد والمدة', 'Effort and timeline estimate')}</h2><div class="tw"><table><thead><tr><th>${T('الفئة', 'Category')}</th><th>${T('العدد', 'Count')}</th><th>${T('أيام/أصل (افتراض)', 'Days/asset (assumed)')}</th><th>${T('الإجمالي', 'Total')}</th></tr></thead><tbody>`;
    const un = { tls: T('نقاط TLS وحزم التشفير', 'TLS endpoints / cipher suites'), cert: T('شهادات ومفاتيح', 'Certificates / keys'), code: T('خوارزميات في الشيفرة/المكتبات', 'Algorithms in code/libraries'), other: T('أخرى', 'Other'), weak: T('إصلاح المكسور اليوم', 'Fix broken-today items') };
    Object.keys(un).forEach(k => { if (a.byType[k]) h += `<tr><td>${un[k]}</td><td>${a.byType[k].n}</td><td>${st.units[k]}</td><td>${a.byType[k].days}</td></tr>`; });
    h += `<tr><td><b>${T('الإجمالي', 'Total')}</b></td><td></td><td></td><td><b>${a.days} ${T('يوم-فرد', 'person-days')}</b></td></tr></tbody></table></div>`;
    h += `<p>${T(`بفريق من ${st.team} أشخاص وبمعدل 18 يوم إنتاجي في الشهر: حوالي ${a.months} شهر عمل هندسي.`, `With a team of ${st.team} at 18 productive days per month: about ${a.months} months of engineering work.`)}</p>`;
    h += `<p class="muted">${T('أرقام الأيام افتراضات تخطيط قابلة للتعديل وليست مقاييس قياسية. لا تشمل الشراء وتحديثات الموردين واختبار القبول وأجهزة HSM وأنظمة الدفع، وهي غالبًا الأبطأ. زمن الانتقال الفعلي Y (المستخدم أعلاه) يجب أن يعكسها.', 'Day figures are editable planning assumptions, not benchmarks. They exclude procurement, vendor updates, acceptance testing, HSMs and payment systems, which are often the slowest. The real migration time Y used above should account for them.')}</p></section>`;
    // regulation
    const sel = REG.filter(r => st.juris.includes(r.flag));
    h += `<section><h2>${T('الربط بالمتطلبات التنظيمية', 'Regulatory mapping')}</h2><p class="muted">${T(`تاريخ آخر تحقق: ${CHECKED}. كل بند يحمل حالة التحقق. ما لم أستطع قراءته من نص رسمي مُعلَّم "غير موثّق". راجع جهتك الرقابية قبل الاعتماد.`, `Last checked: ${CHECKED}. Each item carries a verification status. Anything I could not read in an official text is marked "Unverified". Confirm with your regulator before relying on it.`)}</p>`;
    sel.concat([NIST]).forEach(r => {
      h += `<div class="reg"><h3>${r.name[I()]} ${pill(ST[r.st])}</h3>`;
      if (r.scope) h += `<p class="muted">${r.scope[I()]}</p>`;
      h += `<ul>${r.facts.map(f => `<li>${esc(f[I()])}</li>`).join('')}</ul>`;
      if (r.tool) h += `<p><b>${T('ما تقدمه الأداة:', 'What this tool gives:')}</b></p><ul>${r.tool.map(f => `<li>${esc(f[I()])}</li>`).join('')}</ul>`;
      h += `<p class="muted">${esc(r.note[I()])}</p><p class="src">${r.urls.map(u => `<a href="${esc(u)}" dir="ltr">${esc(u)}</a>`).join('<br>')}</p></div>`;
    });
    const notSel = REG.filter(r => !st.juris.includes(r.flag)).map(r => r.flag);
    if (notSel.length) h += `<p class="muted">${T('دول غير محددة في الإعدادات: ', 'Jurisdictions not selected in settings: ')}${notSel.join(', ')}</p>`;
    h += `</section>`;
    // plan
    const saudi = st.juris.includes('SA');
    const ph = [
      [T('المرحلة 0: الجرد والتصنيف', 'Phase 0: Inventory and classification'), T('أكمل الجرد: كل نظام ومكتبة وشهادة ومفتاح وبروتوكول، مع مالك كل أصل وعمر بيانات كل نظام واعتماديات الأطراف الثالثة. هذا التقرير يغطي فقط ما ورد في المدخلات.', 'Complete the inventory: every system, library, certificate, key and protocol, with an owner for each, the data lifetime of each system and third-party dependencies. This report covers only what the inputs listed.') + (saudi ? T(' ساما: نهاية الربع الرابع 2026.', ' SAMA: by end of Q4 2026.') : '')],
      [T('المرحلة 1: إصلاح المكسور اليوم (P0)', 'Phase 1: Fix what is broken today (P0)'), T('أزل MD5 وSHA-1 وDES/3DES وRC4 وSSL/TLS 1.0-1.1 ومفاتيح RSA أقل من 2048. مطلوب بغض النظر عن الكمّي.', 'Remove MD5, SHA-1, DES/3DES, RC4, SSL/TLS 1.0-1.1 and RSA keys under 2048 bits. Needed regardless of quantum.')],
      [T('المرحلة 2: تقييم المخاطر وخطط الأولويات (P1)', 'Phase 2: Risk assessment and priority plans (P1)'), T('قيّم المخاطر على مستوى المؤسسة (تشغيلية وقانونية وتنظيمية واستراتيجية وبشرية)، واعتمد خطط أصول P1: تبادل المفاتيح والتشفير لبيانات طويلة العمر.', 'Run the enterprise risk assessment (operational, legal, regulatory, strategic, HR) and approve plans for P1 assets: key exchange and encryption for long-lived data.') + (saudi ? T(' ساما: نهاية الربع الأول 2027، وإدراج المخاطر بندًا دائمًا في لجنتي أمن المعلومات والمخاطر.', ' SAMA: by end of Q1 2027, plus a standing item in the InfoSec and Risk committees.') : '')],
      [T('المرحلة 3: التجربة الهجينة', 'Phase 3: Hybrid pilot'), T('فعّل تبادل مفاتيح هجينًا (مثل X25519+ML-KEM-768) حيث تدعمه أنظمتك، وجرّبه على خدمة غير حرجة. اسأل الموردين عن خطط HSM وVPN وأنظمة الدفع.', 'Enable hybrid key exchange (for example X25519+ML-KEM-768) where supported and test on a non-critical service. Ask vendors about HSM, VPN and payment-system roadmaps.')],
      [T('المرحلة 4: التعميم (P2/P3) والإيقاف', 'Phase 4: Roll out (P2/P3) and retire'), T('انتقل إلى ML-KEM (FIPS 203) وML-DSA (FIPS 204) وSLH-DSA (FIPS 205) وأوقف RSA/ECC وفق جدولك ومرجعية NIST IR 8547 (2030/2035).', 'Move to ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205) and retire RSA/ECC on your schedule, using NIST IR 8547 (2030/2035) as reference.')]
    ];
    h += `<section><h2>${T('خطة الانتقال', 'Migration plan')}</h2><ol>${ph.map(p => `<li><b>${p[0]}</b><br>${p[1]}</li>`).join('')}</ol></section>`;
    h += `<section><h2>${T('حدود هذا التقرير', 'Limits of this report')}</h2><ul>${[
      T('تصنيف آلي بقواعد على أسماء الخوارزميات. ليس تدقيقًا ولا استشارة قانونية أو امتثال، ولا يثبت الامتثال لأي جهة رقابية.', 'Rule-based classification on algorithm names. Not an audit, not legal or compliance advice, and it does not prove compliance with any regulator.'),
      T('لا يفحص شبكة ولا يتحقق من الخوادم: ما يقدمه الاكتشاف أسماء من سجلات عامة (شفافية الشهادات وDNS) لنطاق تكتبه. جودة النتيجة من جودة مخرجات الماسحات المدخلة، والأصول التي فاتت الماسح غير موجودة هنا.', 'It does not scan a network or check servers: discovery only suggests names from public records (Certificate Transparency and DNS) for a domain you type. Quality depends on the scanner output provided, and assets the scanner missed are not here.'),
      T('الخوارزميات غير المعروفة تُعلَّم "للمراجعة" وليست "آمنة". دور الخوارزمية (توقيع أم تبادل مفاتيح) يُستنتج من الاسم وقد يخطئ.', 'Unknown algorithms are marked "review", not "safe". The role of an algorithm (signature vs key exchange) is inferred from its name and can be wrong.'),
      T('نسبة الجاهزية هي حصة الأصول التي لا تحتاج انتقالًا (الهجين بنصف وزن). ليست درجة معتمدة.', 'Readiness % is the share of assets needing no migration (hybrid counts half). It is not a certified score.'),
      T('تُعالج الملفات والنصوص داخل متصفحك ولا تُرسل إلى أي خادم لنا؛ لا يوجد خادم لنا. الاستثناء الوحيد: عند ضغطك زر الاكتشاف تُرسل أسماء النطاقات التي تكتبها إلى أربع خدمات عامة (crt.sh وapi.certspotter.com وdns.google وcloudflare-dns.com) ويُقرأ ردّها؛ لا يُرسل أي ملف ولا أي محتوى آخر، ولا يحدث أي طلب إن لم تضغط الزر.', 'Files and text are processed in your browser and are not sent to any server of ours; we run no server. The one exception: when you press Discover, the domain names you type are sent to four public services (crt.sh, api.certspotter.com, dns.google and cloudflare-dns.com) and their answer is read; no file and no other content is sent, and no request happens if you do not press the button.')].map(x => `<li>${x}</li>`).join('')}</ul></section></article>`;
    return h;
  }

  const api = { analyze, defaults, report, REG, parseSource, textScan, role, CHECKED };
  if (typeof module !== 'undefined') module.exports = api; else root.PQCE = api;
})(this);
