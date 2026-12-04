// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Tahsin equations module: sourced quantum-threat math used by the analysis.
// Every number here was copied from the cited paper/standard during development (see tests and RELEASE_READINESS.md).
// These are published estimates under each paper's stated assumptions, shown as internal planning indicators.
// They are NOT predictions of when any real system will be broken.
(function (root) {
  const M = root.PQCM = root.PQCM || {};

  // ---- Mosca inequality (harvest-now-decrypt-later) ----
  // Definitions verbatim from the paper, section 1:
  //   x = security shelf-life ("how long do you need your cryptographic keys to remain secure?")
  //   y = migration time ("how long will it take to deploy a set of tools that are quantum-safe?")
  //   z = collapse time ("how long will it be before a quantum computer ... breaks the currently
  //       deployed public-key cryptography tools?")
  //   "If x + y > z, we have a serious problem today."
  const MOSCA_SRC = 'Mosca, "Cybersecurity in an era with quantum computers: will we be ready?", IACR ePrint 2015/1075, section 1. https://eprint.iacr.org/2015/1075';
  function mosca(x, y, z) {
    x = +x; y = +y; z = +z;
    return { X: x, Y: y, Z: z, sum: x + y, exposed: x + y > z, margin: z - (x + y), src: MOSCA_SRC };
  }

  // ---- Shor resource estimates (logical qubits + Toffoli gates) ----
  // Roetteler, Naehrig, Svore, Lauter, ASIACRYPT 2017, Table 2 (arXiv:1706.06752).
  // ECC rows are exact from Table 2; RSA rows are the paper's interpolation column in the same table.
  const SHOR_SRC = 'Roetteler, Naehrig, Svore, Lauter, "Quantum Resource Estimates for Computing Elliptic Curve Discrete Logarithms", ASIACRYPT 2017, Table 2. https://arxiv.org/abs/1706.06752';
  const SHOR_LOGICAL = {
    src: SHOR_SRC,
    note: ['تقديرات كيوبتات منطقية وبوابات Toffoli لخوارزمية شور؛ صفوف RSA في الورقة ناتجة عن استيفاء. هذه أرقام 2017 وتتغير مع تقدم البحث.', 'Logical-qubit and Toffoli-gate estimates for Shor\'s algorithm; the paper\'s RSA rows are interpolated. These are 2017 figures and move as research advances.'],
    rows: {
      // every row the paper tabulates: RSA at 512, 1024, 2048, 3072, 7680 and 15360 bits (the paper's
      // RSA column is its own interpolation), ECC at 110, 160, 192, 224, 256, 384 and 521 bits
      'RSA-512': { qubits: 1026, toffoli: 6.41e10, interpolated: true },
      'RSA-1024': { qubits: 2050, toffoli: 5.81e11, interpolated: true },
      'RSA-2048': { qubits: 4098, toffoli: 5.20e12, interpolated: true },
      'RSA-3072': { qubits: 6146, toffoli: 1.86e13, interpolated: true },
      'RSA-7680': { qubits: 15362, toffoli: 3.30e14, interpolated: true },
      'RSA-15360': { qubits: 30722, toffoli: 2.87e15, interpolated: true },
      'P-110': { qubits: 1014, toffoli: 9.44e9 },
      'P-160': { qubits: 1466, toffoli: 2.97e10 },
      'P-192': { qubits: 1754, toffoli: 5.30e10 },
      'P-224': { qubits: 2042, toffoli: 8.43e10 },
      'P-256': { qubits: 2330, toffoli: 1.26e11 },
      'P-384': { qubits: 3484, toffoli: 4.52e11 },
      'P-521': { qubits: 4719, toffoli: 1.14e12 }
    }
  };

  // ---- Shor resource estimates (physical qubits, with each paper's stated assumptions) ----
  const SHOR_PHYSICAL = [
    {
      id: 'gidney-ekera-2019', target: 'RSA-2048',
      physicalQubits: '20,000,000', time: ['8 ساعات', '8 hours'],
      assumptions: ['معدل خطأ البوابات الفيزيائية 10^-3، زمن دورة شفرة السطح ميكروثانية واحدة، زمن استجابة نظام التحكم 10 ميكروثوان.', 'Physical gate error rate 10^-3, surface-code cycle time 1 microsecond, control-system reaction time 10 microseconds.'],
      src: 'Gidney & Ekera, "How to factor 2048 bit RSA integers in 8 hours using 20 million noisy qubits", Quantum 5, 433 (2021). https://arxiv.org/abs/1905.09749'
    },
    {
      id: 'gidney-2025', target: 'RSA-2048',
      physicalQubits: ['أقل من مليون', '< 1,000,000'], time: ['أقل من أسبوع', '< 1 week'],
      assumptions: ['نفس افتراضات 2019: شبكة مربعة باتصالات أقرب جار، معدل خطأ 0.1%، دورة شفرة سطح ميكروثانية، زمن استجابة 10 ميكروثوان.', 'Same assumptions as 2019: square grid with nearest-neighbor connections, 0.1% gate error, 1 microsecond surface-code cycle, 10 microsecond reaction time.'],
      src: 'Gidney, "How to factor 2048-bit RSA integers with less than a million noisy qubits", arXiv:2505.15917 (2025). https://arxiv.org/abs/2505.15917'
    }
  ];

  // ---- Grover on AES ----
  // Grassl, Langenberg, Roetteler, Steinwandt, PQCrypto 2016, Table 5 (full Grover attack circuits).
  // Note: the paper body text prints 1.81*2^114 for AES-192 T gates; Table 5 says 1.81*2^118. We use Table 5.
  const GROVER_SRC = 'Grassl, Langenberg, Roetteler, Steinwandt, "Applying Grover\'s algorithm to AES: quantum resource estimates", PQCrypto 2016, Table 5. https://arxiv.org/abs/1512.04965';
  const P2 = e => Math.pow(2, e);
  const GROVER_AES = {
    src: GROVER_SRC,
    note: ['بحث جروفر عن مفتاح k-بت يحتاج ~2^(k/2) تكرارًا؛ الجدول يعد الدارة الكاملة (بوابات T وعمق وكيوبتات منطقية) لدارة AES تلك.', 'Grover key search on a k-bit key needs ~2^(k/2) iterations; the table counts the full circuit (T gates, depth, logical qubits) for that AES circuit.'],
    rows: {
      'AES-128': { tGates: 1.19 * P2(86), depth: 1.16 * P2(81), qubits: 2953, label: '1.19·2^86' },
      'AES-192': { tGates: 1.81 * P2(118), depth: 1.33 * P2(113), qubits: 4449, label: '1.81·2^118' },
      'AES-256': { tGates: 1.41 * P2(151), depth: 1.57 * P2(145), qubits: 6681, label: '1.41·2^151' }
    }
  };

  // ---- NIST PQC security strength categories ----
  // Call for Proposals (Dec 2016), section 4.A.5. Category = attack must cost at least as much as the reference primitive.
  const CFP_SRC = 'NIST, "Submission Requirements and Evaluation Criteria for the Post-Quantum Cryptography Standardization Process" (Dec 2016), section 4.A.5. https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization/call-for-proposals';
  const NIST_CATEGORIES = {
    src: CFP_SRC,
    rows: {
      1: ['بحث عن مفتاح في شفرة كتل بمفتاح 128-بت (مثل AES-128)', 'key search on a 128-bit block cipher (e.g. AES-128)'],
      2: ['بحث عن تصادم في دالة هاش بخرج 256-بت (مثل SHA-256/SHA3-256)', 'collision search on a 256-bit hash function (e.g. SHA-256/SHA3-256)'],
      3: ['بحث عن مفتاح في شفرة كتل بمفتاح 192-بت (مثل AES-192)', 'key search on a 192-bit block cipher (e.g. AES-192)'],
      4: ['بحث عن تصادم في دالة هاش بخرج 384-بت (مثل SHA-384/SHA3-384)', 'collision search on a 384-bit hash function (e.g. SHA-384/SHA3-384)'],
      5: ['بحث عن مفتاح في شفرة كتل بمفتاح 256-بت (مثل AES-256)', 'key search on a 256-bit block cipher (e.g. AES-256)']
    }
  };

  // ---- FIPS 203/204/205 parameter sets and their claimed categories ----
  const FIPS_SETS = [
    { set: 'ML-KEM-512', cat: 1, src: 'FIPS 203, sec. 8 ("ML-KEM-512 is claimed to be in security category 1")' },
    { set: 'ML-KEM-768', cat: 3, src: 'FIPS 203, sec. 8; NIST recommends ML-KEM-768 as the default parameter set' },
    { set: 'ML-KEM-1024', cat: 5, src: 'FIPS 203, sec. 8' },
    { set: 'ML-DSA-44', cat: 2, src: 'FIPS 204, sec. 4 ("ML-DSA-44 is claimed to be in security strength category 2")' },
    { set: 'ML-DSA-65', cat: 3, src: 'FIPS 204, sec. 4' },
    { set: 'ML-DSA-87', cat: 5, src: 'FIPS 204, sec. 4' },
    { set: 'SLH-DSA-128s/128f', cat: 1, src: 'FIPS 205, sec. 11 (parameter sets with n=16 are claimed to be in category 1)' },
    { set: 'SLH-DSA-192s/192f', cat: 3, src: 'FIPS 205, sec. 11 (n=24, category 3)' },
    { set: 'SLH-DSA-256s/256f', cat: 5, src: 'FIPS 205, sec. 11 (n=32, category 5)' }
  ];

  // ---- Classical security strength (today, no quantum computer) ----
  // NIST SP 800-57 Part 1 Rev. 5, Table 2. Returns the strength in bits (80 for "<= 80").
  const SP80057_SRC = 'NIST SP 800-57 Part 1 Rev. 5, Table 2. https://doi.org/10.6028/NIST.SP.800-57pt1r5';
  // SP 800-57 Part 1 Rev. 5, Table 2 tabulates RSA at 1024 (80), 2048 (112), 3072 (128), 7680 (192)
  // and 15360 (256) bits and says nothing about the sizes between them. Rounding up to the next row
  // overstated every one of those sizes (4096 got the strength of 7680), so a size between rows is
  // interpolated linearly in log2(modulus) and says so; a size outside the table is extrapolated and
  // says that too, rather than borrowing a row it does not have.
  // SP 800-57 Part 1 Rev. 5, Table 2 lists RSA at 1024 (80), 2048 (112), 3072 (128), 7680 (192) and
  // 15360 (256) and says nothing about the sizes between or around them. Rounding up to the next row
  // overstated every one of those sizes, so the strengths here come from the NFS cost model as
  // tabulated by ECRYPT/Keylength, which agrees with Table 2 wherever Table 2 has a row and covers the
  // sizes it does not: 512 (57), 768 (70), 4096 (149), 8192 (201), 16384 (269). A size between two of
  // these is interpolated linearly in log2(modulus); the basis says which it is.
  const NFS_SRC = 'NFS cost model as tabulated by ECRYPT / Keylength (keylength.com), consistent with NIST SP 800-57 Part 1 Rev. 5, Table 2 where that table has a row';
  const SP_ROWS = [[512, 57, 'nfs'], [768, 70, 'nfs'], [1024, 80, 'table'], [2048, 112, 'table'], [3072, 128, 'table'],
    [4096, 149, 'nfs'], [7680, 192, 'table'], [8192, 201, 'nfs'], [15360, 256, 'table'], [16384, 269, 'nfs']];
  function rsaStrength(bits) {
    bits = +bits || 0;
    for (const r of SP_ROWS) if (bits === r[0]) return { bits: r[1], basis: r[2] };
    let a = SP_ROWS[0], b = SP_ROWS[1];
    for (let i = 0; i < SP_ROWS.length - 1; i++) if (bits > SP_ROWS[i][0] && bits < SP_ROWS[i + 1][0]) { a = SP_ROWS[i]; b = SP_ROWS[i + 1]; break; }
    if (bits < SP_ROWS[0][0]) { a = SP_ROWS[0]; b = SP_ROWS[1]; }
    if (bits > SP_ROWS[SP_ROWS.length - 1][0]) { a = SP_ROWS[SP_ROWS.length - 2]; b = SP_ROWS[SP_ROWS.length - 1]; }
    const t = (Math.log2(bits) - Math.log2(a[0])) / (Math.log2(b[0]) - Math.log2(a[0]));
    const v = Math.max(0, Math.floor(a[1] + t * (b[1] - a[1])));
    return { bits: v, basis: 'interpolated' };
  }

  function classicalStrength(alg, bits) {
    alg = String(alg || '').toUpperCase(); bits = +bits || 0;
    if (/^(AES|2TDEA|3TDEA|TDEA)/.test(alg)) {
      if (/2TDEA/.test(alg)) return 80;
      if (/3TDEA|TDEA/.test(alg)) return 112;
      return bits; // AES-128/192/256 provide their key size
    }
    if (/^(RSA|DH|DSA|FFC|IFC|ELGAMAL)/.test(alg)) return rsaStrength(bits).bits; // IFC/FFC modulus size k
    if (/^(ECC|ECDSA|ECDH|ECDSA|ED25519|ED448|P-256|P-384|P-521|SECP)/.test(alg) || /CURVE/.test(alg)) { // ECC: f = order size
      if (bits <= 223) return 80;
      if (bits <= 255) return 112;
      if (bits <= 383) return 128;
      if (bits <= 511) return 192;
      return 256;
    }
    return 0;
  }

  // ---- Quantum-effective strength ----
  // Public-key on factoring/discrete-log/ECDLP: 0 once a large fault-tolerant quantum computer exists (Shor).
  // Symmetric k-bit: Grover key search ~2^(k/2), so effective strength k/2 (before circuit-depth limits; see Grassl et al.).
  function quantumStrength(alg, bits) {
    alg = String(alg || '').toUpperCase(); bits = +bits || 0;
    if (/^(RSA|DH|DSA|ECC|ECDSA|ECDH|ED25519|ED448|ELGAMAL|ECIES|FFC|IFC)/.test(alg) || /CURVE|SECP/.test(alg)) return 0;
    if (/^AES/.test(alg) || bits) return bits / 2;
    return 0;
  }

  // ---- Explain-why data per finding family (bilingual, with citations) ----
  function explain(family, keySize) {
    const f = String(family || '').toLowerCase(); const n = +keySize || 0;
    const IND = ['مؤشر داخلي للتخطيط، ليس قياسًا معتمدًا', 'Internal planning indicator, not a certified measurement'];
    const out = { indicator: IND, blocks: [] };
    if (/rsa|dh|dsa|elgamal/.test(f)) {
      const lbl = n >= 3072 ? 'RSA-3072' : n >= 2048 ? 'RSA-2048' : 'RSA-1024';
      const row = SHOR_LOGICAL.rows[lbl], rowBits = +lbl.split('-')[1];
      // The table has three RSA rows. A key that is not one of them is shown against the nearest row,
      // and the line says which way that row is wrong instead of passing it off as this key's cost.
      const rel = n && n !== rowBits ? (n > rowBits
        ? [' (مفتاحك أكبر من صف ' + lbl + '، فهذا حدّ أدنى)', ' (your key is larger than the ' + lbl + ' row, so this is a lower bound)']
        : [' (مفتاحك أصغر من صف ' + lbl + '، فهذا حدّ أعلى)', ' (your key is smaller than the ' + lbl + ' row, so this is an upper bound)']) : ['', ''];
      out.blocks.push({
        title: ['شور على التحليل/اللوغاريتم المنفصل', 'Shor on factoring / discrete log'],
        formula: ['القوة الفعلية كمّيًا = 0 (يُكسر كليًا على حاسوب كمّي كبير متسامح مع الأخطاء)', 'Quantum-effective strength = 0 (fully broken on a large fault-tolerant quantum computer)'],
        inputs: ['التقدير المنشور (2017) لصف ' + lbl + ': ~' + row.qubits + ' كيوبتًا منطقيًا و~' + row.toffoli.toExponential(2) + ' بوابة Toffoli' + (row.interpolated ? ' (قيمة مستوفاة في الورقة)' : '') + rel[0] + '. التقديرات الفيزيائية الأحدث أدناه.', 'Published estimate (2017) for the ' + lbl + ' row: ~' + row.qubits + ' logical qubits, ~' + row.toffoli.toExponential(2) + ' Toffoli gates' + (row.interpolated ? ' (interpolated value in the paper)' : '') + rel[1] + '. Newer physical estimates below.'],
        src: SHOR_SRC
      });
    } else if (/ecc|ecdsa|ecdh|ed25519|curve|p-256|p-384|p-521|secp/.test(f)) {
      const lbl = n >= 521 ? 'P-521' : n >= 384 ? 'P-384' : 'P-256';
      const row = SHOR_LOGICAL.rows[lbl], rowBits = +lbl.split('-')[1];
      const rel = n && n !== rowBits ? (n > rowBits
        ? [' (المنحنى أكبر من صف ' + lbl + '، فهذا حدّ أدنى)', ' (the curve is larger than the ' + lbl + ' row, so this is a lower bound)']
        : [' (المنحنى أصغر من صف ' + lbl + '، فهذا حدّ أعلى)', ' (the curve is smaller than the ' + lbl + ' row, so this is an upper bound)']) : ['', ''];
      out.blocks.push({
        title: ['شور على اللوغاريتم المنفصل للمنحنيات الإهليلجية', 'Shor on the elliptic-curve discrete logarithm'],
        formula: ['القوة الفعلية كمّيًا = 0. المفاتيح الأهليلجية تحتاج كيوبتات أقل من RSA بنفس القوة الكلاسيكية.', 'Quantum-effective strength = 0. ECC keys need fewer qubits than RSA at the same classical strength.'],
        inputs: ['التقدير المنشور (2017) لصف ' + lbl + ': ~' + row.qubits + ' كيوبتًا منطقيًا و~' + row.toffoli.toExponential(2) + ' بوابة Toffoli' + rel[0] + '.', 'Published estimate (2017) for the ' + lbl + ' row: ~' + row.qubits + ' logical qubits, ~' + row.toffoli.toExponential(2) + ' Toffoli gates' + rel[1] + '.'],
        src: SHOR_SRC
      });
    } else if (/aes/.test(f)) {
      const k = n >= 256 ? 'AES-256' : n >= 192 ? 'AES-192' : 'AES-128';
      const row = GROVER_AES.rows[k];
      out.blocks.push({
        title: ['جروفر على التشفير المتماثل', 'Grover on symmetric encryption'],
        formula: ['القوة الفعلية كمّيًا ≈ k/2 بت (' + (n || 128) + '/2 = ' + ((n || 128) / 2) + ').', 'Quantum-effective strength ≈ k/2 bits (' + (n || 128) + '/2 = ' + ((n || 128) / 2) + ').'],
        inputs: ['دارة الهجوم الكاملة على ' + k + ': بوابات T ' + row.label + '، عمق ~' + row.depth.toExponential(2) + '، كيوبتات منطقية ' + row.qubits + '.', 'Full attack circuit on ' + k + ': T gates ' + row.label + ', depth ~' + row.depth.toExponential(2) + ', logical qubits ' + row.qubits + '.'],
        src: GROVER_SRC
      });
    } else if (/md5|sha-?1|des|rc4/.test(f)) {
      out.blocks.push({
        title: ['مكسور/متقادم كلاسيكيًا', 'Broken / deprecated classically'],
        formula: ['الكسر لا يحتاج حاسوبًا كمّيًا.', 'Breaking it does not need a quantum computer.'],
        inputs: ['الإصلاح مطلوب اليوم بغض النظر عن الجدول الكمّي.', 'Fixing it is required today regardless of the quantum timeline.'],
        src: SP80057_SRC
      });
    }
    out.blocks.push({
      title: ['معادلة موسكا', 'Mosca inequality'],
      formula: ['إذا كان X + Y > Z فالبيانات معرّضة اليوم.', 'If X + Y > Z, the data is exposed today.'],
      inputs: ['X = عمر سرّية البيانات، Y = زمن الانتقال، Z = السنوات حتى كسر التشفير (افتراض يحدده المستخدم، ليس تنبؤًا).', 'X = data secrecy lifetime, Y = migration time, Z = years until the crypto breaks (a user-set assumption, not a prediction).'],
      src: MOSCA_SRC
    });
    return out;
  }

  M.equations = { mosca, MOSCA_SRC, SHOR_LOGICAL, SHOR_PHYSICAL, GROVER_AES, GROVER_SRC, NIST_CATEGORIES, CFP_SRC, FIPS_SETS, classicalStrength, rsaStrength, quantumStrength, NFS_SRC, SP80057_SRC, explain };
})(typeof window !== 'undefined' ? window : globalThis);
