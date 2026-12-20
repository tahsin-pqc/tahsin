// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
(function (root) {
  const M = root.PQCM = root.PQCM || {};
  // Plural helpers: '1 months' / '1 need' were wrong in both languages.
  const monthsAr = n => !Number.isInteger(n) ? 'شهر' : n === 1 ? 'شهر' : n === 2 ? 'شهرين' : (n >= 3 && n <= 10 ? 'أشهر' : 'شهرًا');
  const monthsEn = n => n === 1 ? 'month' : 'months';
  const needAr = n => n === 1 ? 'يحتاج' : 'تحتاج';
  const needEn = n => n === 1 ? 'needs' : 'need';
  const { esc, shortName } = M.util, { REG, NIST, CHECKED } = M.regs, P = M.core;
  const ST = { verified: ['موثّق من النص الرسمي', 'Verified from official text', '#2e7d32'], partial: ['موثّق جزئيًا', 'Partly verified', '#8a6f00'], unverified: ['غير موثّق', 'Unverified', '#b3261e'] };
  const SRCT = { vulnerable: ['ضعيف أمام الكمّي', 'Quantum-vulnerable', '#c2570c'], weak: ['مكسور/متقادم اليوم', 'Broken/obsolete today', '#b3261e'], review: ['للمراجعة', 'Needs review', '#8a6f00'], ok: ['سليم', 'OK', '#2e7d32'], pqc: ['مقاوم للكمّي', 'Post-quantum', '#1b6ec2'], hybrid: ['هجين', 'Hybrid', '#1b6ec2'] };
  const PRN = { P0: ['P0 الآن', 'P0 Now', '#b3261e'], P1: ['P1 عاجل', 'P1 Urgent', '#c2570c'], P2: ['P2 مخطط', 'P2 Planned', '#8a6f00'], P3: ['P3 لاحقًا', 'P3 Later', '#6b6b6b'], R: ['مراجعة', 'Review', '#8a6f00'], M: ['مراجعة دورية', 'Periodic review', '#1b6ec2'], none: ['—', '—', '#7a7a7a'] };

const CLS = { 'quantum-vulnerable': ['ضعيف أمام الكمّي', 'quantum-vulnerable'], broken: ['مكسور', 'broken'], deprecated: ['متقادم', 'deprecated'], classical: ['كلاسيكي (غير مقيَّم كمّيًا)', 'classical (not a PQC claim)'], pqc: ['مقاوم للكمّي', 'PQC'], hybrid: ['هجين', 'hybrid'], unknown: ['غير معروف', 'unknown'] };
  const ROLE = { sig: ['توقيع', 'signature'], conf: ['تبادل مفاتيح/تشفير', 'key exchange/encryption'], unknown: ['الدور غير معروف', 'role unknown'] };
  const SRCNAME = { cbom: ['من حقول CBOM', 'from CBOM fields'], name: ['مخمَّن من الاسم', 'guessed from name'], unknown: ['', ''] };
  const ISSUE = {
    empty: ['الملف أو النص فارغ.', 'The file or text is empty.'],
    'too-large': ['النص الملصوق أكبر من الحد المسموح (2 ميغابايت). استخدم زر الملف بدلًا من اللصق: الملفات النصية تُقرأ بتدفق بلا حد للحجم.', 'Pasted text is over the 2 MB limit. Use the file button instead of pasting: text files stream with no size cap.'],
    'structured-too-large': ['ملف JSON/XML أكبر من 32 ميغابايت. هذه الصيغ تحتاج تحليلًا كاملًا في الذاكرة فلها حد، بعكس الملفات النصية التي تُقرأ بتدفق بلا حد. قسّم الملف أو صدّر نتائج الماسح نصًا.', 'JSON/XML file over 32 MB. These formats need a full in-memory parse, so they keep a cap, unlike line-oriented files which stream with no cap. Split the file or export the scan as text.'],
    'line-too-long': ['سطر واحد في الملف أطول من 16 ميغابايت؛ رُفض الملف حمايةً من مدخلات معطوبة أو خبيثة.', 'A single line in the file is longer than 16 MB; refused as protection against corrupt or hostile input.'],
    'cancelled': ['أُلغيت القراءة بطلبك.', 'Reading cancelled at your request.'],
    secret: ['وُجد ما يشبه مفتاحًا خاصًا أو كلمة مرور أو سرًّا. لم تتم معالجة المصدر. أزل الأسرار وأعد المحاولة؛ الأداة لا تحتاجها أبدًا.', 'Something that looks like a private key, password or secret was found. The source was not processed. Remove secrets and retry; the tool never needs them.'],
    'invalid-json': ['JSON غير صالح (ملف تالف أو مقطوع).', 'Invalid JSON (corrupt or truncated file).'],
    'invalid-cbom': ['تعذّرت قراءة الملف: بنية CycloneDX غير سليمة أو عميقة جدًا. لم يُحلَّل شيء من هذا المصدر.', 'Could not read this file: the CycloneDX structure is malformed or too deeply nested. Nothing from this source was analysed.'],
    'total-truncated': ['بلغ مجموع الأصول عبر كل المصادر الحد الأقصى (50,000) وتم تجاهل الباقي.', 'Total assets across all sources reached the cap (50,000); the rest was ignored.'],
    'too-deep': ['تجاوز الملف عمق التداخل المسموح (50 مستوى) وتم تجاهل ما تحته.', 'The file nests deeper than the allowed 50 levels; anything below that depth was ignored.'],
    'not-cyclonedx': ['JSON ليس بصيغة CycloneDX (لا يوجد bomFormat).', 'JSON is not CycloneDX (no bomFormat field).'],
    'no-doc-version': ['ملف CBOM بصيغة IBM بلا حقل version الذي يفرضه المخطط (bomFormat وspecVersion وversion). قُرئ مع ذلك، لأن كل أصل فيه مقروء، والرفض كان سيضيّع جردًا حقيقيًا بسبب حقل إداري.', 'The IBM CBOM has no version field, which the schema requires (bomFormat, specVersion, version). It was read anyway: every asset in it is readable, and refusing it would lose a real inventory over a bookkeeping field.'],
    'no-spec-version': ['لا يوجد specVersion في ملف CycloneDX.', 'No specVersion in the CycloneDX file.'],
    'no-components': ['لا توجد components أو services في الملف.', 'No components or services in the file.'],
    'cbom-without-crypto': ['ملف CycloneDX لا يحوي أصولًا تشفيرية (cryptoProperties). تحتاج CycloneDX 1.6 أو أحدث مع CBOM.', 'The CycloneDX file has no cryptographic assets (cryptoProperties). A CBOM needs CycloneDX 1.6 or newer.'],
    'lines-too-long': ['أسطر أطول من الحد: يُقرأ من كل سطر منها أول 4096 حرفًا فقط، وما بعد ذلك لا يُحلَّل ولا يُحتسب. العدد وأطول سطر مذكوران أدناه.', 'Lines over the limit: only the first 4,096 characters of each such line were read, and nothing beyond that point was analysed. The count and the longest line are stated below.'],
    'key-material-skipped': ['تم تخطي مواد مفاتيح لا تحدد خوارزمية (مثل مفاتيح سرية بمعرّفات عشوائية). لا تُصنَّف بدون خوارزمية.', 'Skipped key-material entries that name no algorithm (for example secret keys with random IDs). They cannot be classified without an algorithm.'],
    'binary-input': ['هذا الملف أو النص يبدو بيانات ثنائية لا نصًا مقروءًا (نسبة الأحرف غير القابلة للطباعة عالية). لم يُحلَّل شيء. مرّر مخرجات الماسح النصية (testssl, sslscan, nmap, OpenSSL) أو ملف CBOM.', 'This file or text looks like binary data, not readable text (too many non-printable bytes). Nothing was analysed. Pass text scanner output (testssl, sslscan, nmap, OpenSSL) or a CBOM file.'],
    'no-recognised-algorithm': ['لم يُعثر في هذا النص على أي اسم خوارزمية معروف، فلا شيء يُحتسب أصلًا. الأسطر التي لا تسمّي خوارزمية ليست أصولًا: تأكد أنك لصقت مخرجات ماسح (testssl، sslscan، nmap -oX، إعداد OpenSSL أو SSH) أو ملف CycloneDX CBOM.', 'No recognised algorithm name was found in this text, so nothing was counted as an asset. Lines that name no algorithm are not assets: check that you pasted scanner output (testssl, sslscan, nmap -oX, OpenSSL or SSH config) or a CycloneDX CBOM.'],
    'unrecognised-lines-ignored': ['تُجوهلت أسطر لا تسمّي خوارزمية معروفة بدلًا من احتسابها أصولًا. الأصول المذكورة أعلاه فقط هي ما حُلّل.', 'Lines that named no recognised algorithm were ignored instead of being counted as assets. Only the assets listed above were analysed.'],
    'plain-lines-merged': ['دُمجت أسطر قائمة عادية (مثل RSA-1024) مع نتائج الماسح حتى لا يضيع أي أصل.', 'Plain-list lines (such as RSA-1024) were merged with the scanner-output reading so no asset is dropped.'],
    'no-assets': ['لم يُعثر على أصول تشفيرية في هذا المصدر.', 'No cryptographic assets found in this source.'],
    truncated: ['تم اقتطاع المصدر عند الحد الأقصى (20,000 عنصر).', 'Source truncated at the 20,000-item limit.'],
    'bad-type': ['نوع الملف غير مدعوم. المسموح: JSON أو XML أو نص (txt, log, csv, md, conf, cnf, cfg, yaml, yml, ini, pem, key).', 'Unsupported file type. Allowed: JSON or XML, or text (txt, log, csv, md, conf, cnf, cfg, yaml, yml, ini, pem, key).'],
    'xml-doctype': ['ملف XML فيه DOCTYPE أو ENTITY أو CDATA، وقد رُفض لأسباب أمنية (XXE). أنشئ الملف من nmap بالخيار -oX.', 'The XML contains DOCTYPE, ENTITY or CDATA and was refused for safety (XXE). Create the file with nmap -oX.'],
    'bad-xml': ['XML غير صالح أو غير مكتمل.', 'The XML is invalid or incomplete.'],
    'not-nmap': ['هذا XML لكنه ليس تقرير nmap (الجذر ليس nmaprun).', 'This is XML but not an nmap report (root element is not nmaprun).'],
    'nmap-no-tls-script': ['وُجدت منافذ TLS بلا مخرجات النصوص ssl-enum-ciphers أو ssl-cert. شغّل nmap بالخيار --script ssl-enum-ciphers,ssl-cert ليظهر ما يُعرض من الخوارزميات. الموقع يقرأ ما في الملف فقط.', 'TLS ports were found without ssl-enum-ciphers or ssl-cert script output. Run nmap with --script ssl-enum-ciphers,ssl-cert to list the algorithms offered. The site only reads what is in the file.'],
    'no-file': ['لم يتم اختيار ملف.', 'No file selected.'],
    'bidi-stripped': ['أُزيلت محارف تحكّم بالاتجاه أو محارف غير مرئية من أسماء أصول في هذا المصدر، حتى لا يُعرض الاسم بترتيب مضلِّل. قارن الاسم بالملف الأصلي إن بدا مختلفًا.', 'Direction-control or invisible characters were removed from asset names in this source so a name cannot be displayed in a misleading order. Compare a name with the original file if it looks different.'],
    'cert-expired': ['شهادة منتهية الصلاحية. جدّدها؛ المدة في التفاصيل.', 'A certificate has expired. Renew it; details in the notice.'],
    'cert-expiring': ['شهادة تنتهي خلال 30 يومًا. خطط للتجديد الآن.', 'A certificate expires within 30 days. Plan its renewal now.'],
    'cert-bad-base64': ['كتلة شهادة PEM بترميز base64 غير صالح؛ تُركت.', 'A PEM certificate block has invalid base64; it was skipped.'],
    'cert-parse-failed': ['تعذّر تحليل شهادة (بنية DER غير سليمة أو غير مدعومة). تُركت ولم تدخل النتائج.', 'A certificate could not be parsed (malformed or unsupported DER). It was skipped and is not in the results.'],
    'cert-too-large': ['شهادة أكبر من المتوقع (أكثر من ~500 كيلوبايت)؛ تُركت.', 'A certificate larger than expected (over ~500 KB); it was skipped.'],
    'too-many-certs': ['أكثر من 100 شهادة في الملف؛ حُلّلت أول 100 فقط.', 'More than 100 certificates in the file; only the first 100 were analysed.'],
    'jwt-scan-truncated': ['سطر واحد أطول من 16 كيلوبايت وفيه رمز JWT بعد هذا الحد: بُحث عن الرموز في أول 16 كيلوبايت من السطر فقط، حمايةً من تعليق الصفحة. راجع هذا السطر يدويًا.', 'A single line is longer than 16 KB and holds a JWT beyond that point: tokens were looked for in the first 16 KB of the line only, to keep the page from freezing. Check that line by hand.'],
    'tls13-missing': ['لم يُفعَّل TLS 1.3 في هذا الإعداد. TLS 1.3 نفسه ليس مقاومًا للكمّي، لكنه أساس تبادل المفاتيح الهجين (مثل X25519MLKEM768) أثناء الانتقال. فعّله حيثما يدعمه الخادم.', 'TLS 1.3 is not enabled in this config. TLS 1.3 itself is not post-quantum, but it is the base for hybrid key exchange (e.g. X25519MLKEM768) during the transition. Enable it where the server supports it.'],
    'tls-expr-not-expanded': ['قائمة التشفير تحوي تعبيرات OpenSSL (مثل HIGH أو !aNULL أو @STRENGTH) لا تُفكَّك هنا. حُلّلت الخوارزميات المكتوبة بالاسم فقط؛ نفّذ openssl ciphers -v على الخادم لمعرفة القائمة الفعلية وأعد تحليلها.', 'The cipher list contains OpenSSL expressions (like HIGH, !aNULL or @STRENGTH) that are not expanded here. Only suites written by name were analysed; run openssl ciphers -v on the server for the effective list and analyse that.'],
    'ssh-relative-list': ['قائمة خوارزميات SSH بادئة نسبية (+ أو - أو ^): المجموعة الفعلية تعتمد على القائمة الافتراضية لإصدار OpenSSH. حُلّلت الأسماء المذكورة صراحة فقط.', 'An SSH algorithm list uses a relative prefix (+, - or ^): the effective set depends on your OpenSSH version defaults. Only the names listed explicitly were analysed.'],
    'read-failed': ['تعذّرت قراءة الملف.', 'Could not read the file.']
  };
  // Explain-why support: pick the right equation family and key size from an asset name.
  // Bits come from key-size tokens only (rsa2048, p-256, secp384r1...), never from cipher names (aes-128).
  function bitsOf(t) {
    t = String(t).toLowerCase();
    if (/ed25519|curve25519|x25519/.test(t)) return 256;
    if (/ed448|x448/.test(t)) return 448;
    const m = /(?:p|secp|prime|rsa|dh|dsa|ec|aes|camellia)[-_ ]?(\d{3,5})r?1?/i.exec(String(t).toLowerCase().replace(/aes[-_ ]?\d{3}/, ''));
    return m ? +m[1] : 0;
  }
  function explainKey(t) {
    t = String(t).toLowerCase().replace(/_/g, '-');
    if (/(ecdh|ecdsa|ed25519|ed448|secp|p-256|p-384|p-521|curve25519|prime256|ecies)/.test(t)) return { f: 'ecc', b: bitsOf(t) };
    if (/(rsa|(^|[^a-z])dh|dsa|elgamal)/.test(t)) { const b = bitsOf(t); return { f: 'rsa', b: b || 2048, assumed: !b }; }
    if (/aes/.test(t)) return { f: 'aes', b: bitsOf(t) || 128 };
    if (/(md5|sha-?1(?!\d)|(^|[^a-z0-9])des([^a-z0-9]|$)|3des|cbc3|rc4|blowfish)/.test(t)) return { f: 'weak', b: 0 };
    return null;
  }
  function explainHtml(g, T, I) {
    if (g.status !== 'weak' && g.status !== 'vulnerable') return '';
    const ek = explainKey(g.text);
    if (!ek) return '';
    const ex = M.equations.explain(ek.f, ek.b);
    if (!ex.blocks.length) return '';
    const esc2 = x => String(x == null ? '' : x).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
    return `<details class="whyx"><summary>${T('لماذا: المعادلات والمصادر', 'Why: equations and sources')}</summary>` +
      ex.blocks.map(b => `<div class="xb"><b>${esc2(b.title[I()])}</b><div>${esc2(b.formula[I()])}</div><div class="small muted">${esc2(b.inputs[I()])}</div><div class="small muted" dir="ltr">${esc2(b.src)}</div></div>`).join('') +
      (ek.assumed ? `<div class="small muted">${T('حجم المفتاح غير مذكور في الاسم؛ عُرض تقدير 2048 بت كأكثر الأحجام شيوعًا.', 'Key size not stated in the name; the 2048-bit estimate is shown as the most common size.')}</div>` : '') +
      `<div class="small muted">${esc2(ex.indicator[I()])}</div></details>`;
  }
  // What was wrong with a CBOM that claims the IBM 1.0 dialect. Each reason names a field, so the reader
  // is told what to fix instead of being told the file "is invalid".
  const IBM_FAULT = {
    components: ['حقل components ليس قائمة.', 'components is not a list'],
    component: ['عنصر في components ليس كائنًا فيه name وtype.', 'an entry in components is not an object with a name and a type'],
    'crypto-properties': ['أصل من نوع crypto-asset بلا cryptoProperties.', 'a crypto-asset entry has no cryptoProperties'],
    'asset-type': ['قيمة assetType خارج الأنواع الأربعة في المخطط: algorithm وcertificate وprotocol وrelatedCryptoMaterial.', 'assetType is outside the four values the schema defines: algorithm, certificate, protocol and relatedCryptoMaterial']
  };
  function issueText(code, lang) {
    const parts = String(code).split(':'), k = parts[0], t = ISSUE[k], ar = lang === 'ar';
    if (k === 'spec-version') return lang === 'ar' ? `إصدار CycloneDX ${String(code).split(':')[1]} غير مُختبَر (المدعوم: 1.6 و1.7 ولهجة IBM 1.0). تمت المحاولة بأفضل جهد.` : `CycloneDX version ${String(code).split(':')[1]} is untested (supported: 1.6, 1.7, and the IBM 1.0 dialect). Parsed on a best-effort basis.`;
    // The dialect is named when a document is read in it: the docs promise CycloneDX 1.6/1.7, so a reader
    // whose file was read as the older IBM dialect has to be told which one it was.
    if (k === 'dialect') return ar
      ? `قُرئ الملف بصيغة IBM CBOM ${parts[1]} (bomFormat هو CBOM وليس CycloneDX). الحقول المختلفة تُقرأ كما هي: الخوارزمية من variant، ومواد المفاتيح من relatedCryptoMaterial، وموضع الأصل من detectionContext.`
      : `Read as the IBM CBOM dialect ${parts[1]} (bomFormat CBOM, not CycloneDX). Its different field names are read as they are: the algorithm from variant, key material from relatedCryptoMaterial, and the location from detectionContext.`;
    if (k === 'cbom-1.0-version') return ar
      ? `هذا الملف يسمّي نفسه CBOM لكن specVersion فيه ${parts[1]}، وهذه الأداة تقرأ 1.4-cbom-1.0 وحده. لم يُحلَّل شيء من هذا المصدر.`
      : `This document calls itself a CBOM but its specVersion is ${parts[1]}, and this reader knows 1.4-cbom-1.0 only. Nothing from this source was analysed.`;
    if (k === 'cbom-1.0-malformed') {
      const f = IBM_FAULT[parts[1]] || IBM_FAULT.component;
      const seen = parts[1] === 'asset-type' && parts[2] ? (ar ? ` القيمة المقروءة: ${parts[2]}.` : ` The value read was ${parts[2]}.`) : '';
      return ar
        ? `هذا الملف يسمّي نفسه CBOM 1.4-cbom-1.0 لكنه غير سليم: ${f[0]}${seen} لم يُحلَّل شيء من هذا المصدر، ولم تُعرض قائمة فارغة كأنها نتيجة.`
        : `This document claims CBOM 1.4-cbom-1.0 but is malformed: ${f[1]}.${seen} Nothing from this source was analysed, and no empty list was shown as a result.`;
    }
    return t ? t[lang === 'ar' ? 0 : 1] : String(code);
  }
  // Mobile layout: give every report table with a header the class "rt" and a data-l label on each cell (see style.css).
  function labelTables(html) {
    return html.replace(/<table>(<thead>[\s\S]*?<\/thead>)([\s\S]*?)<\/table>/g, (all, head, body) => {
      const labels = (head.match(/<th[^>]*>([\s\S]*?)<\/th>/g) || []).map(x => x.replace(/<[^>]+>/g, '').replace(/"/g, '&quot;'));
      const b = body.replace(/<tr>([\s\S]*?)<\/tr>/g, (m, row) => { let i = 0; return '<tr>' + row.replace(/<td(?=[ >])/g, () => '<td data-l="' + (labels[i++] || '') + '"') + '</tr>'; });
      return '<table class="rt">' + head + b + '</table>';
    });
  }
  function report(a, lang, date) {
    const ar = lang === 'ar', T = (x, y) => ar ? x : y, I = k => ar ? 0 : 1; const st = a.st, c = a.counts, m = a.mosca;
    const col = { critical: '#b3261e', high: '#c2570c', medium: '#8a6f00', low: '#2e7d32', none: '#666' }[a.level];
    const lv = { none: T('لا بيانات', 'No data'), low: T('منخفض', 'Low'), medium: T('متوسط', 'Medium'), high: T('مرتفع', 'High'), critical: T('حرج', 'Critical') }[a.level];
    const pill = (arr) => `<span class="pill" style="background:${arr[2]}">${arr[I()]}</span>`;
    let h = `<article class="rep" dir="${ar ? 'rtl' : 'ltr'}" lang="${lang}">`;
    h += `<header class="rh"><h1>${T('تقرير جاهزية التشفير المقاوم للكمّي (PQC)', 'Post-Quantum Cryptography Readiness Report')}</h1><p class="muted">${st.org ? esc(st.org) + ' · ' : ''}${T('تاريخ الإنشاء', 'Generated')}: ${esc(date)} · ${T('أداة مساعدة للتخطيط وليست تدقيقًا', 'Planning aid, not an audit')}</p></header>`;
    const migLbl = T('انتُقل / يحتاج انتقالًا (مؤشر داخلي، صيغة 2)', 'Migrated / need migration (internal indicator, formula 2)');
    h += `<div class="cards"><div class="card"><b>${a.need ? '<bdi dir="ltr">' + a.migrated + ' / ' + a.need + '</bdi>' : '—'}</b><span>${migLbl}</span></div>`
      + (c.hybrid ? `<div class="card"><b>${c.hybrid}</b><span>${T('هجين أثناء الانتقال (لا يُعدّ منقولًا)', 'Hybrid in transition (not counted as migrated)')}</span></div>` : '')
      + `<div class="card"><b>${c.atRisk}</b><span>${T('معرّضة على افتراضات موسكا', 'Exposed under the Mosca assumptions')}</span></div>`
      + `<div class="card"><b>${c.total}</b><span>${T(`أصول فريدة (من ${c.raw} نتيجة خام${c.raw > c.total ? ' بعد دمج المكرر' : ''})`, `Unique assets (from ${c.raw} raw findings${c.raw > c.total ? ', duplicates merged' : ''})`)}</span></div>`
      + `<div class="card"><b class="w" style="color:${col}">${lv}</b><span>${T('مستوى الخطر', 'Overall risk')}</span></div>`
      + `<div class="card"><b>${c.P0}</b><span>${T('P0 الآن', 'P0 now')}</span></div><div class="card"><b>${c.P1}</b><span>${T('P1 عاجل', 'P1 urgent')}</span></div>`
      + `<div class="card"><b>${a.days}</b><span>${T('أيام-فرد تقديرية', 'Est. person-days')} ${T(`(≈${a.months} ${monthsAr(a.months)})`, `(≈${a.months} mo.)`)}<br><small>${T(`فريق ${st.team} · ${st.daysPerMonth} يومًا إنتاجيًا في الشهر (افتراض)`, `team ${st.team} · ${st.daysPerMonth} productive days/mo (assumption)`)}</small></span></div></div>`;
    // executive summary
    h += `<section><h2>${T('الملخص التنفيذي', 'Executive summary')}</h2><ul>`;
    h += `<li>${T(`حُلّل ${c.total} أصلًا فريدًا (${c.raw} نتيجة خام${c.raw > c.total ? ' قبل دمج المكرر' : ''}) من ${a.srcInfo.length} مصدر.‏ منها ${c.weak} مكسورة أو متقادمة اليوم، و${c.vulnerable} ضعيفة أمام الحاسوب الكمّي، و${c.review} ${needAr(c.review)} مراجعة يدوية، و${c.pqc + c.hybrid} تستخدم تشفيرًا مقاومًا للكمّي أو هجينًا.`, `${c.total} unique cryptographic assets (${c.raw} raw findings${c.raw > c.total ? ', duplicates merged' : ''}) were analysed from ${a.srcInfo.length} source(s). ${c.weak} are broken or deprecated today, ${c.vulnerable} are quantum-vulnerable, ${c.review} ${needEn(c.review)} manual review, and ${c.pqc + c.hybrid} ${c.pqc + c.hybrid === 1 ? 'uses' : 'use'} post-quantum or hybrid cryptography.`)}</li>`;
    h += `<li>${T(`مستوى الخطر الإجمالي: ${lv}. أولوية P0 (الآن): ${c.P0}. أولوية P1 (عاجل): ${c.P1}.`, `Overall risk: ${lv}. P0 (now): ${c.P0}. P1 (urgent): ${c.P1}.`)}</li>`;
    const sc = m.scenarios; h += `<li>${T(`التعرّض لخطر "الجمع الآن وفك التشفير لاحقًا": ${sc.map(x => x.exposed + ' من ' + x.total).join(' / ')} أصلًا لتبادل المفاتيح في السيناريوهات (متفائل / مركزي / متحفظ). هذه افتراضات وليست تنبؤات.`, `Harvest-now-decrypt-later exposure: ${sc.map(x => x.exposed + ' of ' + x.total).join(' / ')} key-exchange assets in the optimistic / central / conservative scenarios. These are assumptions, not forecasts.`)}</li>`;
    h += `<li>${T(`تقدير الجهد: ${a.days} يوم-فرد (≈${a.months} ${monthsAr(a.months)}) بأرقام التخطيط التي ضبطتها في الخطوة 2.${st.rate ? ' التكلفة التقريبية: ' + (a.days * st.rate).toLocaleString('en-US') + ' (بحسب سعر اليوم الذي أدخلته).' : ''}`, `Effort estimate: ${a.days} person-days (≈${a.months} ${monthsEn(a.months) === 'month' ? 'mo.' : 'mo.'}) using the planning numbers you set in step 2.${st.rate ? ' Indicative cost: ' + (a.days * st.rate).toLocaleString('en-US') + ' (from the day rate you entered).' : ''}`)}</li></ul></section>`;
    // HNDL
    h += `<section><h2>${T('خطر "الجمع الآن وفك التشفير لاحقًا"', 'Harvest-now-decrypt-later exposure')}</h2>`;
    h += `<p>${T('القاعدة (معادلة موسكا): إذا كان عمر سرّية البيانات X + زمن الانتقال Y أكبر من الزمن Z حتى يظهر حاسوب كمّي قادر على كسر RSA/ECC، فالبيانات معرّضة الآن.', 'Rule (Mosca inequality): if the years data must stay secret (X) plus your migration time (Y) exceed the years until a quantum computer can break RSA/ECC (Z), the data is exposed today.')}</p>`;
    h += `<p dir="ltr" class="mono" style="text-align:center;font-size:1.05rem;background:#f3f7fa;border-radius:10px;padding:10px">X + Y = ${m.X} + ${m.Y} = ${m.X + m.Y} ${m.exposed ? '&gt;' : '&le;'} Z = ${m.Z}</p><p><b style="color:${m.exposed ? '#b3261e' : '#2e7d32'}">${m.X ? (m.exposed ? T('معرّض', 'EXPOSED') : T('غير معرّض ضمن هذه الفرضيات', 'Not exposed under these assumptions')) : T('لا أصول ضعيفة لتبادل المفاتيح', 'No vulnerable key-exchange assets')}</b> · X ${T('= أطول عمر بيانات بين أصول التبادل/التشفير الضعيفة؛ الأصول ذات العمر الأقصر تُحسب بعمرها هي في جدول السيناريوهات أدناه', '= longest data lifetime among the vulnerable key-exchange/encryption assets; assets with a shorter lifetime use their own value in the scenario table below')}, Y ${T('= زمن الانتقال', '= migration time')}, Z ${T('= السنوات حتى كسر RSA/ECC (افتراض)', '= years until RSA/ECC is breakable (assumption)')}</p>`;
    h += `<p class="muted">${T(`أي بيانات يجب أن تبقى سرّية أكثر من ${m.threshold} سنة تحتاج انتقالًا عاجلًا. Z افتراض يحدده المستخدم وليس توقعًا علميًا: لا أحد يعرف موعد ظهور هذا الحاسوب. جرّب قيمًا مختلفة.`, `Data that must stay secret longer than ${m.threshold} years needs urgent migration. Z is a user assumption, not a prediction: nobody knows when such a computer will exist. Try several values.`)}</p></section>`;

    h += `<div class="tw"><table><thead><tr><th>${T('السيناريو', 'Scenario')}</th><th>Z (${T('سنة', 'years')})</th><th>X + Y</th><th>${T('أصول معرّضة', 'Exposed assets')}</th><th>${T('الحالة', 'Result')}</th></tr></thead><tbody>${m.scenarios.map(x => `<tr><td>${{ optimistic: T('متفائل (حاسوب كمّي متأخر)', 'Optimistic (late quantum computer)'), central: T('مركزي (قيمتك الأساسية)', 'Central (your base value)'), conservative: T('متحفظ (حاسوب كمّي مبكر)', 'Conservative (early quantum computer)') }[x.id]}</td><td>${x.Z}</td><td>${x.maxX} + ${m.Y} = ${x.maxX + m.Y}</td><td><bdi dir="ltr">${x.exposed} / ${x.total}</bdi></td><td>${x.total ? (x.flag ? T('معرّض', 'Exposed') : T('غير معرّض', 'Not exposed')) : '—'}</td></tr>`).join('')}</tbody></table></div><p class="muted">${T('قيم Z افتراضات قابلة للتعديل، ليست مأخوذة من مصدر رسمي ولا تنبؤًا. لا يوجد إجماع على موعد ظهور حاسوب كمّي قادر على كسر RSA/ECC؛ لذلك تُعرض ثلاثة سيناريوهات. جداول NIST الانتقالية (2030/2035) تخص الاستحسان في معاييرها وليست تنبؤًا بالموعد.', 'Z values are editable assumptions, not taken from an official source and not a forecast. There is no consensus on when a quantum computer able to break RSA/ECC will exist, so three scenarios are shown. NIST transition dates (2030/2035) concern deprecation in its standards, not a prediction of that date.')}</p>`;
    // sources
    h += `<section><h2>${T('المصادر', 'Input sources')}</h2><div class="tw"><table><thead><tr><th>${T('المصدر', 'Source')}</th><th>${T('النوع المُكتشف', 'Detected format')}</th><th>${T('الأصول', 'Assets')}</th><th>${T('عمر البيانات (سنة)', 'Data lifetime (yrs)')}</th><th>${T('الحساسية', 'Sensitivity')}</th></tr></thead><tbody>`;
    const modeN = { cbom: 'CycloneDX CBOM', scan: T('مخرجات ماسح نصية (openssl/testssl/sslscan)', 'Text scan output (openssl/testssl/sslscan)'), list: T('قائمة نصية', 'Plain list'), ct: T('شفافية الشهادات (سجلات عامة)', 'Certificate Transparency (public records)'), error: T('لم يُقرأ', 'Not read') }, sensN = { high: T('عالية', 'High'), medium: T('متوسطة', 'Medium'), low: T('منخفضة', 'Low') };
    a.srcInfo.forEach(s => h += `<tr><td>${esc(s.label)}</td><td>${modeN[s.mode] || esc(String(s.mode || '—'))}</td><td>${s.n}</td><td>${s.life}</td><td>${sensN[s.sens]}</td></tr>`);
    h += `</tbody></table></div>${a.srcInfo.some(x => x.sha256) ? `<p class="small muted">${T('بصمة SHA-256 لكل ملف مُدخل مطبوعة أدناه. أي طرف ثالث يستطيع حساب sha256sum للملف نفسه ومقارنة البصمة، فيتأكد أن هذا التقرير يطابق الفحص الذي جاء منه، دون أن يثق بالأداة. الملفات التي لم تُقرأ كملف (نص ملصق، أو قراءة بتدفق) لا تحمل بصمة ملف.', 'The SHA-256 of every input file is printed below. A third party can run sha256sum on the same file and compare, confirming this report matches the scan it came from without trusting the tool. Inputs that were not read as a file (pasted text, streamed reads) carry no file fingerprint.')}</p><div class="tw"><table><thead><tr><th>${T('الملف', 'File')}</th><th>${T('الحجم (بايت)', 'Bytes')}</th><th>SHA-256</th></tr></thead><tbody>${a.srcInfo.map(x => `<tr><td>${esc(x.label)}</td><td>${x.bytes || '—'}</td><td dir="ltr" class="mono" style="overflow-wrap:anywhere">${esc(x.sha256 || T('لا بصمة (ليس ملفًا)', 'no fingerprint (not a file)'))}</td></tr>`).join('')}</tbody></table></div>` : ''}</section>`;
    // What the document answered, how much of it the reader understood, and the fingerprint of both.
    // A digest that only exists on screen proves nothing once the report leaves the browser, so it is
    // printed here and carried in the JSON export. The signature is not made in this working copy and
    // the report says so, rather than letting a hash read as a signature.
    if (a.coverage) {
      const cv = a.coverage, cf = cv.fields || { total: 0, understood: 0, unknown: [] }, cu = (cf.unknown || []).filter(u => u.crypto);
      h += `<section><h2>${T('ما يجيب عليه المستند، وما فهمه القارئ، والبصمة', 'What the document answered, what the reader understood, and the fingerprint')}</h2>`;
      h += `<p>${T(`هذا المستند يجيب على ${cv.answered} من ${cv.total} سؤالًا. `, `This document answers ${cv.answered} of ${cv.total} questions. `)}${cv.verdict === 'complete' ? T('الحكم كامل.', 'The verdict is complete.') : T('الحكم جزئي: ' + cv.silent.map(id => M.coverage.LABEL(id, lang)).join('، ') + ' غير موجودة في المستند، والأولويات أعلاه لا تغطيها.', 'The verdict is partial: ' + cv.silent.map(id => M.coverage.LABEL(id, lang)).join(', ') + ' are not in the document, and the priorities above do not cover them.')}</p>`;
      if (cf.structured) h += `<p>${T(`المستند فيه ${cf.total} حقلًا: فهم القارئ ${cf.understood}، ولم يفهم ${(cf.unknown || []).length}. منها ${cu.length} داخل cryptoProperties (فجوة محتملة) و${(cf.unknown || []).length - cu.length} خارجه (بيانات وصفية).`, `The document has ${cf.total} fields: the reader understood ${cf.understood} and did not understand ${(cf.unknown || []).length}. Of those, ${cu.length} sit under cryptoProperties (a possible blind spot) and ${(cf.unknown || []).length - cu.length} outside it (metadata).`)}</p>`;
      h += `<div class="tw"><table><thead><tr><th>${T('السؤال', 'Question')}</th><th>${T('الحالة', 'State')}</th><th>${T('موضعه في الملف', 'Where in the file')}</th></tr></thead><tbody>${cv.questions.map(q => `<tr><td>${esc(M.coverage.LABEL(q.id, lang))}</td><td>${esc(q.state === 'answered' ? T('مجاب', 'answered') : q.state === 'stated-absent' ? T('مجاب بنفي صريح', 'answered, as a stated negative') : T('غير موجود', 'not in this document'))}</td><td dir="ltr" class="mono">${esc((cv.at && cv.at[q.id]) || '—')}</td></tr>`).join('')}</tbody></table></div>`;
      if (cv.fingerprint) {
        const fp = cv.fingerprint;
        h += `<p class="small">${T('البصمة', 'Fingerprint')}: ${esc(fp.alg)} · ${T('المدخلات', 'inputs')}: ${fp.inputs.map(i => `<span dir="ltr" class="mono" style="overflow-wrap:anywhere">${esc(i.digest || '—')}</span> (${esc(i.label)})`).join(' · ')} · ${T('جسم التقرير', 'report body')}: <span dir="ltr" class="mono" style="overflow-wrap:anywhere">${esc(fp.body || '')}</span></p>`;
        h += `<p class="small muted">${T('توقيع هذه البصمة جزء من سلسلة الثقة في الإصدار، وهو BLOCKED في نسخة العمل هذه: البصمة محسوبة، والتوقيع لم يُنشأ. لا يُقرأ هذا السطر كتوقيع.', 'Signing this fingerprint belongs to the release trust chain and is BLOCKED in this working copy: the digest is computed, the signature is not made. This line is not to be read as a signature.')}</p>`;
      }
      h += `</section>`;
    }
    if (a.issues.length) h += `<section><h2>${T('تنبيهات المدخلات', 'Input notices')}</h2><ul>${a.issues.map(x => `<li><b>${esc(x.src)}</b>: ${esc(issueText(x.code, lang))}${x.n ? ' ' + esc(x.max ? T(`(${x.n} سطرًا، أطولها ${x.max} حرفًا)`, `(${x.n} line${x.n === 1 ? '' : 's'}, longest ${x.max} characters)`) : T(`(${x.n} عنصرًا)`, `(${x.n} entries)`)) : ''}</li>`).join('')}</ul></section>`;
    if (a.unparsed && (a.unparsed.length || a.nonCrypto)) h += `<section><h2>${T('ما لم تفسّره الأداة', 'Not interpreted by the tool')}</h2><p class="muted">${T(`مكوّنات بلا خوارزمية مسمّاة (مواد مفاتيح): ${a.unparsed.length}. مكوّنات ليست أصولًا تشفيرية وتم تجاهلها: ${a.nonCrypto}.`, `Key material with no named algorithm: ${a.unparsed.length}. Components that are not cryptographic assets and were ignored: ${a.nonCrypto}.`)}</p>${a.unparsed.length ? `<ul>${a.unparsed.slice(0, 20).map(u => `<li dir="ltr" class="mono">${esc(u.src)}: ${esc(u.name || '(unnamed)')}</li>`).join('')}${a.unparsed.length > 20 ? `<li>${T('والمزيد...', 'and more...')}</li>` : ''}</ul>` : ''}</section>`;
    // findings
    h += `<section><h2>${T('النتائج حسب الأولوية', 'Findings by priority')}</h2>`;
    if (!a.list.length) h += `<p>${T('لم يتم العثور على أصول تشفيرية في المدخلات.', 'No cryptographic assets found in the inputs.')}</p>`;
    else {
      h += `<div class="tw res"><table><thead><tr><th>${T('الأولوية', 'Priority')}</th><th>${T('الأصل', 'Asset')}</th><th>${T('المصدر', 'Source')}</th><th>${T('العدد', 'Count')}</th><th>${T('الحالة', 'Status')}</th><th>${T('السبب', 'Why')}</th><th>${T('البديل', 'Replacement')}</th><th>${T('أيام', 'Days')}</th></tr></thead><tbody>`;
      const refs = new Set(), notes = new Map();
      a.list.forEach(g => {
        const r = g.rules[0]; let why = r ? r.why[ar ? 1 : 0] : T('خوارزمية خارج قواعد الأداة. راجعها يدويًا.', 'Not in this tool\'s rules. Check manually.'), fix = r ? r.fix[ar ? 1 : 0] : T('استشر خبير تشفير.', 'Ask a cryptography expert.');
        if (g.weakRsa) why = T(`مفتاح RSA بحجم ${g.weakRsa} بت ضعيف اليوم. `, `RSA key of ${g.weakRsa} bits is weak today. `) + why;
        if (g.staticRsa) why += T(' تبادل مفاتيح RSA ثابت (بلا سرية تقدمية): حركة مسجلة اليوم تُفك إذا كُسر مفتاح الموقع لاحقًا.', ' Static RSA key transport (no forward secrecy): traffic recorded today is decrypted if the server key is later broken.');
        if (g.mixed) { why = T('يحتوي النص على اسم كلاسيكي واسم PQC معًا، ولا يمكن تأكيد أنه بناء هجين حقيقي. راجعه يدويًا.', 'The text names both a classical and a PQC algorithm, and it cannot be confirmed as a real hybrid construct. Review manually.'); fix = T('تحقق من الإعداد الفعلي (هل يُستخدم الاثنان معًا في تبادل المفاتيح؟).', 'Check the actual configuration (are both used together in the key exchange?).'); }
        if (g.status === 'hybrid') why = T('يجمع خوارزمية كلاسيكية مع PQC. جيد للانتقال.', 'Classical plus PQC. Good for transition.');
        if (g.status === 'vulnerable') why += g.role === 'sig' ? T(' (توقيع: الخطر عند تزوير مستقبلي، وأهم للتوقيعات طويلة الأمد.)', ' (Signature: risk is future forgery; matters most for long-lived signatures.)') : (g.role === 'unknown' ? T(' (الدور غير واضح: عُوملت كتبادل مفاتيح/تشفير احتياطًا.)', ' (Role unclear: treated as key exchange/encryption to be safe.)') : '');
        if (g.type === 'certificate' && g.role === 'conf') why += T(' شهادة تحمل مفتاحًا عامًا قد يُستخدم لنقل المفاتيح أيضًا، فتُعامل كتبادل مفاتيح وتوقيع معًا حتى يتبيّن استخدامها.', ' A certificate carries a public key that can also be used for key transport, so it is treated as key exchange as well as signature until its use is clear.');
        const refSt = g.standard && /NIST IR 8547|FIPS 20[345]/.test(g.standard) ? ` · ${T('تحقق المرجع', 'ref status')}: ${NIST.st === 'verified' ? T('موثّق من النص الرسمي', 'verified from official text') : T('موثّق جزئيًا', 'partly verified')}` : '';
        // URLs in the basis text move to a References list under the table (one entry per URL) so rows stay short.
        const stdTxt = g.standard ? String(g.standard).replace(/(;\s*)?(https?:\/\/[^\s)]+)/g, (m0, sc, u) => { refs.add(u); return (sc ? '; ' : '') + '[' + ([...refs].indexOf(u) + 1) + ']'; }) : '';
        if (stdTxt && !notes.has(stdTxt)) notes.set(stdTxt, notes.size + 1);
        const basis = g.standard ? `<br><small class="muted">${T('الأساس', 'Basis')}: [B${notes.get(stdTxt)}]${refSt}</small>` : '';
        // The evidence line: the confidence the facts support, or the sentence saying why none is
        // claimed, then the limits that apply to this row. Printed under the reason, in both languages.
        const CONFLEVEL = { high: ['عالية', 'high'], medium: ['متوسطة', 'medium'], low: ['منخفضة', 'low'] };
        const CONFNOTE = {
          'all-facts-stated': ['كل حقيقة يعتمد عليها هذا التقييم مذكورة في المستند.', 'Every fact this score depends on is stated by the document.'],
          'no-rule': ['لم تطابق أي قاعدة هذا الأصل، فلا شيء يُقيَّم ولا تُدَّعى ثقة.', 'No rule matched this asset, so nothing is scored and no confidence is claimed.'],
          'not-ranked': ['هذا الأصل بلا أولوية، فلا يوجد ادعاء مُقيَّم تُدَّعى له ثقة.', 'This asset carries no priority, so there is no scored claim to be confident about.'],
          'no-location': ['لا يذكر المستند موقعًا لهذا الأصل، فلا يمكن تتبّع هذا السطر إليه.', 'The document gives no location for this asset, so this row cannot be traced back to it.'],
          'role-guessed': ['الأولوية تعتمد على دور استخدام مخمَّن من الاسم، والمستند لا يذكر الدور.', 'The priority depends on a usage role guessed from the name; the document does not state the role.'],
          'role-not-stated': ['الأولوية تعتمد على دور استخدام لا يذكره المستند، والترتيب يقرأ الأصل كتبادل مفاتيح، وهو القراءة المتحفّظة.', 'The priority depends on a usage role the document does not state; the ranking reads the asset as key exchange, the conservative reading.'],
          'no-size': ['لا يذكر المستند حجم المفتاح، فقاعدة تعتمد على الحجم (مثل RSA أقل من 2048 بت) لا يمكن أن تعمل هنا.', 'The document gives no key size, so a size-dependent rule (an RSA key below 2048 bits, for example) cannot fire on this asset.'],
          composite: ['الأصل مركّب والقاعدة طابقت جزءًا منه، والأجزاء الأخرى تُقيَّم منفصلة.', 'The asset is a composite and the rule matched one of its parts; the other parts are scored separately.'],
          'suite-name': ['الدور مأخوذ من اسم حزمة التشفير لا من حقل دور.', 'The role comes from the suite name rather than from a role field.'],
          'default-lifetime': ['المستند يذكر كل حقيقة عن الأصل، لكن الترتيب أعلاه يعتمد على عمر البيانات الافتراضي لمجموعة البيانات، ولم يذكره المستند ولا أدخلته أنت. أدخل عمر البيانات الحقيقي للأصل ليصبح هذا الترتيب حقيقة معلنة.', 'The document states every fact about the asset, but the rank above turns on the data set\'s default lifetime, which neither the document nor you supplied. Enter the asset\'s real data lifetime to make this rank a stated fact.']
        };
        const LIMTEXT = {
          'name-only': ['التصنيف بالاسم من المستند؛ لم تتحقّق الأداة من أن الأصل منشور أو مستخدم.', 'The classification is by algorithm name from the document; the tool did not verify that this asset is deployed or in use.'],
          'role-guessed': ['دور الاستخدام مخمَّن من اسم الأصل لا مذكور في المستند.', 'The usage role was guessed from the asset name, not stated by the document.'],
          'role-not-stated': ['المستند لا يذكر كيف يُستخدم هذا الأصل، فالترتيب يفترض القراءة المتحفّظة.', 'The document does not state how this asset is used, so the rank assumes the conservative reading.'],
          'no-size': ['المستند لا يذكر حجم المفتاح، فقاعدة تعتمد على الحجم لم تعمل هنا.', 'The document states no key size, so a size-dependent rule could not fire here.'],
          composite: ['هذا الأصل مركّب؛ القاعدة طابقت جزءًا منه.', 'This asset is a composite; the rule matched one of its parts.'],
          'no-location': ['المستند لا يعطي ملفًا أو سطرًا أو معرّف أصل لهذا الأصل.', 'The document gives no file, line or asset id for this asset.'],
          'rule-not-deployment': ['القاعدة تعلّم الخوارزمية مكسورة عمومًا، لا هذا النشر منها.', 'The rule marks the algorithm as broken in general, not this deployment of it.'],
          'no-rule': ['لم تطابق قاعدة، فلا هذا الأصل مُبرَّأ ولا مرتَّب.', 'No rule matched, so this asset is neither cleared nor ranked.']
        };
        const lvl = g.confidence && g.confidence.level ? CONFLEVEL[g.confidence.level] : null;
        const note = g.confidence ? (CONFNOTE[g.confidence.code] || [g.confidence.note, g.confidence.note])[I()] : '';
        const lims = (g.limitCodes && g.limitCodes.length ? g.limitCodes.map(c => (LIMTEXT[c] || ['', ''])[I()]) : (g.limits || [])).filter(Boolean);
        const conf = g.confidence ? `<br><small class="muted">${T('الثقة', 'Confidence')}: ${lvl ? `<b>${esc(lvl[I()])}</b>` : T('لا تُدَّعى', 'not claimed')} · ${esc(note)}${lims.length ? '<br>' + T('الحدود', 'Limits') + ':<br>· ' + lims.map(l => esc(l)).join('<br>· ') : ''}</small>` : '';
        const ratSrc = g.rationaleSource === 'rule' ? `<br><small class="muted">${T('السبب أعلاه سبب القاعدة نفسها، لا حقيقة عن هذا الأصل.', 'The reason above is the rule own reason, not a fact about this asset.')}</small>` : '';
        const whyx = explainHtml(g, T, I);
        // The deterministic explanation (src/explain.js): same fields the table draws, in the report's
        // language, with no model and no advice. It carries the engine's own priority sentence (prWhy),
        // so that sentence is not printed twice above it.
        const ex = M.explain ? M.explain.asset(g, a.st) : null;
        const whye = ex ? `<div class="ex" style="margin-top:4px">${ar ? ex.htmlAr : ex.htmlEn}</div>` : '';
        h += `<tr><td>${pill(PRN[g.pr])}</td><td dir="ltr" class="mono">${esc(shortName(g.text)).replace(/([_\-])/g, '$1<wbr>')}${g.parts && g.parts.length > 1 ? `<br><small class="muted">${g.parts.map(p => { const pst = P.classify(p[0]).status; const rl = { kex: T('تبادل مفاتيح', 'key exchange'), signature: T('توقيع', 'signature'), encryption: T('تشفير', 'encryption'), hash: T('تجزئة', 'hash') }[p[1]] || ''; const sl = { weak: T('مكسور/متقادم', 'broken'), vulnerable: T('ضعيف كمّيًا', 'quantum-vulnerable'), ok: T('سليم', 'OK'), review: T('للمراجعة', 'review'), pqc: 'PQC', hybrid: T('هجين', 'hybrid') }[pst] || T('غير مصنَّف', 'unrated'); return esc(p[0]) + ' (' + esc(rl) + ') ' + esc(sl); }).join(' · ')}</small>` : ''}${g.wheres.length ? `<br><small>${esc(g.wheres.join(' | '))}</small>` : ''}<br><small>${CLS[g.cls][I()]}${g.status === 'vulnerable' ? ' · ' + ROLE[g.role][I()] + (SRCNAME[g.roleSrc][I()] ? ' (' + SRCNAME[g.roleSrc][I()] + ')' : '') : ''}</small></td><td>${esc(g.src)}</td><td>${g.count}</td><td>${pill(SRCT[g.status])}</td><td>${ar ? M.util.ltrRuns(why) : esc(why)}${ratSrc}${basis}${conf}${whyx}${whye}</td><td>${ar ? M.util.ltrRuns(fix, true) : esc(fix).replace(/([\/|])/g, '$1<wbr>')}</td><td>${g.days || '—'}</td></tr>`;
      });
      h += `</tbody></table></div>`;
      if (notes.size) h += `<div class="muted notes"><b>${T('ملاحظات الأساس', 'Basis notes')}</b><ol style="list-style:none;padding-inline-start:0;margin:4px 0">${[...notes].map(([t, i]) => `<li dir="auto">[B${i}] ${esc(t)}</li>`).join('')}</ol></div>`;
      if (refs.size) h += `<p class="muted refs" dir="ltr" style="text-align:start">${T('المراجع', 'References')}: ${[...refs].map((u, i) => '[' + (i + 1) + '] ' + esc(u)).join(' · ')}</p>`;
    }
    h += `</section>`;
    // effort
    h += `<section><h2>${T('تقدير الجهد والمدة', 'Effort and timeline estimate')}</h2><div class="tw"><table><thead><tr><th>${T('الفئة', 'Category')}</th><th>${T('العدد', 'Count')}</th><th>${T('أيام/أصل (افتراض)', 'Days/asset (assumed)')}</th><th>${T('الإجمالي', 'Total')}</th></tr></thead><tbody>`;
    const un = { tls: T('نقاط TLS وحزم التشفير', 'TLS endpoints / cipher suites'), cert: T('شهادات ومفاتيح', 'Certificates / keys'), code: T('خوارزميات في الشيفرة/المكتبات', 'Algorithms in code/libraries'), other: T('أخرى', 'Other'), weak: T('إصلاح المكسور اليوم', 'Fix broken-today items') };
    Object.keys(un).forEach(k => { if (a.byType[k]) h += `<tr><td>${un[k]}</td><td>${a.byType[k].n}</td><td>${st.units[k]}</td><td>${a.byType[k].days}</td></tr>`; });
    h += `<tr><td><b>${T('الإجمالي', 'Total')}</b></td><td></td><td></td><td><b>${a.days} ${T('يوم-فرد', 'person-days')}</b></td></tr></tbody></table></div>`;
    h += `<p>${T(`بفريق من ${st.team} أشخاص وبمعدل ${st.daysPerMonth} يوم إنتاجي في الشهر (افتراض قابل للتعديل): حوالي ${a.months} ${monthsAr(a.months)} من العمل الهندسي.`, `With a team of ${st.team} at ${st.daysPerMonth} productive days per month (an editable assumption): about ${a.months} ${monthsEn(a.months)} of engineering work.`)}</p>`;
    h += `<p class="muted">${T('أرقام الأيام افتراضات تخطيط قابلة للتعديل وليست مقاييس قياسية. لا تشمل الشراء وتحديثات الموردين واختبار القبول وأجهزة HSM وأنظمة الدفع، وهي غالبًا الأبطأ. زمن الانتقال الفعلي Y (المستخدم أعلاه) يجب أن يعكسها.', 'Day figures are editable planning assumptions, not benchmarks. They exclude procurement, vendor updates, acceptance testing, HSMs and payment systems, which are often the slowest. The real migration time Y used above should account for them.')}</p></section>`;
    // regulation
    const sel = REG.filter(r => st.juris.includes(r.flag));
    h += `<section><h2>${T('الربط بالمتطلبات التنظيمية', 'Regulatory mapping')}</h2><p class="muted">${T(`تحديث المصفوفة: 2026-12-01، ولكل بند تاريخ تحققه الخاص. كل بند يحمل حالة التحقق. ما لم أستطع قراءته من نص رسمي مُعلَّم "غير موثّق". راجع جهتك الرقابية قبل الاعتماد.`, `Matrix updated 2026-12-01; each item carries its own verification date and status. Anything I could not read in an official text is marked "Unverified". Confirm with your regulator before relying on it.`)}</p>`;
    sel.concat([NIST]).forEach(r => {
      h += `<div class="reg"><h3>${r.name[I()]} ${pill(ST[r.st])}</h3>`;
      if (r.scope) h += `<p class="muted">${r.scope[I()]}</p>`;
      if (r.meta) { const q = r.meta; const v = x => Array.isArray(x) ? x[I()] : esc(x); h += `<table class="meta"><tbody><tr><th>${T('الجهة', 'Body')}</th><td>${v(q.body)}</td><th>${T('الوثيقة', 'Document')}</th><td>${v(q.doc)}</td></tr><tr><th>${T('تاريخ النشر', 'Published')}</th><td>${v(q.published)}</td><th>${T('تاريخ السريان', 'Effective')}</th><td>${v(q.effective)}</td></tr><tr><th>${T('البند', 'Clause')}</th><td>${v(q.clause)}</td><th>${T('آخر تحقق', 'Last verified')}</th><td>${esc(q.verified)}</td></tr><tr><th>${T('وظيفة تحصين', 'Tahsin function')}</th><td colspan="3">${v(q.fn)}</td></tr></tbody></table>`; }
      h += `<ul>${r.facts.map(f => `<li>${esc(f[I()])}</li>`).join('')}</ul>`;
      if (r.tool) h += `<p><b>${T('ما تقدمه الأداة:', 'What this tool gives:')}</b></p><ul>${r.tool.map(f => `<li>${esc(f[I()])}</li>`).join('')}</ul>`;
      h += `<p class="muted">${esc(r.note[I()])}</p><p class="src">${r.urls.map(u => `<a href="${esc(u)}" dir="ltr">${esc(u)}</a>`).join('<br>')}</p></div>`;
    });
    const notSel = REG.filter(r => !st.juris.includes(r.flag)).map(r => r.flag);
    if (notSel.length) h += `<p class="muted">${T('دول غير محددة في الإعدادات: ', 'Jurisdictions not selected in settings: ')}${notSel.join(', ')}</p>`;
    h += `</section>`;
    // roadmap by priority + recommended actions
    h += `<section><h2>${T('خارطة الطريق حسب الأولوية', 'Migration roadmap by priority')}</h2>`;
    if (!a.plan.length) h += `<p>${T('لا أصول تحتاج انتقالًا الآن.', 'No assets need migration now.')}</p>`;
    else {
      const what = { P0: T('إصلاح المكسور والمتقادم', 'Fix broken and deprecated'), P1: T('تبادل المفاتيح/التشفير لبيانات طويلة العمر', 'Key exchange/encryption for long-lived data'), P2: T('ترحيل مخطط', 'Planned migration'), P3: T('توقيعات وبيانات قصيرة العمر', 'Signatures and short-lived data') };
      const timing = { P0: T('فورًا', 'Immediately'), P1: T('أول المراحل', 'First wave'), P2: T('الموجة الثانية', 'Second wave'), P3: T('الموجة الأخيرة', 'Last wave') };
      h += `<div class="tw"><table><thead><tr><th>${T('الأولوية', 'Priority')}</th><th>${T('ماذا', 'What')}</th><th>${T('لماذا', 'Why')}</th><th>${T('البديل', 'Replacement')}</th><th>${T('الأصول', 'Assets')}</th><th>${T('أيام-فرد', 'Person-days')}</th><th>${T('أسابيع (حسب الفريق)', 'Weeks (for team)')}</th><th>${T('الموعد', 'When')}</th><th>${T('التكلفة', 'Cost')}</th><th>${T('المسؤول', 'Owner')}</th></tr></thead><tbody>`;
      a.plan.forEach(p => {
        const rr = p.rules.map(id => P.META[id] ? id : null);
        const fixes = []; a.list.filter(x => x.pr === p.pr).forEach(x => { const r0 = x.rules && x.rules[0]; if (r0) { const f = r0.fix[ar ? 1 : 0]; if (!fixes.includes(f)) fixes.push(f); } });
        const why = { P0: T('مكسور أو متقادم اليوم بغض النظر عن الكمّي.', 'Broken or deprecated today regardless of quantum.'), P1: T('بيانات تبقى سرّية لفترة تتجاوز Z−Y (خطر الجمع الآن وفك التشفير لاحقًا).', 'Data stays secret longer than Z−Y (harvest-now-decrypt-later).'), P2: T('ضعيف أمام الكمّي لكن ضمن هامش زمني أو توقيعات طويلة الأمد.', 'Quantum-vulnerable but within the time margin, or long-lived signatures.'), P3: T('توقيعات قصيرة العمر أو بيانات منخفضة الحساسية.', 'Short-lived signatures or low-sensitivity data.') }[p.pr];
        h += `<tr><td>${pill(PRN[p.pr])}</td><td>${what[p.pr]}</td><td>${why}</td><td>${esc(fixes.slice(0, 2).join(' | '))}</td><td>${p.assets}</td><td>${p.days}</td><td>${p.weeks}</td><td>${timing[p.pr]}</td><td>${p.cost ? p.cost.toLocaleString('en-US') : '—'}</td><td>${T('يُحدَّد', 'To assign')}</td></tr>`;
      });
      h += `</tbody></table></div><p class="muted">${T('الأسابيع = أيام-فرد ÷ حجم الفريق ÷ 5. التكلفة تظهر فقط إذا أدخلت سعر اليوم. لا أقدّم أسعارًا.', 'Weeks = person-days / team size / 5. Cost appears only if you entered a day rate. No prices are supplied by the tool.')}</p>`;
    }
    h += `<h3>${T('إجراءات موصى بها', 'Recommended actions')}</h3><ol>`;
    if (c.P0) h += `<li>${T('أصلح عناصر P0 أولًا (MD5/DES/RC4، TLS 1.0-1.1، مفاتيح RSA أقل من 2048، وSHA-1/3DES حيث تحمي توقيعات أو TLS). وSHA-1/3DES بدون سياق معروف تُعامل P1: تحقّق من مكان استخدامها.', 'Fix P0 items first (MD5/DES/RC4, TLS 1.0-1.1, RSA keys below 2048, and SHA-1/3DES where they protect signatures or TLS). SHA-1/3DES with unknown usage is P1: confirm where it is used.')}</li>`;
    if (c.P1) h += `<li>${T('ابدأ تجربة تبادل مفاتيح هجين للأنظمة التي تحمي بيانات طويلة العمر.', 'Start a hybrid key-exchange pilot on systems protecting long-lived data.')}</li>`;
    if (c.review) h += `<li>${T('راجع يدويًا العناصر المعلَّمة "مراجعة".', 'Manually review the items marked "Review".')}</li>`;
    h += `<li>${T('أكمل الجرد: الماسحات لا تجد كل شيء، والأداة لا تفحص شبكة بنفسها، وإنما تقترح أسماء من سجلات الشفافية وDNS لنطاق تكتبه.', 'Complete the inventory: scanners miss things, and this tool does not scan a network itself; it only suggests names from Certificate Transparency and DNS records for a domain you type.')}</li><li>${T('كرّر التحليل بعد كل تغيير كبير وقارن النتائج في السجل المحلي.', 'Re-run after every major change and compare in the local history.')}</li></ol></section>`;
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
      T('نسبة التقدم = الأصول المنقولة (PQC) ÷ الأصول التي تحتاج انتقالًا أو أنجزته، والبسط والمقام نفسهما في الكسر المعروض بجانبها. الأصل الهجين في طور الانتقال ويُعرض في بطاقة مستقلة ولا يُحتسب في النسبة. أصول AES-256 وSHA-256 وإصدار TLS 1.3 لا تُحتسب "جاهزة كمّيًا" تلقائيًا (تُعرض كـ"كلاسيكي")، لأن جاهزيتها تتوقف على التنفيذ وإدارة المفاتيح وتبادل المفاتيح داخل البروتوكول. ليست درجة معتمدة.', 'Progress = migrated (PQC) assets / assets that need migration or already migrated, the same numerator and denominator as the count shown beside it. A hybrid asset is in transition, is shown in its own card and is not counted. AES-256, SHA-256 and the TLS 1.3 version are not counted as "quantum-ready" automatically (shown as "classical"): that depends on implementation, key management and the key exchange inside the protocol. Not a certified score.'),
      T('تُعالج الملفات والنصوص داخل متصفحك ولا تُرسل إلى أي خادم لنا؛ لا يوجد خادم لنا. الاستثناء الوحيد: عند ضغطك زر الاكتشاف تُرسل أسماء النطاقات التي تكتبها إلى أربع خدمات عامة (crt.sh وapi.certspotter.com وdns.google وcloudflare-dns.com) ويُقرأ ردّها؛ لا يُرسل أي ملف ولا أي محتوى آخر، ولا يحدث أي طلب إن لم تضغط الزر.', 'Files and text are processed in your browser and are not sent to any server of ours; we run no server. The one exception: when you press Discover, the domain names you type are sent to four public services (crt.sh, api.certspotter.com, dns.google and cloudflare-dns.com) and their answer is read; no file and no other content is sent, and no request happens if you do not press the button.')].map(x => `<li>${x}</li>`).join('')}</ul><p class="muted">${T('تاريخ التقرير', 'Report date')}: ${esc(date)} · ${T('إصدار المحرك', 'Engine version')} ${esc(a.version.engine)} · ${T('قواعد بتاريخ', 'rules dated')} ${esc(a.version.rules)}</p></section></article>`;
    return labelTables(h);
  }

  // Executive one-pager (roadmap phase 4.1): a standalone printable HTML file, bilingual,
  // no external resources. Status, top risks, plan, cost, assumptions. Planning aid, not an audit.
  function exec(a, lang, date) {
    const one = (lg) => {
      const ar = lg === 'ar', T = (x, y) => ar ? x : y, I = () => ar ? 0 : 1;
      const c = a.counts, m = a.mosca;
      const col = { critical: '#b3261e', high: '#c2570c', medium: '#8a6f00', low: '#2e7d32', none: '#666' }[a.level];
      const lv = { none: T('لا بيانات', 'No data'), low: T('منخفض', 'Low'), medium: T('متوسط', 'Medium'), high: T('مرتفع', 'High'), critical: T('حرج', 'Critical') }[a.level];
      const kpi = (v, l, cls) => `<div class="k"><b${cls ? ` class="${cls}"` : ''}>${v}</b><span>${l}</span></div>`;
      const top = a.list.slice(0, 5).map(g => `<tr><td>${esc(g.pr)}</td><td dir="ltr">${esc(g.text)}</td><td>${esc(g.src)}</td><td>${esc((SRCT[g.status] || [])[I()] || g.status)}</td><td>${esc(g.rules && g.rules[0] ? g.rules[0].fix[ar ? 1 : 0] : '')}</td></tr>`).join('');
      const plan = a.plan.map(p => `<tr><td>${p.pr}</td><td>${p.assets}</td><td>${p.days}</td><td>${p.weeks}</td><td>${p.cost ? p.cost.toLocaleString('en-US') : '—'}</td></tr>`).join('');
      return `<article dir="${ar ? 'rtl' : 'ltr'}" lang="${lg}">
<h1>${T('ملخص تنفيذي: جاهزية التشفير المقاوم للكمّي', 'Executive summary: post-quantum cryptography readiness')}</h1>
<p class="muted">${a.st.org ? esc(a.st.org) + ' · ' : ''}${T('تاريخ الإنشاء', 'Generated')}: ${esc(date)} · <b>${T('أداة مساعدة للتخطيط وليست تدقيقًا أو شهادة امتثال', 'Planning aid, not an audit or a compliance certification')}</b></p>
<div class="kpis">${kpi(a.need ? '<bdi dir="ltr">' + a.migrated + ' / ' + a.need + '</bdi>' : '—', T('انتُقل / يحتاج انتقالًا', 'Migrated / need migration'))}${kpi(`<span style="color:${col}">${lv}</span>`, T('مستوى الخطر', 'Risk level'), 'w')}${kpi(c.atRisk, T('معرّضة على افتراضات موسكا', 'Exposed under the Mosca assumptions'))}${kpi(c.P0, T('P0 الآن', 'P0 now'))}${kpi(c.P1, T('P1 عاجل', 'P1 urgent'))}${kpi(a.days, T('يوم-فرد تقديري', 'Est. person-days'))}${a.st.rate ? kpi((a.days * a.st.rate).toLocaleString('en-US'), T('تكلفة إرشادية', 'Indicative cost')) : ''}</div>
<h2>${T('أكبر المخاطر', 'Top risks')}</h2>
${a.list.length ? `<table><thead><tr><th>${T('الأولوية', 'Priority')}</th><th>${T('الأصل', 'Asset')}</th><th>${T('المصدر', 'Source')}</th><th>${T('الحالة', 'Status')}</th><th>${T('الإجراء', 'Action')}</th></tr></thead><tbody>${top}</tbody></table><p class="muted">${T(`أول 5 من ${a.list.length} نتيجة مرتبة بالأولوية. التفاصيل الكاملة في التقرير الرئيسي.`, `First 5 of ${a.list.length} findings by priority. Full detail in the main report.`)}</p>` : `<p>${T('لا نتائج.', 'No findings.')}</p>`}
<h2>${T('الخطة والتكلفة', 'Plan and cost')}</h2>
${a.plan.length ? `<table><thead><tr><th>${T('الأولوية', 'Priority')}</th><th>${T('الأصول', 'Assets')}</th><th>${T('أيام-فرد', 'Person-days')}</th><th>${T('أسابيع', 'Weeks')}</th><th>${T('التكلفة', 'Cost')}</th></tr></thead><tbody>${plan}</tbody></table><p>${T(`الإجمالي: ${a.days} يوم-فرد (≈${a.months} شهر بفريق من ${a.st.team}). أرقام الأيام افتراضات قابلة للتعديل وليست مقاييس قياسية.`, `Total: ${a.days} person-days (≈${a.months} months with a team of ${a.st.team}). Day figures are editable assumptions, not benchmarks.`)}</p>` : `<p>${T('لا أصول تحتاج انتقالًا الآن.', 'No assets need migration now.')}</p>`}
<h2>${T('الافتراضات', 'Assumptions')}</h2>
<p>${T(`موسكا (السيناريو المركزي): X=${m.X} + Y=${m.Y} ${m.exposed ? '>' : '≤'} Z=${m.Z} — ${m.X ? (m.exposed ? 'معرّض' : 'غير معرّض ضمن هذه الفرضيات') : 'لا أصول ضعيفة لتبادل المفاتيح'}. Z وY افتراضات يحددها المستخدم وليست تنبؤات.`, `Mosca (central scenario): X=${m.X} + Y=${m.Y} ${m.exposed ? '>' : '≤'} Z=${m.Z} — ${m.X ? (m.exposed ? 'EXPOSED' : 'not exposed under these assumptions') : 'no vulnerable key-exchange assets'}. Z and Y are user-set assumptions, not predictions.`)}</p>
<p class="muted">${T('التصنيف آلي بقواعد على أسماء الخوارزميات من مخرجات ماسحات وفّرتها أنت؛ ما فات الماسح ليس هنا. كل الأرقام العلمية في التقرير الرئيسي معلّمة بمصدرها.', 'Rule-based classification of algorithm names from scanner outputs you provided; whatever the scanner missed is not here. Every scientific figure in the main report carries its source.')} · Tahsin ${esc(a.version.engine)} · ${esc(a.version.rules)} · tahsin-pqc.github.io/tahsin</p>
</article>`;
    };
    const body = lang === 'both' ? one('ar') + '<hr>' + one('en') : one(lang === 'en' ? 'en' : 'ar');
    return `<!doctype html><html lang="${lang === 'en' ? 'en' : 'ar'}" dir="${lang === 'en' ? 'ltr' : 'rtl'}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>Tahsin - ${lang === 'en' ? 'Executive summary' : 'ملخص تنفيذي'}</title><style>
body{font-family:'Segoe UI',Tahoma,Arial,sans-serif;max-width:820px;margin:24px auto;padding:0 16px;color:#16202b;line-height:1.6}
h1{font-size:1.35rem;margin:0 0 4px}h2{font-size:1.05rem;margin:18px 0 8px;border-bottom:2px solid #f26a1b;padding-bottom:4px}
.muted{color:#66707a;font-size:.85rem}.kpis{display:flex;gap:10px;flex-wrap:wrap;margin:14px 0}.k{border:1px solid #dfe5ea;border-radius:10px;padding:10px 14px;min-width:112px}.k b{display:block;font-size:1.2rem;white-space:nowrap;overflow-wrap:normal;word-break:normal}.k b.w{font-size:1.05rem}.k span{font-size:.75rem;color:#66707a}
table{border-collapse:collapse;width:100%;font-size:.85rem}th,td{border:1px solid #dfe5ea;padding:6px 8px;text-align:start}th{background:#f3f6f9}hr{margin:32px 0;border:0;border-top:2px dashed #dfe5ea}
@media print{body{margin:0}}
</style></head><body>${body}</body></html>`;
  }

  M.report = { report, exec, ST, SRCT, PRN, ISSUE, issueText, CLS };
})(typeof window !== 'undefined' ? window : globalThis);
