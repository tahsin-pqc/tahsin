(function (root) {
  const M = root.PQCM = root.PQCM || {};
  const { esc } = M.util, { REG, NIST, CHECKED } = M.regs, P = M.core;
  const ST = { verified: ['موثّق من النص الرسمي', 'Verified from official text', '#2e7d32'], partial: ['موثّق جزئيًا', 'Partly verified', '#a68a00'], unverified: ['غير موثّق', 'Unverified', '#b3261e'] };
  const SRCT = { vulnerable: ['ضعيف أمام الكمّي', 'Quantum-vulnerable', '#c2570c'], weak: ['مكسور/متقادم اليوم', 'Broken/obsolete today', '#b3261e'], review: ['للمراجعة', 'Needs review', '#a68a00'], ok: ['سليم', 'OK', '#2e7d32'], pqc: ['مقاوم للكمّي', 'Post-quantum', '#1b6ec2'], hybrid: ['هجين', 'Hybrid', '#1b6ec2'] };
  const PRN = { P0: ['P0 الآن', 'P0 Now', '#b3261e'], P1: ['P1 عاجل', 'P1 Urgent', '#c2570c'], P2: ['P2 مخطط', 'P2 Planned', '#a68a00'], P3: ['P3 لاحقًا', 'P3 Later', '#6b6b6b'], R: ['مراجعة', 'Review', '#a68a00'], none: ['—', '—', '#999'] , M: ['مراجعة دورية', 'Periodic review', '#1b6ec2'], none: ['—', '—', '#7a7a7a'] };

const CLS = { 'quantum-vulnerable': ['ضعيف أمام الكمّي', 'quantum-vulnerable'], broken: ['مكسور', 'broken'], deprecated: ['متقادم', 'deprecated'], classical: ['كلاسيكي (غير مقيَّم كمّيًا)', 'classical (not a PQC claim)'], pqc: ['مقاوم للكمّي', 'PQC'], hybrid: ['هجين', 'hybrid'], unknown: ['غير معروف', 'unknown'] };
  const ROLE = { sig: ['توقيع', 'signature'], conf: ['تبادل مفاتيح/تشفير', 'key exchange/encryption'], unknown: ['الدور غير معروف', 'role unknown'] };
  const SRCNAME = { cbom: ['من حقول CBOM', 'from CBOM fields'], name: ['مخمَّن من الاسم', 'guessed from name'], unknown: ['', ''] };
  const ISSUE = {
    empty: ['الملف أو النص فارغ.', 'The file or text is empty.'],
    'too-large': ['الحجم أكبر من الحد المسموح (2 ميغابايت).', 'Larger than the 2 MB limit.'],
    secret: ['وُجد ما يشبه مفتاحًا خاصًا أو كلمة مرور أو سرًّا. لم تتم معالجة المصدر. أزل الأسرار وأعد المحاولة؛ الأداة لا تحتاجها أبدًا.', 'Something that looks like a private key, password or secret was found. The source was not processed. Remove secrets and retry; the tool never needs them.'],
    'invalid-json': ['JSON غير صالح (ملف تالف أو مقطوع).', 'Invalid JSON (corrupt or truncated file).'],
    'invalid-cbom': ['تعذّرت قراءة الملف: بنية CycloneDX غير سليمة أو عميقة جدًا. لم يُحلَّل شيء من هذا المصدر.', 'Could not read this file: the CycloneDX structure is malformed or too deeply nested. Nothing from this source was analysed.'],
    'total-truncated': ['بلغ مجموع الأصول عبر كل المصادر الحد الأقصى (50,000) وتم تجاهل الباقي.', 'Total assets across all sources reached the cap (50,000); the rest was ignored.'],
    'too-deep': ['تجاوز الملف عمق التداخل المسموح (50 مستوى) وتم تجاهل ما تحته.', 'The file nests deeper than the allowed 50 levels; anything below that depth was ignored.'],
    'not-cyclonedx': ['JSON ليس بصيغة CycloneDX (لا يوجد bomFormat).', 'JSON is not CycloneDX (no bomFormat field).'],
    'no-spec-version': ['لا يوجد specVersion في ملف CycloneDX.', 'No specVersion in the CycloneDX file.'],
    'no-components': ['لا توجد components أو services في الملف.', 'No components or services in the file.'],
    'cbom-without-crypto': ['ملف CycloneDX لا يحوي أصولًا تشفيرية (cryptoProperties). تحتاج CycloneDX 1.6 أو أحدث مع CBOM.', 'The CycloneDX file has no cryptographic assets (cryptoProperties). A CBOM needs CycloneDX 1.6 or newer.'],
    'key-material-skipped': ['تم تخطي مواد مفاتيح لا تحدد خوارزمية (مثل مفاتيح سرية بمعرّفات عشوائية). لا تُصنَّف بدون خوارزمية.', 'Skipped key-material entries that name no algorithm (for example secret keys with random IDs). They cannot be classified without an algorithm.'],
    'plain-lines-merged': ['دُمجت أسطر قائمة عادية (مثل RSA-1024) مع نتائج الماسح حتى لا يضيع أي أصل.', 'Plain-list lines (such as RSA-1024) were merged with the scanner-output reading so no asset is dropped.'],
    'no-assets': ['لم يُعثر على أصول تشفيرية في هذا المصدر.', 'No cryptographic assets found in this source.'],
    truncated: ['تم اقتطاع المصدر عند الحد الأقصى (20,000 عنصر).', 'Source truncated at the 20,000-item limit.'],
    'bad-type': ['نوع الملف غير مدعوم. المسموح: JSON أو نص (txt, log, csv).', 'Unsupported file type. Allowed: JSON or text (txt, log, csv).'],
    'xml-doctype': ['ملف XML فيه DOCTYPE أو ENTITY أو CDATA، وقد رُفض لأسباب أمنية (XXE). أنشئ الملف من nmap بالخيار -oX.', 'The XML contains DOCTYPE, ENTITY or CDATA and was refused for safety (XXE). Create the file with nmap -oX.'],
    'bad-xml': ['XML غير صالح أو غير مكتمل.', 'The XML is invalid or incomplete.'],
    'not-nmap': ['هذا XML لكنه ليس تقرير nmap (الجذر ليس nmaprun).', 'This is XML but not an nmap report (root element is not nmaprun).'],
    'nmap-no-tls-script': ['وُجدت منافذ TLS بلا مخرجات النصوص ssl-enum-ciphers أو ssl-cert. شغّل nmap بالخيار --script ssl-enum-ciphers,ssl-cert ليظهر ما يُعرض من الخوارزميات. الموقع يقرأ ما في الملف فقط.', 'TLS ports were found without ssl-enum-ciphers or ssl-cert script output. Run nmap with --script ssl-enum-ciphers,ssl-cert to list the algorithms offered. The site only reads what is in the file.'],
    'no-file': ['لم يتم اختيار ملف.', 'No file selected.'],
    'read-failed': ['تعذّرت قراءة الملف.', 'Could not read the file.']
  };
  function issueText(code, lang) {
    const k = String(code).split(':')[0], t = ISSUE[k];
    if (k === 'spec-version') return lang === 'ar' ? `إصدار CycloneDX ${String(code).split(':')[1]} غير مُختبَر (المدعوم: 1.6 و1.7). تمت المحاولة بأفضل جهد.` : `CycloneDX version ${String(code).split(':')[1]} is untested (supported: 1.6, 1.7). Parsed on a best-effort basis.`;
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
    const col = { critical: '#b3261e', high: '#c2570c', medium: '#a68a00', low: '#2e7d32', none: '#666' }[a.level];
    const lv = { none: T('لا بيانات', 'No data'), low: T('منخفض', 'Low'), medium: T('متوسط', 'Medium'), high: T('مرتفع', 'High'), critical: T('حرج', 'Critical') }[a.level];
    const pill = (arr) => `<span class="pill" style="background:${arr[2]}">${arr[I()]}</span>`;
    let h = `<article class="rep" dir="${ar ? 'rtl' : 'ltr'}" lang="${lang}">`;
    h += `<header class="rh"><h1>${T('تقرير جاهزية التشفير المقاوم للكمّي (PQC)', 'Post-Quantum Cryptography Readiness Report')}</h1><p class="muted">${st.org ? esc(st.org) + ' · ' : ''}${T('تاريخ الإنشاء', 'Generated')}: ${esc(date)} · ${T('أداة مساعدة للتخطيط وليست تدقيقًا', 'Planning aid, not an audit')}</p></header>`;
    h += `<div class="cards"><div class="card"><b style="color:${col}">${a.progress == null ? '—' : a.progress + '%'}</b><span>${T('التقدم نحو التشفير المقاوم للكمّي', 'Progress toward PQC')}</span></div><div class="card"><b>${c.atRisk}</b><span>${T('أصول معرّضة أو مكسورة', 'At-risk assets')}</span></div><div class="card"><b>${c.total}</b><span>${T(`نتائج (${a.list.length} صف أصل/مصدر فريد)`, `Findings (${a.list.length} unique asset/source rows)`)}</span></div><div class="card"><b style="color:${col}">${lv}</b><span>${T('مستوى الخطر', 'Overall risk')}</span></div><div class="card"><b>${c.P0} / ${c.P1}</b><span>${T('P0 الآن / P1 عاجل', 'P0 now / P1 urgent')}</span></div><div class="card"><b>${a.days}</b><span>${T('أيام-فرد تقديرية', 'Est. person-days')} (≈${a.months} ${T('شهر', 'months')})</span></div></div>`;
    // executive summary
    h += `<section><h2>${T('الملخص التنفيذي', 'Executive summary')}</h2><ul>`;
    h += `<li>${T(`حُلّل ${c.total} أصلًا تشفيريًا من ${a.srcInfo.length} مصدر. منها ${c.weak} مكسورة أو متقادمة اليوم، و${c.vulnerable} ضعيفة أمام الحاسوب الكمّي، و${c.review} تحتاج مراجعة يدوية، و${c.pqc + c.hybrid} تستخدم تشفيرًا مقاومًا للكمّي أو هجينًا.`, `${c.total} cryptographic assets were analysed from ${a.srcInfo.length} source(s). ${c.weak} are broken or deprecated today, ${c.vulnerable} are quantum-vulnerable, ${c.review} need manual review, and ${c.pqc + c.hybrid} use post-quantum or hybrid cryptography.`)}</li>`;
    h += `<li>${T(`مستوى الخطر الإجمالي: ${lv}. أولوية P0 (الآن): ${c.P0}. أولوية P1 (عاجل): ${c.P1}.`, `Overall risk: ${lv}. P0 (now): ${c.P0}. P1 (urgent): ${c.P1}.`)}</li>`;
    const sc = m.scenarios; h += `<li>${T(`التعرّض لخطر "الجمع الآن وفك التشفير لاحقًا": ${sc.map(x => x.exposed + ' من ' + x.total).join(' / ')} أصلًا لتبادل المفاتيح في السيناريوهات (متفائل / مركزي / متحفظ). هذه افتراضات وليست تنبؤات.`, `Harvest-now-decrypt-later exposure: ${sc.map(x => x.exposed + ' of ' + x.total).join(' / ')} key-exchange assets in the optimistic / central / conservative scenarios. These are assumptions, not forecasts.`)}</li>`;
    h += `<li>${T(`تقدير الجهد: ${a.days} يوم-فرد (≈${a.months} شهر) بأرقام افتراضية قابلة للتعديل.${st.rate ? ' التكلفة التقريبية: ' + (a.days * st.rate).toLocaleString('en-US') + ' (بحسب سعر اليوم الذي أدخلته).' : ''}`, `Effort estimate: ${a.days} person-days (≈${a.months} mo.) using editable placeholder numbers.${st.rate ? ' Indicative cost: ' + (a.days * st.rate).toLocaleString('en-US') + ' (from the day rate you entered).' : ''}`)}</li></ul></section>`;
    // HNDL
    h += `<section><h2>${T('خطر "الجمع الآن وفك التشفير لاحقًا"', 'Harvest-now-decrypt-later exposure')}</h2>`;
    h += `<p>${T('القاعدة (معادلة موسكا): إذا كان عمر سرّية البيانات X + زمن الانتقال Y أكبر من الزمن Z حتى يظهر حاسوب كمّي قادر على كسر RSA/ECC، فالبيانات معرّضة الآن.', 'Rule (Mosca inequality): if the years data must stay secret (X) plus your migration time (Y) exceed the years until a quantum computer can break RSA/ECC (Z), the data is exposed today.')}</p>`;
    h += `<p dir="ltr" class="mono" style="text-align:center;font-size:1.05rem;background:#f3f7fa;border-radius:10px;padding:10px">X + Y = ${m.X} + ${m.Y} = ${m.X + m.Y} ${m.exposed ? '&gt;' : '&le;'} Z = ${m.Z}</p><p><b style="color:${m.exposed ? '#b3261e' : '#2e7d32'}">${m.X ? (m.exposed ? T('معرّض', 'EXPOSED') : T('غير معرّض ضمن هذه الفرضيات', 'Not exposed under these assumptions')) : T('لا أصول ضعيفة لتبادل المفاتيح', 'No vulnerable key-exchange assets')}</b> · X ${T('= أطول عمر بيانات لأصول التبادل/التشفير الضعيفة', '= longest data lifetime among vulnerable key-exchange/encryption assets')}, Y ${T('= زمن الانتقال', '= migration time')}, Z ${T('= السنوات حتى كسر RSA/ECC (افتراض)', '= years until RSA/ECC is breakable (assumption)')}</p>`;
    h += `<p class="muted">${T(`أي بيانات يجب أن تبقى سرّية أكثر من ${m.threshold} سنة تحتاج انتقالًا عاجلًا. Z افتراض يحدده المستخدم وليس توقعًا علميًا: لا أحد يعرف موعد ظهور هذا الحاسوب. جرّب قيمًا مختلفة.`, `Data that must stay secret longer than ${m.threshold} years needs urgent migration. Z is a user assumption, not a prediction: nobody knows when such a computer will exist. Try several values.`)}</p></section>`;

    h += `<div class="tw"><table><thead><tr><th>${T('السيناريو', 'Scenario')}</th><th>Z (${T('سنة', 'years')})</th><th>X + Y</th><th>${T('أصول معرّضة', 'Exposed assets')}</th><th>${T('الحالة', 'Result')}</th></tr></thead><tbody>${m.scenarios.map(x => `<tr><td>${{ optimistic: T('متفائل (حاسوب كمّي متأخر)', 'Optimistic (late quantum computer)'), central: T('مركزي (قيمتك الأساسية)', 'Central (your base value)'), conservative: T('متحفظ (حاسوب كمّي مبكر)', 'Conservative (early quantum computer)') }[x.id]}</td><td>${x.Z}</td><td>${x.maxX} + ${m.Y} = ${x.maxX + m.Y}</td><td>${x.exposed} / ${x.total}</td><td>${x.total ? (x.flag ? T('معرّض', 'Exposed') : T('غير معرّض', 'Not exposed')) : '—'}</td></tr>`).join('')}</tbody></table></div><p class="muted">${T('قيم Z افتراضات قابلة للتعديل، ليست مأخوذة من مصدر رسمي ولا تنبؤًا. لا يوجد إجماع على موعد ظهور حاسوب كمّي قادر على كسر RSA/ECC؛ لذلك تُعرض ثلاثة سيناريوهات. جداول NIST الانتقالية (2030/2035) تخص الاستحسان في معاييرها وليست تنبؤًا بالموعد.', 'Z values are editable assumptions, not taken from an official source and not a forecast. There is no consensus on when a quantum computer able to break RSA/ECC will exist, so three scenarios are shown. NIST transition dates (2030/2035) concern deprecation in its standards, not a prediction of that date.')}</p>`;
    // sources
    h += `<section><h2>${T('المصادر', 'Input sources')}</h2><div class="tw"><table><thead><tr><th>${T('المصدر', 'Source')}</th><th>${T('النوع المُكتشف', 'Detected format')}</th><th>${T('الأصول', 'Assets')}</th><th>${T('عمر البيانات (سنة)', 'Data lifetime (yrs)')}</th><th>${T('الحساسية', 'Sensitivity')}</th></tr></thead><tbody>`;
    const modeN = { cbom: 'CycloneDX CBOM', scan: T('مخرجات ماسح نصية (openssl/testssl/sslscan)', 'Text scan output (openssl/testssl/sslscan)'), list: T('قائمة نصية', 'Plain list') }, sensN = { high: T('عالية', 'High'), medium: T('متوسطة', 'Medium'), low: T('منخفضة', 'Low') };
    a.srcInfo.forEach(s => h += `<tr><td>${esc(s.label)}</td><td>${modeN[s.mode]}</td><td>${s.n}</td><td>${s.life}</td><td>${sensN[s.sens]}</td></tr>`);
    h += `</tbody></table></div></section>`;
    if (a.issues.length) h += `<section><h2>${T('تنبيهات المدخلات', 'Input notices')}</h2><ul>${a.issues.map(x => `<li><b>${esc(x.src)}</b>: ${esc(issueText(x.code, lang))}</li>`).join('')}</ul></section>`;
    if (a.unparsed && (a.unparsed.length || a.nonCrypto)) h += `<section><h2>${T('ما لم تفسّره الأداة', 'Not interpreted by the tool')}</h2><p class="muted">${T(`مكوّنات بلا خوارزمية مسمّاة (مواد مفاتيح): ${a.unparsed.length}. مكوّنات ليست أصولًا تشفيرية وتم تجاهلها: ${a.nonCrypto}.`, `Key material with no named algorithm: ${a.unparsed.length}. Components that are not cryptographic assets and were ignored: ${a.nonCrypto}.`)}</p>${a.unparsed.length ? `<ul>${a.unparsed.slice(0, 20).map(u => `<li dir="ltr" class="mono">${esc(u.src)}: ${esc(u.name || '(unnamed)')}</li>`).join('')}${a.unparsed.length > 20 ? `<li>${T('والمزيد...', 'and more...')}</li>` : ''}</ul>` : ''}</section>`;
    // findings
    h += `<section><h2>${T('النتائج حسب الأولوية', 'Findings by priority')}</h2>`;
    if (!a.list.length) h += `<p>${T('لم يتم العثور على أصول تشفيرية في المدخلات.', 'No cryptographic assets found in the inputs.')}</p>`;
    else {
      h += `<div class="tw"><table><thead><tr><th>${T('الأولوية', 'Priority')}</th><th>${T('الأصل', 'Asset')}</th><th>${T('المصدر', 'Source')}</th><th>${T('العدد', 'Count')}</th><th>${T('الحالة', 'Status')}</th><th>${T('السبب', 'Why')}</th><th>${T('البديل', 'Replacement')}</th><th>${T('أيام', 'Days')}</th></tr></thead><tbody>`;
      a.list.forEach(g => {
        const r = g.rules[0]; let why = r ? r.why[ar ? 1 : 0] : T('خوارزمية خارج قواعد الأداة. راجعها يدويًا.', 'Not in this tool\'s rules. Check manually.'), fix = r ? r.fix[ar ? 1 : 0] : T('استشر خبير تشفير.', 'Ask a cryptography expert.');
        if (g.weakRsa) why = T(`مفتاح RSA بحجم ${g.weakRsa} بت ضعيف اليوم. `, `RSA key of ${g.weakRsa} bits is weak today. `) + why;
        if (g.mixed) { why = T('يحتوي النص على اسم كلاسيكي واسم PQC معًا، ولا يمكن تأكيد أنه بناء هجين حقيقي. راجعه يدويًا.', 'The text names both a classical and a PQC algorithm, and it cannot be confirmed as a real hybrid construct. Review manually.'); fix = T('تحقق من الإعداد الفعلي (هل يُستخدم الاثنان معًا في تبادل المفاتيح؟).', 'Check the actual configuration (are both used together in the key exchange?).'); }
        if (g.status === 'hybrid') why = T('يجمع خوارزمية كلاسيكية مع PQC. جيد للانتقال.', 'Classical plus PQC. Good for transition.');
        if (g.status === 'vulnerable') why += g.role === 'sig' ? T(' (توقيع: الخطر عند تزوير مستقبلي، وأهم للتوقيعات طويلة الأمد.)', ' (Signature: risk is future forgery; matters most for long-lived signatures.)') : (g.role === 'unknown' ? T(' (الدور غير واضح: عُوملت كتبادل مفاتيح/تشفير احتياطًا.)', ' (Role unclear: treated as key exchange/encryption to be safe.)') : '');
        if (g.prWhy) why = g.prWhy[ar ? 1 : 0] + ' ' + why;
        const basis = g.standard ? `<br><small class="muted">${T('الأساس', 'Basis')}: ${esc(g.standard)}</small>` : '';
        h += `<tr><td>${pill(PRN[g.pr])}</td><td dir="ltr" class="mono">${esc(g.text)}${g.wheres.length ? `<br><small>${esc(g.wheres.join(' | '))}</small>` : ''}<br><small>${CLS[g.cls][I()]}${g.status === 'vulnerable' ? ' · ' + ROLE[g.role][I()] + (SRCNAME[g.roleSrc][I()] ? ' (' + SRCNAME[g.roleSrc][I()] + ')' : '') : ''}</small></td><td>${esc(g.src)}</td><td>${g.count}</td><td>${pill(SRCT[g.status])}</td><td>${esc(why)}${basis}</td><td>${esc(fix)}</td><td>${g.days || '—'}</td></tr>`;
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
    h += `<li>${T('أكمل الجرد: الماسحات لا تجد كل شيء، والأداة لا تكتشف الأصول بنفسها.', 'Complete the inventory: scanners miss things and this tool does not discover assets itself.')}</li><li>${T('كرّر التحليل بعد كل تغيير كبير وقارن النتائج في السجل المحلي.', 'Re-run after every major change and compare in the local history.')}</li></ol></section>`;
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
      T('لا يكتشف الأصول بنفسه: جودة النتيجة من جودة مخرجات الماسحات المدخلة. الأصول التي فاتت الماسح غير موجودة هنا.', 'It does not discover assets. Quality depends on the scanner output provided. Assets the scanner missed are not here.'),
      T('الخوارزميات غير المعروفة تُعلَّم "للمراجعة" وليست "آمنة". دور الخوارزمية (توقيع أم تبادل مفاتيح) يُستنتج من الاسم وقد يخطئ.', 'Unknown algorithms are marked "review", not "safe". The role of an algorithm (signature vs key exchange) is inferred from its name and can be wrong.'),
      T('نسبة التقدم = (أصول PQC + نصف الهجين) ÷ الأصول التي تحتاج انتقالًا أو أنجزته. أصول AES-256 وSHA-256 وإصدار TLS 1.3 لا تُحتسب "جاهزة كمّيًا" تلقائيًا (تُعرض كـ"كلاسيكي")، لأن جاهزيتها تتوقف على التنفيذ وإدارة المفاتيح وتبادل المفاتيح داخل البروتوكول. ليست درجة معتمدة.', 'Progress = (PQC assets + half of hybrid) / assets that need migration or already migrated. AES-256, SHA-256 and the TLS 1.3 version are not counted as "quantum-ready" automatically (shown as "classical"): that depends on implementation, key management and the key exchange inside the protocol. Not a certified score.'),
      T('جميع البيانات تُعالج داخل متصفحك ولا تُرسل إلى أي خادم.', 'All data is processed in your browser and sent to no server.')].map(x => `<li>${x}</li>`).join('')}</ul><p class="muted">${T('تاريخ التقرير', 'Report date')}: ${esc(date)} · ${T('إصدار المحرك', 'Engine version')} ${esc(a.version.engine)} · ${T('قواعد بتاريخ', 'rules dated')} ${esc(a.version.rules)}</p></section></article>`;
    return labelTables(h);
  }

  M.report = { report, ST, SRCT, PRN, ISSUE, issueText, CLS };
})(typeof window !== 'undefined' ? window : globalThis);
