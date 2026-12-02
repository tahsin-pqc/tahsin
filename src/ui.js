// Browser UI: stepper, files, tabs, dashboard, assets, solutions, history, regulation board, i18n.
(function () {
  const M = window.PQCM, $ = id => document.getElementById(id), esc = M.util.esc;
  const TITLE = ['تحصين | Tahsin: جاهزية التشفير المقاوم للكمّي للخليج ومصر', 'Tahsin | تحصين: post-quantum cryptography readiness for the Gulf and Egypt'];
  let lang = 'ar', rlang = 'ar', step = 1, last = null, S = [], sort = { k: 'pr', d: 1 }, sortInit = false;
  // Per-asset context the user types in the results table, keyed by lowercased asset text.
  // Empty means the user did not say, and the analysis then reports a default order, not a verdict.
  let OV = {};
  try { const v = localStorage.getItem('tahsin.lang'); if (v === 'ar' || v === 'en') lang = v; else lang = /^ar/i.test((navigator.languages && navigator.languages[0]) || navigator.language || '') ? 'ar' : 'en'; } catch (e) { lang = /^ar/i.test(navigator.language || '') ? 'ar' : 'en'; }
  rlang = lang;
  const T = (a, e) => lang === 'ar' ? a : e;
  const today = () => new Date().toISOString().slice(0, 10);
  const J = [['SA', 'السعودية', 'Saudi Arabia'], ['AE', 'الإمارات', 'UAE'], ['KW', 'الكويت', 'Kuwait'], ['QA', 'قطر', 'Qatar'], ['BH', 'البحرين', 'Bahrain'], ['OM', 'عُمان', 'Oman'], ['EG', 'مصر', 'Egypt']];
  const ERR = {
    'too-large': ['النص الملصوق أكبر من 2 ميغابايت. الملفات النصية تُقرأ بتدفق بلا حد للحجم: استخدم زر الملف.', 'Pasted text is over 2 MB. Text files stream with no size cap: use the file button.'], 'bad-type': ['نوع الملف غير مدعوم. استخدم JSON أو نصًا.', 'Unsupported file type. Use JSON or text.'], 'no-file': ['لا يوجد ملف.', 'No file.'],
    'read-fail': ['تعذرت قراءة الملف.', 'Could not read the file.'], 'too-many': ['وصلت الحد الأقصى: 10 مصادر.', 'Limit reached: 10 sources.']
  };
  const errText = c => (ERR[c] ? ERR[c][lang === 'ar' ? 0 : 1] : M.report.issueText(c, lang));

  // ---------- language ----------
  function setLang(l, keep) {
    lang = l; rlang = l; if (!keep) try { localStorage.setItem('tahsin.lang', l); } catch (e) {}
    const d = document.documentElement; d.lang = l; d.dir = l === 'ar' ? 'rtl' : 'ltr'; document.body.dataset.lang = l;
    document.title = TITLE[l === 'ar' ? 0 : 1];
    document.querySelectorAll('[data-ph-ar]').forEach(e => e.placeholder = e.getAttribute(l === 'ar' ? 'data-ph-ar' : 'data-ph-en'));
    document.querySelectorAll('.tip').forEach(e => e.setAttribute('aria-label', e.getAttribute(l === 'ar' ? 'data-ar' : 'data-en')));
    $('lar').classList.toggle('on', l === 'ar'); $('len').classList.toggle('on', l === 'en');
    renderJuris(); renderSources(); renderReg(); renderHist(); renderAgility(); if (last) renderAll(); if (!last) syncRep();
    setStatus(statusKey);
  }
  let statusKey = '';
  function setStatus(k, extra) { statusKey = k; const m = { '': '', ready: ['اكتمل التحليل.', 'Analysis complete.'], busy: ['جارٍ التحليل...', 'Analysing...'], none: ['أضف مصدرًا واحدًا على الأقل فيه نص.', 'Add at least one source with content.'] }[k]; $('status').textContent = m ? m[lang === 'ar' ? 0 : 1] : ''; }

  // ---------- tooltips ----------
  const tb = document.createElement('div'); tb.className = 'tipbox'; tb.setAttribute('role', 'tooltip'); document.body.appendChild(tb);
  function showTip(el) { tb.textContent = el.getAttribute(lang === 'ar' ? 'data-ar' : 'data-en'); tb.style.display = 'block'; const r = el.getBoundingClientRect(), w = tb.offsetWidth; let x = Math.min(Math.max(8, r.left + r.width / 2 - w / 2), window.innerWidth - w - 8); tb.style.left = x + 'px'; tb.style.top = Math.min(r.bottom + 8, window.innerHeight - tb.offsetHeight - 8) + 'px'; el.classList.add('open'); }
  function hideTip() { tb.style.display = 'none'; document.querySelectorAll('.tip.open').forEach(e => e.classList.remove('open')); }
  document.addEventListener('mouseover', e => { const t = e.target.closest && e.target.closest('.tip'); if (t) showTip(t); });
  document.addEventListener('mouseout', e => { if (e.target.closest && e.target.closest('.tip')) hideTip(); });
  document.addEventListener('focusin', e => { if (e.target.classList && e.target.classList.contains('tip')) showTip(e.target); });
  document.addEventListener('focusout', hideTip);
  document.addEventListener('click', e => { const t = e.target.closest && e.target.closest('.tip'); if (t) { e.preventDefault(); tb.style.display === 'block' && t.classList.contains('open') && e.detail ? 0 : showTip(t); } else hideTip(); });
  function tip(ar, en) { return `<button type="button" class="tip" data-ar="${esc(ar)}" data-en="${esc(en)}" aria-label="${esc(T(ar, en))}">?</button>`; }

  // ---------- steps ----------
  function goStep(n) {
    step = n; document.querySelectorAll('.stepp').forEach((e, i) => e.classList.toggle('on', i + 1 === n));
    document.querySelectorAll('#stepper button').forEach(b => { const s = +b.dataset.s; b.classList.toggle('on', s === n); b.classList.toggle('done', s < n); });
    $('pg').firstElementChild.style.width = (n * 33.34) + '%';
  }
  document.querySelectorAll('#stepper button').forEach(b => b.onclick = () => { const s = +b.dataset.s; if (s === 3 && !last) { runAnalysis(); return; } goStep(s); });
  $('to2').onclick = () => goStep(2); $('to1').onclick = () => goStep(1);

  // ---------- sources ----------
  const sha256hex = async buf => { const d = await crypto.subtle.digest('SHA-256', buf); return Array.from(new Uint8Array(d)).map(b => b.toString(16).padStart(2, '0')).join(''); };
  function newSrc(label, text) { return { label: label || (T('مصدر ', 'Source ') + (S.length + 1)), text: text || '', life: 10, sens: 'high', impact: 'medium', longSig: false, note: '' }; }
  function renderSources() {
    const opt = (v, ar, en, cur) => `<option value="${v}"${cur === v ? ' selected' : ''}>${T(ar, en)}</option>`;
    $('srcs').innerHTML = S.map((s, i) => `<div class="src" data-i="${i}">
<div class="row"><label class="f grow">${T('اسم المصدر', 'Source name')}<input data-k="label" maxlength="120" value="${esc(s.label)}"></label><button type="button" class="btn s sm rm" aria-label="${T('حذف', 'Remove')}">✕</button></div>
${s.note ? `<div class="alert ok small">${esc(s.note)}</div>` : ''}
${s.streamed ? `<div class="alert ok small">${T('ملف كبير قُرئ بتدفق (' + s.items.length + ' أصل). لا يُحفظ محتواه في الصفحة ولا في التخزين المحلي.', 'Large file streamed (' + s.items.length + ' assets). Its content is not kept in the page or in local storage.')}</div>` : `<label class="f">${T('المحتوى (CBOM JSON أو مخرجات ماسح أو قائمة)', 'Content (CBOM JSON, scanner output or a list)')}<textarea data-k="text" aria-label="${T('محتوى المصدر الملصوق', 'Pasted source content')}" rows="5" placeholder="${T('الصق هنا...', 'Paste here...')}" spellcheck="false">${esc(s.text)}</textarea></label>`}
<div class="row"><label class="f">${T('عمر البيانات (سنوات)', 'Data lifetime (years)')}${tip('كم سنة يجب أن تبقى البيانات التي يحميها هذا المصدر سرّية. هذا هو X في معادلة موسكا.', 'How many years the data protected by this source must stay secret. This is X in the Mosca inequality.')}<input data-k="life" aria-label="${T('عمر البيانات (سنوات)', 'Data lifetime (years)')}" type="number" min="0" max="100" value="${esc(s.life)}"></label>
<label class="f">${T('حساسية البيانات', 'Data sensitivity')}<select data-k="sens">${opt('high', 'عالية', 'High', s.sens)}${opt('medium', 'متوسطة', 'Medium', s.sens)}${opt('low', 'منخفضة', 'Low', s.sens)}</select></label>
<label class="f">${T('الأثر على الأعمال', 'Business impact')}${tip('الأثر إذا انكشفت هذه البيانات. الأثر العالي يرفع أولوية تبادل المفاتيح درجة واحدة.', 'Impact if this data were exposed. High impact raises key-exchange priority one level.')}<select data-k="impact" aria-label="${T('الأثر على الأعمال', 'Business impact')}">${opt('high', 'عالٍ', 'High', s.impact)}${opt('medium', 'متوسط', 'Medium', s.impact)}${opt('low', 'منخفض', 'Low', s.impact)}</select></label></div>
<label class="chk"><input type="checkbox" data-k="longSig"${s.longSig ? ' checked' : ''}> ${T('توقيعات طويلة العمر (برمجيات أو وثائق أو شهادات جذر)', 'Long-lived signatures (firmware, documents, root certificates)')}</label></div>`).join('');
    document.querySelectorAll('#srcs .src').forEach(el => {
      const i = +el.dataset.i;
      el.querySelector('.rm').onclick = () => { S.splice(i, 1); renderSources(); };
      el.querySelectorAll('[data-k]').forEach(c => c.oninput = c.onchange = () => { S[i][c.dataset.k] = c.type === 'checkbox' ? c.checked : c.value; });
    });
  }
  $('add').onclick = () => { if (S.length >= 10) return showErr(['too-many']); S.push(newSrc()); renderSources(); };

  // ---------- public-source discovery (CT + DoH). Not a scan: nothing is probed or measured. ----------
  const NOTE = {
    'bad-domain': ['هذا ليس نطاقًا صالحًا. اكتب اسمًا مثل example.com بلا https ولا مسار.', 'That is not a valid domain. Enter a name like example.com, with no https and no path.'],
    'ct-no-certificates': ['لم تُرجِع سجلات الشفافية أي شهادة لهذا النطاق.', 'The Certificate Transparency source returned no certificate for this domain.'],
    'ct-truncated': ['اقتُصرت القراءة على أول 40 شهادة.', 'Only the first 40 certificates were read.'],
    'ct-failed:http-429': ['خدمة الشفافية رفضت الطلب لتجاوز حد الاستخدام (429). أعد المحاولة بعد قليل، أو استخدم ملفًا بدلًا من الاكتشاف.', 'The transparency service refused the request: rate limit (429). Try again in a little while, or use a file instead.'],
    'ct-failed:timeout': ['انتهت مهلة خدمة الشفافية قبل أن تردّ.', 'The transparency service did not answer before the timeout.'],
    'ct-failed:network': ['تعذّر الوصول إلى خدمة الشفافية من المتصفح (شبكة أو حجب).', 'The transparency service could not be reached from the browser (network or block).'],
    'crt-failed:http-503': ['crt.sh لم يردّ (503). أعد المحاولة بعد قليل.', 'crt.sh did not answer (503). Try again in a little while.'],
    'caa-failed:network': ['تعذّر الوصول إلى مُحلّل DNS العام لقراءة سجلات CAA.', 'The public DNS resolver could not be reached for CAA records.'],
    'tlsa-failed:network': ['تعذّر الوصول إلى مُحلّل DNS العام لقراءة سجلات TLSA.', 'The public DNS resolver could not be reached for TLSA records.']
  };
  // Notes that carry a number are written here so the number lands in the sentence, not as a raw code.
  const NOTE_N = {
    'cert-expiring-count': n => T(n === 1 ? 'شهادة منشورة واحدة تنتهي خلال 30 يومًا. جدّدها قبل أن تنتهي.' : n + ' شهادة منشورة تنتهي خلال 30 يومًا. جدّدها قبل أن تنتهي.', n === 1 ? 'One published certificate expires within 30 days. Renew it before then.' : n + ' published certificates expire within 30 days. Renew them before then.')
  };
  const noteText = c => {
    const s = String(c);
    const cut = s.indexOf(':');
    const id = cut < 0 ? s : s.slice(0, cut);
    const arg = cut < 0 ? '' : s.slice(cut + 1);
    const m = NOTE[s] || NOTE[id];
    if (m) return m[lang === 'ar' ? 0 : 1];
    if (NOTE_N[id]) return NOTE_N[id](parseInt(arg, 10) || 0);
    const code = (/^http-(\d{3})$/.exec(arg) || [])[1] || '';
    const tail = code ? ' (' + code + ')' : '';
    if (id === 'crt-failed') return T('crt.sh لم يردّ كما ينبغي' + tail + '. أعد المحاولة بعد قليل، أو استخدم ملفًا بدلًا من الاكتشاف.', 'crt.sh did not answer as expected' + tail + '. Try again in a little while, or use a file instead of discovery.');
    if (id === 'ct-failed') return T('خدمة الشفافية لم تردّ كما ينبغي' + tail + '. أعد المحاولة بعد قليل، أو استخدم ملفًا بدلًا من الاكتشاف.', 'The transparency service did not answer as expected' + tail + '. Try again in a little while, or use a file instead of discovery.');
    if (id === 'caa-failed') return T('تعذّرت قراءة سجلات CAA من مُحلّل DNS العام' + tail + '.', 'CAA records could not be read from the public DNS resolver' + tail + '.');
    if (id === 'tlsa-failed') return T('تعذّرت قراءة سجلات TLSA من مُحلّل DNS العام' + tail + '.', 'TLSA records could not be read from the public DNS resolver' + tail + '.');
    return T('ملاحظة من المصدر لم تُفسَّر في هذه النسخة.', 'A notice from the source that this version does not explain.');
  };
  async function runDiscovery() {
    const el = $('discOut'), btn = $('discGo'), inp = $('discDom');
    if (!el || !btn || !inp || !M.discovery) return;
    const domain = M.discovery.cleanDomain(inp.value);
    el.textContent = T('جارٍ القراءة من المصادر العامة…', 'Reading public sources…');
    btn.disabled = true;
    try {
      const r = await M.discovery.discover(inp.value);
      const lines = [];
      lines.push(`<b>${esc(r.domain || inp.value)}</b>`);
      r.sources.forEach(s => lines.push(`${esc(s.name)}: ` + (s.ok ? T(s.count + ' نتيجة', s.count + ' result(s)') : T('فشل (' + s.error + ')', 'failed (' + s.error + ')')))
      );
      if (r.names.length) lines.push(T('أسماء المضيفين: ', 'Hostnames: ') + esc(r.names.slice(0, 12).join(', ')) + (r.names.length > 12 ? ' …' : ''));
      if (r.caa.length) lines.push('CAA: ' + esc(r.caa.slice(0, 6).join(' · ')));
      if (r.tlsa.length) lines.push('TLSA: ' + esc(r.tlsa.slice(0, 4).join(' · ')));
      r.notes.forEach(n => lines.push('<span class="warn">' + esc(noteText(n)) + '</span>'));
      if (r.items.length) {
        if (S.length >= 10) { lines.push(esc(errText('too-many'))); }
        else {
          const s = newSrc('CT: ' + r.domain, '');
          s.items = r.items; s.mode = 'ct'; s.streamed = true;
          s.note = T('من سجلات عامة: ' + r.items.length + ' أصل مشتق من شهادات منشورة.', 'From public logs: ' + r.items.length + ' assets derived from published certificates.');
          S.push(s); renderSources();
          lines.push(T('<b>أُضيف مصدر.</b> تابع إلى الافتراضات.', '<b>Source added.</b> Continue to the assumptions step.'));
        }
      }
      lines.push(T('هذه سجلات عامة عن النطاق، وليست فحصًا لشبكتك.', 'These are public records about the domain, not a scan of your network.'));
      el.innerHTML = lines.join('<br>');
    } catch (e) {
      el.innerHTML = '<span class="warn">' + esc(T('فشل الاكتشاف: ', 'Discovery failed: ') + String(e && e.message || e)) + '</span>';
    } finally { btn.disabled = false; }
  }
  const discGo = $('discGo'); if (discGo) discGo.onclick = runDiscovery;

  // ---------- keystore (JKS / PKCS#12): certificates only, private keys never decrypted ----------
  const KSNOTE = {
    'empty': ['الملف فارغ.', 'The file is empty.'],
    'too-large': ['الملف أكبر من 16 ميغابايت.', 'The file is larger than 16 MB.'],
    'unknown-format': ['هذا ليس مخزن مفاتيح JKS ولا PKCS#12. الصيغة غير معروفة من أول بايتات الملف، ولم يُخمَّن.', 'This is neither a JKS nor a PKCS#12 keystore. The format is not recognised from the file header and was not guessed.'],
    'not-jks': ['الملف ليس بصيغة JKS (التوقيع FEEDFEED غير موجود).', 'The file is not JKS (the FEEDFEED signature is absent).'],
    'jks-damaged': ['الملف تالف أو مقطوع: البنية لا تكتمل. لم تُقرأ أي شهادة.', 'The file is damaged or truncated: its structure does not complete. No certificate was read.'],
    'jks-integrity-failed': ['كلمة المرور لا تطابق بصمة المخزن (JKS). الشهادات المعروضة قد لا تكون من هذا الملف.', 'The password does not match the keystore digest (JKS). The certificates shown may not belong to this file.'],
    'keystore-empty': ['لا توجد مدخلات في المخزن.', 'The keystore has no entries.'],
    'keystore-no-certificates': ['لا توجد شهادات في هذا المخزن، فلا أصول تُصنَّف.', 'There are no certificates in this keystore, so there are no assets to classify.'],
    'pkcs12-password-needed': ['المخزن مشفّر ويحتاج كلمة المرور. لم تُقرأ أي شهادة.', 'The keystore is encrypted and needs its password. No certificate was read.'],
    'pbe-decrypt-failed': ['تعذّر فك تشفير المخزن بكلمة المرور هذه (PBES2/AES). لم تُقرأ أي شهادة.', 'The keystore could not be decrypted with that password (PBES2/AES). No certificate was read.'],
    'kdf-unsupported': ['دالة اشتقاق المفاتيح في هذا المخزن غير PBKDF2، ولا تُنفَّذ هنا.', 'This keystore uses a key-derivation function other than PBKDF2, which is not implemented here.'],
    'no-webcrypto': ['هذا المتصفح لا يوفّر WebCrypto، فلا يمكن فك تشفير المخزن.', 'This browser does not provide WebCrypto, so the keystore cannot be decrypted.'],
    'pbes2-structure': ['بنية التشفير في الملف غير مكتملة.', 'The encryption structure in the file is incomplete.'],
    'pbes2-no-content': ['لا يوجد محتوى مشفّر في الحاوية.', 'The container holds no encrypted content.'],
    'no-iv': ['لا يوجد متجه تهيئة (IV) في وصف التشفير.', 'The encryption parameters carry no IV.'],
    'pkcs12-no-certificates-read': ['المخزن فيه مفتاح خاص ولا شهادة مقروءة.', 'The keystore holds a private key and no certificate that could be read.']
  };
  const ksText = c => {
    const s = String(c);
    if (KSNOTE[s]) return KSNOTE[s][I()];
    const m = /^pbe-legacy:(.*)$/.exec(s);
    if (m) return T('هذا المخزن يستخدم تشفيرًا قديمًا (' + m[1] + ') لا يُنفَّذ هنا. أعد تصديره بـ AES (PBES2) أو صدّر الشهادات بصيغة PEM.', 'This keystore uses legacy encryption (' + m[1] + ') that is not implemented here. Re-export it with AES (PBES2), or export the certificates as PEM.');
    const u = /^(cipher-unsupported|pkcs12-safe-unknown|pkcs12-bag-unknown|jks-version|jks-entry-tag|jks-too-many-entries|pkcs12-not-data|pkcs12-structure):(.*)$/.exec(s);
    if (u) return T('بنية أو تشفير غير مدعوم في هذا الملف (' + u[2] + ').', 'Unsupported structure or encryption in this file (' + u[2] + ').');
    return T('ملاحظة من المخزن لم تُفسَّر في هذه النسخة.', 'A notice from the keystore that this version does not explain.');
  };
  async function readKeystore() {
    const el = $('ksOut'), btn = $('ksgo'), inp = $('ksf'), pw = $('ksp');
    if (!el || !btn || !inp || !M.keystore) return;
    const f = inp.files && inp.files[0];
    if (!f) { el.innerHTML = '<span class="warn">' + esc(T('اختر ملف مخزن أولًا.', 'Choose a keystore file first.')) + '</span>'; return; }
    if (f.size > M.keystore.LIMITS.bytes) { el.innerHTML = '<span class="warn">' + esc(ksText('too-large')) + '</span>'; return; }
    el.textContent = T('جارٍ قراءة المخزن…', 'Reading the keystore…');
    btn.disabled = true;
    const password = pw ? pw.value : '';
    try {
      const buf = new Uint8Array(await f.arrayBuffer());
      const r = await M.keystore.read(buf, password);
      const lines = [];
      lines.push('<b>' + esc(f.name) + '</b> · ' + esc(r.format || T('صيغة غير معروفة', 'unknown format')));
      if (r.ok) {
        lines.push(T('المدخلات: ' + r.entries.length + ' · مفاتيح خاصة: ' + r.privateKeys + ' (لم تُفك) · شهادات: ' + r.certificates.length, 'Entries: ' + r.entries.length + ' · private keys: ' + r.privateKeys + ' (not decrypted) · certificates: ' + r.certificates.length));
        if (r.integrity && r.integrity !== 'not-checked') lines.push(T('بصمة المخزن: ', 'Keystore digest: ') + esc({ ok: T('مطابقة', 'matches'), failed: T('غير مطابقة', 'does not match'), absent: T('غير موجودة', 'absent') }[r.integrity] || r.integrity));
        if (r.entries.length) lines.push(esc(r.entries.slice(0, 12).map(e => (e.alias || T('بلا اسم', 'no alias')) + ' (' + e.kind + ')').join(' · ')));
      } else {
        lines.push('<span class="warn">' + esc(T('لم يُفتح الملف: ', 'The file was not opened: ') + ksText(r.error || '')) + '</span>');
      }
      r.notes.forEach(n => lines.push('<span class="warn">' + esc(ksText(n)) + '</span>'));
      const a = M.keystore.assetsFromStore(r);
      a.warnings.forEach(w => { if (!r.notes.includes(w)) lines.push('<span class="warn">' + esc(ksText(w)) + '</span>'); });
      if (a.items.length) {
        if (S.length >= 10) lines.push(esc(errText('too-many')));
        else {
          const src = newSrc('Keystore: ' + f.name.slice(0, 80), '');
          src.items = a.items; src.mode = 'keystore'; src.streamed = true;
          src.note = T('من مخزن مفاتيح: ' + (a.items.length / 2) + ' شهادة. المفتاح الخاص لم يُفك ولم يُحفظ.', 'From a keystore: ' + (a.items.length / 2) + ' certificate(s). The private key was not decrypted or kept.');
          S.push(src); renderSources();
          lines.push(T('<b>أُضيف مصدر.</b> تابع إلى الافتراضات.', '<b>Source added.</b> Continue to the assumptions step.'));
        }
      }
      el.innerHTML = lines.join('<br>');
    } catch (e) {
      el.innerHTML = '<span class="warn">' + esc(T('تعذّرت قراءة الملف في المتصفح.', 'The file could not be read in the browser.')) + '</span>';
    } finally {
      btn.disabled = false;
      if (pw) pw.value = '';
      inp.value = '';
    }
  }
  const ksGo = $('ksgo'); if (ksGo) ksGo.onclick = readKeystore;

  // ---------- static hints for JS/TS crypto calls: a text scan, never a parser ----------
  const JSNOTE = {
    'js-no-crypto-calls': ['لم يُعثر على استدعاء تشفير معروف في هذا الملف. الغياب هنا ليس إثباتًا للغياب.', 'No known crypto call was found in this file. Absence here is not proof of absence.'],
    'js-dynamic-algorithm': ['خوارزمية غير مكتوبة حرفيًا في السطر (متغير أو تعبير): سُجّل الاستدعاء دون تخمين الخوارزمية.', 'An algorithm not written literally on the line (a variable or an expression): the call was recorded without guessing the algorithm.'],
    'js-weak-random': ['Math.random ليست مولّدًا عشوائيًا آمنًا؛ لا تُستخدم لمفاتيح أو رموز.', 'Math.random is not a secure random generator; it must not be used for keys or tokens.'],
    'empty': ['لا يوجد كود لفحصه.', 'There is no code to scan.'],
    'too-large': ['الملف أكبر من 4 ميغابايت.', 'The file is larger than 4 MB.'],
    'too-many-lines': ['الملف أطول من 200 ألف سطر.', 'The file is longer than 200,000 lines.'],
    'not-js': ['هذا ليس ملف JavaScript أو TypeScript. تُقرأ هذه الصيغ فقط.', 'This is not a JavaScript or TypeScript file. Only those are read.']
  };
  const jsText = c => {
    const s = String(c);
    if (JSNOTE[s]) return JSNOTE[s][I()];
    const m = /^js-file-failed:(.*)$/.exec(s);
    if (m) return T('لم يُقرأ الملف ' + m[1] + '.', 'The file ' + m[1] + ' was not read.');
    return T('ملاحظة من الفحص لم تُفسَّر في هذه النسخة.', 'A notice from the scan that this version does not explain.');
  };
  async function scanJs() {
    const el = $('jsOut'), btn = $('jsgo'), inp = $('jsf'), ta = $('jst');
    if (!el || !btn || !M.jscrypto) return;
    const files = [];
    if (inp && inp.files && inp.files.length) {
      for (const f of Array.prototype.slice.call(inp.files, 0, 5)) {
        if (f.size > M.jscrypto.LIMITS.bytes) { files.push({ name: f.name, text: '', tooLarge: true }); continue; }
        files.push({ name: f.name, text: await f.text() });
      }
    } else if (ta && ta.value.trim()) {
      files.push({ name: 'pasted.js', text: ta.value });
    }
    if (!files.length) { el.innerHTML = '<span class="warn">' + esc(jsText('empty')) + '</span>'; return; }
    el.textContent = T('جارٍ الفحص…', 'Scanning…');
    btn.disabled = true;
    try {
      const r = M.jscrypto.scanFiles(files.filter(f => !f.tooLarge));
      const lines = [];
      files.filter(f => f.tooLarge).forEach(f => lines.push('<span class="warn">' + esc(f.name + ': ' + jsText('too-large')) + '</span>'));
      r.files.forEach(f => lines.push(esc(f.name) + (f.ok ? ' · ' + f.findings + ' ' + T('نتيجة', 'finding(s)') + ' · ' + f.lines + ' ' + T('سطرًا', 'lines') : ' · ' + esc(jsText(f.error || '')))));
      r.notes.forEach(n => lines.push('<span class="warn">' + esc(jsText(n)) + '</span>'));
      if (r.findings.length) {
        const head = r.findings.slice(0, 20).map(f => esc(f.file + ':' + f.line) + ' · ' + esc(f.api) + (f.algorithm ? ' · <b dir="ltr">' + esc(f.algorithm) + '</b>' : ' · ' + esc(T('خوارزمية غير مكتوبة', 'algorithm not written'))));
        lines.push(T('النتائج (تلميحات): ', 'Findings (hints): ') + head.join('<br>') + (r.findings.length > 20 ? '<br>' + T('وأخرى…', 'and more…') : ''));
      }
      if (r.items.length) {
        if (S.length >= 10) lines.push(esc(errText('too-many')));
        else {
          const src = newSrc('Code: ' + (files[0].name || 'snippet').slice(0, 80), '');
          src.items = r.items; src.mode = 'code'; src.streamed = true;
          src.note = T('من كود: ' + r.items.length + ' خوارزمية مكتوبة حرفيًا. تلميحات لمراجعتها، لا إثبات.', 'From code: ' + r.items.length + ' algorithm(s) written literally. Hints to check, not proof.');
          S.push(src); renderSources();
          lines.push(T('<b>أُضيف مصدر.</b> تابع إلى الافتراضات.', '<b>Source added.</b> Continue to the assumptions step.'));
        }
      }
      el.innerHTML = lines.join('<br>');
    } catch (e) {
      el.innerHTML = '<span class="warn">' + esc(T('تعذّر فحص الكود في المتصفح.', 'The code could not be scanned in the browser.')) + '</span>';
    } finally {
      btn.disabled = false;
      if (inp) inp.value = '';
    }
  }
  const jsGo = $('jsgo'); if (jsGo) jsGo.onclick = scanJs;
  const discInp = $('discDom'); if (discInp) discInp.onkeydown = e => { if (e.key === 'Enter') { e.preventDefault(); runDiscovery(); } };
  function showErr(codes, name) { $('errs').innerHTML = codes.map(c => `<div class="alert err">${name ? '<b>' + esc(name) + ':</b> ' : ''}${esc(errText(c))}</div>`).join(''); }
  function readFile(f) {
    return new Promise(res => { const r = new FileReader(); r.onload = () => res({ text: String(r.result) }); r.onerror = () => res({ err: 'read-fail' }); r.readAsText(f); });
  }
  const fileExt = f => (String(f.name || '').split('.').pop() || '').toLowerCase();
  // Progress line + cancel button shown while a large file streams (bounded memory, src/stream.js).
  function streamUI(name) {
    const el = document.createElement('div'); el.className = 'alert ok small';
    const sp = document.createElement('span'), btn = document.createElement('button');
    btn.type = 'button'; btn.className = 'btn s sm'; btn.textContent = T('إلغاء', 'Cancel');
    const sig = { cancelled: false }; btn.onclick = () => { sig.cancelled = true; };
    el.appendChild(sp); el.appendChild(document.createTextNode(' ')); el.appendChild(btn); $('errs').appendChild(el);
    const tick = () => new Promise(r => setTimeout(r, 0));
    return { sig, tick, done() { el.remove(); }, update(d, s) { sp.textContent = name + ': ' + (s ? Math.round(100 * d / s) : 0) + '%'; } };
  }
  async function addFiles(files) {
    $('errs').innerHTML = ''; const bad = [];
    for (const f of Array.from(files)) {
      if (S.length >= 10) { bad.push(['too-many', '']); break; }
      const c = M.parsers.checkFile(f); if (c) { bad.push([c, f.name]); continue; }
      const small = f.size <= M.parsers.LIMITS.maxBytes;
      if (small || M.parsers.STRUCT_EXT.includes(fileExt(f))) {
        const r = await readFile(f); if (r.err) { bad.push([r.err, f.name]); continue; }
        const p = M.parsers.parseSource(r.text, { maxBytes: M.parsers.LIMITS.maxFileText });
        if (p.errors.length) { p.errors.forEach(e => bad.push([e, f.name])); continue; }
        const s = newSrc(f.name.slice(0, 120), r.text); s.note = T('تمت قراءة ', 'Read ') + p.items.length + T(' أصل (' + p.mode + ')', ' assets (' + p.mode + ')');
        // Fingerprint the exact file bytes so a third party can confirm the report matches the file.
        try { const buf = await f.arrayBuffer(); s.sha256 = await sha256hex(buf); s.bytes = buf.byteLength; } catch (e) { s.sha256 = ''; }
        S.push(s);
        p.warnings.forEach(w => bad.push([w, f.name, 'warn']));
      } else {
        // Large line-oriented file: stream with bounded memory; content is not kept in the page.
        const ui = streamUI(f.name.slice(0, 120));
        try {
          const sec = await M.stream.scanSecrets(f, { signal: ui.sig, tick: ui.tick, onProgress: ui.update });
          if (sec.secret) { bad.push(['secret', f.name]); continue; }
          const r = await M.stream.streamTextScan(f, { signal: ui.sig, tick: ui.tick, onProgress: ui.update });
          if (!r.items.length) { bad.push(['no-assets', f.name]); continue; }
          const s = newSrc(f.name.slice(0, 120), ''); s.items = r.items; s.mode = 'scan'; s.streamed = true;
          s.note = T('قُرئ بتدفق: ', 'Streamed: ') + r.items.length + T(' أصل', ' assets') + (r.truncated ? T(' (اقتُطع عند الحد الأقصى)', ' (truncated at the cap)') : '');
          S.push(s);
          if (r.truncated) bad.push(['truncated', f.name, 'warn']);
        } catch (e) { bad.push([(e && e.code) || 'read-fail', f.name]); }
        finally { ui.done(); }
      }
    }
    renderSources();
    $('errs').innerHTML = bad.map(b => `<div class="alert ${b[2] === 'warn' ? 'warn' : 'err'}"><b>${esc(b[1])}${b[1] ? ':' : ''}</b> ${esc(errText(b[0]))}</div>`).join('');
  }
  const drop = $('drop');
  ['dragenter', 'dragover'].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.add('over'); }));
  ['dragleave', 'drop'].forEach(ev => drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.remove('over'); }));
  drop.addEventListener('drop', e => addFiles(e.dataTransfer.files));
  $('pick').onchange = e => { addFiles(e.target.files); e.target.value = ''; };
  window.addEventListener('dragover', e => e.preventDefault()); window.addEventListener('drop', e => e.preventDefault());

  function renderJuris() {
    const cur = new Set(Array.from(document.querySelectorAll('#juris input:checked')).map(x => x.value)); if (!document.querySelector('#juris input')) { cur.add('SA'); cur.add('AE'); }
    $('juris').innerHTML = J.map(j => `<label><input type="checkbox" value="${j[0]}"${cur.has(j[0]) ? ' checked' : ''}><span>${T(j[1], j[2])}</span></label>`).join('');
  }

  // ---------- analysis ----------
  function settings() {
    const v = id => $(id).value;
    return { org: v('org'), Y: v('Y'), Z: v('Z'), Zopt: v('Zo'), Zcons: v('Zc'), team: v('team'), rate: v('rate'),
      units: { tls: v('u_tls'), cert: v('u_cert'), code: v('u_code'), other: v('u_other'), weak: v('u_weak') },
      juris: Array.from(document.querySelectorAll('#juris input:checked')).map(x => x.value),
      over: OV,
      sources: S.filter(s => s.text.trim() || (s.items && s.items.length)).map(s => ({ label: s.label, text: s.text, items: s.items, mode: s.mode, life: s.life, sens: s.sens, impact: s.impact, longSig: s.longSig, sha256: s.sha256 || '', bytes: s.bytes || null })) };
  }
  function runAnalysis() {
    const st = settings(); if (!st.sources.length) { setStatus('none'); goStep(1); return; }
    $('pg').classList.add('busy'); setStatus('busy');
    setTimeout(() => {
      try { last = M.analyze.analyze(st); M.history.save(last, today()); }
      catch (e) { $('errs').innerHTML = `<div class="alert err">${T('تعذّر التحليل بسبب مدخلات غير متوقعة. لم يُرسل أي شيء خارج المتصفح.', 'Analysis failed because of unexpected input. Nothing left your browser.')}</div>`; $('pg').classList.remove('busy'); goStep(1); return; }
      $('pg').classList.remove('busy'); setStatus('ready'); renderAll(); goStep(3); renderHist();
      document.getElementById('tool').scrollIntoView({ behavior: 'smooth', block: 'start' });
    }, 30);
  }
  $('run').onclick = runAnalysis;
  $('smp').onclick = loadSample;
  function loadSample() { S = [newSrc('sample-cbom.json', window.SAMPLES.cbom), newSrc('sample-scan.txt', window.SAMPLES.scan)]; S[0].life = 15; S[1].life = 10; S[0].note = ''; renderSources(); }
  $('demo').onclick = () => { loadSample(); runAnalysis(); };

  // ---------- results ----------
  const LV = { none: ['لا بيانات', 'No data'], low: ['منخفض', 'Low'], medium: ['متوسط', 'Medium'], high: ['مرتفع', 'High'], critical: ['حرج', 'Critical'] };
  const LVC = { critical: '#b3261e', high: '#c2570c', medium: '#a68a00', low: '#2e7d32', none: '#666' };
  const I = () => lang === 'ar' ? 0 : 1;

  // "Listen to the summary": the executive summary read by the device's own Arabic voice.
  // Nothing is downloaded and no request leaves the page. If the device has no Arabic voice we say so
  // and leave the text on screen: reading Arabic with an English voice would be worse than silence.
  let spk = null;
  function listenBox() {
    const box = $('listen');
    if (!box || !last) return;
    const supported = typeof window !== 'undefined' && 'speechSynthesis' in window && typeof window.SpeechSynthesisUtterance === 'function';
    const voices = supported ? window.speechSynthesis.getVoices() : [];
    const p = M.speech.plan({ supported: supported, voices: voices, text: M.report.execLines(last, 'ar').join(' ') });
    const head = '<h3>' + T('اسمع الملخص', 'Listen to the summary') + '</h3>';
    if (!p.can) {
      const why = {
        unsupported: T('المتصفح ده ما بيدعمش القراءة الصوتية. الملخص مكتوب فوق.', 'This browser has no speech support. The summary is on screen.'),
        'no-arabic-voice': T('الجهاز مفيهوش صوت عربي، ومش هنقرا العربي بصوت إنجليزي. الملخص مكتوب فوق وتحت.', 'This device has no Arabic voice, and we will not read Arabic with an English one. The summary is on screen.'),
        'no-text': T('مفيش ملخص للقراءة.', 'There is no summary to read.')
      }[p.reason] || '';
      box.innerHTML = head + '<p class="small muted">' + why + '</p>';
      return;
    }
    const note = T('يتقرا بصوت الجهاز: ' + p.voice + ' (' + p.lang + '). مفيش تحميل ولا طلب شبكة من الصفحة؛ بعض المتصفحات بتستخدم أصوات أونلاين من عندها. الملخص بيتقرا بالعربي.', 'Read with the device voice ' + p.voice + ' (' + p.lang + '). Nothing is downloaded and no request leaves this page; some browsers use their own online voices. The summary is read in Arabic.');
    box.innerHTML = head + '<div class="cta2"><button class="btn g" id="lst-p">' + T('تشغيل', 'Play') + '</button> <button class="btn g" id="lst-s" disabled>' + T('إيقاف مؤقت', 'Pause') + '</button> <button class="btn g" id="lst-x" disabled>' + T('إنهاء', 'Stop') + '</button></div><p class="small muted">' + note + '</p>';
    const play = $('lst-p'), pause = $('lst-s'), stop = $('lst-x'), syn = window.speechSynthesis;
    play.onclick = () => {
      try { syn.cancel(); } catch (e) {}
      const u = new window.SpeechSynthesisUtterance(p.text);
      u.lang = p.lang; u.rate = 0.95;
      const v = syn.getVoices().filter(x => x.name === p.voice)[0];
      if (v) u.voice = v;
      u.onend = u.onerror = () => { pause.disabled = true; stop.disabled = true; spk = null; };
      spk = u; syn.speak(u);
      pause.disabled = false; stop.disabled = false; pause.textContent = T('إيقاف مؤقت', 'Pause');
    };
    pause.onclick = () => {
      if (syn.paused) { syn.resume(); pause.textContent = T('إيقاف مؤقت', 'Pause'); }
      else { syn.pause(); pause.textContent = T('استئناف', 'Resume'); }
    };
    stop.onclick = () => { try { syn.cancel(); } catch (e) {} spk = null; pause.disabled = true; stop.disabled = true; };
  }
  // Some browsers fill the voice list asynchronously; re-render the control when it arrives.
  if (typeof window !== 'undefined' && 'speechSynthesis' in window) {
    window.speechSynthesis.onvoiceschanged = () => { if (last) listenBox(); };
  }

  function renderAll() { renderDash(); renderAssets(); syncRep(); renderFix(); renderHist(); }
  function bar(label, n, tot, col) { const w = tot ? Math.round(100 * n / tot) : 0; return `<div class="hb"><span>${label}</span><div class="tr"><i style="width:${w}%;background:${col}"></i></div><b>${n}</b></div>`; }
  function renderDash() {
    const a = last, c = a.counts, R = M.report, H = M.history.load().slice(0, 5);
    const k = (v, l, col, tp, cls) => `<div class="kpi"><b${cls ? ` class="${cls}"` : ''}${col ? ` style="color:${col}"` : ''}>${v}</b><span>${l}${tp || ''}</span></div>`;
    let h = `<div class="box noprint" id="listen"></div><div class="kpis">${k(c.total, T('إجمالي الأصول', 'Total assets'))}${k(c.atRisk, T('معرّض أو مكسور', 'At risk or broken'), '#c2570c')}${k(c.P0, T('P0: مكسور اليوم', 'P0: broken today'), '#b3261e')}${k(c.P1, T('P1: عاجل', 'P1: urgent'), '#c2570c')}${k(a.progress == null ? '—' : a.progress + '%', T('التقدم نحو PQC', 'Progress toward PQC'), '', tip('(مقاوم + نصف الهجين) ÷ (ضعيف + مكسور + مقاوم + هجين). التشفير المتناظر وإصدار TLS 1.3 لا يُحتسبان جاهزية كمّية.', '(PQC + half of hybrid) ÷ (vulnerable + broken + PQC + hybrid). Symmetric crypto and the TLS 1.3 version are not counted as quantum-ready.'))}${k(LV[a.level][I()], T('مستوى الخطر', 'Risk level'), LVC[a.level], '', 'w')}${k(a.days + T(' يوم', ' d'), T('جهد تقديري (أيام-فرد)', 'Estimated effort (person-days)'))}</div>`;
    h += `<div class="two"><div class="box"><h3>${T('توزيع الأولويات', 'Priority distribution')}</h3>${bar(T('P0 الآن', 'P0 now'), c.P0, c.total, '#b3261e')}${bar(T('P1 عاجل', 'P1 urgent'), c.P1, c.total, '#c2570c')}${bar(T('P2 مخطط', 'P2 planned'), c.P2, c.total, '#a68a00')}${bar(T('P3 لاحقًا', 'P3 later'), c.P3, c.total, '#6b7685')}${bar(T('للمراجعة', 'Review'), c.R, c.total, '#8e6bbf')}${bar(T('PQC/هجين', 'PQC / hybrid'), c.pqc + c.hybrid, c.total, '#2e7d32')}</div>`;
    h += `<div class="box"><h3>${T('موسكا: ثلاثة سيناريوهات', 'Mosca: three scenarios')}${tip('X+Y>Z يعني أن البيانات قد تُسجَّل اليوم وتُفك لاحقًا. Z افتراض قابل للتعديل في الخطوة 2.', 'X+Y>Z means data could be recorded today and decrypted later. Z is an editable assumption in step 2.')}</h3>
<table class="mt"><thead><tr><th>${T('السيناريو', 'Scenario')}</th><th>Z</th><th>X+Y</th><th>${T('الحالة', 'Status')}</th></tr></thead><tbody>${a.mosca.scenarios.map(s => `<tr><td>${{ optimistic: T('متفائل', 'Optimistic'), central: T('مركزي', 'Central'), conservative: T('متحفظ', 'Conservative') }[s.id]}</td><td>${s.Z}</td><td>${s.maxX + a.mosca.Y}</td><td><b style="color:${s.flag ? '#b3261e' : '#2e7d32'}">${s.flag ? T('معرّض', 'Exposed') : T('ضمن الهامش', 'Within margin')}</b> <span class="small">(${s.exposed}/${s.total})</span></td></tr>`).join('')}</tbody></table><p class="muted small">${T('افتراضات وليست تنبؤات.', 'Assumptions, not forecasts.')}</p></div></div>`;
    // Exposure timeline: when data protected by each asset becomes readable, and the deadline
    // to finish migrating before that (Z minus Y). Z is the user's assumption, not a forecast.
    const TL = a.timeline;
    if (TL) {
      const span = Math.max(1, TL.machineYear + 3 - TL.now);
      const pos = y => Math.max(0, Math.min(100, Math.round(100 * (y - TL.now) / span)));
      h += `<div class="box"><h3>${T('الجدول الزمني للتعرّض', 'Exposure timeline')}${tip('التاريخ هو سنة Z التي تفترضها: البيانات المحمية بهذا الأصل والتُقطت اليوم تصبح مقروءة فيها إن بقيت سرية حتى ذلك الحين. يجب أن تكتمل الهجرة قبل Z ناقص Y. Z افتراضك أنت، وليس تنبؤًا.', 'The date is the Z you assume: data protected by this asset and captured today becomes readable in that year if it is still secret then. Migration must finish by Z minus Y. Z is your assumption, not a forecast.')}</h3>`;
      h += TL.exposed
        ? `<p class="small muted">${T('على افتراض Z=' + TL.Z + ' وY=' + TL.Y + ': ' + TL.exposed + ' من ' + TL.total + ' أصلًا تحمي بيانات تبقى سرية حتى سنة ' + TL.machineYear + '. الموعد النهائي لإكمال الهجرة: ' + TL.deadlineYear + '.', 'On Z=' + TL.Z + ' and Y=' + TL.Y + ': ' + TL.exposed + ' of ' + TL.total + ' assets protect data that is still secret in ' + TL.machineYear + '. The deadline to finish migrating is ' + TL.deadlineYear + '.')}</p>`
          + TL.assets.slice(0, 12).map(x => `<div class="tlb"><span class="tln" dir="ltr">${esc(String(x.text).slice(0, 44))}</span><div class="tlr" title="${esc(T('يُقرأ في ' + x.year + '، أكمل قبل ' + x.deadline, 'readable in ' + x.year + ', finish by ' + x.deadline))}"><i style="width:${pos(x.deadline)}%"></i><i class="m" style="left:${pos(x.year)}%"></i></div><b>${x.year}</b></div>`).join('')
          + (TL.exposed > 12 ? `<p class="small muted">${T('أول 12 من ' + TL.exposed + '؛ الباقي في التقرير والتصدير.', 'First 12 of ' + TL.exposed + '; the rest are in the report and the export.')}</p>` : '')
        : `<p class="muted">${T('لا أصل تتجاوز مدة سريته Z على هذه الافتراضات، فلا تاريخ تعرّض لعرضه.', 'No asset keeps its data secret past Z on these assumptions, so there is no exposure date to show.')}</p>`;
      h += `<p class="muted small">${T('كل تاريخ محسوب من Z وY ومدة الأصل، وليس من تنبؤ بعتاد كمّي.', 'Every date is computed from Z, Y and the asset lifetime, not from a forecast of quantum hardware.')}</p></div>`;
    }
    // Cross-source conflicts: shown as they stand. No value is picked for the reader.
    if (a.conflicts && a.conflicts.length) {
      h += `<div class="box"><h3>${T('تعارض بين المصادر', 'Sources disagree')}</h3><p class="small muted">${T('الأصل نفسه ظهر في أكثر من مصدر بقيم مختلفة. لم يُدمج أي رقم منهما ولم يُختر أحدهما: راجع أي مصدر يصف ما لديك فعلًا، ثم احذف الآخر أو صحّحه.', 'The same asset appears in more than one source with different values. Neither number was merged and neither was chosen: check which source describes what you actually run, then remove or correct the other.')}</p><div class="tw"><table class="mt"><thead><tr><th>${T('الأصل', 'Asset')}</th><th>${T('المصدر', 'Source')}</th><th>${T('الحالة', 'Status')}</th><th>${T('الأولوية', 'Priority')}</th><th>${T('عمر البيانات', 'Data lifetime')}</th></tr></thead><tbody>${a.conflicts.slice(0, 10).map(c => c.rows.map((r, i) => `<tr>${i === 0 ? `<td rowspan="${c.rows.length}" dir="ltr" class="mono">${esc(String(c.asset).slice(0, 40))}</td>` : ''}<td>${esc(r.src)}</td><td>${esc((M.report.SRCT[r.status] || ['—', '—', '#666'])[I()])}</td><td>${esc((M.report.PRN[r.pr] || M.report.PRN.none)[I()])}</td><td>${esc(r.life)} ${T('سنة', 'y')}</td></tr>`).join('')).join('')}</tbody></table></div>${a.conflicts.length > 10 ? `<p class="small muted">${T('أول 10 من ' + a.conflicts.length + '.', 'First 10 of ' + a.conflicts.length + '.')}</p>` : ''}<p class="small muted">${T('العدد الكلي للتعارضات: ' + a.conflicts.length + '. لا تدخل في أي دمج، وتبقى ظاهرة حتى تصحّحها.', 'Total conflicts: ' + a.conflicts.length + '. They are not merged into anything and stay visible until you correct them.')}</p></div>`;
    }
    h += `<div class="box"><h3>${T('خطة الهجرة المختصرة', 'Migration plan summary')}</h3>${a.plan.length ? a.plan.map(p => bar(`${p.pr} · ${p.assets} ${T('أصل', 'assets')}`, p.days, a.days || 1, '#F26A1B')).join('') + `<p class="muted small">${T('الأعمدة بأيام-فرد. المدة التقريبية: ', 'Bars in person-days. Rough duration: ')}${a.months} ${T('شهر بفريق من ', 'month(s) with a team of ')}${a.st.team}.</p>` : `<p class="muted">${T('لا أصول تحتاج هجرة.', 'No assets need migration.')}</p>`}</div>`;
    h += a.issues.length ? `<div class="box"><h3>${T('ملاحظات على المدخلات', 'Input notices')}</h3>${a.issues.map(i => `<div class="alert ${i.level === 'error' ? 'err' : 'warn'} small"><b>${esc(i.src)}:</b> ${esc(errText(i.code))}</div>`).join('')}</div>` : '';
    h += `<div class="box"><h3>${T('آخر عمليات التحليل على هذا الجهاز', 'Recent scans on this device')}</h3>${H.length ? H.map(x => `<div class="small">${esc(x.t)} · ${x.total} ${T('أصل', 'assets')} · P0 ${x.P0} · P1 ${x.P1} · ${x.progress == null ? '—' : x.progress + '%'}</div>`).join('') : '—'}</div>`;
    h += a.list.some(g => g.status === 'vulnerable' && /rsa/i.test(g.text)) ? `<div class="box"><p class="small" style="margin:0">${T('وُجد RSA بين النتائج. جرّب المحاكي التعليمي لترى كيف تكسر خوارزمية Shor أرقام RSA الصغيرة (محاكاة لعبية وليست جهازًا كمّيًا).', 'RSA was found in your results. Try the educational simulator to see how Shor\'s algorithm breaks tiny RSA numbers (a toy simulation, not quantum hardware).')} <a href="quantum.html">${T('افتح المحاكي', 'Open the simulator')}</a></p></div>` : '';
    $('tp-dash').innerHTML = h;
    listenBox();
  }

  const COLS = [['text', 'الأصل', 'Asset'], ['type', 'النوع', 'Type'], ['cls', 'الفئة', 'Class'], ['src', 'المصدر', 'Source'], ['status', 'الخطورة', 'Severity'], ['life', 'عمر البيانات', 'Data lifetime'], ['pr', 'الأولوية', 'Priority'], ['mig', 'حالة الهجرة', 'Migration status']];
  const STORD = { weak: 0, vulnerable: 1, review: 2, ok: 3, hybrid: 4, pqc: 5 };
  function migStatus(g) { return { weak: ['مطلوب: استبدال فوري', 'Needed: replace now'], vulnerable: ['مطلوب: ترحيل لاحق', 'Needed: migrate'], review: ['مراجعة يدوية', 'Manual review'], ok: ['لا إجراء كمّي', 'No PQC action'], hybrid: ['جارٍ (هجين)', 'In progress (hybrid)'], pqc: ['منجز', 'Done'] }[g.status] || ['—', '—']; }
  function renderAssets() {
    const a = last, R = M.report;
    const opts = (arr, f) => arr.map(x => `<option value="${esc(x[0])}">${esc(x[I() + 1])}</option>`).join('');
    const srcs = Array.from(new Set(a.list.map(g => g.src)));
    $('tp-assets').innerHTML = `<div class="filters"><label class="f grow">${T('بحث', 'Search')}<input id="fq" type="search" placeholder="${T('اسم الأصل...', 'Asset name...')}"></label>
<label class="f">${T('الأولوية', 'Priority')}<select id="fp"><option value="">${T('الكل', 'All')}</option>${['P0', 'P1', 'P2', 'P3', 'R', 'M', 'none'].map(p => `<option value="${p}">${esc(R.PRN[p][I()])}</option>`).join('')}</select></label>
<label class="f">${T('الفئة', 'Class')}<select id="fc"><option value="">${T('الكل', 'All')}</option>${Object.keys(R.CLS).map(c => `<option value="${c}">${esc(R.CLS[c][I()])}</option>`).join('')}</select></label>
<label class="f">${T('المصدر', 'Source')}<select id="fs"><option value="">${T('الكل', 'All')}</option>${srcs.map(s => `<option value="${esc(s)}">${esc(s)}</option>`).join('')}</select></label></div>
<div class="muted small" id="fcount"></div><p class="muted small">${T('تحت كل أصل سطر يشرح الحكم: نوع الاستخدام وحجمه، والتهديد الكمّي، وحالة NIST مع مصدرها وتاريخ المنع، والبديل المقترح. لا تُذكر حالة لم تُقرأ من مصدرها.', 'Under every asset is one line explaining the judgement: the primitive and its size, the quantum threat, the NIST status with its citation and disallow date, and the concrete replacement. No status is stated that was not read from its source.')}</p><div class="tw"><table class="at"><thead><tr>${COLS.map(c => `<th data-k="${c[0]}" tabindex="0">${c[I() + 1]}</th>`).join('')}</tr></thead><tbody id="atb"></tbody></table></div>`;
    ['fq', 'fp', 'fc', 'fs'].forEach(id => $(id).oninput = drawRows);
    document.querySelectorAll('#tp-assets th').forEach(th => { const f = () => { sort = { k: th.dataset.k, d: sort.k === th.dataset.k ? -sort.d : 1 }; drawRows(); }; th.onclick = f; th.onkeydown = e => { if (e.key === 'Enter') f(); }; });
    drawRows();
  }
  function drawRows() {
    const a = last, R = M.report, q = $('fq').value.toLowerCase(), fp = $('fp').value, fc = $('fc').value, fs = $('fs').value;
    let rows = a.list.filter(g => (!q || g.text.toLowerCase().includes(q)) && (!fp || g.pr === fp) && (!fc || g.cls === fc) && (!fs || g.src === fs));
    const key = g => sort.k === 'pr' ? ['P0', 'P1', 'P2', 'P3', 'R', 'M', 'none'].indexOf(g.pr) : sort.k === 'status' ? STORD[g.status] : sort.k === 'mig' ? STORD[g.status] : sort.k === 'life' ? +g.life : String(g[sort.k] || '').toLowerCase();
    rows = rows.slice().sort((x, y) => { const p = key(x), q2 = key(y); return (p < q2 ? -1 : p > q2 ? 1 : 0) * sort.d; });
    $('fcount').textContent = rows.length + ' / ' + a.list.length;
    const lbl = i => esc(COLS[i][I() + 1]);
    const CE = [['config', 'إعداد', 'configuration setting'], ['library', 'تحديث مكتبة', 'library update'], ['vendor', 'إصدار من المورّد', 'vendor release'], ['hardware', 'استبدال عتاد', 'hardware change']];
    const ctxBox = g => {
      const k = g.text.toLowerCase().trim(), o = OV[k] || {};
      return `<div class="ctx" data-k="${esc(k)}"><span class="ctxh">${T('سياق الأصل (اختياري)', 'Per-asset context (optional)')}</span>
<label>${T('مدة السرية (سنة)', 'Confidentiality lifetime (years)')}<input type="number" min="0" max="100" inputmode="numeric" data-f="cl" value="${o.cl != null ? o.cl : ''}"></label>
<label>${T('مدة الثقة (سنة)', 'Trust lifetime (years)')}<input type="number" min="0" max="100" inputmode="numeric" data-f="tl" value="${o.tl != null ? o.tl : ''}"></label>
<label>${T('جهد التغيير', 'Change effort')}<select data-f="ce"><option value="">${T('غير محدد', 'Not set')}</option>${CE.map(x => `<option value="${x[0]}"${o.ce === x[0] ? ' selected' : ''}>${esc(T(x[1], x[2]))}</option>`).join('')}</select></label></div>`;
    };
    $('atb').innerHTML = rows.map(g => {
      const pill = arr => `<span class="pill" style="background:${arr[2]}">${esc(arr[I()])}</span>`;
      const editable = g.status === 'vulnerable' || g.status === 'weak';
      return `<tr><td data-l="${lbl(0)}" dir="ltr" class="mono">${esc(g.text)}${g.count > 1 ? ' ×' + g.count : ''}</td><td data-l="${lbl(1)}">${esc(g.type)}</td><td data-l="${lbl(2)}">${esc((R.CLS[g.cls] || [g.cls, g.cls])[I()])}</td><td data-l="${lbl(3)}">${esc(g.src)}</td><td data-l="${lbl(4)}">${pill(R.SRCT[g.status] || ['—', '—', '#666'])}</td><td data-l="${lbl(5)}">${esc(g.cl)} ${T('سنة', 'y')}</td><td data-l="${lbl(6)}">${pill(R.PRN[g.pr] || R.PRN.none)}</td><td data-l="${lbl(7)}">${esc(migStatus(g)[I()])}</td></tr>` + (() => {
        const w = M.algoinfo && M.algoinfo.why ? M.algoinfo.why(g.text, lang) : null;
        const why = g.prWhy ? `<div>${esc(g.prWhy[I()])}</div>` : '';
        const gain = g.gain ? `<div class="gain"><b>${T('إن سقط هذا الأصل:', 'If this asset falls:')}</b> ${esc((g.gain[I()] || []).join(' · '))}</div>` : '';
        const edit = editable ? ctxBox(g) : '';
        if (!w && !why && !gain && !edit) return '';
        return `<tr class="whyrow"><td colspan="8" class="small muted" style="padding-top:0;border-top:0">${w ? esc(w.text) + (w.cite ? ' — <a href="' + esc(w.cite.url) + '" target="_blank" rel="noopener noreferrer">' + esc(w.cite.label) + '</a>' : '') : ''}${why}${gain}${edit}</td></tr>`;
      })();
    }).join('') || `<tr><td>${T('لا نتائج.', 'No results.')}</td></tr>`;
    // Changing a context field re-runs the analysis so the order and the reason line follow it.
    document.querySelectorAll('#atb .ctx input, #atb .ctx select').forEach(el => {
      el.onchange = () => {
        const box = el.closest('.ctx'), k = box.dataset.k, f = el.dataset.f, o = OV[k] || {};
        if (f === 'ce') { if (el.value) o.ce = el.value; else delete o.ce; }
        else if (el.value === '') delete o[f];
        else { const v = Number(el.value); if (isFinite(v)) o[f] = Math.max(0, Math.min(100, v)); else delete o[f]; }
        if (Object.keys(o).length) OV[k] = o; else delete OV[k];
        last = M.analyze.analyze(settings()); renderAll(); syncRep();
      };
    });
  }

  // ---------- report ----------
  function syncRep() {
    document.querySelectorAll('.r1').forEach(b => b.classList.toggle('on', b.dataset.v === rlang));
    if (!last) { $('out').innerHTML = `<p class="muted">${T('شغّل التحليل لعرض التقرير.', 'Run the analysis to see the report.')}</p>`; return; }
    const d = today(), R = M.report.report;
    $('out').innerHTML = rlang === 'both' ? R(last, 'ar', d) + R(last, 'en', d) : R(last, rlang, d);
  }
  document.querySelectorAll('.r1').forEach(b => b.onclick = () => { rlang = b.dataset.v; syncRep(); });
  $('pr').onclick = () => { document.body.classList.add('printing'); window.print(); setTimeout(() => document.body.classList.remove('printing'), 500); };
  function dl(name, text, mime) { const b = new Blob([text], { type: mime }), u = URL.createObjectURL(b), x = document.createElement('a'); x.href = u; x.download = name; document.body.appendChild(x); x.click(); setTimeout(() => { URL.revokeObjectURL(u); x.remove(); }, 500); }
  $('xcsv').onclick = () => last && dl('tahsin-assets.csv', M.exporter.toCSV(last), 'text/csv;charset=utf-8');
  $('xjson').onclick = () => last && dl('tahsin-report.json', M.exporter.toJSON(last, today()), 'application/json');
  $('xexec').onclick = () => last && dl('tahsin-exec.html', M.report.exec(last, rlang === 'both' ? 'both' : rlang, today()), 'text/html;charset=utf-8');
  $('xcbom').onclick = () => last && dl('tahsin-cbom.json', M.exporter.toCBOM(last, today()), 'application/json');

  // ---------- solutions ----------
  function renderFix() {
    const a = last, g = M.solutions.relevant(a), ix = I();
    let h = `<p class="muted">${T('خطوات وأمثلة إعدادات للنتائج الموجودة في تحليلك فقط. جرّبها في بيئة اختبار قبل الإنتاج. الأمثلة نقاط بداية وليست إعدادًا مضمونًا لبيئتك.', 'Steps and config examples for the findings in your analysis only. Test in a staging environment first. Examples are starting points, not a guaranteed configuration for your environment.')}</p>`;
    h += g.length ? g.map((x, i) => `<details class="gd"${i === 0 ? ' open' : ''}><summary>${esc(x.title[ix])}</summary><ol>${x.steps.map(s => `<li>${esc(s[ix])}</li>`).join('')}</ol>${x.code.map(c => `<div class="codeh">${esc(c[0])}</div><pre class="code">${esc(c[1])}</pre>`).join('')}<div class="alert warn small">${esc(x.caveat[ix])}</div><p class="small"><b>${T('المصادر', 'Sources')}:</b> ${x.sources.map(u => `<a href="${esc(u)}" target="_blank" rel="noopener noreferrer" dir="ltr">${esc(u)}</a>`).join(' · ')}</p></details>`).join('') : `<div class="alert ok">${T('لا نتائج تحتاج دليل معالجة.', 'No findings need a remediation guide.')}</div>`;
    h += `<div class="cta2"><div><h3 style="margin:0 0 6px;color:#fff">${T('طلب استشارة', 'Request a consultation')}</h3><p>${T('يفتح نموذج طلب عامًّا على GitHub برسالة جاهزة تحوي أرقامًا مجمّعة فقط (بلا أسماء أصول). الطلبات على GitHub علنية، فراجع النص قبل الإرسال. لا يُرسل شيء حتى تضغط إرسال. لا أدّعي هنا وجود خبراء أو شهادات.', 'Opens a public GitHub issue form with a ready message holding aggregate numbers only (no asset names). GitHub issues are public, so review the text first. Nothing is sent until you submit. No claim of experts or certifications is made here.')}</p></div><a class="btn p" id="consult" href="${esc(M.solutions.mailto(a, lang, today()))}">${T('طلب استشارة', 'Request a consultation')}</a></div>`;
    $('tp-fix').innerHTML = h;
  }

  // ---------- history ----------
  function renderHist() {
    const H = M.history.load();
    $('tp-hist').innerHTML = `<div class="alert ok small">${T('يُحفظ السجل في متصفحك فقط (أرقام مجمّعة، بلا أسماء أصول). لا يُرسل إلى أي خادم.', 'History is stored in this browser only (aggregate numbers, no asset names). It is never sent to a server.')}</div>` +
      (H.length ? `<div class="hist">${H.map((x, i) => { const p = H[i + 1], dl2 = p ? x.atRisk - p.atRisk : null; return `<div class="hrow"><div><b>${esc(x.t)}</b>${x.org ? ' · ' + esc(x.org) : ''}<div class="small muted">${x.total} ${T('أصل', 'assets')} · P0 ${x.P0} · P1 ${x.P1} · ${T('تقدم', 'progress')} ${x.progress == null ? '—' : x.progress + '%'}</div></div><div>${dl2 == null ? '' : `<span class="delta ${dl2 > 0 ? 'up' : 'dn'}">${dl2 > 0 ? '+' : ''}${dl2} ${T('معرّض عن السابق', 'at-risk vs previous')}</span>`} <button type="button" class="btn s sm hd" data-i="${i}">${T('حذف', 'Delete')}</button></div></div>`; }).join('')}</div><p><button type="button" class="btn s sm" id="hclr">${T('مسح السجل كله', 'Clear all history')}</button></p>` : `<p class="muted">${T('لا سجل بعد.', 'No history yet.')}</p>`) +
      `<div class="box"><h3>${T('قارن بفحص سابق', 'Compare with a previous scan')}</h3><p class="small muted">${T('ارفع ملف JSON مصدَّرًا سابقًا من زر "تصدير JSON" لترى ما تغيّر بين الفحصين: أصول جديدة، أصول عولجت، وأولويات تغيّرت، مع تنبيه لأي P0/P1 جديد. المقارنة تتم هنا ولا يُرسل شيء.', 'Upload a JSON file previously exported with the "Export JSON" button to see what changed between scans: new assets, resolved assets and changed priorities, with an alert for any new P0/P1. The comparison happens here; nothing is sent.')}</p><input type="file" id="cmpf" accept="application/json,.json" aria-label="${T('ملف فحص سابق', 'Previous scan file')}"><div id="cmpout"></div></div>`;
    document.querySelectorAll('.hd').forEach(b => b.onclick = () => { M.history.remove(+b.dataset.i); renderHist(); if (last) renderDash(); });
    const c = $('hclr'); if (c) c.onclick = () => { M.history.clear(); renderHist(); if (last) renderDash(); };
    const cf = $('cmpf'); if (cf) cf.onchange = () => { const f = cf.files && cf.files[0]; if (!f) return; if (f.size > 5 * 1024 * 1024) { $('cmpout').innerHTML = `<div class="alert err small">${T('ملف التقرير أكبر من 5 ميغابايت.', 'The report file is over 5 MB.')}</div>`; return; } f.text().then(txt => { let j; try { j = JSON.parse(txt); } catch (e) { j = null; } renderCompare(j); }).catch(() => { $('cmpout').innerHTML = `<div class="alert err small">${T('تعذّرت قراءة الملف.', 'Could not read the file.')}</div>`; }); };
  }

  // ---------- scan comparison ----------
  function renderCompare(prev) {
    const out = $('cmpout'); if (!out) return;
    if (!last) { out.innerHTML = `<div class="alert warn small">${T('شغّل التحليل أولًا حتى توجد نتيجة حالية للمقارنة معها.', 'Run the analysis first so there is a current result to compare against.')}</div>`; return; }
    let d;
    try { d = M.compare.compare(prev, JSON.parse(M.exporter.toJSON(last, today()))); }
    catch (e) { out.innerHTML = `<div class="alert err small">${T('الملف ليس تقرير JSON مصدَّرًا من هذه الأداة (زر "تصدير JSON").', 'The file is not a JSON report exported from this tool (the "Export JSON" button).')}</div>`; return; }
    const dl = (a, b) => a == null || b == null ? '—' : (a === b ? '0' : (a - b > 0 ? '+' : '') + (a - b));
    let h = `<p class="small">${T('المجموع', 'Total')}: ${d.after.total == null ? '—' : d.after.total} (${dl(d.after.total, d.before.total)}) · ${T('معرّض/مكسور', 'At risk/broken')}: ${d.after.atRisk == null ? '—' : d.after.atRisk} (${dl(d.after.atRisk, d.before.atRisk)}) · P0: ${d.after.P0 == null ? '—' : d.after.P0} (${dl(d.after.P0, d.before.P0)}) · P1: ${d.after.P1 == null ? '—' : d.after.P1} (${dl(d.after.P1, d.before.P1)}) · ${T('التقدم', 'Progress')}: ${d.after.progress == null ? '—' : d.after.progress + '%'}${d.after.progress != null && d.before.progress != null ? ' (' + (d.after.progress - d.before.progress > 0 ? '+' : '') + (d.after.progress - d.before.progress) + ')' : ''}</p>`;
    if (d.alerts.length) h += `<div class="alert err small">${T('تنبيه: P0/P1 جديد منذ الفحص السابق', 'Alert: new P0/P1 since the previous scan')}: ${d.alerts.length}<ul>${d.alerts.slice(0, 20).map(a => `<li dir="ltr" class="mono">${esc(a.asset)}${a.source ? ' · ' + esc(a.source) : ''} (${esc(a.priority)})</li>`).join('')}${d.alerts.length > 20 ? `<li>${T('والمزيد...', 'and more...')}</li>` : ''}</ul></div>`;
    const table = (rows, cols, cells) => rows.length ? `<div class="tw"><table><thead><tr>${cols.map(c => `<th>${c}</th>`).join('')}</tr></thead><tbody>${rows.slice(0, 50).map(r => `<tr>${cells(r)}</tr>`).join('')}</tbody></table></div>${rows.length > 50 ? `<p class="small muted">${T('أول 50 صفًا من', 'First 50 rows of')} ${rows.length}</p>` : ''}` : `<p class="small muted">${T('لا شيء.', 'None.')}</p>`;
    h += `<h4>${T('أصول جديدة', 'New assets')} (${d.added.length})</h4>` + table(d.added, [T('الأصل', 'Asset'), T('المصدر', 'Source'), T('الأولوية', 'Priority')], r => `<td dir="ltr" class="mono">${esc(r.asset)}</td><td>${esc(r.source)}</td><td>${esc(r.priority)}</td>`);
    h += `<h4>${T('أصول لم تعد موجودة (عولجت أو أزيلت)', 'Assets no longer present (fixed or removed)')} (${d.resolved.length})</h4>` + table(d.resolved, [T('الأصل', 'Asset'), T('المصدر', 'Source')], r => `<td dir="ltr" class="mono">${esc(r.asset)}</td><td>${esc(r.source)}</td>`);
    h += `<h4>${T('تغيّرت حالتها أو أولويتها', 'Changed status or priority')} (${d.changed.length})</h4>` + table(d.changed, [T('الأصل', 'Asset'), T('الحالة', 'Status'), T('الأولوية', 'Priority')], r => `<td dir="ltr" class="mono">${esc(r.asset)}</td><td>${esc(r.fromStatus)} ← ${esc(r.toStatus)}</td><td>${esc(r.from)} ← ${esc(r.to)}</td>`);
    out.innerHTML = h;
  }

  // ---------- crypto-agility (roadmap 2.6: self-assessment, not an audit) ----------
  const agilAns = {}; // in-memory only: never saved, never sent
  function renderAgility() {
    const A = M.agility; if (!A || !$('tp-agil')) return;
    const ix = I();
    // Best-effort prefill from the current analysis; the user can override any answer.
    if (last && !Object.keys(agilAns).length) {
      if (last.items.some(i => /TLSv1\.3/.test(i.text))) agilAns.tls13 = 'yes';
      if (last.counts.total > 0) agilAns.inventory = 'partial';
    }
    const r = A.assess(agilAns), answered = Object.keys(agilAns).length;
    const col = { low: '#b3261e', medium: '#a68a00', high: '#2e7d32' }[r.grade];
    let h = `<div class="alert ok small">${T('تقييم ذاتي: هل يستطيع نظامك تبديل الخوارزمية بسرعة؟ أجب بالأسئلة؛ ليس تدقيقًا ولا شهادة، والإجابات تبقى في هذه الصفحة ولا تُحفظ ولا تُرسل.', 'A self-assessment: can your system swap algorithms quickly? Answer the questions; this is not an audit or a certification, and answers stay in this page and are never saved or sent.')}</div>`;
    h += A.QUESTIONS.map(q => `<div class="agq"><div class="agq-t"><b>${esc(q.q[ix])}</b><div class="small muted">${esc(q.help[ix])}</div></div><div class="agq-a">${A.ANSWERS.map(a => `<label><input type="radio" name="ag_${q.id}" value="${a}"${agilAns[q.id] === a ? ' checked' : ''}> ${A.ANSWER_TXT[a][ix]}</label>`).join('')}</div></div>`).join('');
    h += `<div class="agscore"><div class="tr big"><i style="width:${r.score}%;background:${col}"></i></div><b style="color:${col}">${r.score}/100</b> <span class="pill" style="background:${col}">${A.GRADE_TXT[r.grade][ix]}</span>${answered < r.total ? `<span class="small muted"> · ${T('أجب عن كل الأسئلة لاكتمال الدرجة', 'answer every question for a complete score')} (${answered}/${r.total})</span>` : ''}</div>`;
    if (answered && r.recs.length) h += `<div class="box"><h3>${T('التوصيات', 'Recommendations')}</h3><ol>${r.recs.map(x => `<li>${esc(x.rec[ix])}</li>`).join('')}</ol></div>`;
    $('tp-agil').innerHTML = h;
    A.QUESTIONS.forEach(q => document.querySelectorAll(`input[name="ag_${q.id}"]`).forEach(radio => radio.onchange = () => { agilAns[q.id] = radio.value; renderAgility(); }));
  }

  // ---------- tabs ----------
  document.querySelectorAll('#tabs button').forEach(b => b.onclick = () => {
    document.querySelectorAll('#tabs button').forEach(x => x.classList.toggle('on', x === b));
    document.querySelectorAll('.tp').forEach(p => p.classList.toggle('on', p.id === 'tp-' + b.dataset.t));
  });

  // ---------- regulation board ----------
  function renderReg() {
    const ix = I(), R = M.report.ST, row = (k, v) => `<tr><th>${k}</th><td>${v}</td></tr>`, pick = v => Array.isArray(v) ? v[ix] : (v || '—');
    const card = r => { const m = r.meta || {}, st = R[r.st];
      return `<details class="reg2"><summary><span><span class="pill" style="background:${st[2]}">${esc(st[ix])}</span></span><h3>${esc(r.name[ix])}</h3><span class="more">${T('التفاصيل والمصدر', 'Details and source')}</span></summary><div class="inner">
<p>${esc((r.scope || [''])[ix] || '')}</p>
<table class="meta"><tbody>${row(T('الجهة', 'Official body'), esc(pick(m.body)))}${row(T('الوثيقة', 'Document'), esc(pick(m.doc)))}${row(T('تاريخ النشر', 'Published'), esc(pick(m.published)))}${row(T('تاريخ السريان', 'Effective'), esc(pick(m.effective)))}${row(T('البند', 'Clause'), esc(pick(m.clause)))}${row(T('آخر تحقق', 'Last checked'), esc(m.verified || M.regs.CHECKED))}${row(T('وظيفة الأداة', 'What the tool does'), esc(pick(m.fn)))}</tbody></table>
${(r.facts || []).length ? `<b>${T('ما يقوله المصدر', 'What the source says')}</b><ul>${r.facts.map(f => `<li>${esc(f[ix])}</li>`).join('')}</ul>` : ''}
<b>${T('غير موثّق', 'Unverified')}</b><p><span class="unv">${T('تنبيه', 'Note')}</span>${esc((r.note || [''])[ix] || '')}</p>
${(r.tool || []).length ? `<b>${T('ماذا تغطي الأداة', 'Tool coverage')}</b><ul>${r.tool.map(f => `<li>${esc(f[ix])}</li>`).join('')}</ul>` : ''}
<p class="small"><b>${T('المصادر', 'Sources')}:</b> ${(r.urls || []).map(u => `<a href="${esc(u)}" target="_blank" rel="noopener noreferrer" dir="ltr">${esc(u.length > 70 ? u.slice(0, 70) + '…' : u)}</a>`).join('<br>') || '—'}</p></div></details>`; };
    $('regboard').innerHTML = M.regs.REG.concat([M.regs.NIST]).map(card).join('');
  }

  // ---------- init ----------
  $('lar').onclick = () => setLang('ar'); $('len').onclick = () => setLang('en');
  document.querySelectorAll('#go1').forEach(x => x.addEventListener('click', () => goStep(1)));
  S.push(newSrc()); renderJuris();
  setLang(lang, true); goStep(1);
  if (location.hash === '#sample') { loadSample(); runAnalysis(); }
  window.PQCUI = { setLang, runAnalysis, loadSample, get last() { return last; } };
})();
