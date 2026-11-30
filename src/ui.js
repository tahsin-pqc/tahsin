// Browser UI: stepper, files, tabs, dashboard, assets, solutions, history, regulation board, i18n.
(function () {
  const M = window.PQCM, $ = id => document.getElementById(id), esc = M.util.esc;
  const TITLE = ['تحصين | Tahsin: جاهزية التشفير المقاوم للكمّي للخليج ومصر', 'Tahsin | تحصين: post-quantum cryptography readiness for the Gulf and Egypt'];
  let lang = 'ar', rlang = 'ar', step = 1, last = null, S = [], sort = { k: 'pr', d: 1 }, sortInit = false;
  try { const v = localStorage.getItem('tahsin.lang'); if (v === 'ar' || v === 'en') lang = v; else lang = /^ar/i.test((navigator.languages && navigator.languages[0]) || navigator.language || '') ? 'ar' : 'en'; } catch (e) { lang = /^ar/i.test(navigator.language || '') ? 'ar' : 'en'; }
  rlang = lang;
  const T = (a, e) => lang === 'ar' ? a : e;
  const today = () => new Date().toISOString().slice(0, 10);
  const J = [['SA', 'السعودية', 'Saudi Arabia'], ['AE', 'الإمارات', 'UAE'], ['KW', 'الكويت', 'Kuwait'], ['QA', 'قطر', 'Qatar'], ['BH', 'البحرين', 'Bahrain'], ['OM', 'عُمان', 'Oman'], ['EG', 'مصر', 'Egypt']];
  const ERR = {
    'too-large': ['الملف أكبر من 2 ميغابايت.', 'File is larger than 2 MB.'], 'bad-type': ['نوع الملف غير مدعوم. استخدم JSON أو نصًا.', 'Unsupported file type. Use JSON or text.'], 'no-file': ['لا يوجد ملف.', 'No file.'],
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
    renderJuris(); renderSources(); renderReg(); renderHist(); if (last) renderAll(); if (!last) syncRep();
    setStatus(statusKey);
  }
  let statusKey = '';
  function setStatus(k, extra) { statusKey = k; const m = { '': '', ready: ['اكتمل التحليل.', 'Analysis complete.'], busy: ['جارٍ التحليل...', 'Analysing...'], none: ['أضف مصدرًا واحدًا على الأقل فيه نص.', 'Add at least one source with content.'] }[k]; $('status').textContent = m ? m[lang === 'ar' ? 0 : 1] : ''; }

  // ---------- tooltips ----------
  const tb = document.createElement('div'); tb.className = 'tipbox'; tb.setAttribute('role', 'tooltip'); document.body.appendChild(tb);
  function showTip(el) { tb.textContent = el.getAttribute(lang === 'ar' ? 'data-ar' : 'data-en'); tb.style.display = 'block'; const r = el.getBoundingClientRect(), w = tb.offsetWidth; let x = Math.min(Math.max(8, r.left + r.width / 2 - w / 2), innerWidth - w - 8); tb.style.left = x + 'px'; tb.style.top = Math.min(r.bottom + 8, innerHeight - tb.offsetHeight - 8) + 'px'; el.classList.add('open'); }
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
  function newSrc(label, text) { return { label: label || (T('مصدر ', 'Source ') + (S.length + 1)), text: text || '', life: 10, sens: 'high', impact: 'medium', longSig: false, note: '' }; }
  function renderSources() {
    const opt = (v, ar, en, cur) => `<option value="${v}"${cur === v ? ' selected' : ''}>${T(ar, en)}</option>`;
    $('srcs').innerHTML = S.map((s, i) => `<div class="src" data-i="${i}">
<div class="row"><label class="f grow">${T('اسم المصدر', 'Source name')}<input data-k="label" maxlength="120" value="${esc(s.label)}"></label><button type="button" class="btn s sm rm" aria-label="${T('حذف', 'Remove')}">✕</button></div>
${s.note ? `<div class="alert ok small">${esc(s.note)}</div>` : ''}
<label class="f">${T('المحتوى (CBOM JSON أو مخرجات ماسح أو قائمة)', 'Content (CBOM JSON, scanner output or a list)')}<textarea data-k="text" rows="5" placeholder="${T('الصق هنا...', 'Paste here...')}" spellcheck="false">${esc(s.text)}</textarea></label>
<div class="row"><label class="f">${T('عمر البيانات (سنوات)', 'Data lifetime (years)')}${tip('كم سنة يجب أن تبقى البيانات التي يحميها هذا المصدر سرّية. هذا هو X في معادلة موسكا.', 'How many years the data protected by this source must stay secret. This is X in the Mosca inequality.')}<input data-k="life" type="number" min="0" max="100" value="${esc(s.life)}"></label>
<label class="f">${T('حساسية البيانات', 'Data sensitivity')}<select data-k="sens">${opt('high', 'عالية', 'High', s.sens)}${opt('medium', 'متوسطة', 'Medium', s.sens)}${opt('low', 'منخفضة', 'Low', s.sens)}</select></label>
<label class="f">${T('الأثر على الأعمال', 'Business impact')}${tip('الأثر إذا انكشفت هذه البيانات. الأثر العالي يرفع أولوية تبادل المفاتيح درجة واحدة.', 'Impact if this data were exposed. High impact raises key-exchange priority one level.')}<select data-k="impact">${opt('high', 'عالٍ', 'High', s.impact)}${opt('medium', 'متوسط', 'Medium', s.impact)}${opt('low', 'منخفض', 'Low', s.impact)}</select></label></div>
<label class="chk"><input type="checkbox" data-k="longSig"${s.longSig ? ' checked' : ''}> ${T('توقيعات طويلة العمر (برمجيات أو وثائق أو شهادات جذر)', 'Long-lived signatures (firmware, documents, root certificates)')}</label></div>`).join('');
    document.querySelectorAll('#srcs .src').forEach(el => {
      const i = +el.dataset.i;
      el.querySelector('.rm').onclick = () => { S.splice(i, 1); renderSources(); };
      el.querySelectorAll('[data-k]').forEach(c => c.oninput = c.onchange = () => { S[i][c.dataset.k] = c.type === 'checkbox' ? c.checked : c.value; });
    });
  }
  $('add').onclick = () => { if (S.length >= 10) return showErr(['too-many']); S.push(newSrc()); renderSources(); };
  function showErr(codes, name) { $('errs').innerHTML = codes.map(c => `<div class="alert err">${name ? '<b>' + esc(name) + ':</b> ' : ''}${esc(errText(c))}</div>`).join(''); }
  function readFile(f) {
    const c = M.parsers.checkFile(f); if (c) return Promise.resolve({ err: c });
    return new Promise(res => { const r = new FileReader(); r.onload = () => res({ text: String(r.result) }); r.onerror = () => res({ err: 'read-fail' }); r.readAsText(f); });
  }
  async function addFiles(files) {
    $('errs').innerHTML = ''; const bad = [];
    for (const f of Array.from(files)) {
      if (S.length >= 10) { bad.push(['too-many', '']); break; }
      const r = await readFile(f); if (r.err) { bad.push([r.err, f.name]); continue; }
      const p = M.parsers.parseSource(r.text);
      if (p.errors.length) { p.errors.forEach(e => bad.push([e, f.name])); continue; }
      const s = newSrc(f.name.slice(0, 120), r.text); s.note = T('تمت قراءة ', 'Read ') + p.items.length + T(' أصل (' + p.mode + ')', ' assets (' + p.mode + ')') ; S.push(s);
      p.warnings.forEach(w => bad.push([w, f.name, 'warn']));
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
      sources: S.filter(s => s.text.trim()).map(s => ({ label: s.label, text: s.text, life: s.life, sens: s.sens, impact: s.impact, longSig: s.longSig })) };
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
  function renderAll() { renderDash(); renderAssets(); syncRep(); renderFix(); renderHist(); }
  function bar(label, n, tot, col) { const w = tot ? Math.round(100 * n / tot) : 0; return `<div class="hb"><span>${label}</span><div class="tr"><i style="width:${w}%;background:${col}"></i></div><b>${n}</b></div>`; }
  function renderDash() {
    const a = last, c = a.counts, R = M.report, H = M.history.load().slice(0, 5);
    const k = (v, l, col, tp) => `<div class="kpi"><b${col ? ` style="color:${col}"` : ''}>${v}</b><span>${l}${tp || ''}</span></div>`;
    let h = `<div class="kpis">${k(c.total, T('إجمالي الأصول', 'Total assets'))}${k(c.atRisk, T('معرّض أو مكسور', 'At risk or broken'), '#c2570c')}${k(c.P0, T('P0: مكسور اليوم', 'P0: broken today'), '#b3261e')}${k(c.P1, T('P1: عاجل', 'P1: urgent'), '#c2570c')}${k(a.progress == null ? '—' : a.progress + '%', T('التقدم نحو PQC', 'Progress toward PQC'), '', tip('(مقاوم + نصف الهجين) ÷ (ضعيف + مكسور + مقاوم + هجين). التشفير المتناظر وإصدار TLS 1.3 لا يُحتسبان جاهزية كمّية.', '(PQC + half of hybrid) ÷ (vulnerable + broken + PQC + hybrid). Symmetric crypto and the TLS 1.3 version are not counted as quantum-ready.'))}${k(LV[a.level][I()], T('مستوى الخطر', 'Risk level'), LVC[a.level])}${k(a.days + T(' يوم', ' d'), T('جهد تقديري (أيام-فرد)', 'Estimated effort (person-days)'))}</div>`;
    h += `<div class="two"><div class="box"><h3>${T('توزيع الأولويات', 'Priority distribution')}</h3>${bar(T('P0 الآن', 'P0 now'), c.P0, c.total, '#b3261e')}${bar(T('P1 عاجل', 'P1 urgent'), c.P1, c.total, '#c2570c')}${bar(T('P2 مخطط', 'P2 planned'), c.P2, c.total, '#a68a00')}${bar(T('P3 لاحقًا', 'P3 later'), c.P3, c.total, '#6b7685')}${bar(T('للمراجعة', 'Review'), c.R, c.total, '#8e6bbf')}${bar(T('PQC/هجين', 'PQC / hybrid'), c.pqc + c.hybrid, c.total, '#2e7d32')}</div>`;
    h += `<div class="box"><h3>${T('موسكا: ثلاثة سيناريوهات', 'Mosca: three scenarios')}${tip('X+Y>Z يعني أن البيانات قد تُسجَّل اليوم وتُفك لاحقًا. Z افتراض قابل للتعديل في الخطوة 2.', 'X+Y>Z means data could be recorded today and decrypted later. Z is an editable assumption in step 2.')}</h3>
<table class="mt"><thead><tr><th>${T('السيناريو', 'Scenario')}</th><th>Z</th><th>X+Y</th><th>${T('الحالة', 'Status')}</th></tr></thead><tbody>${a.mosca.scenarios.map(s => `<tr><td>${{ optimistic: T('متفائل', 'Optimistic'), central: T('مركزي', 'Central'), conservative: T('متحفظ', 'Conservative') }[s.id]}</td><td>${s.Z}</td><td>${s.maxX + a.mosca.Y}</td><td><b style="color:${s.flag ? '#b3261e' : '#2e7d32'}">${s.flag ? T('معرّض', 'Exposed') : T('ضمن الهامش', 'Within margin')}</b> <span class="small">(${s.exposed}/${s.total})</span></td></tr>`).join('')}</tbody></table><p class="muted small">${T('افتراضات وليست تنبؤات.', 'Assumptions, not forecasts.')}</p></div></div>`;
    h += `<div class="box"><h3>${T('خطة الهجرة المختصرة', 'Migration plan summary')}</h3>${a.plan.length ? a.plan.map(p => bar(`${p.pr} · ${p.assets} ${T('أصل', 'assets')}`, p.days, a.days || 1, '#F26A1B')).join('') + `<p class="muted small">${T('الأعمدة بأيام-فرد. المدة التقريبية: ', 'Bars in person-days. Rough duration: ')}${a.months} ${T('شهر بفريق من ', 'month(s) with a team of ')}${a.st.team}.</p>` : `<p class="muted">${T('لا أصول تحتاج هجرة.', 'No assets need migration.')}</p>`}</div>`;
    h += a.issues.length ? `<div class="box"><h3>${T('ملاحظات على المدخلات', 'Input notices')}</h3>${a.issues.map(i => `<div class="alert ${i.level === 'error' ? 'err' : 'warn'} small"><b>${esc(i.src)}:</b> ${esc(errText(i.code))}</div>`).join('')}</div>` : '';
    h += `<div class="box"><h3>${T('آخر عمليات التحليل على هذا الجهاز', 'Recent scans on this device')}</h3>${H.length ? H.map(x => `<div class="small">${esc(x.t)} · ${x.total} ${T('أصل', 'assets')} · P0 ${x.P0} · P1 ${x.P1} · ${x.progress == null ? '—' : x.progress + '%'}</div>`).join('') : '—'}</div>`;
    h += a.list.some(g => g.status === 'vulnerable' && /rsa/i.test(g.text)) ? `<div class="box"><p class="small" style="margin:0">${T('وُجد RSA بين النتائج. جرّب المحاكي التعليمي لترى كيف تكسر خوارزمية Shor أرقام RSA الصغيرة (محاكاة لعبية وليست جهازًا كمّيًا).', 'RSA was found in your results. Try the educational simulator to see how Shor\'s algorithm breaks tiny RSA numbers (a toy simulation, not quantum hardware).')} <a href="quantum.html">${T('افتح المحاكي', 'Open the simulator')}</a></p></div>` : '';
    $('tp-dash').innerHTML = h;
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
<div class="muted small" id="fcount"></div><div class="tw"><table class="at"><thead><tr>${COLS.map(c => `<th data-k="${c[0]}" tabindex="0">${c[I() + 1]}</th>`).join('')}</tr></thead><tbody id="atb"></tbody></table></div>`;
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
    $('atb').innerHTML = rows.map(g => {
      const pill = arr => `<span class="pill" style="background:${arr[2]}">${esc(arr[I()])}</span>`;
      return `<tr><td data-l="${lbl(0)}" dir="ltr" class="mono">${esc(g.text)}${g.count > 1 ? ' ×' + g.count : ''}</td><td data-l="${lbl(1)}">${esc(g.type)}</td><td data-l="${lbl(2)}">${esc((R.CLS[g.cls] || [g.cls, g.cls])[I()])}</td><td data-l="${lbl(3)}">${esc(g.src)}</td><td data-l="${lbl(4)}">${pill(R.SRCT[g.status] || ['—', '—', '#666'])}</td><td data-l="${lbl(5)}">${esc(g.life)} ${T('سنة', 'y')}</td><td data-l="${lbl(6)}">${pill(R.PRN[g.pr] || R.PRN.none)}</td><td data-l="${lbl(7)}">${esc(migStatus(g)[I()])}</td></tr>`;
    }).join('') || `<tr><td>${T('لا نتائج.', 'No results.')}</td></tr>`;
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
      (H.length ? `<div class="hist">${H.map((x, i) => { const p = H[i + 1], dl2 = p ? x.atRisk - p.atRisk : null; return `<div class="hrow"><div><b>${esc(x.t)}</b>${x.org ? ' · ' + esc(x.org) : ''}<div class="small muted">${x.total} ${T('أصل', 'assets')} · P0 ${x.P0} · P1 ${x.P1} · ${T('تقدم', 'progress')} ${x.progress == null ? '—' : x.progress + '%'}</div></div><div>${dl2 == null ? '' : `<span class="delta ${dl2 > 0 ? 'up' : 'dn'}">${dl2 > 0 ? '+' : ''}${dl2} ${T('معرّض عن السابق', 'at-risk vs previous')}</span>`} <button type="button" class="btn s sm hd" data-i="${i}">${T('حذف', 'Delete')}</button></div></div>`; }).join('')}</div><p><button type="button" class="btn s sm" id="hclr">${T('مسح السجل كله', 'Clear all history')}</button></p>` : `<p class="muted">${T('لا سجل بعد.', 'No history yet.')}</p>`);
    document.querySelectorAll('.hd').forEach(b => b.onclick = () => { M.history.remove(+b.dataset.i); renderHist(); if (last) renderDash(); });
    const c = $('hclr'); if (c) c.onclick = () => { M.history.clear(); renderHist(); if (last) renderDash(); };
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
