// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Signed commitment page logic. Runs only in the browser; no network, no storage.
(function () {
  var C = TahsinCommit;
  var SAMPLE = 'asset,algorithm,priority,exposure_year\n' +
    'swift-gw-01.sample.test,SHA1-RSA,P1,2026\niso20022-edge.sample.test,RSA-2048,P1,2026\ncard-auth-02.sample.test,RSA-2048,P1,2027\n' +
    'fx-api.sample.test,ECDHE-P256,P2,2027\nledger-ssh-01.sample.test,SSH-RSA,P2,2027\nopenbanking-01.sample.test,ECDHE-P256,P2,2028\n' +
    'atm-switch.sample.test,ECDHE-P256,P3,2028\ntreasury-portal.sample.test,RSA-2048,P3,2029\nhr-portal.sample.test,ML-KEM-768,P3,2029\n' +
    'docs.sample.test,ML-KEM-768,P3,2029\nmail-gw.sample.test,ECDHE-P256,P3,2028\nbackup-vault.sample.test,RSA-2048,P3,2028';
  var st = { parsed: null, tree: null, sample: false, key: null, signed: null, pq: null };
  var inp = $('inp'), status = $('pstat');
  var ERR = { empty: ['لا توجد سجلات بعد.', 'No records yet.'], json: ['JSON غير صالح.', 'That is not valid JSON.'], 'json-shape': ['يجب أن يكون JSON مصفوفة من الكائنات.', 'JSON must be an array of objects.'],
    'csv-header': ['يحتاج CSV إلى صف عناوين بأسماء فريدة وصف بيانات واحد على الأقل.', 'CSV needs a header row with unique names and at least one data row.'], 'too-many': ['أكثر من ' + C.MAX_RECORDS.toLocaleString('en-US') + ' سجل. قسّمها إلى عدة التزامات.', 'More than ' + C.MAX_RECORDS.toLocaleString('en-US') + ' records. Split them into several commitments.'] };

  var FN = { algorithm: ['الخوارزمية', 'Algorithm'], priority: ['الأولوية', 'Priority'], status: ['الحالة', 'Status'], exposure_year: ['سنة التعرّض', 'Exposure year'], asset: ['الأصل', 'Asset'], type: ['النوع', 'Type'], owner: ['المالك', 'Owner'], system: ['النظام', 'System'] };
  function fname(k) { var f = FN[k.toLowerCase()]; return f ? B(f[0], f[1]) + ' <span class="muted" dir="ltr">(' + esc(k) + ')</span>' : '<span dir="ltr">' + esc(k) + '</span>'; }
  function invalidateSigned() { st.signed = null; $('signout').hidden = true; }
  function parse(fromUser) {
    var r = C.parseRecords(inp.value); st.parsed = r; st.tree = null; $('treecard').hidden = true; $('signcard').hidden = true; invalidateSigned();
    $('build').disabled = true; $('fields').innerHTML = '';
    if (r.error) { if (r.error === 'empty') { if (fromUser) msg(status, 'err', 'لا توجد سجلات في هذا الملف. أضف أصلًا واحدًا على الأقل ثم أعد التحميل.', 'This file has no records. Add at least one asset, then load it again.'); else status.hidden = true; } else msg(status, 'err', ERR[r.error][0], ERR[r.error][1]); return; }
    var ar = r.records.length + ' سجل جاهز', en = r.records.length + ' records ready';
    if (r.dropped.duplicate || r.dropped.empty) { ar += ' (حُذف ' + r.dropped.duplicate + ' مكرر و' + r.dropped.empty + ' فارغ)'; en += ' (' + r.dropped.duplicate + ' duplicate and ' + r.dropped.empty + ' empty dropped)'; }
    msg(status, 'ok', ar + '.', en + '.');
    if (!r.records.length) return;
    $('build').disabled = false;
    var h = '';
    r.fields.forEach(function (f) {
      var d = new Set(r.records.map(function (x) { return String(x[f]); })).size;
      if (d > 20 || d >= r.records.length && r.records.length > 1) return;
      var on = /^(priority|algorithm|status)$/i.test(f) ? ' checked' : '';
      h += '<label class="chk"><input type="checkbox" data-f="' + esc(f) + '"' + on + '> ' + fname(f) + ' <span class="muted">(' + d + ')</span></label>';
    });
    $('fields').innerHTML = h || '<span class="muted">' + B('لا يوجد حقل مناسب للتجميع. سيُنشر العدد الكلي فقط.', 'No field is suitable for counting. Only the total will be published.') + '</span>';
  }
  function chosen() { return [].slice.call(document.querySelectorAll('#fields input:checked')).map(function (c) { return c.dataset.f; }); }
  function renderAgg() {
    if (!st.tree) return;
    var f = chosen(), g = C.aggregates(st.parsed.records, f), h = '';
    f.forEach(function (k) {
      h += '<div class="aggt"><b>' + fname(k) + '</b><div class="tw ranks"><table class="rank"><thead><tr><th>' + B('القيمة', 'Value') + '</th><th>' + B('العدد', 'Count') + '</th></tr></thead><tbody>';
      Object.keys(g.counts[k]).forEach(function (v) { h += '<tr><td dir="ltr">' + esc(v) + '</td><td dir="ltr">' + g.counts[k][v] + '</td></tr>'; });
      h += '</tbody></table></div></div>';
    });
    $('agg').innerHTML = h || '<p class="muted">' + B('لن يُنشر سوى العدد الكلي.', 'Only the total count will be published.') + '</p>';
    $('small').hidden = !g.small;
  }
  async function build() {
    var b = $('build'); b.disabled = true; invalidateSigned();
    msg(status, 'ok', 'جارٍ بناء الشجرة…', 'Building the tree…');
    try {
      st.tree = await C.build(st.parsed.records);
    } catch (e) { msg(status, 'err', 'تعذّر البناء: ' + e.message, 'Could not build: ' + e.message); b.disabled = false; return; }
    b.disabled = false; parse_keep();
    $('k_n').textContent = st.tree.count; $('k_h').textContent = C.height(st.tree.count); $('root').textContent = st.tree.root;
    $('treecard').hidden = false; $('signcard').hidden = false; renderAgg();
    $('treecard').scrollIntoView({ behavior: 'smooth', block: 'start' });
  }
  function parse_keep() { msg(status, 'ok', st.tree.count + ' سجل جاهز.', st.tree.count + ' records ready.'); }

  inp.addEventListener('input', function () { st.sample = false; $('samplenote').hidden = true; parse(true); });
  $('file').addEventListener('change', function () {
    readFile($('file'), function (t, e) { if (e) { msg(status, 'err', 'تعذّرت قراءة الملف.', 'Could not read the file.'); return; } inp.value = t; st.sample = false; $('samplenote').hidden = true; parse(true); });
  });
  $('sample').addEventListener('click', function () { inp.value = SAMPLE; st.sample = true; $('samplenote').hidden = false; $('label').value = 'SAMPLE, not a real inventory'; parse(true); });
  $('build').addEventListener('click', build);
  $('fields').addEventListener('change', function () { renderAgg(); invalidateSigned(); });
  $('label').addEventListener('input', invalidateSigned);
  document.querySelectorAll('input[name=km]').forEach(function (r) { r.addEventListener('change', function () { $('own').hidden = document.querySelector('input[name=km]:checked').value !== 'own'; }); });

  $('sign').addEventListener('click', async function () {
    var out = $('signmsg'), mode = document.querySelector('input[name=km]:checked').value, key, gen = null;
    $('sign').disabled = true;
    try {
      if (mode === 'gen') { gen = await C.generateKey(); key = gen; }
      else { key = await C.importPrivate($('keyin').value); }
    } catch (e) { msg(out, 'err', 'تعذّر قراءة المفتاح. المطلوب مفتاح EC P-256 خاص بصيغة PKCS#8 PEM أو JWK.', 'Could not read the key. It must be an EC P-256 private key as PKCS#8 PEM or JWK.'); $('sign').disabled = false; return; }
    var PQ = window.TahsinPQ && window.TahsinPQ.available() ? window.TahsinPQ : null, pqKey = null;
    if ($('pqon').checked) {
      if (!PQ) { msg(out, 'err', 'تعذّر تحميل شيفرة ML-DSA في هذه الصفحة، فلا يمكن إضافة التوقيع المقاوم للكمّ. أعد تحميل الصفحة أو أزل علامة التوقيع المقاوم للكمّ.', 'The ML-DSA code did not load in this page, so the post-quantum signature cannot be added. Reload the page, or clear the post-quantum checkbox.'); $('sign').disabled = false; return; }
      try { pqKey = PQ.keygen(); } catch (e) { msg(out, 'err', 'تعذّر توليد مفتاح ML-DSA في هذا المتصفح.', 'Could not generate an ML-DSA key in this browser.'); $('sign').disabled = false; return; }
    }
    var f = chosen(), g = C.aggregates(st.parsed.records, f);
    var s = C.statement({ root: st.tree.root, count: st.tree.count, fields: f, aggregates: g.counts, label: $('label').value.trim(), created: new Date().toISOString() });
    var doc = await C.sign(s, key, pqKey), v = await C.verifySigned(JSON.parse(JSON.stringify(doc)));
    $('sign').disabled = false;
    if (!v.ok) { msg(out, 'err', 'فشل التحقق الذاتي من التوقيع. لا تستخدم هذا الملف.', 'The self-check of the signature failed. Do not use this file.'); return; }
    st.signed = doc; st.key = gen; st.pq = doc.signature_pq ? pqKey : null; $('keyin').value = '';
    $('signedjson').value = JSON.stringify(doc, null, 2); $('kid').textContent = doc.signature.key_id; $('signout').hidden = false;
    $('dlkey').hidden = !gen;
    if ($('kuse')) $('kuse').hidden = false;
    $('pqout').hidden = !doc.signature_pq; if (doc.signature_pq) $('pqkid').textContent = doc.signature_pq.key_id;
    msg(out, 'ok', doc.signature_pq ? 'وُقّع الالتزام بتوقيعين، ECDSA وML-DSA-65، والتحقق الذاتي منهما نجح. حقل المفتاح فُرِّغ.' : 'وُقّع الالتزام بـECDSA والتحقق الذاتي نجح. حقل المفتاح فُرِّغ.',
      doc.signature_pq ? 'The commitment carries two signatures, ECDSA and ML-DSA-65, and both passed the self-check. The key field was cleared.' : 'The commitment is signed with ECDSA and the self-check passed. The key field was cleared.');
  });
  $('dlc').addEventListener('click', function () { if (st.signed) dl('tahsin-commitment.json', JSON.stringify(st.signed, null, 2)); });
  $('cpc').addEventListener('click', function () { if (st.signed) copy(JSON.stringify(st.signed, null, 2), $('cpc')); });
  $('dlb').addEventListener('click', function () { if (st.tree) dl('tahsin-commitment-private.json', JSON.stringify(C.bundle(st.tree, $('label').value.trim()), null, 2)); });
  $('dlkey').addEventListener('click', function () { if (st.key) dl('tahsin-signing-key.pem', st.key.pem, 'application/x-pem-file'); });

  // ---- 4 · check a signed commitment on its own (what a recipient does) ----
  var kst = { doc: null, result: null };
  var CHK = {
    'json-object': ['الملف كائن JSON', 'The file is a JSON object'],
    format: ['النوع tahsin-commitment/1', 'Type is tahsin-commitment/1'],
    root: ['الجذر 64 خانة سداسية', 'Root is 64 hex characters'],
    count: ['عدد السجلات صحيح', 'Record count is a valid number'],
    created: ['التاريخ مقروء', 'The date parses'],
    label: ['التسمية نص قصير', 'Label is a short string'],
    'aggregate-fields': ['حقول التجميع سليمة', 'Aggregate fields are sound'],
    'aggregates-consistent': ['مجموع كل حقل يساوي عدد السجلات', 'Each field sums to the record count'],
    'signature-shape': ['شكل التوقيع والمفتاح صحيح', 'Signature and key have the right shape'],
    'key-id': ['معرّف المفتاح يطابق المفتاح العام', 'Key ID matches the public key'],
    signature: ['التوقيع صحيح على هذه البايتات', 'Signature is valid over these bytes'],
    'signature-pq': ['توقيع ML-DSA-65 صحيح على البايتات نفسها', 'The ML-DSA-65 signature is valid over the same bytes'],
    'signer-key-id': ['المعرّف الموقّع يطابق المفتاح', 'The signed key ID matches the key'],
    'expected-key-id': ['يطابق المعرّف الذي أدخلته', 'Matches the key ID you entered'],
    'pq-present': ['التوقيع ما بعد الكمي المذكور في الالتزام موجود', 'The post-quantum signature the commitment names is present']
  };
  function dlBin(name, u8, mime) {
    var a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([u8], { type: mime || 'application/octet-stream' }));
    a.download = name; document.body.appendChild(a); a.click(); a.remove(); setTimeout(function () { URL.revokeObjectURL(a.href); }, 4000);
  }
  function kdet(c) {
    if (!c.detail) return '';
    if (c.id === 'count') return ' <span class="muted">' + B(c.detail + ' سجل', c.detail + ' records') + '</span>';
    if (c.id === 'label') return ' <span class="muted">' + B(c.detail.replace(' chars', ' حرفًا'), c.detail) + '</span>';
    if (c.id === 'signature') return ' <span class="muted">' + (c.ok ? B('صالح', 'valid') : B('غير صالح', 'invalid')) + '</span>';
    if (c.id === 'format' || c.id === 'aggregates-consistent' || c.id === 'aggregate-fields') return '';
    return ' <span class="muted" dir="ltr">' + esc(c.detail) + '</span>';
  }
  function krow(c) {
    var t = CHK[c.id] || [c.id, c.id];
    return '<li class="' + (c.ok ? 'ok' : 'bad') + '"><i aria-hidden="true">' + (c.ok ? '✓' : '✗') + '</i><span>' + B(t[0], t[1]) + kdet(c) + '</span></li>';
  }
  async function kcheck() {
    var raw = $('kdoc').value.trim(), out = $('kout'), m = $('kmsg');
    if (!raw) { msg(m, 'err', 'ألصق الالتزام الموقّع أو افتح ملفه أولًا.', 'Paste a signed commitment or open its file first.'); out.hidden = true; return; }
    var doc; try { doc = JSON.parse(raw); } catch (e) { msg(m, 'err', 'هذا ليس JSON صالحًا.', 'That is not valid JSON.'); out.hidden = true; return; }
    m.hidden = true;
    var r = await C.verifyCommitment(doc, { expectedKeyId: $('kkid').value.trim().toLowerCase() });
    kst.doc = doc; kst.result = r;
    var fmt = r.checks.filter(function (c) { return c.id === 'format'; })[0];
    if (fmt && !fmt.ok) { msg(m, 'err', 'هذا ليس التزامًا موقّعًا بالنوع tahsin-commitment/1. إن كان دليلًا، فافحصه في <a href="disclosure.html">الإفصاح الانتقائي</a>.', 'This is not a signed commitment of type tahsin-commitment/1. If it is a proof, check it in <a href="disclosure.html">Selective disclosure</a>.'); out.hidden = true; return; }
    var ok = r.ok, fails = r.checks.filter(function (c) { return !c.ok; });
    // A stripped post-quantum signature gets its own verdict sentence. The generic "N checks failed" line is
    // what let this case read as a minor mismatch: the interesting fact is that the file says it was signed
    // post-quantum and no such signature is there.
    var stripped = fails.some(function (c) { return c.id === 'pq-present'; });
    var h = '<div class="verdict ' + (ok ? 'ok' : 'bad') + '">' + (ok
      ? B('صالح: التوقيع يطابق هذه البايتات وهذا المفتاح، والأعداد متسقة مع العدد الكلي.', 'Valid: the signature matches these bytes and this key, and the counts are consistent with the total.')
      : (stripped
        ? B('غير صالح: الالتزام يذكر معرّف موقّع ما بعد كمي، لكن الملف لا يحمل توقيع ML-DSA-65. التوقيع ما بعد الكمي أُزيل بعد التوقيع. لا تعتمد هذا الملف.', 'Not valid: the commitment names a post-quantum signer key, but the file carries no ML-DSA-65 signature. The post-quantum signature was removed after signing. Do not rely on this file.')
        : B('غير صالح: ' + fails.length + ' فحصًا لم ينجح. لا تعتمد هذا الملف.', 'Not valid: ' + fails.length + ' check(s) failed. Do not rely on this file.'))) + '</div>';
    h += '<ul class="checks">' + r.checks.map(krow).join('') + '</ul>';
    if (r.smallGroups.length) h += '<div class="msg warn">' + B(r.smallGroups.length + ' مجموعة أقل من 3 سجلات في الأعداد المنشورة (' + esc(r.smallGroups.slice(0, 4).join(', ')) + (r.smallGroups.length > 4 ? '…' : '') + ')، وقد تدل على أصل بعينه.', r.smallGroups.length + ' group(s) under 3 records in the published counts (' + esc(r.smallGroups.slice(0, 4).join(', ')) + (r.smallGroups.length > 4 ? '...' : '') + '), which can point at one asset.') + '</div>';
    var s = doc.signature || {};
    h += '<div class="kpis"><div class="kpi"><span class="k">' + B('السجلات الملتزم بها', 'Records committed') + '</span><b dir="ltr">' + esc(String(doc.count == null ? '—' : doc.count)) + '</b></div>' +
      '<div class="kpi"><span class="k">' + B('تاريخ الالتزام (ساعة الجهاز)', 'Commitment date (device clock)') + '</span><b dir="ltr" style="font-size:1rem">' + esc(String(doc.created || '—')) + '</b></div></div>';
    h += '<b>' + B('الجذر', 'Root') + '</b><div class="hash" dir="ltr">' + esc(String(doc.root || '')) + '</div>';
    h += '<b>' + B('معرّف المفتاح', 'Key ID') + '</b><div class="hash" dir="ltr">' + esc(String(s.key_id || '')) + '</div>';
    if (doc.label) h += '<p class="muted">' + B('التسمية: ', 'Label: ') + esc(String(doc.label)) + '</p>';
    var aggs = doc.aggregates || {}, af = doc.aggregate_fields || [];
    if (af.length) {
      h += '<details class="gd"><summary>' + B('الأعداد المنشورة (' + af.length + ' حقل)', 'Published counts (' + af.length + ' ' + (af.length === 1 ? 'field' : 'fields') + ')') + '</summary><div class="tw ranks"><table class="rank"><thead><tr><th>' + B('الحقل', 'Field') + '</th><th>' + B('القيمة', 'Value') + '</th><th>' + B('العدد', 'Count') + '</th></tr></thead><tbody>';
      af.forEach(function (f) { Object.keys(aggs[f] || {}).forEach(function (v) { h += '<tr><td dir="ltr">' + esc(f) + '</td><td dir="ltr">' + esc(v) + '</td><td dir="ltr">' + esc(String(aggs[f][v])) + '</td></tr>'; }); });
      h += '</tbody></table></div></details>';
    }
    h += '<div class="twocols"><div><b>' + B('ما يثبته هذا الملف', 'What this file establishes') + '</b><ul><li>' + B('أن حامل هذا المفتاح وقّع هذه البايتات بالضبط.', 'That the holder of this key signed exactly these bytes.') + '</li><li>' + B('أن الجذر والعدد والأعداد المنشورة لم تُعدّل بعد التوقيع.', 'That the root, the count and the published counts were not altered after signing.') + '</li><li>' + B('أن مجموع كل حقل من الأعداد يساوي عدد السجلات.', 'That every published field sums to the record count.') + '</li></ul></div>' +
      '<div><b>' + B('ما لا يثبته', 'What it does not establish') + '</b><ul><li>' + B('من هو الموقّع: قارن معرّف المفتاح عبر قناة تثق بها.', 'Who the signer is: compare the key ID over a channel you trust.') + '</li><li>' + B('أن السجلات نفسها صحيحة أو كاملة أو حديثة.', 'That the underlying records are true, complete or current.') + '</li><li>' + B('متى وُقّع: التاريخ من ساعة جهاز الموقّع.', 'When it was signed: the date is the signer device clock.') + '</li><li>' + B('أن الجذر منشور علنًا: هذا الملف نفسه لا يثبت ذلك.', 'That the root is published: this file alone does not show that.') + '</li></ul></div></div>';
    // the exact signed bytes and the tools to check them without this page
    var bytes = r.bytes || '';
    var bytesHash = '';
    try { bytesHash = C.hex(await C.sha256(new TextEncoder().encode(bytes))); } catch (e) { bytesHash = ''; }
    h += '<b>' + B('البايتات الموقّعة بالضبط (UTF-8، مفاتيح مرتّبة)', 'The exact signed bytes (UTF-8, sorted keys)') + '</b><pre class="code" id="kbytes" dir="ltr">' + esc(bytes) + '</pre>';
    if (bytesHash) h += '<b>' + B('بصمة هذه البايتات (SHA-256)', 'Fingerprint of these bytes (SHA-256)') + '</b><div class="hash" dir="ltr" id="kbyteshash">' + esc(bytesHash) + '</div>';
    h += '<div class="row"><button class="qb ghost" id="kdlb" type="button">' + B('تنزيل البايتات', 'Download the bytes') + '</button><button class="qb ghost" id="kdls" type="button">' + B('تنزيل التوقيع (DER)', 'Download the signature (DER)') + '</button><button class="qb ghost" id="kdlp" type="button">' + B('تنزيل المفتاح العام (PEM)', 'Download the public key (PEM)') + '</button></div>';
    h += '<details class="gd"><summary>' + B('تحقق منها خارج هذه الصفحة', 'Check them outside this page') + '</summary><p class="muted">' + B('نزّل الملفات الثلاثة أعلاه ثم شغّل هذا الأمر. openssl يطبع Verified OK.', 'Download the three files above, then run this command. openssl prints Verified OK.') + '</p><pre class="code" dir="ltr">openssl dgst -sha256 -verify commitment.pub.pem\n  -signature commitment.sig.der commitment.signed-bytes.txt</pre><p class="muted">' + B('التوقيع محوّل هنا إلى DER لأن WebCrypto يُخرجه كـ r||s خام. البايتات هي JSON قانوني: مفاتيح مرتّبة وNFC.', 'The signature is converted to DER here because WebCrypto emits raw r||s. The bytes are canonical JSON: sorted keys and NFC.') + '</p></details>';
    h += '<div class="row"><button class="qb ghost" id="kreport" type="button">' + B('تنزيل تقرير التحقق (JSON)', 'Download the verification report (JSON)') + '</button></div>';
    out.innerHTML = h; out.hidden = false;
    $('kdlb').addEventListener('click', function () { dl('commitment.signed-bytes.txt', bytes, 'text/plain'); });
    $('kdls').addEventListener('click', function () { try { dlBin('commitment.sig.der', C.sigToDer(s.sig), 'application/pkix-cert'); } catch (e) { msg(m, 'err', 'تعذّر تحويل التوقيع إلى DER.', 'Could not convert the signature to DER.'); } });
    $('kdlp').addEventListener('click', function () { try { dl('commitment.pub.pem', C.pubToPem(s.public_key), 'application/x-pem-file'); } catch (e) { msg(m, 'err', 'المفتاح العام غير صالح.', 'The public key is not valid.'); } });
    $('kreport').addEventListener('click', function () {
      var rep = { tool: 'Tahsin', page: 'commitment.html', kind: 'commitment-verification-report', at: new Date().toISOString(), verdict: ok ? 'valid' : 'invalid',
        checks: r.checks, key_id: s.key_id || null, root: doc.root || null, count: doc.count == null ? null : doc.count, created: doc.created || null,
        label: doc.label || '', aggregate_fields: af, signed_bytes_sha256: bytesHash, small_groups: r.smallGroups,
        note: 'This report records checks made in a browser. It is not a certification and it does not establish who the signer is.' };
      dl('commitment-verification-report.json', JSON.stringify(rep, null, 2));
    });
    out.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }
  $('kgo').addEventListener('click', kcheck);
  $('kfile').addEventListener('change', function () { readFile($('kfile'), function (t, e) { if (e) { msg($('kmsg'), 'err', 'تعذّرت قراءة الملف.', 'Could not read the file.'); return; } $('kdoc').value = t; kcheck(); }); });
  $('kuse').addEventListener('click', function () { if (st.signed) { $('kdoc').value = JSON.stringify(st.signed, null, 2); kcheck(); } });

  $('dlpq').addEventListener('click', function () { if (st.pq) dl('tahsin-mldsa-key.json', JSON.stringify(window.TahsinPQ.keyFile(st.pq), null, 2)); });
  // The three files an outside verifier needs, byte for byte: the statement as signed, the raw signature,
  // and the public key as PEM. Nothing here is recomputed differently from what was signed.
  $('dlart').addEventListener('click', function () {
    if (!st.signed || !st.signed.signature_pq) return;
    var stmt = {}; Object.keys(st.signed).forEach(function (k) { if (k !== 'signature' && k !== 'signature_pq') stmt[k] = st.signed[k]; });
    var bytes = new TextEncoder().encode(C.canonical(stmt)), PQ = window.TahsinPQ;
    dlb('statement.bin', bytes, 'application/octet-stream');
    dlb('signature.bin', PQ.unb64(st.signed.signature_pq.sig), 'application/octet-stream');
    dl('public-key.pem', PQ.pem(PQ.unb64(st.signed.signature_pq.public_key)), 'application/x-pem-file');
  });
  parse();
  if (!window.crypto || !window.crypto.subtle) msg($('cryptoerr'), 'err', 'متصفحك لا يوفّر WebCrypto في هذا السياق (يلزم https أو localhost).', 'Your browser does not offer WebCrypto in this context (https or localhost is required).');
})();
