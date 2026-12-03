// Signed commitment page logic. Runs only in the browser; no network, no storage.
(function () {
  var C = TahsinCommit;
  var SAMPLE = 'asset,algorithm,priority,exposure_year\n' +
    'swift-gw-01.sample.test,SHA1-RSA,P1,2026\niso20022-edge.sample.test,RSA-2048,P1,2026\ncard-auth-02.sample.test,RSA-2048,P1,2027\n' +
    'fx-api.sample.test,ECDHE-P256,P2,2027\nledger-ssh-01.sample.test,SSH-RSA,P2,2027\nopenbanking-01.sample.test,ECDHE-P256,P2,2028\n' +
    'atm-switch.sample.test,ECDHE-P256,P3,2028\ntreasury-portal.sample.test,RSA-2048,P4,2029\nhr-portal.sample.test,ML-KEM-768,P4,2029\n' +
    'docs.sample.test,ML-KEM-768,P4,2029\nmail-gw.sample.test,ECDHE-P256,P3,2028\nbackup-vault.sample.test,RSA-2048,P3,2028';
  var st = { parsed: null, tree: null, sample: false, key: null, signed: null };
  var inp = $('inp'), status = $('pstat');
  var ERR = { empty: ['لا توجد سجلات بعد.', 'No records yet.'], json: ['JSON غير صالح.', 'That is not valid JSON.'], 'json-shape': ['يجب أن يكون JSON مصفوفة من الكائنات.', 'JSON must be an array of objects.'],
    'csv-header': ['يحتاج CSV إلى صف عناوين بأسماء فريدة وصف بيانات واحد على الأقل.', 'CSV needs a header row with unique names and at least one data row.'], 'too-many': ['أكثر من 50,000 سجل. قسّمها إلى عدة التزامات.', 'More than 50,000 records. Split them into several commitments.'] };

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
    var f = chosen(), g = C.aggregates(st.parsed.records, f);
    var s = C.statement({ root: st.tree.root, count: st.tree.count, fields: f, aggregates: g.counts, label: $('label').value.trim(), created: new Date().toISOString() });
    var doc = await C.sign(s, key), v = await C.verifySigned(JSON.parse(JSON.stringify(doc)));
    $('sign').disabled = false;
    if (!v.ok) { msg(out, 'err', 'فشل التحقق الذاتي من التوقيع. لا تستخدم هذا الملف.', 'The self-check of the signature failed. Do not use this file.'); return; }
    st.signed = doc; st.key = gen; $('keyin').value = '';
    $('signedjson').value = JSON.stringify(doc, null, 2); $('kid').textContent = doc.signature.key_id; $('signout').hidden = false;
    $('dlkey').hidden = !gen;
    msg(out, 'ok', 'وُقّع الالتزام والتحقق الذاتي نجح. حقل المفتاح فُرِّغ.', 'The commitment is signed and the self-check passed. The key field was cleared.');
  });
  $('dlc').addEventListener('click', function () { if (st.signed) dl('tahsin-commitment.json', JSON.stringify(st.signed, null, 2)); });
  $('cpc').addEventListener('click', function () { if (st.signed) copy(JSON.stringify(st.signed, null, 2), $('cpc')); });
  $('dlb').addEventListener('click', function () { if (st.tree) dl('tahsin-commitment-private.json', JSON.stringify(C.bundle(st.tree, $('label').value.trim()), null, 2)); });
  $('dlkey').addEventListener('click', function () { if (st.key) dl('tahsin-signing-key.pem', st.key.pem, 'application/x-pem-file'); });
  parse();
  if (!window.crypto || !window.crypto.subtle) msg($('cryptoerr'), 'err', 'متصفحك لا يوفّر WebCrypto في هذا السياق (يلزم https أو localhost).', 'Your browser does not offer WebCrypto in this context (https or localhost is required).');
})();
