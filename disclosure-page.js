// Selective disclosure page logic. Runs only in the browser; no network, no storage.
(function () {
  var C = TahsinCommit, st = { tree: null, proof: null, bundleRoot: null };
  var bm = $('bmsg');

  async function loadBundle(text) {
    st.tree = null; $('pick').hidden = true; $('proofout').hidden = true;
    var b; try { b = JSON.parse(text); } catch (e) { msg(bm, 'err', 'الملف ليس JSON صالحًا.', 'That is not valid JSON.'); return; }
    msg(bm, 'ok', 'جارٍ إعادة حساب الشجرة…', 'Rebuilding the tree…');
    try { st.tree = await C.treeFromBundle(b); } catch (e) { msg(bm, 'err', 'هذا ليس ملف الالتزام الخاص (tahsin-commitment-private/1).', 'This is not a private commitment bundle (tahsin-commitment-private/1).'); return; }
    var same = st.tree.root === b.root;
    if (same) msg(bm, 'ok', 'أُعيد حساب الجذر من السجلات والأملاح وطابق الجذر المكتوب في الملف.', 'The root was recomputed from the records and salts and matches the root written in the file.');
    else { msg(bm, 'err', 'الجذر المحسوب لا يطابق الجذر المكتوب في الملف. الملف معدّل أو تالف. لا تُصدر منه أدلة.', 'The recomputed root does not match the root written in the file. The file was edited or damaged. Do not issue proofs from it.'); st.tree = null; return; }
    $('b_n').textContent = st.tree.count; $('b_root').textContent = st.tree.root; $('pick').hidden = false; list();
  }
  function label(r) { return Object.keys(r).slice(0, 3).map(function (k) { return r[k]; }).join(' · '); }
  function list() {
    if (!st.tree) return;
    var q = $('q').value.trim().toLowerCase(), sel = $('sel'), n = 0, h = '', more = false;
    st.tree.items.forEach(function (it, i) {
      var l = label(it.record); if (q && C.canonical(it.record).toLowerCase().indexOf(q) < 0) return;
      if (n >= 200) { more = true; return; } n++;
      h += '<option value="' + i + '">' + esc(l) + '</option>';
    });
    sel.innerHTML = h; $('lcount').innerHTML = more ? B('يُعرض أول 200. ضيّق البحث.', 'Showing the first 200. Narrow the search.') : B(n + ' نتيجة', n + ' matching');
    $('mk').disabled = !n; if (n) sel.selectedIndex = 0; showrec();
  }
  function showrec() { var v = $('sel').value; $('recshow').textContent = v === '' || !st.tree ? '' : JSON.stringify(st.tree.items[+v].record, null, 2); }
  async function make() {
    var i = +$('sel').value; if (!st.tree || isNaN(i)) return;
    var p = await C.makeProof(st.tree, i);
    var chk = await C.verifyProof(JSON.parse(JSON.stringify(p)), st.tree.root);
    if (!chk.ok) { msg($('pmsg'), 'err', 'فشل التحقق الذاتي من الدليل. لا تستخدمه.', 'The self-check of the proof failed. Do not use it.'); return; }
    st.proof = p; $('proofjson').value = JSON.stringify(p, null, 2); $('proofout').hidden = false; $('p_len').textContent = p.path.length; $('p_n').textContent = p.count;
    msg($('pmsg'), 'ok', 'الدليل جاهز، والتحقق الذاتي منه نجح. يكشف هذا السجل وحده.', 'The proof is ready and its self-check passed. It discloses this one record only.');
  }
  $('bfile').addEventListener('change', function () { readFile($('bfile'), function (t, e) { if (e) msg(bm, 'err', 'تعذّرت قراءة الملف.', 'Could not read the file.'); else { $('bin').value = t; loadBundle(t); } }); });
  $('bload').addEventListener('click', function () { if ($('bin').value.trim()) loadBundle($('bin').value); });
  $('q').addEventListener('input', list); $('sel').addEventListener('change', showrec); $('mk').addEventListener('click', make);
  $('dlp').addEventListener('click', function () { if (st.proof) dl('tahsin-proof.json', JSON.stringify(st.proof, null, 2)); });
  $('cpp').addEventListener('click', function () { if (st.proof) copy(JSON.stringify(st.proof, null, 2), $('cpp')); });
  $('usep').addEventListener('click', function () { if (st.proof) { $('vproof').value = JSON.stringify(st.proof, null, 2); $('vroot').value = ''; $('vproof').scrollIntoView({ block: 'center' }); } });

  // ---- verifier ----
  function row(ok, ar, en) { return '<li class="' + (ok === true ? 'ok' : ok === false ? 'bad' : 'na') + '"><i aria-hidden="true">' + (ok === true ? '✓' : ok === false ? '✗' : '–') + '</i><span>' + B(ar, en) + '</span></li>'; }
  async function verify() {
    var out = $('vout'), root = $('vroot').value.trim().toLowerCase(), proof, doc = null, rows = '', all = true, need = true;
    try { proof = JSON.parse($('vproof').value); } catch (e) { msg($('vmsg'), 'err', 'نص الدليل ليس JSON صالحًا.', 'The proof text is not valid JSON.'); out.hidden = true; return; }
    if ($('vdoc').value.trim()) { try { doc = JSON.parse($('vdoc').value); } catch (e) { msg($('vmsg'), 'err', 'الالتزام الموقّع ليس JSON صالحًا.', 'The signed commitment is not valid JSON.'); out.hidden = true; return; } }
    if (!/^[0-9a-f]{64}$/.test(root)) { msg($('vmsg'), 'err', 'أدخل الجذر المنشور: 64 خانة سداسية عشرية (0-9 وa-f).', 'Enter the published root: 64 hex characters (0-9, a-f).'); out.hidden = true; return; }
    $('vmsg').hidden = true;
    var r = await C.verifyProof(proof, root);
    if (r.reason === 'format') { msg($('vmsg'), 'err', 'هذا ليس دليلًا من نوع tahsin-proof/1.', 'This is not a tahsin-proof/1 proof.'); out.hidden = true; return; }
    var leafOk = !!r.leaf;
    rows += row(leafOk, 'حُسبت بصمة الورقة من السجل المكشوف وملحه.', 'The leaf hash was computed from the disclosed record and its salt.');
    var pathOk = r.ok === true;
    rows += row(pathOk, pathOk ? 'مسار الإثبات مع العدد (' + proof.count + ') يعطي الجذر الذي أدخلته.' : 'مسار الإثبات مع العدد لا يعطي الجذر الذي أدخلته.', pathOk ? 'The proof path, bound to the count (' + proof.count + '), gives the root you entered.' : 'The proof path, bound to the count, does not give the root you entered.');
    all = all && pathOk;
    if (doc) {
      var v = await C.verifySigned(doc);
      rows += row(v.ok, v.ok ? 'توقيع الالتزام صحيح لمفتاح معرّفه ' + v.keyId.slice(0, 16) + '…' : 'توقيع الالتزام غير صحيح.', v.ok ? 'The commitment signature is valid for the key with ID ' + v.keyId.slice(0, 16) + '…' : 'The commitment signature is not valid.');
      all = all && v.ok;
      var rm = doc.root === root; rows += row(rm, 'جذر الالتزام الموقّع يساوي الجذر الذي أدخلته.', 'The signed commitment root equals the root you entered.'); all = all && rm;
      var cm = doc.count === proof.count; rows += row(cm, 'عدد السجلات في الالتزام (' + doc.count + ') يساوي العدد في الدليل (' + proof.count + ').', 'The record count in the commitment (' + doc.count + ') equals the count in the proof (' + proof.count + ').'); all = all && cm;
      var exp = $('vkid').value.trim().toLowerCase();
      if (exp) { var km = v.keyId === exp; rows += row(km, 'معرّف المفتاح يطابق المعرّف الذي أدخلته.', 'The key ID matches the one you entered.'); all = all && km; }
      else rows += row(null, 'لم تُدخل معرّف مفتاح متوقعًا، فالتوقيع يثبت وجود حامل مفتاح فقط، لا هويته.', 'You did not enter an expected key ID, so the signature only shows that some key holder signed, not who.');
    } else rows += row(null, 'لم يُرفق التزام موقّع، فلم يُفحص توقيع.', 'No signed commitment was attached, so no signature was checked.');
    var tr = '<table class="rank"><thead><tr><th>#</th><th>' + B('الشقيق', 'Sibling') + '</th><th>' + B('الجهة', 'Side') + '</th><th>' + B('الناتج', 'Result') + '</th></tr></thead><tbody>';
    (r.steps || []).forEach(function (s, i) { tr += '<tr><td dir="ltr">' + (i + 1) + '</td><td dir="ltr" class="mono">' + s.sibling.slice(0, 16) + '…</td><td>' + B(s.side === 'left' ? 'يسار' : 'يمين', s.side) + '</td><td dir="ltr" class="mono">' + s.hash.slice(0, 16) + '…</td></tr>'; });
    tr += '</tbody></table>';
    var rec = '<div class="recbox"><b>' + B('السجل المكشوف', 'The disclosed record') + '</b><pre class="code" dir="ltr">' + esc(JSON.stringify(proof.disclosed.record, null, 2)) + '</pre></div>';
    out.innerHTML = '<div class="verdict ' + (all ? 'ok' : 'bad') + '">' + (all ? B('صالح: هذا السجل ضمن الشجرة التي جذرها هو ما أدخلته.', 'Valid: this record is in the tree whose root is the one you entered.') : B('غير صالح: لا يمكن الاعتماد على هذا الدليل مع هذا الجذر.', 'Not valid: this proof cannot be relied on with this root.')) + '</div><ul class="checks">' + rows + '</ul>' + rec +
      '<p class="muted">' + B('ما يعنيه هذا: السجل كان ضمن ما التُزم به. لا يعني أن السجل صحيح، ولا أن الالتزام كامل، ولا أن الجذر الذي أدخلته هو الجذر الصحيح. هذا الأخير عليك أن تتحقق منه من مصدر تثق به.', 'What this means: the record was among what was committed to. It does not mean the record is true, that the commitment is complete, or that the root you entered is the right one. You have to confirm that from a source you trust.') + '</p>' +
      ((r.steps || []).length ? '<details class="gd"><summary>' + B('خطوات حساب المسار', 'Path steps') + '</summary><div class="tw ranks">' + tr + '</div></details>' : '');
    out.hidden = false;
  }
  $('vgo').addEventListener('click', verify);
  $('vfile').addEventListener('change', function () { readFile($('vfile'), function (t) { if (t !== null) $('vproof').value = t; }); });
  $('vdfile').addEventListener('change', function () { readFile($('vdfile'), function (t) { if (t !== null) $('vdoc').value = t; }); });
  if (!window.crypto || !window.crypto.subtle) msg($('cryptoerr'), 'err', 'متصفحك لا يوفّر WebCrypto في هذا السياق (يلزم https أو localhost).', 'Your browser does not offer WebCrypto in this context (https or localhost is required).');
})();
