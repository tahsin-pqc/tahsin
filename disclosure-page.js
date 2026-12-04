// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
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
  $('bload').addEventListener('click', function () {
    var t = $('bin').value.trim();
    if (!t) { msg(bm, 'err', 'ألصق ملف الالتزام أو افتحه أولًا.', 'Paste the commitment bundle or open its file first.'); $('proofout').hidden = true; return; }
    loadBundle(t);
  });
  $('q').addEventListener('input', list); $('sel').addEventListener('change', showrec); $('mk').addEventListener('click', make);
  $('dlp').addEventListener('click', function () { if (st.proof) dl('tahsin-proof.json', JSON.stringify(st.proof, null, 2)); });
  $('cpp').addEventListener('click', function () { if (st.proof) copy(JSON.stringify(st.proof, null, 2), $('cpp')); });
  $('usep').addEventListener('click', function () { if (st.proof) { $('vproof').value = JSON.stringify(st.proof, null, 2); $('vroot').value = ''; $('vproof').scrollIntoView({ block: 'center' }); } });

  // ---- verifier ----
  function row(ok, ar, en) { return '<li class="' + (ok === true ? 'ok' : ok === false ? 'bad' : 'na') + '"><i aria-hidden="true">' + (ok === true ? '✓' : ok === false ? '✗' : '–') + '</i><span>' + B(ar, en) + '</span></li>'; }
  var last = null;
  function repDet(c) {
    if (!c.detail) return '';
    var d = String(c.detail);
    if (c.id === 'signature') return ' <span class="muted">' + (c.ok ? B('صالح', 'valid') : B('غير صالح', 'invalid')) + '</span>';
    if (/^\d+ field/.test(d)) return '';
    if (/^[0-9a-f.…]{6,}$/.test(d)) return ' <span class="muted" dir="ltr">' + esc(d) + '</span>';
    return '';
  }
  function repRow(c, t) {
    return '<li class="' + (c.ok === true ? 'ok' : c.ok === false ? 'bad' : 'na') + '"><i aria-hidden="true">' + (c.ok === true ? '✓' : c.ok === false ? '✗' : '–') + '</i><span>' + B(t[0], t[1]) + repDet(c) + '</span></li>';
  }
  async function verify() {
    var out = $('vout'), root = $('vroot').value.trim().toLowerCase(), proof, doc = null, rows = '', checks = [], hard = true, warn = false;
    var exp = $('vkid').value.trim().toLowerCase(), conf = !!($('vconf') && $('vconf').checked);
    function push(ok, ar, en, detail) { var c = { id: 'x', ok: ok, detail: detail || null }; checks.push(c); rows += repRow(c, [ar, en]); return c; }
    try { proof = JSON.parse($('vproof').value); } catch (e) { msg($('vmsg'), 'err', 'نص الدليل ليس JSON صالحًا.', 'The proof text is not valid JSON.'); out.hidden = true; return; }
    if ($('vdoc').value.trim()) { try { doc = JSON.parse($('vdoc').value); } catch (e) { msg($('vmsg'), 'err', 'الالتزام الموقّع ليس JSON صالحًا.', 'The signed commitment is not valid JSON.'); out.hidden = true; return; } }
    if (!/^[0-9a-f]{64}$/.test(root)) { msg($('vmsg'), 'err', 'أدخل الجذر المنشور: 64 خانة سداسية عشرية (0-9 وa-f).', 'Enter the published root: 64 hex characters (0-9, a-f).'); out.hidden = true; return; }
    $('vmsg').hidden = true;
    var r = await C.verifyProof(proof, root);
    if (r.reason === 'format') { msg($('vmsg'), 'err', 'هذا ليس دليلًا من نوع tahsin-proof/1.', 'This is not a tahsin-proof/1 proof.'); out.hidden = true; return; }
    var pathOk = r.ok === true;
    push(!!r.leaf, 'حُسبت بصمة الورقة من السجل المكشوف وملحه.', 'The leaf hash was computed from the disclosed record and its salt.');
    push(pathOk, pathOk ? 'مسار الإثبات مع العدد (' + proof.count + ') يعطي الجذر الذي أدخلته.' : 'مسار الإثبات مع العدد لا يعطي الجذر الذي أدخلته.', pathOk ? 'The proof path with the count (' + proof.count + ') reaches the root you entered.' : 'The proof path with the count does not reach the root you entered.');
    if (!pathOk) hard = false;
    // Where did the root come from? A proof carries its own root, so a prover can build a one-record
    // tree whose root they choose and "prove" anything. The root has to come from somewhere else.
    var vc = null;
    if (doc) { vc = await C.verifyCommitment(doc, { expectedKeyId: exp }); }
    var prov;
    if (doc && doc.root === root && vc && vc.ok) prov = 'document';
    else if (root === proof.root) prov = conf ? 'asserted' : 'self';
    else prov = doc ? 'mismatch' : (conf ? 'asserted' : 'self');
    if (prov === 'document') push(true, 'الجذر هو جذر الالتزام الموقّع المرفق، وتوقيعه صحيح.', 'The root is the root of the attached signed commitment, whose signature is valid.');
    else if (prov === 'self') { push(false, 'الجذر الذي أدخلته هو الجذر المكتوب داخل الدليل نفسه، ولم ترفق التزامًا موقّعًا ولم تؤكد مصدرًا مستقلًا. من يبني شجرة من سجل واحد يستطيع "إثبات" أي سجل بهذه الطريقة، فهذا يثبت الاتساق الداخلي فقط، لا أن السجل ضمن التزامك المنشور.', 'The root you entered is the root written inside the proof itself, with no signed commitment attached and no independent source confirmed. Anyone can build a one-record tree and "prove" any record that way, so this shows internal consistency only, not that the record is in your published commitment.'); warn = true; }
    else if (prov === 'mismatch') push(false, 'الجذر الذي أدخلته لا يساوي جذر الالتزام الموقّع المرفق.', 'The root you entered does not equal the root of the attached signed commitment.'), hard = false;
    else push(null, 'الجذر من مصدر مستقل حسب تأكيدك. هذه الصفحة لا تستطيع التحقق من مصدره.', 'The root came from an independent source, as you confirmed. This page cannot verify where it came from.');
    if (vc) {
      var want = { signature: ['توقيع الالتزام صحيح.', 'The commitment signature is valid.'], 'key-id': ['معرّف المفتاح يطابق المفتاح العام.', 'The key ID matches the public key.'], 'aggregates-consistent': ['الأعداد المنشورة متسقة مع العدد الكلي.', 'The published counts are consistent with the total.'] };
      Object.keys(want).forEach(function (id) { var c = vc.checks.filter(function (x) { return x.id === id; })[0]; if (c) { push(c.ok, want[id][0], want[id][1], c.detail); if (!c.ok) hard = false; } });
      var rm = doc.root === root; push(rm, 'جذر الالتزام يساوي الجذر الذي أدخلته.', 'The commitment root equals the root you entered.'); if (!rm) hard = false;
      var cm = doc.count === proof.count; push(cm, 'العدد في الالتزام (' + doc.count + ') يساوي العدد في الدليل (' + proof.count + ').', 'The count in the commitment (' + doc.count + ') equals the count in the proof (' + proof.count + ').'); if (!cm) hard = false;
      if (exp) push(vc.checks.filter(function (x) { return x.id === 'expected-key-id'; })[0].ok, 'معرّف المفتاح يطابق ما أدخلته.', 'The key ID matches the one you entered.');
      else push(null, 'لم تُدخل معرّف مفتاح متوقعًا، فالتوقيع يثبت وجود حامل مفتاح فقط، لا هويته.', 'You did not enter an expected key ID, so the signature shows only that some key holder signed, not who.');
    } else push(null, 'لم يُرفق التزام موقّع، فلم يُفحص أي توقيع.', 'No signed commitment was attached, so no signature was checked.');
    var state = (!hard || !pathOk) ? 'bad' : (warn ? 'warn' : 'ok');
    var verdict = state === 'ok'
      ? B('صالح: هذا السجل ضمن الشجرة التي جذرها هو ما أدخلته.', 'Valid: this record is in the tree whose root is the one you entered.')
      : state === 'warn'
        ? B('متسق مع نفسه فقط: لم يُثبت أن السجل ضمن التزام منشور. مرّر الجذر من مصدر مستقل أو أرفق الالتزام الموقّع.', 'Internally consistent only: this does not show the record is in a published commitment. Supply the root from an independent source, or attach the signed commitment.')
        : B('غير صالح: الدليل لا يصل إلى الجذر الذي أدخلته، أو أحد الفحوص فشل.', 'Not valid: the proof does not reach the root you entered, or a check failed.');
    var tr = '<table class="rank"><thead><tr><th>#</th><th>' + B('الشقيق', 'Sibling') + '</th><th>' + B('الجهة', 'Side') + '</th><th>' + B('الناتج', 'Result') + '</th></tr></thead><tbody>';
    (r.steps || []).forEach(function (s, i) { tr += '<tr><td dir="ltr">' + (i + 1) + '</td><td dir="ltr" class="mono">' + s.sibling.slice(0, 16) + '…</td><td>' + B(s.side === 'left' ? 'يسار' : 'يمين', s.side) + '</td><td dir="ltr" class="mono">' + s.hash.slice(0, 16) + '…</td></tr>'; });
    tr += '</tbody></table>';
    // A failure establishes nothing, so neither the disclosed record nor the list of what this proof
    // establishes is printed after one: the checks and the verdict are, and nothing that reads as a
    // claim of what was proven.
    var failed = state === 'bad';
    var rec = failed ? '' : '<div class="recbox"><b>' + B('السجل المكشوف', 'The disclosed record') + '</b><pre class="code" dir="ltr">' + esc(JSON.stringify(proof.disclosed.record, null, 2)) + '</pre></div>';
    var establishes = failed
      ? '<p class="muted">' + B('لا يُعرض هنا السجل المكشوف ولا بيان بما يثبته الدليل: التحقق فشل، والفشل لا يثبت شيئًا. صحّح الجذر أو الدليل ثم أعد التحقق.', 'The disclosed record and any statement of what the proof establishes are not shown here: the check failed, and a failure establishes nothing. Correct the root or the proof and verify again.') + '</p>'
      : '<div class="twocols"><div><b>' + B('ما يثبته هذا الدليل', 'What this proof establishes') + '</b><ul><li>' + B('أن هذا السجل بالضبط، بملحه، هو أحد أوراق شجرة جذرها ما أدخلته.', 'That this exact record, with its salt, is one leaf of a tree whose root is the one you entered.') + '</li><li>' + B('أن العدد الكلي للسجلات في تلك الشجرة هو ' + proof.count + '.', 'That the tree holds ' + proof.count + ' records in total.') + '</li></ul></div>' +
      '<div><b>' + B('ما لا يثبته', 'What it does not establish') + '</b><ul><li>' + B('أن السجل صحيح أو حديث أو مملوك لمن أرسله.', 'That the record is true, current, or belongs to whoever sent it.') + '</li><li>' + B('أن القائمة كاملة: قد يكون هناك سجل آخر لم يُذكر.', 'That the list is complete: another record may exist that was never committed to.') + '</li><li>' + B('هوية الموقّع، إلا إذا قارنت معرّف المفتاح بقناة تثق بها.', 'The signer identity, unless you compared the key ID over a channel you trust.') + '</li><li>' + B('أن هذا الجذر هو الجذر المنشور، إلا إذا حصلت عليه من مصدر مستقل.', 'That this root is the published root, unless you got it from an independent source.') + '</li></ul></div></div>';
    out.innerHTML = '<div class="verdict ' + state + '">' + verdict + '</div>' +
      '<ul class="checks">' + rows + '</ul>' +
      '<div class="kpis"><div class="kpi"><span class="k">' + B('السجلات في الشجرة', 'Records in the tree') + '</span><b dir="ltr">' + esc(String(proof.count)) + '</b></div><div class="kpi"><span class="k">' + B('موضع السجل (0 = أول سجل)', 'Record position (0 = first record)') + '</span><b dir="ltr">' + esc(String(proof.index)) + '</b></div></div>' + rec +
      establishes +
      ((r.steps || []).length ? '<details class="gd"><summary>' + B('خطوات حساب المسار', 'Path steps') + '</summary><div class="tw ranks">' + tr + '</div></details>' : '') +
      '<div class="row"><button class="qb ghost" id="vreport" type="button">' + B('تنزيل تقرير التحقق (JSON)', 'Download the verification report (JSON)') + '</button></div>';
    out.hidden = false;
    last = { state: state, proof: proof, root: root, checks: checks, leaf: r.leaf, keyId: doc && doc.signature ? doc.signature.key_id : null, docRoot: doc ? doc.root : null, count: proof.count };
    var rp = $('vreport');
    if (rp) rp.addEventListener('click', function () {
      var rep = { tool: 'Tahsin', page: 'disclosure.html', kind: 'proof-verification-report', at: new Date().toISOString(), verdict: state === 'ok' ? 'valid' : state === 'warn' ? 'consistent-with-itself-only' : 'invalid',
        root_checked: root, proof_root: proof.root, commitment_root: doc ? doc.root : null, count: proof.count, index: proof.index,
        leaf_sha256: r.leaf || null, key_id: last.keyId, checks: checks,
        disclosed_record: state === 'bad' ? null : proof.disclosed.record,
        note: 'Checks made in a browser against a root the verifier supplied. Not a certification; does not establish that the record is true or that the signer is who they claim.' };
      dl('proof-verification-report.json', JSON.stringify(rep, null, 2));
    });
  }
  $('vgo').addEventListener('click', verify);
  $('vfile').addEventListener('change', function () { readFile($('vfile'), function (t) { if (t !== null) $('vproof').value = t; }); });
  $('vdfile').addEventListener('change', function () { readFile($('vdfile'), function (t) { if (t !== null) $('vdoc').value = t; }); });
  if (!window.crypto || !window.crypto.subtle) msg($('cryptoerr'), 'err', 'متصفحك لا يوفّر WebCrypto في هذا السياق (يلزم https أو localhost).', 'Your browser does not offer WebCrypto in this context (https or localhost is required).');
})();
