// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Why an asset has the priority it has, in English and Arabic, from engine fields and nothing else.
//
// The rule this module obeys: if a fact is not in the analysis output, there is no sentence for it.
// No advice, no best practice, and never a claim about a rule that did not fire. Both languages are
// rendered from the same ordered fact list, so the two cannot carry different facts, and the numbers
// in the sentence are the numbers the table and the dashboard draw, not recomputed copies of them.
// This module never decides a priority: it reads one. (Distinct from M.equations.explain, which is
// the Shor/Grover arithmetic panel.)
//
// A clause is built as segments, not as one string: prose, and LTR runs (numbers, arithmetic, file
// names). The plain text joins them as they are; the HTML rendering isolates each LTR run in <bdi>,
// because inside an RTL sentence the bidi algorithm reorders "2036 = 2041 − 5" into the reverse and
// swaps the quotes around a Latin file name. No invisible control characters are added to the text:
// the isolation lives in the markup, so the CSV and the JSON stay plain.
(function (root) {
  const M = root.PQCM = root.PQCM || {};

  // Arabic names for the engine's rule ids. The English name is the engine's own rule.name, so the
  // English sentence cannot drift from the rule table in src/core.js.
  const AR = {
    rsa: 'RSA', ecc: 'ECC', dh: 'Diffie-Hellman', elgamal: 'ElGamal/ECIES', dsa: 'DSA',
    hmacmd5: 'HMAC-MD5', hmacsha1: 'HMAC-SHA1', hmacsha2: 'HMAC-SHA-2', md5: 'MD5/MD4/MD2', sha1: 'SHA-1', sshrsa: 'ssh-rsa (RSA/SHA-1)',
    sshdss: 'ssh-dss (DSA/SHA-1، 1024 بت)', jwtnone: 'JWT alg none', des3: '3DES',
    des: 'DES/RC4/Blowfish', tlsold: 'SSL/TLS 1.0-1.1', aes128: 'AES-128', aes: 'متماثل/تجزئة',
    tls: 'TLS 1.2/1.3', pqcpre: 'اسم سابق للمعيار (Kyber/Dilithium/SPHINCS+)',
    pqc: 'مقاوم للكمّي'
  };
  // The priority itself, one word. No advice: "fix this" is a recommendation, not a fact.
  const PR = {
    P0: ['الأعلى', 'highest'], P1: ['عالية', 'high'], P2: ['متوسطة', 'medium'], P3: ['منخفضة', 'low'],
    R: ['مراجعة يدوية', 'manual review'], M: ['لا إجراء الآن', 'no action now']
  };
  const CE = { config: ['إعداد', 'a configuration setting'], library: ['تحديث مكتبة', 'a library update'], vendor: ['إصدار من المورّد', 'a vendor release'], hardware: ['استبدال عتاد', 'a hardware change'] };
  const num = n => typeof n === 'number' && isFinite(n);

  // The engine's Mosca set, written exactly as src/analyze.js writes it (counts.atRisk): key
  // establishment or encryption assets that are vulnerable, or weak but not broken. A signature
  // asset is not in it, and neither is a broken symmetric or hash asset.
  const inMosca = g => (g.status === 'vulnerable' || (g.status === 'weak' && g.cls !== 'broken' && g.family === 'public-key')) && g.role !== 'sig';

  // Which engine fields produce a fact, in the order the explanation reads. `st` is the sanitised
  // settings the run used (a.st): Z, Y and now. Everything else is read from the asset row the
  // engine produced. An empty list is impossible: the priority itself is always a fact.
  function facts(g, st) {
    st = st || {};
    const f = [], sig = g.role === 'sig';
    f.push({ k: 'pr', pr: g.pr });
    const rules = g.rules || [];
    if (rules.length) f.push({ k: 'rules', rules: rules.map(r => ({ id: r.id, name: r.name })) });
    else f.push({ k: 'norules' });
    // Qualifiers the engine set on the row. Each one is a boolean or a number it wrote.
    if (g.weakRsa) f.push({ k: 'weakrsa', bits: g.weakRsa });
    if (g.weakFromPart) f.push({ k: 'part' });
    if (g.staticRsa) f.push({ k: 'staticrsa' });
    if (g.mixed) f.push({ k: 'mixed' });
    // The engine's own priority sentence, when it wrote one, quoted as it stands.
    if (g.prWhy && g.prWhy[0] && g.prWhy[1]) f.push({ k: 'why', ar: g.prWhy[0], en: g.prWhy[1] });
    // Which lifetime this arithmetic used, and where it came from: the per-asset field the user set,
    // or the data set's lifetime the ranking fell back to.
    const years = sig ? g.tl : g.cl, entered = sig ? (g.ctx && g.ctx.tl) : (g.ctx && g.ctx.cl);
    if (num(years)) f.push({ k: 'life', years, kind: sig ? 'trust' : 'data', from: entered ? 'user' : 'dataset', src: g.src });
    // Mosca arithmetic: the lifetime plus the migration time against Z.
    if (inMosca(g) && num(g.cl) && num(st.Y) && num(st.Z)) f.push({ k: 'mosca', cl: g.cl, Y: st.Y, Z: st.Z, sum: g.cl + st.Y, exposed: !!g.atRisk });
    // Exposure year and the migration deadline, only when the engine computed them.
    if (num(g.expYear) && num(g.expLife) && num(st.now) && num(st.Z)) f.push({ k: 'exposure', year: g.expYear, life: g.expLife, now: st.now, Z: st.Z, kind: sig ? 'trust' : 'secret' });
    if (num(g.expDeadline) && num(g.expYear) && num(st.Y)) f.push({ k: 'deadline', year: g.expDeadline, exp: g.expYear, Y: st.Y });
    if (num(g.startBy) && num(g.lt) && num(g.expDeadline)) f.push({ k: 'startby', year: g.startBy, dl: g.expDeadline, lt: g.lt });
    if (g.ctx && g.ctx.lt && num(g.lt) && !num(g.expDeadline)) f.push({ k: 'startby-none', lt: g.lt });
    if (num(g.days) && g.days > 0) f.push({ k: 'effort', days: g.days });
    if (g.ctx && g.ctx.ce && g.ce && CE[g.ce]) f.push({ k: 'ce', ce: g.ce });
    return f;
  }

  // Segments: { t: prose } or { ltr: run }. A clause is a list of them, so the same clause can be
  // printed as plain text and as markup without being written twice.
  const T = s => ({ t: s }), L = s => ({ ltr: s });

  function rawSegments(f, lang) {
    const ar = lang === 'ar';
    switch (f.k) {
      case 'pr': {
        const p = PR[f.pr];
        if (!p) return [T(ar ? 'الأولوية: ' : 'Priority: '), L('none'), T('.')];
        return [T(ar ? 'الأولوية ' : 'Priority '), L(f.pr), T(' (' + p[ar ? 0 : 1] + ').')];
      }
      case 'rules': {
        const names = f.rules.map(r => (ar && AR[r.id]) || r.name).join(ar ? '، ' : ', ');
        return [T(ar ? 'القواعد التي انطبقت: ' : 'Rules that fired: '), L(names), T('.')];
      }
      case 'norules': return [T(ar ? 'لم تنطبق أي قاعدة من قواعد المحرّك على هذا الاسم.' : 'No engine rule fired on this name.')];
      case 'weakrsa': return ar
        ? [T('الاسم يذكر مفتاح RSA بحجم '), L(f.bits), T(' بت، وقاعدة RSA في المحرّك تعاملها كضعيفة.')]
        : [T('The name states a '), L(f.bits), T("-bit RSA key, which the engine's RSA rule treats as weak.")];
      case 'part': return [T(ar ? 'مجموعة الشفرات تُرتَّب بأضعف مكوّن فيها.' : 'The cipher suite is ranked by its weakest component.')];
      case 'staticrsa': return [T(ar ? 'تبادل مفاتيح RSA ثابت، فلا سرية تقدمية: حركة مسجّلة اليوم تُقرأ إن كُسر المفتاح لاحقًا.' : 'Static RSA key transport, so no forward secrecy: traffic recorded today is readable if the key is broken later.')];
      case 'mixed': return [T(ar ? 'الاسم يحمل اسمًا كلاسيكيًا واسم PQC معًا، ولا يمكن تأكيد أنه بناء هجين حقيقي.' : 'The name carries both a classical and a PQC name, and cannot be confirmed as a real hybrid construct.')];
      case 'why': return [T(ar ? f.ar : f.en)];
      case 'life': {
        const what = f.kind === 'trust' ? (ar ? 'مدة الثقة' : 'Trust lifetime') : (ar ? 'عمر البيانات' : 'Data lifetime');
        if (f.from === 'user') return [T(ar ? what + ' في هذا الحساب: ' : what + ' in this arithmetic: '), L(f.years), T(ar ? ' سنة، أدخلته لهذا الأصل.' : ' years, entered for this asset.')];
        return [T(ar ? what + ' في هذا الحساب: ' : what + ' in this arithmetic: '), L(f.years), T(ar ? ' سنة، من مجموعة البيانات ' : ' years, from the data set '), L('«' + f.src + '»'), T('.')];
      }
      case 'mosca': {
        const sum = `${f.cl} + ${f.Y} = ${f.sum}`, z = `Z = ${f.Z}`;
        if (ar) return [T('المجموع '), L(sum), T(' مقابل '), L(z), T(': البيانات ' + (f.exposed ? 'معرّضة لخطر الجمع الآن والفك لاحقًا.' : 'غير معرّضة ضمن هذه الافتراضات.'))];
        return [T('The data lifetime plus the migration time is '), L(sum), T(' against '), L(z), T(': the data is ' + (f.exposed ? 'exposed to harvest-now-decrypt-later.' : 'not exposed under these assumptions.'))];
      }
      case 'exposure': {
        const subject = f.kind === 'trust' ? (ar ? 'التوقيعات التي يُنتجها هذا الأصل اليوم تبقى موثوقة' : 'signatures this asset makes today stay trusted') : (ar ? 'البيانات التي يحميها هذا الأصل اليوم تبقى سرية' : 'data this asset protects today stays secret');
        return [T(ar ? 'سنة التعرّض ' : 'Exposure year '), L(f.year), T(ar ? ': ' + subject + ' ' : ': ' + subject + ' for '), L(f.life), T(ar ? ' سنة، والحاسوب المفترض في ' : ' years, and the assumed machine is in '), L(`${f.now} + ${f.Z} = ${f.year}`), T('.')];
      }
      case 'deadline': return [T(ar ? 'الموعد النهائي للانتقال: ' : 'Migration deadline: '), L(`${f.year} = ${f.exp} − ${f.Y}`), T('.')];
      case 'startby': return [T(ar ? 'البدء بحلول: ' : 'Start by: '), L(`${f.year} = ${f.dl} − ${f.lt}`), T(ar ? ' (الموعد النهائي ناقص مهلة المورّد التي أدخلتها؛ لا تغيّر الترتيب).' : ' (the deadline minus the vendor lead time you entered; it does not change the rank).')];
      case 'startby-none': return [T(ar ? 'مهلة المورّد التي أدخلتها (' + f.lt + ' سنة) لم تُستعمل: لا موعد نهائي للانتقال لهذا الأصل بافتراضاتك الحالية (لا يبلغ تعرّضه السنة التي يصل فيها الحاسوب الكمّي)، فلا تاريخ بدء.' : 'The vendor lead time you entered (' + f.lt + ' years) was not used: under your current assumptions this asset has no migration deadline (its exposure does not reach the year the quantum computer is assumed to arrive), so there is no start-by date.')];
      case 'effort': return [T(ar ? 'تقدير الجهد: ' : 'Effort estimate: '), L(f.days), T(ar ? ' يوم-فرد.' : ' person-days.')];
      case 'ce': return [T(ar ? 'جهد التغيير الذي أدخلته: ' + CE[f.ce][0] + '.' : 'Change effort you entered: ' + CE[f.ce][1] + '.')];
      default: return [];
    }
  }

  // Arabic prose can carry a Latin run inside it ("ML-KEM-768 (FIPS 203) لتبادل المفاتيح"). Left as one
  // RTL string, bidi moves the bracket and the reader sees "(FIPS (203)". Each Latin run is pulled out as
  // its own LTR segment, so the rendering isolates it and the brackets stay where they were written.
  const LATIN_RUN = /\(?[A-Za-z][A-Za-z0-9().,+\/*=<>%_\-]*(?: [A-Za-z0-9().,+\/*=<>%_\-]+)*\)?/g;
  const isolate = s => {
    const out = []; let last = 0, m; LATIN_RUN.lastIndex = 0;
    while ((m = LATIN_RUN.exec(s))) { if (m.index > last) out.push(T(s.slice(last, m.index))); out.push(L(m[0])); last = m.index + m[0].length; }
    if (last < s.length) out.push(T(s.slice(last)));
    return out.length ? out : [T(s)];
  };
  function segments(f, lang) {
    const a = rawSegments(f, lang);
    if (lang !== 'ar') return a;
    const out = [];
    for (const s of a) { if (s.ltr != null) out.push(s); else out.push.apply(out, isolate(s.t)); }
    return out;
  }

  // Plain text: what the CSV, the JSON and the log get. No markup, no invisible characters.
  const clause = (f, lang) => segments(f, lang).map(s => (s.ltr != null ? s.ltr : s.t)).join('');
  const render = (fs, lang) => fs.map(f => clause(f, lang)).filter(Boolean).join(' ');

  // HTML: the same segments, with each LTR run isolated so an RTL sentence cannot reorder an equation
  // or swap the quotes around a Latin file name. The run is kept on one line for the same reason.
  const esc = s => (M.util && M.util.esc ? M.util.esc(s) : String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])));
  const segHtml = s => (s.ltr != null ? '<bdi dir="ltr" style="white-space:nowrap">' + esc(s.ltr) + '</bdi>' : esc(s.t));
  const html = (fs, lang) => fs.map(f => segments(f, lang).map(segHtml).join('')).filter(Boolean).join(' ');

  // The whole explanation, plus a short version for a collapsed row: the priority, the rules that
  // fired and the engine's own reason sentence.
  const SHORT = ['pr', 'rules', 'norules', 'why'];
  function asset(g, st) {
    const fs = facts(g, st), short = fs.filter(f => SHORT.indexOf(f.k) >= 0);
    return {
      facts: fs,
      en: render(fs, 'en'), ar: render(fs, 'ar'),
      htmlEn: html(fs, 'en'), htmlAr: html(fs, 'ar'),
      shortEn: render(short, 'en'), shortAr: render(short, 'ar'),
      shortHtmlEn: html(short, 'en'), shortHtmlAr: html(short, 'ar')
    };
  }

  M.explain = { asset, facts, segments, clause, render, html, inMosca, AR, PR };
})(typeof window !== 'undefined' ? window : globalThis);
