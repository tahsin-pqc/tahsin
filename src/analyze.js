// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Risk engine: roles, priority, Mosca scenarios, readiness, effort, migration plan.
(function (root) {
  const M = root.PQCM = root.PQCM || {};
  const P = M.core, { parseSource } = M.parsers, { num, cleanName, cleanWhere } = M.util;
  const VERSION = { engine: '0.5', rules: '2026-11-30' };

  // Usage role: from CBOM fields when present (roleHint), else guessed from the name.
  function roleFromName(text) {
    const t = String(text).toLowerCase().replace(/_/g, '-');
    if (/(ecdh|ffdh|(^|[^a-z])dhe?([^a-z]|$)|kem|kex|exchange|ecies|oaep)/.test(t)) return 'conf';
    // "sig" as a bare substring matched any name containing it: the TLS hybrid combiner
    // draft-ietf-tls-hybrid-design-13 was read as a signature because "design" contains "sig".
    if (/(with-?(rsa|ecdsa)|(^|[^a-z])sig|dsa|eddsa|ed25519|ed448|pss|cert)/.test(t)) return 'sig';
    if (/(encrypt|pke|rsaes)/.test(t)) return 'conf';
    return 'unknown';
  }
  // Weak (broken or deprecated) assets are not all P0. SHA-1 and 3DES/Blowfish depend on where they are used.
  // P0: MD5, DES, RC4, SSL/TLS 1.0-1.1, RSA below 2048, and SHA-1 or 3DES in signatures, certificates, TLS suites or protocols.
  // P1: SHA-1 or 3DES where the use is unknown (confirm; it becomes P0 if it protects a signature or a TLS connection).
  // P3: HMAC-SHA1 (not collision-dependent). Rules: NIST SP 800-131A Rev.2, FIPS 198-1 (current HMAC standard; NIST has proposed withdrawing it in favour of SP 800-224, still an initial public draft), RFC 8996, Sweet32.
  function weakContext(it) {
    const ids = (it.rules || []).map(r => r.id), t = String(it.text).toLowerCase().replace(/_/g, '-');
    // HMAC-MD5: a MAC, deprecated not broken (RFC 6151). P3, authenticity, never P0.
    if (ids.includes('hmacmd5')) return { pr: 'P3', why: ['HMAC-MD5 رمز مصادقة رسالة. RFC 6151 يقول إن هجمات التصادم على MD5 لا تكسره وإن الاستبدال ليس عاجلًا: ما قد يكسبه المهاجم رسالة مزوّرة يقبلها الرمز، لا توقيعًا مزوّرًا، وهذا غير عملي اليوم.', 'HMAC-MD5 is a message authentication code. RFC 6151 says the MD5 collision attacks do not break it and that replacing it is not urgent: what an attacker could gain is a faked message the MAC accepts, not a forged signature, and that is not practical today.'] };
    // HMAC-SHA1: a MAC, not a signature. SHA-1's collision attacks do not break it the way they
    // break signatures, so the priority stays P3: deprecation and margin, not a demonstrated attack.
    if (ids.includes('hmacsha1')) return { pr: 'P3', why: ['HMAC-SHA1 رمز مصادقة رسالة لا توقيع: هجمات التصادم على SHA-1 لا تكسره كما تكسر التوقيعات، والانتقال إلى HMAC-SHA-256 للمهامش والتقادم لا لهجوم مُثبت.', 'HMAC-SHA1 is a message authentication code, not a signature: SHA-1\'s collision attacks do not break it the way they break signatures, and the move to HMAC-SHA-256 is about margin and deprecation, not a demonstrated attack.'] };
    if (it.weakRsa || ids.includes('md5') || ids.includes('tlsold')) return null;
    const soft3 = /(3des|tdea|triple|des-?ede|cbc3|blowfish)/.test(t), hard = ids.includes('des') && !soft3;
    if (hard || (ids.length && !ids.every(i => i === 'sha1' || i === 'des3' || (i === 'des' && soft3)))) return null;
    if (ids.includes('sha1') && /(hmac|hkdf|pbkdf|prf)/.test(t) && !/(with-?(rsa|ecdsa|dsa)|signature|tls-)/.test(t)) return { pr: 'P3', why: ['HMAC-SHA1 لا يعتمد على مقاومة التصادم وليس مكسورًا اليوم، لكن يُفضّل الانتقال إلى HMAC-SHA-256 عند الإمكان.', 'HMAC-SHA1 does not rely on collision resistance. It is not broken today, but move to HMAC-SHA-256 when convenient.'] };
    const strong = it.role === 'sig' || /(protocol|cipher|certificate)/.test(it.type || '') || /(tls-|ssl|cipher|suite|with-?(rsa|ecdsa|dsa)|signature|cert|-sha1?$|-sha-)/.test(t);
    if (strong) return { pr: 'P0', why: ['مستخدم في توقيع أو شهادة أو سياق TLS/تشفير حيث الضعف قابل للاستغلال اليوم.', 'Used in a signature, certificate or TLS/cipher context where the weakness is exploitable today.'] };
    return { pr: 'P1', why: ['سياق الاستخدام غير محدد. متقادم وليس مكسورًا في كل حال: تحقّق من مكان استخدامه. يصبح P0 إذا كان يحمي توقيعًا أو اتصال TLS.', 'Usage context is not stated. Deprecated, not broken everywhere: confirm where it is used. It becomes P0 if it protects a signature or a TLS connection.'] };
  }
  // The default assumptions live in one place (src/core.js DEFAULTS) so the tool, the dashboard and
  // the scan-diff page cannot show different Z for the same asset.
  const defaults = () => ({ Z: P.DEFAULTS.Z, Zopt: P.DEFAULTS.Zopt, Zcons: P.DEFAULTS.Zcons, Y: P.DEFAULTS.Y, team: P.DEFAULTS.team, rate: P.DEFAULTS.rate, units: Object.assign({}, P.DEFAULTS.units), org: '', juris: ['SA', 'AE'], sources: [] });
  function unitKey(it) { if (it.status === 'weak') return 'weak'; if (/protocol|cipher/.test(it.type)) return 'tls'; if (/certificate|key/.test(it.type)) return 'cert'; if (/algorithm/.test(it.type)) return 'code'; return 'other'; }
  // Stable key for the per-asset context: the asset text, lowercased and trimmed.
  const assetKey = text => String(text == null ? '' : text).toLowerCase().trim();
  const bump = pr => (pr === 'P2' || pr === 'P3') ? 'P' + (+pr[1] - 1) : pr;
  const lower = pr => (pr === 'P1' || pr === 'P2') ? 'P' + (+pr[1] + 1) : pr;

  function sanitize(s) {
    const d = defaults(), keys = Object.keys(d.units), u = Object.assign({}, d.units, (s && s.units) || {});
    const st = Object.assign(d, s || {});
    st.units = {}; keys.forEach(k => st.units[k] = num(u[k], 0, 365, 1));
    st.Y = num(st.Y, 0, 50, P.DEFAULTS.Y); st.Z = num(st.Z, 1, 100, P.DEFAULTS.Z); st.Zopt = num(st.Zopt, 1, 100, P.DEFAULTS.Zopt); st.Zcons = num(st.Zcons, 1, 100, P.DEFAULTS.Zcons);
    st.team = Math.round(num(st.team, 1, 1000, 2)); st.rate = num(st.rate, 0, 1e7, 0);
    st.daysPerMonth = Math.round(num(st.daysPerMonth, 1, 31, P.DEFAULTS.daysPerMonth));
    st.now = Math.round(num(st.now, 2000, 2200, new Date().getFullYear()));
    // The organisation name is free text the user types; strip bidi/control characters here too, or a
    // pasted name can reorder the header line of the report around it.
    st.org = cleanName(String(st.org || '')).slice(0, 120);
    st.juris = Array.isArray(st.juris) ? st.juris.map(String) : [];
    st.sources = Array.isArray(st.sources) ? st.sources : [];
    // Per-asset context the user sets in the results table: confidentiality lifetime, trust
    // lifetime and change effort, keyed by the lowercased asset text. Empty means the user did
    // not say; the ranking then falls back to the source-level lifetime and says so.
    const CE = ['config', 'library', 'vendor', 'hardware'], over = {}, raw = (s && s.over) || {};
    Object.keys(raw).forEach(k => {
      const v = raw[k] || {}, o = {}, cl = Number(v.cl), tl = Number(v.tl);
      if (v.cl !== '' && v.cl != null && isFinite(cl)) o.cl = num(cl, 0, 100, 0);
      if (v.tl !== '' && v.tl != null && isFinite(tl)) o.tl = num(tl, 0, 100, 0);
      if (CE.indexOf(v.ce) >= 0) o.ce = v.ce;
      const lt = Number(v.lt); if (v.lt !== '' && v.lt != null && isFinite(lt)) o.lt = num(lt, 0, 30, 0);
      if (Object.keys(o).length) over[String(k).toLowerCase()] = o;
    });
    st.over = over;
    return st;
  }

  // Root/intermediate CAs, code-signing and firmware keys: long issuance and replacement cycles.
  const CRIT = /(^|[^a-z])(root|intermediate|ca)([^a-z]|$)|code-?sign|authenticode|firmware|secure-?boot/;
  function analyze(settings) {
    const st = sanitize(settings);
    const MAX_TOTAL = 50000; // global cap across all sources (each source is also capped at 20,000)
    const all = [], issues = [], unparsed = [], covs = []; let nonCrypto = 0;
    const srcInfo = st.sources.map((s, si) => {
      const label = String(s.label || ('#' + (si + 1))).slice(0, 120);
      // items-mode: a source already parsed by the streaming reader (src/stream.js) carries
      // pre-parsed items instead of text, so huge line-oriented files never sit in memory.
      const ps = s.items ? { mode: s.mode || 'scan', items: s.items, warnings: s.warnings || [], errors: [], unparsed: [], nonCrypto: 0 } : parseSource(s.text || '');
      (ps.unparsed || []).forEach(u => { if (unparsed.length < 200) unparsed.push(Object.assign({ src: label }, u)); }); nonCrypto += ps.nonCrypto || 0;
      ps.errors.forEach(c => issues.push({ src: label, code: c, level: 'error' }));
      ps.warnings.forEach(c => { const iss = { src: label, code: c, level: 'warning' }; const n = ps.items && ps.items.skipped; if (c === 'key-material-skipped' && n) iss.n = n; if (c === 'lines-too-long') { iss.n = ps.skippedLines; iss.max = ps.longestLine; } issues.push(iss); });
      const lifeGiven = !(s.life == null || s.life === ''), life = num(s.life, 0, 100, 10), sens = ['high', 'medium', 'low'].includes(s.sens) ? s.sens : 'high', impact = ['high', 'medium', 'low'].includes(s.impact) ? s.impact : 'medium';
      let stripped = 0;
      const items = ps.items.map(i => {
        const text = cleanName(i.text), cname = cleanName(i.cname || '');
        const where = i.where ? cleanWhere(i.where) : '';
        if (text !== i.text || where !== (i.where || '')) stripped++;
        const c = P.classify(cname || text);
        // The role of a certificate is deliberately left as the name reads it, including "key exchange"
        // for a bare rsaEncryption. A certificate carries a public key that can be used for key transport
        // as well as for signatures, and a single certificate file does not say which; ranking it as key
        // exchange is the conservative reading, and the report says so under the asset.
        let role = i.roleHint || roleFromName(text);
        let roleSrc = i.roleHint ? 'cbom' : (role === 'unknown' ? 'unknown' : 'name');
        // A usage role (signature or key exchange) does not apply to a protocol, a hash or a
        // symmetric primitive, and saying "unknown" there hid findings behind a word that implied
        // the document had failed to say something it was never asked. "n/a" says the question does
        // not apply to this asset type; "unknown" stays for an asset whose use the document does not
        // state and where the rank depends on it.
        if (role === 'unknown') {
          const fam = (P.classify(text).family || '');
          if (i.type === 'protocol' || fam === 'hash' || fam === 'symmetric') { role = 'n/a'; roleSrc = 'none'; }
          else if (i.type === 'cipher suite') { role = 'conf'; roleSrc = 'suite'; }
        }
        const it = Object.assign({}, i, { text, where }, c, { src: label, life, sens, impact, longSig: !!s.longSig, role, roleSrc });
        const ov = st.over[assetKey(text)] || {};
        it.cl = ov.cl != null ? ov.cl : life;   // confidentiality lifetime used for ranking
        it.tl = ov.tl != null ? ov.tl : life;   // trust lifetime used for signatures
        it.ce = ov.ce || '';
        it.lt = ov.lt != null ? ov.lt : null;   // vendor or hardware lead time in years, user-entered; feeds start-by, never the rank
        it.ctx = { cl: ov.cl != null, tl: ov.tl != null, ce: !!ov.ce, lt: ov.lt != null };
        it.atRisk = it.cl + st.Y > st.Z;
        // A cipher suite is one asset. Its status and priority come from its weakest component (e.g. 3DES inside a suite makes the suite weak).
        if (it.type === 'cipher suite' || it.type === 'asset' || (it.type === 'certificate' && /with/i.test(it.text))) {
          const sv = { weak: 4, vulnerable: 3, review: 2, hybrid: 1, ok: 0, pqc: 0 };
          let worst = null; M.suites.expand(it.text).forEach(p => { const pc = P.classify(p[0]); if (pc.cls === 'broken' && (sv[pc.status] || 0) > (sv[it.status] || 0) && (!worst || sv[pc.status] > sv[worst.status])) worst = pc; });
          if (worst && worst.status === 'weak' && worst.cls === 'broken') { it.status = 'weak'; it.cls = worst.cls; it.rules = worst.rules; it.weakFromPart = true; }
        }
        let pr = 'none';
        if (it.status === 'weak') { pr = 'P0'; const w = weakContext(it); if (w) { pr = w.pr; it.prWhy = w.why; } }
        else if (it.status === 'vulnerable') {
          const ar = [], en = [], CEN = { config: ['إعداد', 'a configuration setting'], library: ['تحديث مكتبة', 'a library update'], vendor: ['إصدار من المورّد', 'a vendor release'], hardware: ['استبدال عتاد', 'a hardware change'] };
          const critInfra = CRIT.test(String(it.text || '').toLowerCase()) || /certificate/.test(it.type || '') && CRIT.test(String(it.cname || '').toLowerCase());
          if (role === 'sig') {
            pr = (it.longSig || critInfra) ? 'P2' : 'P3';
            if (critInfra) { ar.push('بنية ثقة حرجة (CA أو توقيع شيفرة أو فيرموير): دورة الإصدار والاستبدال هي القيد، فتبدأ مبكرًا وفق NIST IR 8547 §4.2'); en.push('critical trust infrastructure (CA, code-signing or firmware): the issuance and replacement cycle is the constraint, so it starts early per NIST IR 8547 §4.2'); }
          } else pr = it.atRisk ? 'P1' : 'P2';
          if (sens === 'low') pr = lower(pr);
          if (impact === 'high' && role !== 'sig') pr = bump(pr);
          if (role === 'sig' && it.ctx.tl) {
            pr = it.tl > st.Z ? 'P2' : 'P3';
            ar.push('مدة الثقة التي أدخلتها ' + it.tl + ' سنة مقابل Z=' + st.Z);
            en.push('the trust lifetime you entered is ' + it.tl + ' years against Z=' + st.Z);
          }
          if (role !== 'sig' && it.ctx.cl) {
            pr = it.cl + st.Y > st.Z ? 'P1' : 'P2';
            ar.push('مدة السرية التي أدخلتها ' + it.cl + ' سنة ومع Y=' + st.Y + ' ' + (it.cl + st.Y > st.Z ? 'تتجاوز' : 'لا تتجاوز') + ' Z=' + st.Z);
            en.push('the confidentiality lifetime you entered is ' + it.cl + ' years and with Y=' + st.Y + ' it ' + (it.cl + st.Y > st.Z ? 'exceeds' : 'stays within') + ' Z=' + st.Z);
          }
          if (it.ce === 'hardware' || it.ce === 'vendor') {
            pr = bump(pr);
            ar.push('جهد التغيير ' + CEN[it.ce][0] + '، فرفع الترتيب خطوة لأن المهلة أطول');
            en.push('the change effort is ' + CEN[it.ce][1] + ', so the priority moved one step earlier because the lead time is longer');
          } else if (it.ce === 'config') {
            pr = lower(pr);
            ar.push('جهد التغيير إعداد سريع، فنزل الترتيب خطوة');
            en.push('the change effort is a quick configuration setting, so the priority moved one step later');
          } else if (it.ce === 'library') {
            ar.push('جهد التغيير تحديث مكتبة، ولم يغيّر الترتيب');
            en.push('the change effort is a library update, which did not change the priority');
          }
          if (ar.length) it.prWhy = ['من مجموعة البيانات «' + label + '»: ' + ar.join('، ') + '.', 'From the data set "' + label + '": ' + en.join('; ') + '.'];
          else if (!it.ctx.cl && !it.ctx.tl && !it.ctx.ce) it.prWhy = ['الترتيب افتراضي: لم تُدخل مدة سرية أو مدة ثقة أو جهد تغيير لهذا الأصل، فاستُخدمت مدة مجموعة البيانات «' + label + '» ' + life + ' سنة ' + (lifeGiven ? 'التي أدخلتها لها' : '(الافتراضية، إذ لم تُدخل لها مدة)') + '. الترتيب عملي وليس حكمًا نهائيًا.', 'Default order: no confidentiality lifetime, trust lifetime or change effort was entered for this asset, so the data set "' + label + '" lifetime of ' + life + ' years was used (' + (lifeGiven ? 'the value you entered for that data set' : 'the default, because no lifetime was entered for it') + '). The position is a working order, not a verdict.'];
        } else if (it.status === 'review') pr = 'R';
        else if (it.status === 'pqc' || it.status === 'hybrid') pr = 'M';
        // A weak asset whose priority came straight from the rule (MD5, DES, TLS 1.0) used to show the
        // rule's general sentence with nothing saying it was general. It now says so, and says why no
        // lifetime or role could change the rank.
        if (it.status === 'weak' && !it.prWhy && (pr === 'P0' || pr === 'P1' || pr === 'P2' || pr === 'P3')) {
          const rn = (it.rules && it.rules[0] && it.rules[0].name) || it.text;
          it.prWhy = ['الترتيب من القاعدة نفسها: ' + rn + ' مكسورة أو متقادمة اليوم في أي استخدام، فلا تغيّر مدة السرية أو الثقة أو الدور هذا الترتيب. هذا سبب القاعدة لا سبب خاص بهذا الأصل.',
                      'Ranked by the rule itself: ' + rn + ' is broken or obsolete today in any use, so no confidentiality lifetime, trust lifetime or role changes the rank. This is the rule reason, not a fact about this asset.'];
          it.ruleReason = true;
        }
        if (it.status === 'vulnerable') {
          // Why the two roles start their exposure at different times. This is the attack model, not a jurisdiction's order:
          // a certificate whose use is unclear is read as key exchange, the conservative reading stated under the asset.
          const m = role === 'sig'
            ? ['التوقيع لا يتعرض للخطر إلا حين يستطيع مهاجم تزويره، فيبدأ تعرّضه عند وجود هذه القدرة ويستمر ما دام المفتاح يجب أن يبقى موثوقًا. الأمر التنفيذي 14412 ومذكرة OMB M-26-15 (تبادل المفاتيح بحلول 31 ديسمبر 2030 والتوقيعات بحلول 31 ديسمبر 2031 للأنظمة الاتحادية الأمريكية شديدة الحساسية) تعبير منشور واحد عن هذا الترتيب، ولا يلزمان جهة خليجية.', 'A signature is at risk only once an attacker can forge it, so its exposure starts when that capability exists and lasts as long as the key must stay trusted. EO 14412 and OMB M-26-15 (key establishment by 31 December 2030, signatures by 31 December 2031, for the most sensitive US federal systems) are one published expression of this ordering; neither binds a Gulf entity.']
            : ['حركة تبادل المفاتيح المسجَّلة يمكن فكها لاحقًا، فيبدأ تعرّضها يوم التقاطها. الأمر التنفيذي 14412 ومذكرة OMB M-26-15 (تبادل المفاتيح بحلول 31 ديسمبر 2030 والتوقيعات بحلول 31 ديسمبر 2031 للأنظمة الاتحادية الأمريكية شديدة الحساسية) تعبير منشور واحد عن هذا الترتيب، ولا يلزمان جهة خليجية.', 'Recorded key-exchange traffic can be decrypted later, so its exposure starts the day it is captured. EO 14412 and OMB M-26-15 (key establishment by 31 December 2030, signatures by 31 December 2031, for the most sensitive US federal systems) are one published expression of this ordering; neither binds a Gulf entity.'];
          it.prWhy = it.prWhy ? [it.prWhy[0] + ' ' + m[0], it.prWhy[1] + ' ' + m[1]] : m;
        }
        it.pr = pr; it.days = (it.status === 'weak' || it.status === 'vulnerable') ? st.units[unitKey(it)] : 0;
        // Exposure timeline: data protected by this asset and captured today is readable in the
        // year the machine is assumed to arrive (st.now + Z), but only if it is still secret then,
        // i.e. the confidentiality lifetime reaches past Z. Signatures use the trust lifetime the
        // same way. Z is the user's assumption, not a forecast.
        const lifeFor = role === 'sig' ? it.tl : it.cl;
        it.expLife = lifeFor;
        it.expYear = (it.status === 'vulnerable' || it.status === 'weak') && lifeFor + st.Y > st.Z ? st.now + st.Z : null;
        it.expDeadline = it.expYear ? it.expYear - st.Y : null;
        // Start-by: the migration deadline moved earlier by the lead time the user entered for this asset. It is a separate
        // date; the rank above does not use it. Empty when no lead time was entered (the deadline then stands alone).
        it.startBy = it.expDeadline && it.lt ? it.expDeadline - it.lt : null;
        // What an adversary gains if this asset falls, from the primitive and the role only.
        it.gain = M.impact ? M.impact.of(it) : null;
        // Composite cipher suites and signature algorithms split into components (src/suites.js,
        // ported from the reviewed tahsin-pro engine). Parts are display-only: scoring is unchanged.
        // CBOM 'algorithm' assets are excluded: a bare 'AES256-GCM' there is an algorithm, not a suite.
        if (it.type === 'cipher suite' || it.type === 'asset' || (it.type === 'certificate' && /with/i.test(it.text))) {
          const ps = M.suites.expand(it.text);
          if (ps.length > 1) it.parts = ps;
          if (ps.some(p => p[0] === 'RSA' && p[1] === 'kex')) it.staticRsa = true; // no forward secrecy: HNDL risk
        }
        // ---- what the document states, what the rule decides, and what is therefore unknown -----
        // Every fact below is read from the parsed item or the rule that fired. A fact the document
        // did not supply is recorded as missing, and a confidence is printed only when the facts that
        // carry it are all present.
        const sizeKnown = it.sizeKnown === true || (it.type === 'certificate' && /\d/.test(String(it.cname || '')));
        const facts = {
          role: roleSrc === 'cbom' ? 'document' : roleSrc === 'suite' ? 'suite-name' : roleSrc === 'name' ? 'guessed' : roleSrc === 'none' ? 'not-applicable' : 'not-stated',
          size: sizeKnown ? 'document' : (it.type === 'protocol' || it.type === 'cipher suite' ? 'not-applicable' : 'missing'),
          location: it.where ? 'document' : 'none',
          match: it.weakFromPart || (it.parts && it.parts.length > 1) ? 'part' : 'whole'
        };
        const ranked = it.pr === 'P0' || it.pr === 'P1' || it.pr === 'P2' || it.pr === 'P3';
        // The rank of a vulnerable key-exchange/encryption asset is decided by its data lifetime plus Y
        // against Z. When that lifetime is the data set default the user never set, the rank rests on an
        // assumption, and "every fact this score depends on is stated by the document" would be false.
        const lifetimeAssumed = it.status === 'vulnerable' && role !== 'sig' && !it.ctx.cl;
        const lifetimeFact = lifetimeAssumed
          ? 'the data lifetime that decides P1 against P2 is the data set default, not a value the document states or you entered'
          : it.status === 'weak'
            ? 'the rule, not a lifetime, decides this rank'
            : role === 'sig'
              ? (it.ctx.tl ? 'the trust lifetime that decides this rank is the value you entered' : 'the rank does not depend on a lifetime')
              : 'the data lifetime that decides this rank is the value you entered';
        const basis = [
          { document: 'the usage role is stated by the document', 'suite-name': 'the usage role comes from the suite name the document gives', guessed: 'the usage role was guessed from the asset name', 'not-stated': 'the document does not state how this asset is used', 'not-applicable': 'a usage role does not apply to this asset type' }[facts.role],
          { document: 'the document states the key or parameter size', missing: 'the document states no size', 'not-applicable': 'no size applies to this asset type' }[facts.size],
          { document: 'the document names the file, line or asset id', none: 'the document gives no location' }[facts.location],
          { whole: 'the rule matched the asset itself', part: 'the rule matched one part of a composite asset' }[facts.match]
        ];
        basis.push(lifetimeFact);
        let confidence;
        if (!ranked) {
          confidence = { level: null, facts, basis, code: it.status === 'review' ? 'no-rule' : 'not-ranked', note: it.status === 'review'
            ? 'No rule matched this asset, so nothing is scored and no confidence is claimed.'
            : 'This asset carries no priority, so there is no scored claim to be confident about.' };
        } else if (facts.location === 'none') {
          confidence = { level: 'low', facts, basis, code: 'no-location', note: 'The document gives no location for this asset, so this row cannot be traced back to it.' };
        } else if (facts.role === 'guessed' || facts.role === 'not-stated') {
          confidence = { level: 'low', facts, basis, code: facts.role === 'guessed' ? 'role-guessed' : 'role-not-stated', note: facts.role === 'guessed'
            ? 'The priority depends on a usage role guessed from the name; the document does not state the role.'
            : 'The priority depends on a usage role the document does not state; the ranking reads the asset as key exchange, the conservative reading.' };
        } else if (facts.size === 'missing') {
          confidence = { level: 'medium', facts, basis, code: 'no-size', note: 'The document gives no key size, so a size-dependent rule (an RSA key below 2048 bits, for example) cannot fire on this asset.' };
        } else if (facts.match === 'part' || facts.role === 'suite-name') {
          confidence = { level: 'medium', facts, basis, code: facts.match === 'part' ? 'composite' : 'suite-name', note: facts.match === 'part'
            ? 'The asset is a composite and the rule matched one of its parts; the other parts are scored separately.'
            : 'The role comes from the suite name rather than from a role field.' };
        } else if (lifetimeAssumed) {
          confidence = { level: 'medium', facts, basis, code: 'default-lifetime', note: 'The document states every fact about the asset, but the rank above turns on the data set\'s default lifetime, which neither the document nor you supplied. Enter the asset\'s real data lifetime to make this rank a stated fact.' };
        } else {
          confidence = { level: 'high', facts, basis, code: 'all-facts-stated', note: 'Every fact this score depends on is stated by the document.' };
        }
        it.confidence = confidence;
        it.facts = facts;
        const limits = [{ code: 'name-only', text: 'The classification is by algorithm name from the document; the tool did not verify that this asset is deployed or in use.' }];
        if (facts.role === 'guessed') limits.push({ code: 'role-guessed', text: 'The usage role was guessed from the asset name, not stated by the document.' });
        if (facts.role === 'not-stated') limits.push({ code: 'role-not-stated', text: 'The document does not state how this asset is used, so the rank assumes the conservative reading.' });
        if (facts.size === 'missing') limits.push({ code: 'no-size', text: 'The document states no key size, so a size-dependent rule could not fire here.' });
        if (facts.match === 'part') limits.push({ code: 'composite', text: 'This asset is a composite; the rule matched one of its parts.' });
        if (facts.location === 'none') limits.push({ code: 'no-location', text: 'The document gives no file, line or asset id for this asset.' });
        if (it.status === 'weak') limits.push({ code: 'rule-not-deployment', text: 'The rule marks the algorithm as broken in general, not this deployment of it.' });
        if (it.status === 'review') limits.push({ code: 'no-rule', text: 'No rule matched, so this asset is neither cleared nor ranked.' });
        it.limits = limits.slice(0, 4).map(l => l.text);
        it.limitCodes = limits.slice(0, 4).map(l => l.code);
        it.rationaleSource = it.ruleReason ? 'rule' : (it.prWhy ? 'asset' : (ranked ? 'rule' : 'none'));
        return it;
      });
      if (stripped) issues.push({ src: label, code: 'bidi-stripped', level: 'warning' });
      // Coverage is read per source, from the bytes that source actually carried, so the report can say
      // which questions this import answers and which it is silent about. Never inferred from the mode.
      covs.push(M.coverage.inspectSource({ text: s.text || '', items: ps.items, mode: ps.mode }));
      const room = MAX_TOTAL - all.length;
      if (items.length > room) { issues.push({ src: label, code: 'total-truncated', level: 'warning' }); }
      for (let k = 0; k < items.length && k < room; k++) all.push(items[k]);
      return { label, mode: ps.mode, n: items.length, life, sens, impact, longSig: !!s.longSig, sha256: String(s.sha256 || ''), bytes: s.bytes || null, streamed: !!(s.items && s.items.length && s.mode) };
    });
    const groups = Object.create(null);
    all.forEach(i => { const k = (i.text + '|' + i.src).toLowerCase(); const g = groups[k] = groups[k] || Object.assign({}, i, { count: 0, wheres: [] }); g.count++; if (i.where && g.wheres.length < 3 && !g.wheres.includes(i.where)) g.wheres.push(i.where); });
    const order = { P0: 0, P1: 1, P2: 2, P3: 3, R: 4, M: 5, none: 6 };
    const list = Object.values(groups).sort((a, b) => order[a.pr] - order[b.pr] || (b.cl + b.tl) - (a.cl + a.tl) || b.count - a.count || a.text.localeCompare(b.text));
    // Every total below counts UNIQUE assets (same name + same source merged into one row with a counter). counts.raw is the number of findings before merging.
    // Cross-source conflicts: the same asset seen in two sources that disagree about its status
    // or class. Nothing is merged and no winner is picked; the pair is reported as it stands.
    // Null-prototype maps: an asset named constructor or __proto__ is data, not a prototype slot.
    const byAsset = Object.create(null), conflicts = [];
    list.forEach(g => { const k = assetKey(g.text); (byAsset[k] = byAsset[k] || []).push(g); });
    Object.keys(byAsset).forEach(k => {
      const gs = byAsset[k], srcs = Array.from(new Set(gs.map(g => g.src)));
      if (srcs.length < 2) return;
      const sts = Array.from(new Set(gs.map(g => g.status))), cls2 = Array.from(new Set(gs.map(g => g.cls))), prs = Array.from(new Set(gs.map(g => g.pr)));
      if (sts.length < 2 && cls2.length < 2 && prs.length < 2) return;
      conflicts.push({
        asset: gs[0].text, sources: srcs,
        field: sts.length > 1 ? 'status' : cls2.length > 1 ? 'class' : 'priority',
        rows: gs.map(g => ({ src: g.src, status: g.status, cls: g.cls, pr: g.pr, life: g.life, count: g.count, where: g.wheres.join(' | ') })),
        merged: false
      });
    });
    conflicts.sort((a, b) => a.asset.localeCompare(b.asset));
    const c = s => list.filter(i => i.status === s).length, p = s => list.filter(i => i.pr === s).length;
    const n = list.length;
    const counts = { raw: all.length, total: n, vulnerable: c('vulnerable'), weak: c('weak'), review: c('review'), ok: c('ok'), pqc: c('pqc'), hybrid: c('hybrid'), P0: p('P0'), P1: p('P1'), P2: p('P2'), P3: p('P3'), R: p('R') };
    // "At risk" means the Mosca set: key-establishment or encryption assets whose data lifetime plus the
    // migration time crosses Z. Broken symmetric/hash assets are counted separately as broken today.
    const moscaSet = i => (i.status === 'vulnerable' || (i.status === 'weak' && i.cls !== 'broken' && i.family === 'public-key')) && i.role !== 'sig';
    counts.atRisk = list.filter(i => moscaSet(i) && i.atRisk).length;
    counts.brokenNow = counts.weak;
    counts.withContext = list.filter(i => i.ctx && (i.ctx.cl || i.ctx.tl || i.ctx.ce || i.ctx.lt)).length;
    counts.conflicts = conflicts.length;
    counts.weakPublicKey = list.filter(i => i.status === 'weak' && i.family === 'public-key').length;
    counts.classicalOnly = counts.weak - counts.weakPublicKey;
    // Readiness = migrated assets over assets that need migration. One denominator for both numbers
    // the page shows, so the percentage and the "1 / 14" beside it cannot disagree. Symmetric/hash/
    // TLS-version assets rated OK by name are NOT counted as quantum-ready.
    // Readiness = migrated / assets that need a post-quantum migration. The denominator is the quantum
    // problem only: quantum-vulnerable assets, public-key assets already deprecated but still quantum-
    // vulnerable (RSA below 2048 bits), assets already migrated and hybrids in transition. Classical-only
    // breakage (MD5, SHA-1, 3DES, RC4, TLS 1.0, HMAC) is reported as P0 and in the plan and is NOT in
    // this ratio: replacing HMAC-SHA1 with HMAC-SHA-256 is not a PQC migration and must not move this
    // number, and a customer cannot raise it by deleting a classical finding from the inventory.
    const weakPQ = counts.weakPublicKey;
    const need = counts.vulnerable + weakPQ + counts.pqc + counts.hybrid;
    const progress = need ? Math.round(100 * counts.pqc / need) : null;
    const level = !n ? 'none' : counts.P0 ? 'critical' : counts.P1 ? 'high' : (counts.P2 || counts.P3 || counts.review) ? 'medium' : 'low';
    const days = list.reduce((a, i) => a + i.days, 0);
    const byType = {}; list.forEach(i => { if (i.days) { const k = unitKey(i); (byType[k] = byType[k] || { n: 0, days: 0 }); byType[k].n++; byType[k].days += i.days; } });
    const months = days ? Math.ceil(2 * days / (Math.max(1, st.team) * Math.max(1, st.daysPerMonth))) / 2 : 0;
    // Mosca scenarios. X = longest confidentiality lifetime among vulnerable key-exchange/encryption
    // assets (unknown role counts as key exchange: conservative). The lifetime is the per-asset value
    // when the user set one (it.cl) and the data set's lifetime otherwise - the same number the P1/P2
    // ranking used, so the headline, the scenario table and the per-asset order cannot disagree.
    const conf = list.filter(i => (i.status === 'vulnerable' || (i.status === 'weak' && i.cls !== 'broken' && i.family === 'public-key')) && i.role !== 'sig');
    const maxX = conf.reduce((m, i) => i.cl > m ? i.cl : m, 0);
    const scen = (id, Z) => ({ id, Z, exposed: conf.filter(i => i.cl + st.Y > Z).length, total: conf.length, maxX, flag: maxX + st.Y > Z });
    const scenarios = [scen('optimistic', st.Zopt), scen('central', st.Z), scen('conservative', st.Zcons)];
    const mosca = Object.assign({ X: maxX, Y: st.Y, Z: st.Z, exposed: maxX + st.Y > st.Z, threshold: st.Z - st.Y }, { scenarios });
    // Timeline summary: one row per asset that is exposed on this assumption, earliest deadline first.
    const tl = list.filter(i => i.expYear).map(i => ({ text: i.text, src: i.src, pr: i.pr, life: i.expLife, year: i.expYear, deadline: i.expDeadline, role: i.role }))
      .sort((a, b) => a.deadline - b.deadline || a.text.localeCompare(b.text));
    const timeline = { now: st.now, Z: st.Z, Y: st.Y, machineYear: st.now + st.Z, deadlineYear: st.now + st.Z - st.Y, exposed: tl.length, total: n, assets: tl.slice(0, 60) };
    // Migration plan by priority
    const plan = ['P0', 'P1', 'P2', 'P3'].map(pr => {
      const g = list.filter(x => x.pr === pr); if (!g.length) return null;
      const d = g.reduce((a, x) => a + x.days, 0), fixes = [];
      g.forEach(x => { const r = x.rules && x.rules[0]; if (r && !fixes.includes(r.id)) fixes.push(r.id); });
      return { pr, groups: g.length, assets: g.length, occurrences: g.reduce((a, x) => a + x.count, 0), days: d, weeks: d ? Math.ceil(d / st.team / 5) : 0, cost: st.rate ? d * st.rate : 0, rules: fixes };
    }).filter(Boolean);
    // The share is kept as a numerator and a denominator, never as a single percentage headline:
    // it is an internal indicator and is not comparable across scans.
    // Migrated counts assets, so it is a whole number: a hybrid asset is in transition, not migrated,
    // and is reported on its own line. The progress percentage uses the same numerator and the same
    // denominator as this count.
    const migrated = counts.pqc;
    // What this import can and cannot answer. A partial verdict is reported as partial: the priorities
    // below are unchanged, and the coverage object carries the questions the document never answered.
    const coverage = M.coverage.merge(covs);
    // Fingerprint: the digest of each input exactly as received, and the digest of the report body
    // built from this result. Signing it is part of the release trust chain and is BLOCKED here; the
    // digests are computed and printed, and no signature is claimed.
    coverage.fingerprint = {
      alg: 'SHA-256',
      inputs: srcInfo.map((x, i) => ({ label: x.label, bytes: x.bytes, digest: x.sha256 || M.coverage.sha256hex((st.sources[i] || {}).text || '') })),
      body: M.coverage.sha256hex(JSON.stringify({ counts, level, coverage: { answered: coverage.answered, total: coverage.total, verdict: coverage.verdict, questions: coverage.questions.map(q => q.id + ':' + q.state) }, items: list.map(i => [i.text, i.pr, i.status, i.src]) }))
    };
    return { st, srcInfo, issues, unparsed, nonCrypto, items: all, list, counts, progress, migrated, need, ready: progress, level, days, months, byType, mosca, plan, timeline, conflicts, coverage, version: VERSION };
  }

  M.analyze = { analyze, defaults, roleFromName, sanitize, assetKey, VERSION };
})(typeof window !== 'undefined' ? window : globalThis);
