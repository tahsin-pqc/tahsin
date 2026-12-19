// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Coverage: what an imported document can and cannot answer.
// A crypto inventory is asked nine questions. This module reads the document's own structure and
// reports, per question, whether the document answers it, states a negative observation, or says
// nothing at all. Silence is never treated as a pass: an unanswered question is reported as unknown
// and the verdict is marked partial, so a thin document cannot produce a clean report.
// Nothing here is inferred from what a document usually contains. Every state is read from a field
// that is present in the bytes the user imported.
(function () {
  const M = globalThis.PQCM = globalThis.PQCM || {};
  const arr = x => Array.isArray(x) ? x : [];
  const str = x => typeof x === 'string' ? x : '';

  // The nine questions, in the order the panel renders them. `why` says in plain words what the
  // question is for, so a reader who is not a cryptographer can see why a hole matters.
  const Q = [
    { id: 'identity', ar: 'هوية الأصل وموقعه', en: 'Asset identity and location', whyAr: 'بدونها لا نعرف أي نظام يخصّه الحكم.', whyEn: 'without it, nobody knows which system the verdict is about.', askAr: 'اسم الأصل وموقعه', askEn: 'the asset name and where it runs' },
    { id: 'protocol', ar: 'إصدارات البروتوكول', en: 'Protocol versions', whyAr: 'الإصدار القديم سبب ضعف اليوم.', whyEn: 'an old version is a weakness today.', askAr: 'إصدارات TLS أو SSH', askEn: 'the TLS or SSH versions' },
    { id: 'kex', ar: 'تبادل المفاتيح', en: 'Key exchange', whyAr: 'هو ما يحدد الجاهزية للكمّي: هل يُتفاوض على مجموعة مقاومة للكمّي.', whyEn: 'this is what decides post-quantum readiness: whether a quantum-resistant group is negotiated.', askAr: 'مجموعة تبادل المفاتيح المتفاوض عليها', askEn: 'the negotiated key-exchange group' },
    { id: 'suites', ar: 'مجموعات الشفرات', en: 'Cipher suites', whyAr: 'تكشف شفرات ضعيفة مثل 3DES وRC4.', whyEn: 'they expose weak ciphers such as 3DES and RC4.', askAr: 'مجموعات الشفرات المفعّلة', askEn: 'the enabled cipher suites' },
    { id: 'certs', ar: 'الشهادات', en: 'Certificates', whyAr: 'الشهادة تحمل الخوارزمية التي تحمي الاتصال.', whyEn: 'a certificate carries the algorithm that protects the connection.', askAr: 'شهادات الخادم', askEn: 'the server certificates' },
    { id: 'keys', ar: 'أحجام المفاتيح والمعاملات', en: 'Key sizes and parameters', whyAr: 'الحجم هو ما يحدد إن كانت الخوارزمية مكسورة اليوم.', whyEn: 'the size is what decides whether the algorithm is broken today.', askAr: 'أحجام المفاتيح والمعاملات', askEn: 'key sizes and parameter sets' },
    { id: 'sigs', ar: 'خوارزميات التوقيع', en: 'Signature algorithms', whyAr: 'التوقيع يحتاج ترحيلًا مستقلًا عن التشفير.', whyEn: 'signatures migrate separately from encryption.', askAr: 'خوارزميات التوقيع', askEn: 'the signature algorithms' },
    { id: 'source', ar: 'مصدر كل حقيقة', en: 'Where each fact came from', whyAr: 'بلا مصدر لا يمكن لأحد أن يعيد الحكم أو ينقضه.', whyEn: 'without a source, nobody can re-run or overturn the verdict.', askAr: 'موقع كل حقيقة (ملف أو مضيف)', askEn: 'a location for each fact (file or host)' },
    { id: 'confidence', ar: 'مستوى الثقة', en: 'Confidence', whyAr: 'القياس والاستنتاج ليسا الشيء نفسه.', whyEn: 'a measurement and an inference are not the same thing.', askAr: 'بيان بما قيس فعلًا وما استُنتج', askEn: 'a statement of what was measured and what was assumed' }
  ];
  const QI = Object.create(null); Q.forEach((q, i) => { QI[q.id] = i; });
  const TOTAL = Q.length;

  // IANA TLS group codes the dataset and most scanners use, so a stated observation reads as a name
  // instead of a number. Names follow the IANA registry entry for each code.
  const GROUP = { 512: 'MLKEM512', 513: 'MLKEM768', 514: 'MLKEM1024', 4587: 'SecP256r1MLKEM768', 4588: 'X25519MLKEM768', 4589: 'SecP384r1MLKEM1024', 23: 'secp256r1', 24: 'secp384r1', 25: 'secp521r1', 29: 'x25519', 30: 'x448' };
  const gname = v => GROUP[String(v).trim()] ? GROUP[String(v).trim()] + ' (' + String(v).trim() + ')' : String(v).trim();

  const KEX_PRIM = /^(kem|key-agree|key-exchange|key-agreement|combiner|kex)$/i;
  const SIG_PRIM = /^(signature|sign)$/i;
  const KEX_NAME = /(ml-?kem|kyber|sntrup|hqc|x25519|x448|ecdh|dhe|secp\d{3}r1|prime256|p-?(256|384|521)|curve25519|curve448)/i;
  const SUITE_KEX = /(ecdhe|dhe|x25519|mlkem|kyber)/i;
  const SIG_NAME = /(sha\d*with|withrsa|ecdsa|ed25519|ed448|ml-?dsa|dilithium|slh-?dsa|sphincs|falcon|(^|[^a-z])rsa([^a-z]|$)|(^|[^a-z])dsa([^a-z]|$))/i;
  const KEY_SIZE = /(^|[^a-z0-9])(512|1024|2048|3072|4096|768|1024|p-?256|p-?384|p-?521)([^a-z0-9]|$)/i;
  const ABSENT = /(absent|missing|not-?offered|not-?supported|disabled|unavailable)/i;

  function propsOf(c) {
    const out = Object.create(null);
    arr(c && c.properties).forEach(p => {
      if (!p || typeof p.name !== 'string') return;
      (out[p.name] = out[p.name] || []).push(String(p.value == null ? '' : p.value));
    });
    return out;
  }

  // Structural read of one CycloneDX document (or an IBM 1.0 CBOM, which reaches the same fields
  // through the names its dialect uses). Every fact records the JSON pointer it was read from, so an
  // answer can be checked against the file instead of trusted.
  function inspectDoc(doc) {
    const hit = Object.create(null), ex = Object.create(null), at = Object.create(null), stated = [];
    const add = (k, v, p) => { hit[k] = (hit[k] || 0) + 1; if (v && !ex[k]) ex[k] = String(v).slice(0, 90); if (p && !at[k]) at[k] = p; };
    const refs = Object.create(null), refPath = Object.create(null);
    const index = (c, d, p) => { if (!c || typeof c !== 'object' || d > 50) return; if (c['bom-ref']) { refs[str(c['bom-ref'])] = c; refPath[str(c['bom-ref'])] = p; } arr(c.components).forEach((x, i) => index(x, d + 1, p + '/components/' + i)); };
    arr(doc && doc.components).forEach((x, i) => index(x, 0, '/components/' + i));
    arr(doc && doc.services).forEach((x, i) => index(x, 0, '/services/' + i));
    const resolve = (r, d) => {
      const c = refs[str(r)];
      if (!c || (d || 0) > 2) return;
      const p = refPath[str(r)];
      const cp = c.cryptoProperties && typeof c.cryptoProperties === 'object' ? c.cryptoProperties : {};
      const ap = cp.algorithmProperties && typeof cp.algorithmProperties === 'object' ? cp.algorithmProperties : {};
      const prim = str(ap.primitive), nm = str(c.name) || str(c['bom-ref']);
      if (KEX_PRIM.test(prim) || (!prim && KEX_NAME.test(nm))) add('kex', nm + (prim ? ' (' + prim + ')' : ''), p + '/cryptoProperties/algorithmProperties/primitive');
      if (SIG_PRIM.test(prim) || (!prim && SIG_NAME.test(nm))) add('sigs', nm, p + '/cryptoProperties/algorithmProperties/primitive');
      if (ap.parameterSetIdentifier || ap.curve) add('keys', nm + ' ' + str(ap.parameterSetIdentifier || ap.curve), p + '/cryptoProperties/algorithmProperties/parameterSetIdentifier');
    };
    const walk = (list, depth, base) => {
      if (depth > 50) return;
      arr(list).forEach((c, ci) => {
        if (!c || typeof c !== 'object') return;
        const bp = base + '/' + ci;
        const cp = c.cryptoProperties && typeof c.cryptoProperties === 'object' ? c.cryptoProperties : null;
        const name = str(c.name) || str(c['bom-ref']);
        if (name) add('identity', name, (str(c.name) ? bp + '/name' : bp + '/bom-ref'));
        const pr = propsOf(c);
        Object.keys(pr).forEach(k => {
          if (!/(^|[^a-z])(group|groups|kex|key-?exchange|kem)([^a-z]|$)/i.test(k)) return;
          const vals = pr[k], neg = ABSENT.test(k) || vals.some(v => ABSENT.test(v));
          const idx = arr(c.properties).findIndex(x => x && x.name === k);
          const pp = bp + '/properties/' + (idx < 0 ? 0 : idx);
          const label = k + '=' + vals.slice(0, 6).map(gname).join(',');
          if (neg) { hit.kexNeg = (hit.kexNeg || 0) + vals.length; if (!at.kex) at.kex = pp; stated.push({ kind: 'absent', name: k, values: vals.slice(0, 8), path: pp }); }
          else { add('kex', label, pp); stated.push({ kind: 'present', name: k, values: vals.slice(0, 8), path: pp }); }
        });
        if (cp) {
          const at2 = str(cp.assetType);
          const pp = cp.protocolProperties && typeof cp.protocolProperties === 'object' ? cp.protocolProperties : {};
          const ap = cp.algorithmProperties && typeof cp.algorithmProperties === 'object' ? cp.algorithmProperties : {};
          const ctp = cp.certificateProperties && typeof cp.certificateProperties === 'object' ? cp.certificateProperties : {};
          const kp = cp.relatedCryptoMaterialProperties && typeof cp.relatedCryptoMaterialProperties === 'object' ? cp.relatedCryptoMaterialProperties : {};
          const P2 = bp + '/cryptoProperties';
          if (at2 === 'protocol' || str(pp.type)) {
            if (pp.version || str(pp.type)) add('protocol', (str(pp.type) ? str(pp.type).toUpperCase() + ' ' : '') + str(pp.version), P2 + '/protocolProperties/version');
            const suites = arr(pp.cipherSuites).map(x => str(x && x.name)).filter(Boolean).concat(arr(pp.tlsCipherSuites).map(str).filter(Boolean));
            if (suites.length) { add('suites', suites[0], P2 + '/protocolProperties/cipherSuites/0/name'); if (suites.some(x => SUITE_KEX.test(x))) add('kex', suites.find(x => SUITE_KEX.test(x)) + ' (suite name)', P2 + '/protocolProperties/cipherSuites/0/name'); }
            arr(pp.cryptoRefArray).forEach((r, i) => resolve(r, 0));
            arr(pp.relatedCryptographicAssets).forEach(r => resolve(r && r.ref, 0));
            arr(pp.cipherSuites).forEach(x => arr(x && x.algorithms).forEach(r => resolve(r, 0)));
          }
          if (at2 === 'algorithm') {
            const prim = str(ap.primitive), nm = name;
            if (KEX_PRIM.test(prim) || (!prim && KEX_NAME.test(nm))) add('kex', nm + (prim ? ' (' + prim + ')' : ''), P2 + '/algorithmProperties/primitive');
            if (SIG_PRIM.test(prim) || (!prim && SIG_NAME.test(nm))) add('sigs', nm, P2 + '/algorithmProperties/primitive');
            if (ap.parameterSetIdentifier || ap.curve || kp.size) add('keys', nm + ' ' + str(ap.parameterSetIdentifier || ap.curve || kp.size), P2 + '/algorithmProperties/parameterSetIdentifier');
          }
          if (at2 === 'certificate' || str(ctp.subjectName) || str(ctp.certificateFormat)) {
            add('certs', name || str(ctp.subjectName), P2 + '/assetType');
            if (ctp.signatureAlgorithmRef) { add('sigs', 'ref ' + str(ctp.signatureAlgorithmRef), P2 + '/certificateProperties/signatureAlgorithmRef'); resolve(ctp.signatureAlgorithmRef, 0); }
            if (ctp.subjectPublicKeyRef) { add('keys', 'ref ' + str(ctp.subjectPublicKeyRef), P2 + '/certificateProperties/subjectPublicKeyRef'); resolve(ctp.subjectPublicKeyRef, 0); }
          }
          if (at2 === 'related-crypto-material' || at2 === 'relatedCryptoMaterial' || str(kp.type) || str(kp.relatedCryptoMaterialType)) {
            add('keys', (name || str(kp.type || kp.relatedCryptoMaterialType)) + ' ' + str(kp.size), P2 + '/relatedCryptoMaterialProperties/size');
            if (kp.algorithmRef) resolve(kp.algorithmRef, 0);
          }
          const det = arr(cp.detectionContext).map(x => str(x && x.filePath)).filter(Boolean);
          if (det.length) add('source', det[0], P2 + '/detectionContext/0/filePath');
        }
        const ev = c.evidence && typeof c.evidence === 'object' ? c.evidence : {};
        arr(ev.occurrences).forEach((o, i) => { if (str(o && o.location)) add('source', str(o.location), bp + '/evidence/occurrences/' + i + '/location'); });
        if (typeof ev.confidence === 'number') add('confidence', String(ev.confidence), bp + '/evidence/confidence');
        walk(c.components, depth + 1, bp);
      });
    };
    walk(arr(doc && doc.components), 0, '/components');
    walk(arr(doc && doc.services), 0, '/services');
    const meta = doc && doc.metadata && typeof doc.metadata === 'object' ? doc.metadata : {};
    const mc = meta.component && typeof meta.component === 'object' ? meta.component : null;
    if (mc && (str(mc.name) || str(mc['bom-ref']))) add('identity', str(mc.name) || str(mc['bom-ref']), '/metadata/component/name');
    if (str(meta.timestamp)) add('source', 'metadata.timestamp ' + str(meta.timestamp), '/metadata/timestamp');
    return { hit, ex, at, stated };
  }

  // ---- completeness: how much of the document the reader actually modelled -------------------
  // Every leaf field in the document is counted and named. A field is understood when the reader has
  // a rule for its path; anything else is reported by its real name and path, never folded into
  // "other". A reader that silently skips a construct is a reader nobody should trust, so the count
  // of what it skipped is printed next to the count of what it answered.
  const OK_PATH = [
    /^\/bomFormat$/, /^\/specVersion$/, /^\/version$/, /^\/serialNumber$/, /^\/metadata\/timestamp$/,
    /^\/metadata\/component(\/.*)?$/, /^\/metadata\/properties\/\d+\/(name|value)$/,
    /^\/components\/\d+\/type$/, /^\/components\/\d+\/name$/, /^\/components\/\d+\/bom-ref$/, /^\/components\/\d+\/version$/, /^\/components\/\d+\/description$/, /^\/components\/\d+\/group$/, /^\/components\/\d+\/publisher$/, /^\/components\/\d+\/supplier\/name$/,
    /^\/components\/\d+\/hashes\/\d+\/(alg|content)$/, /^\/components\/\d+\/licenses\/\d+\/license\/(id|name)$/,
    /^\/components\/\d+\/properties\/\d+\/(name|value)$/,
    /^\/components\/\d+\/evidence\/(confidence|occurrences\/\d+\/location|identity\/\d+\/field)$/,
    /^\/components\/\d+\/cryptoProperties\/(assetType|oid)$/,
    /^\/components\/\d+\/cryptoProperties\/algorithmProperties\/(primitive|parameterSetIdentifier|curve|mode|padding|cryptoFunctions\/\d+|classicalSecurityLevel|nistQuantumSecurityLevel|executionEnvironment)$/,
    /^\/components\/\d+\/cryptoProperties\/certificateProperties\/(subjectName|signatureAlgorithmRef|subjectPublicKeyRef|certificateFormat|certificateExtension)$/,
    /^\/components\/\d+\/cryptoProperties\/protocolProperties\/(type|version|cryptoRefArray\/\d+|cipherSuites\/\d+\/(name|algorithms\/\d+)|relatedCryptographicAssets\/\d+\/ref|tlsCipherSuites\/\d+)$/,
    /^\/components\/\d+\/cryptoProperties\/relatedCryptoMaterialProperties\/(type|size|algorithmRef|state|id|creationDate|activationDate|updateDate|expirationDate)$/,
    /^\/components\/\d+\/cryptoProperties\/detectionContext\/\d+\/(filePath|lineNumbers\/\d+|implementationPlatform|additionalContext)$/,
    /^\/components\/\d+\/components(\/.*)?$/, /^\/services\/\d+\/.*$/
  ];
  function reasonFor(path) {
    if (/\/properties\/\d+\/name$/.test(path)) return 'extension-name';
    if (/^\/components\/\d+\/cryptoProperties\/[^/]+$/.test(path)) return 'unknown-construct';
    return 'unknown-key';
  }
  function walkFields(doc) {
    const total = [], unknown = [];
    const visit = (v, p, d) => {
      if (d > 60) return;
      if (v === null || typeof v !== 'object') { total.push(p); if (!OK_PATH.some(r => r.test(p))) unknown.push({ path: p, reason: reasonFor(p), crypto: /\/cryptoProperties\//.test(p) || /\/properties\/\d+\/name$/.test(p) }); return; }
      if (Array.isArray(v)) { v.forEach((x, i) => visit(x, p + '/' + i, d + 1)); return; }
      Object.keys(v).forEach(k => visit(v[k], p + '/' + k, d + 1));
    };
    visit(doc, '', 0);
    const reasons = {};
    unknown.forEach(u => { reasons[u.reason] = (reasons[u.reason] || 0) + 1; });
    return { total: total.length, understood: total.length - unknown.length, unknown, reasons };
  }

  // A text source (scanner output, config, PEM) has no components to read, so the questions are
  // answered from the parsed asset list and the file's own lines. Nothing is assumed to be there.
  function inspectText(text, items) {
    const hit = Object.create(null), ex = Object.create(null);
    const add = (k, v) => { hit[k] = (hit[k] || 0) + 1; if (v && !ex[k]) ex[k] = String(v).slice(0, 90); };
    arr(items).forEach(i => {
      const t = str(i && i.text), ty = str(i && i.type);
      if (str(i && i.where)) add('identity', t);
      if (ty === 'protocol') add('protocol', t);
      if (ty === 'cipher suite') { add('suites', t); if (SUITE_KEX.test(t)) add('kex', t + ' (suite name)'); }
      if (ty === 'certificate') add('certs', t);
      if (KEX_NAME.test(t) && !SIG_NAME.test(t)) add('kex', t);
      if (SIG_NAME.test(t)) add('sigs', t);
      if (KEY_SIZE.test(t)) add('keys', t);
    });
    const body = String(text || '');
    if (/key[ -]?exchange|negotiated group|supported groups/i.test(body)) add('kex', 'a key-exchange line');
    if (/-----BEGIN CERTIFICATE-----/.test(body)) add('certs', 'a PEM certificate');
    return { hit, ex, stated: [] };
  }

  // One source in, one coverage object out. CBOM documents are read structurally; anything else is
  // read from its parsed assets. `mode` and `text` come from parsers.parseSource.
  function inspectSource(src) {
    let doc = null;
    const text = str(src && src.text);
    if (/^\s*[{[]/.test(text)) { try { const d = JSON.parse(text); if (d && typeof d === 'object' && !Array.isArray(d)) doc = d; } catch (e) { doc = null; } }
    const r = doc ? inspectDoc(doc) : inspectText(text, src && src.items);
    const fields = doc ? walkFields(doc) : null;
    const questions = Q.map(q => {
      const n = r.hit[q.id] || 0;
      const neg = q.id === 'kex' ? (r.hit.kexNeg || 0) : 0;
      return { id: q.id, state: n ? 'answered' : (neg ? 'stated-absent' : 'silent'), n, neg };
    });
    return { questions, ex: r.ex, at: r.at || {}, stated: r.stated, doc: !!doc, fields };
  }

  // Several sources in one analysis: a question is answered when any source answers it. The merged
  // object also keeps which source answered, because a verdict that rests on two documents must say so.
  function merge(sources) {
    const list = arr(sources);
    const questions = Q.map(q => {
      let n = 0, neg = 0, from = [];
      list.forEach((s, i) => {
        const x = s && s.questions ? s.questions[QI[q.id]] : null;
        if (!x) return;
        if (x.n) { n += x.n; from.push(i); }
        if (x.neg) neg += x.neg;
      });
      return { id: q.id, state: n ? 'answered' : (neg ? 'stated-absent' : 'silent'), n, neg, from };
    });
    const answered = questions.filter(q => q.state !== 'silent').length;
    const stated = [];
    list.forEach(s => arr(s && s.stated).forEach(x => stated.push(x)));
    const ex = {}, at = {}, fields = { total: 0, understood: 0, unknown: [], reasons: {} };
    list.forEach(s => {
      Object.keys(s && s.ex || {}).forEach(k => { if (!ex[k]) ex[k] = s.ex[k]; });
      Object.keys(s && s.at || {}).forEach(k => { if (!at[k]) at[k] = s.at[k]; });
      if (s && s.fields) {
        fields.total += s.fields.total; fields.understood += s.fields.understood;
        s.fields.unknown.forEach(u => fields.unknown.push(u));
        Object.keys(s.fields.reasons).forEach(k => { fields.reasons[k] = (fields.reasons[k] || 0) + s.fields.reasons[k]; });
      }
    });
    fields.structured = list.some(s => s && s.fields);
    return { total: TOTAL, answered, questions, silent: questions.filter(q => q.state === 'silent').map(q => q.id), stated, ex, at, fields, verdict: answered === TOTAL ? 'complete' : 'partial' };
  }

  // Which questions a verdict on this kind of asset rests on. A protocol verdict that does not know
  // the key-exchange group is not a verdict about post-quantum readiness, and says so.
  const NEEDS = { protocol: ['protocol', 'kex', 'suites'], 'cipher suite': ['kex', 'suites'], certificate: ['certs', 'sigs', 'keys'] };
  // An algorithm or a plain asset is judged on its name and its size, so the size is what a verdict on
  // it rests on. A hash has no size question that changes the verdict, so it is left alone.
  function needsFor(item) {
    const t = str(item && item.type), fam = str(item && item.family);
    if (NEEDS[t]) return NEEDS[t];
    if ((t === 'algorithm' || t === 'asset') && fam !== 'hash' && fam !== 'protocol') return ['keys'];
    return [];
  }
  function basisFor(item, cov) {
    const needs = needsFor(item);
    const st = Object.create(null);
    arr(cov && cov.questions).forEach(q => { st[q.id] = q; });
    const rests = needs.filter(id => st[id] && st[id].state !== 'silent').map(id => ({ id, state: st[id].state, n: st[id].n }));
    const gaps = needs.filter(id => !st[id] || st[id].state === 'silent');
    return { rests, gaps };
  }

  const LABEL = (id, lang) => { const q = Q[QI[id]]; return q ? (lang === 'ar' ? q.ar : q.en) : id; };
  const ASK = (id, lang) => { const q = Q[QI[id]]; return q ? (lang === 'ar' ? q.askAr : q.askEn) : id; };

  // The one actionable sentence: what this verdict does not cover, and what to go and get. It is
  // written per asset from the coverage object, never from a template that assumes a gap.
  function changeFor(item, cov, lang) {
    const b = basisFor(item, cov);
    const ar = lang === 'ar';
    if (!b.gaps.length) {
      if (item && (item.cls === 'pqc' || item.cls === 'hybrid')) return ar ? 'لا شيء ناقص لهذا الحكم: المستند يسمّي الخوارزمية، والماسح الذي يذكر المجموعة المتفاوض عليها يؤكّدها.' : 'Nothing missing for this verdict: the document names the algorithm, and a scanner that reports the negotiated group would confirm it.';
      return ar ? 'لا شيء ناقص لهذا الحكم: المستند يجيب على ما يستند إليه. أي تغيير في الحكم يأتي من قيمة مختلفة في المستند نفسه.' : 'Nothing missing for this verdict: the document answers what it rests on. A different verdict would come from a different value in the document itself.';
    }
    const first = b.gaps[0];
    const more = b.gaps.length > 1 ? (ar ? ' وأيضًا: ' + b.gaps.slice(1).map(g => LABEL(g, lang)).join('، ') + '.' : ' Also missing: ' + b.gaps.slice(1).map(g => LABEL(g, lang)).join(', ') + '.') : '';
    return ar
      ? LABEL(first, lang) + ' غير موجود في هذا المستند، فالحكم لا يغطيه. اطلب من ماسحك ' + ASK(first, lang) + ' فيُحسم هذا السطر.' + more
      : LABEL(first, lang) + ' is not in this document, so this verdict does not cover it. Ask your scanner for ' + ASK(first, lang) + ' and this line resolves.' + more;
  }

  // Plain-language panel. One language per render, the way the rest of the page works.
  // Three things a sceptical reader needs, in this order: what the document answered, how much of the
  // document the reader understood at all, and where in the file each answer lives.
  function panelHTML(cov, lang) {
    if (!cov) return '';
    const ar = lang === 'ar', esc = M.util && M.util.esc ? M.util.esc : (s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c])));
    const ptr = p => p ? `<code dir="ltr" class="mono" style="font-size:.78rem;overflow-wrap:anywhere">${esc(p)}</code>` : (ar ? '<span class="muted">—</span>' : '<span class="muted">—</span>');
    const state = q => q.state === 'answered'
      ? `<b style="color:#2e7d32">${ar ? 'مجاب' : 'answered'}</b>`
      : q.state === 'stated-absent' ? `<b style="color:#8a6f00">${ar ? 'مجاب بنفي صريح' : 'answered, as a stated negative'}</b>`
        : `<span class="muted">${ar ? 'غير موجود في المستند' : 'not in this document'}</span>`;
    const detail = q => {
      const e = cov.ex && cov.ex[q.id] ? ' · ' + esc(String(cov.ex[q.id])) : '';
      if (q.state === 'silent') return ar ? 'لا شيء يذكر هذا السؤال.' : 'Nothing in the document speaks to this question.';
      if (q.id === 'kex' && q.neg && !q.n) return (ar ? 'ينفي صراحة وجود مجموعة مقاومة للكمّي (' + q.neg + ' ملاحظة نفي).' : 'it explicitly states that no post-quantum group is offered (' + q.neg + ' negative observations).') + e;
      return (ar ? q.n + ' موضعًا' : q.n + ' item(s)') + e;
    };
    const rows = cov.questions.map(q => `<tr><td>${esc(LABEL(q.id, lang))}</td><td>${state(q)}</td><td class="small">${detail(q)}</td><td>${ptr(cov.at && cov.at[q.id])}</td></tr>`).join('');
    const missing = cov.questions.filter(q => q.state === 'silent').map(q => LABEL(q.id, lang));
    const head = ar
      ? `هذا المستند يجيب على <b>${cov.answered}</b> من <b>${cov.total}</b> أسئلة.`
      : `This document answers <b>${cov.answered}</b> of <b>${cov.total}</b> questions.`;
    const tail = cov.verdict === 'complete'
      ? (ar ? 'الحكم كامل: كل سؤال أجاب عليه المستند.' : 'The verdict is complete: the document answers every question.')
      : (ar
        ? `<b>الحكم جزئي.</b> المستند صامت عن ${missing.length}: ${missing.map(esc).join('، ')}. الأولويات أعلاه تحسب ما يذكره المستند فقط، ولا تغطي هذه الأسئلة.`
        : `<b>The verdict is partial.</b> The document is silent on ${missing.length}: ${missing.join(', ')}. The priorities above score only what the document lists and do not cover these questions.`);
    // Completeness: how much of the file the reader modelled at all. Separate from coverage: a document
    // can answer few questions and still be fully understood, and a fat document can answer more while
    // hiding fields nobody read. Both numbers are printed, and every unread field is named.
    const f = cov.fields || { total: 0, understood: 0, unknown: [], reasons: {} };
    const reasonText = { 'extension-name': ar ? 'اسم خاصية من امتداد' : 'a property name from an extension', 'unknown-construct': ar ? 'بنية داخل cryptoProperties لا يعرفها القارئ' : 'a cryptoProperties construct the reader does not know', 'unknown-key': ar ? 'مفتاح لا يعرفه القارئ' : 'a key the reader does not model' };
    // An unread field under cryptoProperties could carry crypto meaning, so it is a possible blind
    // spot. An unread field under metadata/tools is bookkeeping. The two are counted and shown apart:
    // an honest number that does not say which is which is not a useful one.
    const cryptoUnknown = arr(f.unknown).filter(u => u.crypto), otherUnknown = arr(f.unknown).filter(u => !u.crypto);
    const groups = {};
    arr(f.unknown).forEach(u => { (groups[u.reason] = groups[u.reason] || []).push(u.path); });
    const unkRows = Object.keys(groups).map(k => `<div class="small" style="margin-top:6px"><b>${groups[k].length}</b> ${esc(reasonText[k] || k)}${ar ? ': ' : ':'}<br>${groups[k].slice(0, 12).map(p => ptr(p)).join(' ')}${groups[k].length > 12 ? ' ' + (ar ? 'و' + (groups[k].length - 12) + ' غيرها' : 'and ' + (groups[k].length - 12) + ' more') : ''}</div>`).join('');
    const complete = f.structured
      ? `<p class="small">${ar
        ? `هذا المستند فيه <b>${f.total}</b> حقلًا. القارئ فهم <b>${f.understood}</b> ولم يفهم <b>${f.unknown.length}</b>.`
        : `This document has <b>${f.total}</b> fields. The reader understood <b>${f.understood}</b> and did not understand <b>${f.unknown.length}</b>.`}</p>
${f.unknown.length ? `<p class="small">${ar
  ? `منها <b>${cryptoUnknown.length}</b> داخل cryptoProperties، أي أنها قد تحمل معنى تشفيريًا ولم يقرأها القارئ: هذه هي الفجوة المحتملة. و<b>${otherUnknown.length}</b> خارجها (بيانات وصفية وأدوات)، لا تحمل حكمًا تشفيريًا.`
  : `Of those, <b>${cryptoUnknown.length}</b> sit under cryptoProperties and could carry crypto meaning the reader did not read: that is the possible blind spot. The other <b>${otherUnknown.length}</b> are outside it (metadata and tool records) and carry no crypto verdict.`}</p>` : ''}${f.unknown.length ? `<p class="small muted">${ar ? 'الحقول التي لم يفهمها القارئ، بأسمائها ومساراتها كما هي في الملف. لم تُجمع في «غير ذلك» ولم تُسقَط:' : 'The fields the reader did not understand, by their own names and paths in the file. They are not folded into "other" and not dropped:'}</p>${unkRows}` : `<p class="small muted">${ar ? 'كل حقل في المستند فهمه القارئ. الفهم الكامل لا يعني الإجابة: انظر عدد الأسئلة أعلاه.' : 'Every field in the document was understood. Full understanding does not mean full answers: see the question count above.'}</p>`}`
      : `<p class="small muted">${ar ? 'ليس مستندًا مُهيكلًا (مخرجات ماسح نصية)، فلا تُعدّ الحقول. ما قُرئ هو الأصول المستخرجة أعلاه.' : 'Not a structured document (plain scanner output), so fields are not counted. What was read is the parsed assets above.'}</p>`;
    const stated = arr(cov.stated).filter(x => x.kind === 'absent').length
      ? `<p class="small">${ar ? 'المستند ينفي صراحةً:' : 'The document states, as a negative:'} ${esc(arr(cov.stated).filter(x => x.kind === 'absent').map(x => x.name + ' = ' + x.values.map(gname).join(', ')).join(' | '))} ${arr(cov.stated).filter(x => x.kind === 'absent' && x.path).map(x => ptr(x.path)).join(' ')}. ${ar ? 'النفي حقيقة يذكرها المستند وليس صمتًا، ولهذا يظهر هنا ولا يدخل في عدّ الأولويات: عمود الأولوية يرتّب أصولًا مذكورة، والنفي لا يذكر أصلًا.' : 'A negative is a fact the document states, not silence, which is why it appears here and is not counted in the priorities: the priority column ranks listed assets, and a negative lists none.'}</p>`
      : '';
    const F = cov.fingerprint;
    const fp = F
      ? `<div class="small" style="margin-top:8px"><b>${ar ? 'البصمة' : 'Fingerprint'}</b>: ${esc(F.alg)} · ${ar ? 'المدخلات' : 'inputs'} ${F.inputs.map(i => `<code dir="ltr" class="mono" style="overflow-wrap:anywhere">${esc(i.digest || (ar ? 'غير محسوبة' : 'not computed'))}</code> (${esc(i.label)})`).join(' ')} · ${ar ? 'جسم التقرير' : 'report body'} <code dir="ltr" class="mono" style="overflow-wrap:anywhere">${esc(F.body || '')}</code><div class="muted">${ar ? 'توقيع هذه البصمة جزء من سلسلة الثقة في الإصدار، وهو BLOCKED في نسخة العمل هذه: البصمة محسوبة، والتوقيع لم يُنشأ.' : 'Signing this fingerprint belongs to the release trust chain and is BLOCKED in this working copy: the digest is computed, the signature is not made.'}</div></div>`
      : '';
    return `<div class="box"><h3>${ar ? 'التغطية: ماذا يجيب عليه هذا المستند وماذا لا يجيب' : 'Coverage: what this document answers, and what it does not'}</h3>
<p class="small">${head} ${ar ? 'السؤال الذي لا يجيب عنه المستند لا يُعدّ نظيفًا: يُعدّ غير معروف.' : 'A question the document does not answer is not counted as clean. It is counted as unknown.'}</p>
<div class="tw"><table class="mt"><thead><tr><th>${ar ? 'السؤال' : 'Question'}</th><th>${ar ? 'الحالة' : 'State'}</th><th>${ar ? 'ما يقوله المستند' : 'What the document says'}</th><th>${ar ? 'موضعه في الملف' : 'Where in the file'}</th></tr></thead><tbody>${rows}</tbody></table></div>
<p class="small ${cov.verdict === 'complete' ? '' : 'warn'}">${tail}</p>${stated}
<h4 style="margin:14px 0 4px;font-size:.95rem">${ar ? 'الاكتمال: كم من المستند فهمه القارئ' : 'Completeness: how much of the document the reader understood'}</h4>
${complete}${fp}</div>`;
  }

  // One line under an asset row: what the verdict rests on, what it does not cover, and what to get.
  function basisHTML(item, cov, lang) {
    const b = basisFor(item, cov);
    if (!b.rests.length && !b.gaps.length) return '';
    const ar = lang === 'ar', esc = M.util && M.util.esc ? M.util.esc : String;
    const rests = b.rests.length ? (ar ? 'يستند إلى: ' : 'Rests on: ') + b.rests.map(r => esc(LABEL(r.id, lang))).join(ar ? '، ' : ', ') : '';
    const gaps = b.gaps.length ? (ar ? 'لا يغطي: ' : 'Does not cover: ') + b.gaps.map(g => esc(LABEL(g, lang))).join(ar ? '، ' : ', ') : '';
    const change = changeFor(item, cov, lang);
    return `<div class="basis small">${rests}${rests && gaps ? ' · ' : ''}${gaps ? '<span style="color:#8a6f00">' + gaps + '</span>' : ''}<div>${esc(change)}</div></div>`;
  }

  // SHA-256 over the text exactly as it arrived. The implementation is the one already in
  // src/keycost.js, so the tool has one hash and not two; it runs in Node and in the browser alike.
  function sha256hex(text) {
    const str = String(text == null ? '' : text);
    const enc = typeof TextEncoder !== 'undefined' ? new TextEncoder().encode(str) : Uint8Array.from(str, c => c.charCodeAt(0) & 255);
    const kc = M.keycost;
    return kc && kc.sha256 && kc.hex ? kc.hex(kc.sha256(enc)) : '';
  }

  M.coverage = { Q, TOTAL, sha256hex, inspectSource, inspectDoc, inspectText, merge, basisFor, changeFor, panelHTML, basisHTML, LABEL, gname, walkFields, reasonFor, OK_PATH };
})();
