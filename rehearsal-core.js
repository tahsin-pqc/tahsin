// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
/* Tahsin Migration Assurance Engine — rehearsal stage (بروفة الترحيل).
   Pure functions, no DOM, no network. Consumes the migration plan and the
   assessed rows and produces:
     1. a per-step test protocol with six named assurance checks,
     2. a dry-run simulation of the plan on the data (isolated; nothing live),
     3. a hash-chained run log whose lanes keep simulation, staging and
        production results strictly separate.
   The engine never touches a live service. A passing simulation is never
   evidence of production success: the log format labels every line with its
   lane, and staging/production lines can only come from the team's own
   re-scans, recorded later. The hash chain proves the record was not edited
   after sealing; it proves nothing about any service. */
(function (root) {
  'use strict';
  var FORMAT = 'tahsin-assurance/1';
  var VERSION = '1.0.0';
  var LANES = ['simulation', 'staging', 'production'];

  var CHANGE_KINDS = { fix: 1, kex: 1, sig: 1, ca: 1 };
  var HUMAN_KINDS = { gate: 1, caq: 1, trust: 1, review: 1 };

  // Simulated state transitions per step kind. Deliberately conservative:
  // a key-establishment move lands at hybrid (classical stays alongside), a
  // migrated signature/certificate lands at pqc, a weak classical asset that
  // is replaced lands at ok. Enabler steps change no state.
  var TRANSITIONS = { fix: 'ok', kex: 'hybrid', sig: 'pqc' };

  /* Six assurance checks, per step kind. Each value is a list of [en, ar];
     %s is replaced by the asset name. The six keys are fixed:
       support      — does the system support the new algorithm
       trust_chain  — are certificates and trust chains compatible
       negotiation  — can connected parties still negotiate
       dependents   — which services would break (baseline + compare)
       rollback     — can the change be rolled back
       performance  — does the pilot pass performance/compatibility */
  var CHECKS = {
    fix: {
      support: [['Confirm the replacement algorithm is supported by the library and clients of %s before changing anything.', 'تأكد أن الخوارزمية البديلة مدعومة في مكتبة %s وعملائه قبل أي تغيير.']],
      trust_chain: [],
      negotiation: [['Confirm connected parties still negotiate after the replacement (the removed algorithm may be their only one).', 'تأكد أن الأطراف المتصلة ما زالت تتفاوض بعد الاستبدال (الخوارزمية المحذوفة قد تكون الوحيدة لديهم).']],
      dependents: [['Record who depends on %s today (its blast cone), re-scan the pilot, and compare: no dependent may read worse than the baseline.', 'سجّل مَن يعتمد على %s اليوم (محيط تأثيره)، وأعد فحص النسخة التجريبية وقارن: لا يجوز أن يقرأ أي معتمِد أسوأ من الأساس.']],
      rollback: [['Restore the previous algorithm on the pilot, re-scan to confirm the baseline state is back, then stop the wave.', 'أعد الخوارزمية السابقة على النسخة التجريبية، وأعد الفحص لتأكيد عودة حالة الأساس، ثم أوقف المرحلة.']],
      performance: [['Run the pilot service\u2019s normal workload and confirm latency and error rate match the baseline before widening.', 'شغّل حمل العمل المعتاد على النسخة التجريبية وتأكد أن زمن الاستجابة ومعدل الأخطاء يطابقان الأساس قبل التوسيع.']]
    },
    kex: {
      support: [['Confirm library, HSM and client support for the hybrid key exchange on %s (the gate step above covers the general case; this is the per-asset check).', 'تأكد من دعم المكتبة وHSM والعملاء للتبادل الهجين على %s (خطوة البوابة أعلاه تغطي الحالة العامة، وهذا فحص الأصل نفسه).']],
      trust_chain: [['Hybrid key exchange needs no new certificate; confirm the existing chain on %s still validates unchanged.', 'التبادل الهجين لا يحتاج شهادة جديدة؛ تأكد أن السلسلة الحالية على %s ما زالت تصحّ دون تغيير.']],
      negotiation: [['Confirm clients without hybrid support still connect on the classical suite (fallback) while hybrid is enabled.', 'تأكد أن العملاء الذين لا يدعمون الهجين ما زالوا يتصلون بالحزمة الكلاسيكية (رجوع) أثناء تفعيل الهجين.']],
      dependents: [['Record who depends on %s today, re-scan the pilot, and compare: no dependent may read worse than the baseline.', 'سجّل مَن يعتمد على %s اليوم، وأعد فحص النسخة التجريبية وقارن: لا يجوز أن يقرأ أي معتمِد أسوأ من الأساس.']],
      rollback: [['Disable the hybrid suite on the pilot, re-scan to confirm the baseline state is back, then stop the wave.', 'عطّل الحزمة الهجينة على النسخة التجريبية، وأعد الفحص لتأكيد عودة حالة الأساس، ثم أوقف المرحلة.']],
      performance: [['Measure handshake size and latency on the pilot; hybrid handshakes are larger, so confirm middleboxes and MTU paths tolerate them before widening.', 'قس حجم المصافحة وزمنها على النسخة التجريبية؛ مصافحات الهجين أكبر، فتأكد أن الأجهزة الوسيطة ومسارات MTU تتحملها قبل التوسيع.']]
    },
    sig: {
      support: [['Confirm the signing and verification stack of %s supports the new signature before issuing anything.', 'تأكد أن منظومة التوقيع والتحقق لـ%s تدعم التوقيع الجديد قبل إصدار أي شيء.']],
      trust_chain: [['Confirm the new certificate chain of %s validates from a trust anchor the relying parties already received (the trust step above).', 'تأكد أن سلسلة الشهادات الجديدة لـ%s تصحّ من مرساة ثقة وصلت الأطراف المعتمِدة فعلًا (خطوة الثقة أعلاه).']],
      negotiation: [['Keep the old chain served during the overlap window so parties that have not updated still connect.', 'أبقِ السلسلة القديمة مقدَّمة خلال فترة التداخل حتى تتصل الأطراف التي لم تحدّث بعد.']],
      dependents: [['Record who depends on %s today, re-scan the pilot, and compare: no dependent may read worse than the baseline.', 'سجّل مَن يعتمد على %s اليوم، وأعد فحص النسخة التجريبية وقارن: لا يجوز أن يقرأ أي معتمِد أسوأ من الأساس.']],
      rollback: [['Re-serve the previous certificate on the pilot, re-scan to confirm the baseline, then stop the wave.', 'أعد تقديم الشهادة السابقة على النسخة التجريبية، وأعد الفحص لتأكيد الأساس، ثم أوقف المرحلة.']],
      performance: [['Confirm signature and verification latency on the pilot service stays within its budget before widening.', 'تأكد أن زمن التوقيع والتحقق على النسخة التجريبية يبقى ضمن الميزانية قبل التوسيع.']]
    },
    ca: {
      support: [['Confirm the pilot environment can store and use the new trust anchor %s.', 'تأكد أن بيئة التجربة تستطيع تخزين مرساة الثقة الجديدة %s واستخدامها.']],
      trust_chain: [['Confirm a certificate under %s validates in the pilot environment before any leaf is re-issued.', 'تأكد أن شهادة تحت %s تصحّ في بيئة التجربة قبل إعادة إصدار أي شهادة.']],
      negotiation: [],
      dependents: [['List the environments that will receive this anchor; none outside the pilot may change during the test.', 'احصر البيئات التي ستستقبل هذه المرساة؛ لا يجوز أن يتغير أي منها خارج التجربة أثناء الاختبار.']],
      rollback: [['Remove the new anchor from the pilot environment and confirm the baseline contents are back.', 'أزل المرساة الجديدة من بيئة التجربة وتأكد من عودة محتويات الأساس.']],
      performance: []
    },
    gate: {
      support: [['Confirm by hand, on your actual library, HSM and client versions, that ML-KEM and ML-DSA are supported. The tool cannot see them.', 'تأكد بنفسك، على إصدارات مكتباتك وHSM وعملائك الفعلية، أن ML-KEM وML-DSA مدعومان. الأداة لا تراها.']],
      trust_chain: [], negotiation: [], dependents: [],
      rollback: [['If support is missing: do not start any later step; this gate stays open until it passes.', 'إن كان الدعم غائبًا: لا تبدأ أي خطوة لاحقة؛ تبقى هذه البوابة مفتوحة حتى تنجح.']],
      performance: []
    },
    caq: {
      support: [], trust_chain: [], negotiation: [], dependents: [],
      rollback: [['A finding step has nothing to roll back; leave it open until answered.', 'خطوة تحديد لا رجوع فيها؛ تبقى مفتوحة حتى تُجاب.']],
      performance: []
    },
    trust: {
      support: [],
      trust_chain: [['Confirm each updated party validates certificates from the new CA.', 'تأكد أن كل طرف محدَّث يصدّق شهادات جهة الإصدار الجديدة.']],
      negotiation: [['Update one relying party first and confirm the others still work on the old anchors.', 'حدّث طرفًا معتمِدًا واحدًا أولًا وتأكد أن الباقين ما زالوا يعملون بالمراسي القديمة.']],
      dependents: [['List the relying parties and their trust stores as the baseline before any update.', 'احصر الأطراف المعتمِدة ومخازن ثقتها كأساس قبل أي تحديث.']],
      rollback: [['Restore that party\u2019s previous trust store and stop.', 'أعد مخزن الثقة السابق لذلك الطرف وتوقف.']],
      performance: []
    },
    review: {
      support: [], trust_chain: [], negotiation: [], dependents: [],
      rollback: [['A review step has nothing to roll back.', 'خطوة مراجعة لا رجوع فيها.']],
      performance: []
    }
  };

  var CHECK_LABELS = {
    support: { en: 'Algorithm support', ar: 'دعم الخوارزمية' },
    trust_chain: { en: 'Trust chain', ar: 'سلسلة الثقة' },
    negotiation: { en: 'Connected parties', ar: 'الأطراف المتصلة' },
    dependents: { en: 'Affected services', ar: 'الخدمات المتأثرة' },
    rollback: { en: 'Rollback', ar: 'الرجوع' },
    performance: { en: 'Performance and compatibility', ar: 'الأداء والتوافق' }
  };

  function pairs(list, asset) {
    return (list || []).map(function (p) { return { en: p[0].replace(/%s/g, asset || ''), ar: p[1].replace(/%s/g, asset || '') }; });
  }

  // Per-step test protocol from a buildPlan() result.
  function protocol(plan) {
    if (!plan || plan.error) return { error: plan && plan.error ? plan.error : 'noplan' };
    var MP = root.TahsinMigrationPlan;
    var keyByStep = {};
    plan.steps.forEach(function (s) { keyByStep[s.step] = s.key; });
    var out = plan.steps.map(function (s, i) {
      var c = CHECKS[s.kind] || CHECKS.fix;
      var act = MP && MP.actionName ? MP.actionName(s) : { en: s.key, ar: s.key };
      var rs = MP && MP.reasonText ? MP.reasonText(s) : { en: '', ar: '' };
      var checks = {};
      Object.keys(CHECK_LABELS).forEach(function (k) { checks[k] = pairs(c[k], s.asset); });
      return {
        seq: i + 1, step: s.step, wave: s.wave, kind: s.kind, key: s.key,
        action: act, reason: rs,
        asset: s.asset || null, owner: s.owner || null,
        effort_person_days: s.days != null ? s.days : null,
        needs_change: !!CHANGE_KINDS[s.kind],
        needs_human_confirmation: !!HUMAN_KINDS[s.kind],
        prereq: (s.prereq || []).map(function (n) { return keyByStep[n] || String(n); }),
        checks: checks
      };
    });
    return {
      format: FORMAT, version: VERSION,
      steps: out,
      counts: {
        steps: out.length,
        change_steps: out.filter(function (e) { return e.needs_change; }).length,
        human_steps: out.filter(function (e) { return e.needs_human_confirmation; }).length
      },
      plan_fingerprint: plan.fingerprint || null
    };
  }

  function canon(o) {
    if (o === null || typeof o !== 'object') return JSON.stringify(o);
    if (Array.isArray(o)) return '[' + o.map(canon).join(',') + ']';
    var ks = Object.keys(o).sort();
    return '{' + ks.map(function (k) { return JSON.stringify(k) + ':' + canon(o[k]); }).join(',') + '}';
  }

  // Dry-run simulation on the loaded rows, in plan order. Purely on data.
  // Returns the simulated end state per asset, provenance (which step moved
  // it), before/after status counts, and any order violations (a nonzero
  // count means the ordering source was modified; it must stay visible).
  function simulate(rows, plan) {
    if (!plan || plan.error) return { error: plan && plan.error ? plan.error : 'noplan' };
    var state = {}, before = {}, after = {}, i, r;
    for (i = 0; i < (rows || []).length; i++) {
      r = rows[i];
      if (r && r.asset) state[r.asset] = { status: r.status, changed_by: null };
    }
    Object.keys(state).forEach(function (a) { var s = state[a].status; before[s] = (before[s] || 0) + 1; });
    var done = {}, violations = [], run = [];
    plan.steps.forEach(function (s) {
      var bad = (s.prereq || []).filter(function (n) { return !done[n]; });
      if (bad.length) violations.push({ step: s.step, key: s.key, waiting_on: bad });
      var moved = null;
      if (TRANSITIONS[s.kind] && s.asset && state[s.asset]) {
        state[s.asset].status = TRANSITIONS[s.kind];
        state[s.asset].changed_by = s.key;
        moved = { asset: s.asset, to: TRANSITIONS[s.kind] };
      }
      run.push({ step: s.step, key: s.key, status: bad.length ? 'blocked' : 'simulated', moved: moved });
      done[s.step] = 1;
    });
    Object.keys(state).forEach(function (a) { var s = state[a].status; after[s] = (after[s] || 0) + 1; });
    return {
      order_violations: violations.length, violations: violations,
      before: before, after: after,
      end_state: state, run: run,
      moved_assets: run.filter(function (x) { return x.moved; }).length,
      baseline_fingerprint_src: canon({ rows: (rows || []).map(function (x) { return { asset: x.asset, status: x.status, type: x.type, priority: x.priority }; }) }),
      end_fingerprint_src: canon(state)
    };
  }

  // Hash-chained run log (JSONL). sha256hex: async function(string)->hex.
  // Every line carries lane. The engine only writes the simulation lane;
  // staging and production lines are appended later from the team's own
  // re-scans via recordLine. Lanes are never merged: verification reports
  // counts per lane and a successful simulation lane never promotes anything.
  function buildLog(proto, sim, meta, fingerprints, sha256hex) {
    meta = meta || {}; fingerprints = fingerprints || {};
    var lines = [];
    var head = {
      format: FORMAT, tool: 'Tahsin migration assurance', version: VERSION,
      generated: meta.generated || null, generated_at: meta.generatedAt || null,
      plan_fingerprint: proto.plan_fingerprint || null,
      baseline_fingerprint: fingerprints.baseline || null,
      simulated_end_fingerprint: fingerprints.simulatedEnd || null,
      steps: proto.counts.steps, change_steps: proto.counts.change_steps, human_steps: proto.counts.human_steps,
      order_violations: sim.order_violations,
      lanes: LANES.slice(),
      note: 'Lanes are strict: simulation results come from data only, staging and production results only from the team\u2019s own recorded re-scans. A passing simulation is never evidence of production success. The hash chain proves this record was not edited after sealing; it proves nothing about any service.'
    };
    var prev = '0'.repeat(64);
    function addLine(lane, body) {
      var rec = { lane: lane, prev_hash: prev, body: body };
      return Promise.resolve(sha256hex(prev + '|' + lane + '|' + canon(body))).then(function (h) {
        rec.line_hash = h; prev = h; lines.push(rec);
      });
    }
    return addLine('simulation', head).then(function () {
      var p = Promise.resolve();
      proto.steps.forEach(function (e, i) {
        p = p.then(function () {
          var sr = sim.run[i] || {};
          return addLine('simulation', {
            seq: e.seq, step_key: e.key, kind: e.kind, wave: e.wave,
            action_en: e.action.en, action_ar: e.action.ar,
            status: sr.status || 'simulated',
            simulated_move: sr.moved || null,
            checks: Object.keys(e.checks).map(function (k) { return { check: k, items: e.checks[k].length }; })
          });
        });
      });
      return p;
    }).then(function () {
      return { lines: lines, head: lines.length ? lines[lines.length - 1].line_hash : null };
    });
  }

  // Append a staging or production record the team captured itself (a re-scan
  // report fingerprint and its own notes). The engine never fabricates these.
  function recordLine(log, lane, body, sha256hex) {
    if (lane !== 'staging' && lane !== 'production') return Promise.resolve({ error: 'badlane' });
    var prev = log.lines.length ? log.lines[log.lines.length - 1].line_hash : '0'.repeat(64);
    return Promise.resolve(sha256hex(prev + '|' + lane + '|' + canon(body))).then(function (h) {
      log.lines.push({ lane: lane, prev_hash: prev, line_hash: h, body: body });
      log.head = h;
      return { ok: true, head: h };
    });
  }

  function logToJSONL(log) {
    return log.lines.map(function (l) {
      return JSON.stringify({ lane: l.lane, prev_hash: l.prev_hash, line_hash: l.line_hash, body: l.body });
    }).join('\n') + '\n';
  }

  // Verify a JSONL log. Returns per-lane counts so a caller can show the three
  // worlds separately; ok covers chain integrity only. reason names the first
  // failing check (json, lane, prev, hash) and empty says the input had no lines,
  // so a caller never reports "intact" over nothing.
  function verifyLog(text, sha256hex) {
    var raw = String(text || '').trim().split(/\r?\n/).filter(Boolean);
    var prev = '0'.repeat(64), p = Promise.resolve();
    var result = { ok: true, checked: 0, head: null, bad_line: -1, reason: null, empty: raw.length === 0, lanes: { simulation: 0, staging: 0, production: 0 } };
    raw.forEach(function (line, i) {
      p = p.then(function () {
        var rec;
        function fail(why) { result.ok = false; if (result.bad_line < 0) { result.bad_line = i; result.reason = why; } }
        try { rec = JSON.parse(line); } catch (e) { fail('json'); return; }
        if (LANES.indexOf(rec.lane) < 0) { fail('lane'); return; }
        if (rec.prev_hash !== prev) { fail('prev'); return; }
        return Promise.resolve(sha256hex(prev + '|' + rec.lane + '|' + canon(rec.body))).then(function (h) {
          if (h !== rec.line_hash) { fail('hash'); return; }
          prev = rec.line_hash; result.checked++; result.head = h;
          result.lanes[rec.lane]++;
        });
      });
    });
    return p.then(function () { return result; });
  }

  var api = {
    FORMAT: FORMAT, VERSION: VERSION, LANES: LANES, CHECKS: CHECKS, CHECK_LABELS: CHECK_LABELS,
    TRANSITIONS: TRANSITIONS,
    protocol: protocol, simulate: simulate,
    buildLog: buildLog, recordLine: recordLine, logToJSONL: logToJSONL, verifyLog: verifyLog, canon: canon
  };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.TahsinAssurance = api;
})(typeof self !== 'undefined' ? self : this);
