// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
(function () {
  var S = window.TahsinShor, $ = function (i) { return document.getElementById(i); };
  function B(ar, en) { return '<span class="ar">' + ar + '</span><span class="en">' + en + '</span>'; }
  function chart(lg) {
    var Q = lg.Q, bins = Math.min(256, Q), per = Q / bins, mx = 0, v = [];
    for (var b = 0; b < bins; b++) { var m = 0; for (var k = 0; k < per; k++) m = Math.max(m, lg.probs[b * per + k]); v.push(m); if (m > mx) mx = m; }
    var w = 640, h = 140, bw = w / bins, s = '<svg viewBox="0 0 ' + w + ' ' + (h + 18) + '" role="img" aria-label="measurement probabilities" style="width:100%;height:auto;background:#0b1220;border-radius:12px">';
    for (b = 0; b < bins; b++) { var bh = mx ? v[b] / mx * h : 0; s += '<rect x="' + (b * bw).toFixed(2) + '" y="' + (h - bh + 4).toFixed(1) + '" width="' + Math.max(bw - .4, 3).toFixed(2) + '" height="' + bh.toFixed(1) + '" fill="#f26a1b"/>'; }
    var y = Math.floor(lg.y / per) * bw; s += '<rect x="' + y.toFixed(2) + '" y="2" width="' + Math.max(bw, 2).toFixed(2) + '" height="' + (h + 4) + '" fill="none" stroke="#fff" stroke-width="1.2"/>';
    return s + '<text x="4" y="' + (h + 15) + '" fill="#9fb0cc" font-size="11">0</text><text x="' + (w - 4) + '" y="' + (h + 15) + '" fill="#9fb0cc" font-size="11" text-anchor="end">' + (Q - 1) + '</text></svg>';
  }
  function run() {
    // the factoring demo is a different tool: a key-read error above it must not stay on screen
    if (window.TahsinKeyUI) window.TahsinKeyUI.clearError();
    var N = parseInt($('qN').value, 10), out = $('qOut'), err = '';
    if (!(N >= 4 && N <= S.MAXN)) err = B('أدخل رقمًا بين 4 و' + S.MAXN + '.', 'Enter a number between 4 and ' + S.MAXN + '.');
    else if (N % 2 === 0) err = B('الرقم زوجي، عامله 2 واضح ولا يحتاج Shor.', 'The number is even: 2 is a factor, no Shor needed.');
    else { var r = S.factor(N, { maxTries: 30, coprimeOnly: true }); if (r.error === 'prime') err = B('هذا الرقم أولي، لا يمكن تحليله.', 'That number is prime, it cannot be factored.'); else if (r.error === 'primepower') err = B('قوة عدد أولي. Shor يعالج هذه الحالة بطريقة كلاسيكية بسيطة، لذلك استثنيناها.', 'A prime power. These have a simple classical solution, so the demo skips them.'); }
    if (err) { out.innerHTML = '<p class="note">' + err + '</p>'; return; }
    var h = '', i, lg;
    for (i = 0; i < r.runs.length; i++) {
      lg = r.runs[i];
      h += '<div class="run"><h3>' + B('المحاولة ', 'Attempt ') + (i + 1) + '</h3>';
      if (lg.lucky) { h += '<p>' + B('اخترنا a = ' + lg.a + ' وكان gcd(a, N) = ' + lg.lucky + ' فوجدنا عاملًا مباشرة بالحظ. هذه ليست خطوة كمّية.', 'Picked a = ' + lg.a + ' and gcd(a, N) = ' + lg.lucky + ', so a factor fell out by luck. No quantum step here.') + '</p></div>'; continue; }
      h += '<ol><li>' + B('اخترنا a = ' + lg.a + ' (أولي مع N). سجلّ العدّ: ' + lg.t + ' كيوبت (Q = ' + lg.Q + ').', 'Picked a = ' + lg.a + ' (coprime to N). Counting register: ' + lg.t + ' qubits (Q = ' + lg.Q + ').') + '</li>' +
        '<li>' + B('تراكب منتظم على كل قيم x ثم حساب a^x mod N في سجلّ العمل (تُطبَّق كتبديل واحد على الحالات).', 'Uniform superposition over every x, then a^x mod N into the work register (applied as one permutation of basis states).') + '</li>' +
        '<li>' + B('قياس سجلّ العمل أعطى ' + lg.workMeasured + '. بقيت قيم x التي تعطي هذه النتيجة، بين كل منها r خطوة: ' + lg.support.join(', ') + ' ...', 'Measuring the work register gave ' + lg.workMeasured + '. Only the x values that give it remain, spaced r apart: ' + lg.support.join(', ') + ' ...') + '</li>' +
        '<li>' + B('تحويل فورييه الكمّي ثم قياس سجلّ العدّ أعطى y = ' + lg.y + ' (الإطار الأبيض في الرسم). القمم تقع عند مضاعفات Q/r.', 'Quantum Fourier transform, then measuring the counting register gave y = ' + lg.y + ' (white frame in the chart). Peaks sit at multiples of Q/r.') + '</li>' +
        '<li>' + B('كسور متصلة لـ y/Q أعطت مقامات: ' + (lg.denoms.join(', ') || 'لا شيء') + '. الدورة المختبَرة r = ' + (lg.r || 'لم نجد') + '.', 'Continued fractions of y/Q gave denominators: ' + (lg.denoms.join(', ') || 'none') + '. Verified period r = ' + (lg.r || 'not found') + '.') + '</li>' +
        '<li>' + (lg.factors ? B('r زوجي ونتيجة a^(r/2) مناسبة. gcd أعطى العاملين: <b>' + lg.factors[0] + ' × ' + lg.factors[1] + ' = ' + N + '</b>.', 'r is even and a^(r/2) is usable. gcd gives the factors: <b>' + lg.factors[0] + ' × ' + lg.factors[1] + ' = ' + N + '</b>.') : B('هذه المحاولة لم تعطِ عاملين (حظ سيئ في y أو r فردي). نعيد بقيمة a جديدة. هذا طبيعي في Shor.', 'This attempt gave no factors (an unlucky y, or odd r). We retry with a new a. That is normal for Shor.')) + '</li></ol>';
      if (i === r.runs.length - 1 || lg.factors) h += chart(lg);
      h += '</div>';
    }
    h = '<p class="res">' + (r.factors ? B('النتيجة: ', 'Result: ') + '<b>' + N + ' = ' + r.factors[0] + ' × ' + r.factors[1] + '</b>' : B('لم ينجح في ' + r.runs.length + ' محاولة.', 'No success in ' + r.runs.length + ' attempts.')) + '</p>' + h;
    out.innerHTML = h;
  }
  $('qRun').onclick = run; $('qN').onkeydown = function (e) { if (e.key === 'Enter') run(); };
  Array.prototype.forEach.call(document.querySelectorAll('[data-n]'), function (b) { b.onclick = function () { $('qN').value = b.dataset.n; run(); }; });
  run();
})();
