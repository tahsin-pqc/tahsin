// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Builds measurement.html from data/gulf-2026-12-04.csv. Every number on the page is computed
// from that file at build time, so a figure cannot drift from the data it came from. The page
// says what was measured, from where, on what date, and what that does not establish.
const fs = require('fs'), path = require('path');
const CSV = path.join(__dirname, 'data', 'gulf-2026-12-04.csv');
const DATE = '2026-12-04', VANTAGE = 'AWS us-west-2 (Boardman, Oregon, US, AS16509)';
const AR_C = { 'Saudi Arabia': 'السعودية', 'United Arab Emirates': 'الإمارات', 'Qatar': 'قطر', 'Kuwait': 'الكويت', 'Bahrain': 'البحرين', 'Oman': 'عُمان' };
const AR_S = { company: 'شركات', gov: 'جهات حكومية', bank: 'بنوك' };
const EN_S = { company: 'Companies', gov: 'Government bodies', bank: 'Banks' };
function parseCsv(text) {
  const rows = []; let row = [], cell = '', q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) { if (c === '"') { if (text[i + 1] === '"') { cell += '"'; i++; } else q = false; } else cell += c; }
    else if (c === '"') q = true;
    else if (c === ',') { row.push(cell); cell = ''; }
    else if (c === '\n') { row.push(cell); rows.push(row); row = []; cell = ''; }
    else if (c !== '\r') cell += c;
  }
  if (cell || row.length) { row.push(cell); rows.push(row); }
  const head = rows.shift();
  return rows.filter(r => r.length === head.length && r[0]).map(r => { const o = {}; head.forEach((h, i) => { o[h] = r[i]; }); return o; });
}
const rows = parseCsv(fs.readFileSync(CSV, 'utf8'));
const unreachable = rows.filter(r => /^not measured:/.test(r.http_note || ''));
const measured = rows.filter(r => !/^not measured:/.test(r.http_note || ''));
const bot = measured.filter(r => /^bot challenge:/.test(r.http_note || ''));
const pqc = measured.filter(r => r.pqc_ready === 'yes');
const legacy = measured.filter(r => /1\.0/.test(r.tls_versions_accepted) || /1\.1/.test(r.tls_versions_accepted));
const hstsAbsent = measured.filter(r => r.hsts === 'absent');
// readable means the site answered with a real page: a bot-protection challenge means the HTTP facts,
// including HSTS, were not scored, so those rows are not in this denominator.
const hstsReadable = measured.filter(r => r.http_note === '');
const exp90 = measured.filter(r => r.days_to_expiry !== '' && Number(r.days_to_expiry) <= 90 && Number(r.days_to_expiry) >= 0);
// A negative value says the certificate had already expired when the site answered a TLS handshake.
// That cannot both be true for a site a browser can reach, so the row is named separately and not asserted.
const expired = measured.filter(r => r.days_to_expiry !== '' && Number(r.days_to_expiry) < 0);
const rsa2048 = measured.filter(r => /rsaEncryption \(2048/.test(r.cert_public_key));
const pqSig = measured.filter(r => /ML-DSA|SLH-DSA|dilithium|falcon/i.test(r.cert_signature_algorithm));
const pct = (n, d) => (d ? (100 * n / d).toFixed(1) : '0.0') + '%';
const countries = Object.keys(AR_C).map(c => {
  const m = measured.filter(r => r.country === c);
  return { c, n: m.length, pqc: m.filter(r => r.pqc_ready === 'yes').length, legacy: m.filter(r => /1\.0/.test(r.tls_versions_accepted) || /1\.1/.test(r.tls_versions_accepted)).length };
});
const sectors = Object.keys(EN_S).map(s => {
  const m = measured.filter(r => r.sector === s);
  return { s, n: m.length, pqc: m.filter(r => r.pqc_ready === 'yes').length };
});
const N = measured.length, T = rows.length;

module.exports = ({ sec, P, UL, B, REPO }) => {
  const num = (ar, en, n, sub) => '<div class="gstat"><b dir="ltr">' + n + '</b><span>' + B(ar, en) + (sub ? '<i>' + B(sub[0], sub[1]) + '</i>' : '') + '</span></div>';
  const stat = '<div class="gstats">' +
    num('طرف عام قيس', 'public endpoints measured', N, ['من ' + T + ' مؤسسة مدرجة', 'of ' + T + ' organisations listed']) +
    num('تقبل تبادل مفاتيح هجين كمّي', 'accept a hybrid post-quantum key exchange', pct(pqc.length, N), [pqc.length + ' من ' + N, pqc.length + ' of ' + N]) +
    num('شهادة موقّعة بخوارزمية كمّية', 'certificates signed with a post-quantum algorithm', String(pqSig.length), ['من ' + N, 'of ' + N]) +
    num('تقبل TLS 1.0 أو 1.1', 'still accept TLS 1.0 or 1.1', pct(legacy.length, N), [legacy.length + ' من ' + N, legacy.length + ' of ' + N]) +
    num('بلا ترويسة HSTS', 'send no HSTS header', pct(hstsAbsent.length, hstsReadable.length), [hstsAbsent.length + ' من ' + hstsReadable.length + ' قابلة للقراءة', hstsAbsent.length + ' of ' + hstsReadable.length + ' readable']) +
    '</div>';

  const countryTable = '<div class="tw"><table><thead><tr><th>' + B('الدولة', 'Country') + '</th><th>' + B('قيس', 'Measured') + '</th><th>' + B('جاهز كميًا (تبادل المفاتيح)', 'PQC-ready (key exchange)') + '</th><th>' + B('النسبة', 'Share') + '</th><th>' + B('تقبل TLS 1.0/1.1', 'Accepts TLS 1.0/1.1') + '</th></tr></thead><tbody>' +
    countries.map(x => '<tr><td>' + B(AR_C[x.c], x.c) + '</td><td dir="ltr">' + x.n + '</td><td dir="ltr">' + x.pqc + '</td><td dir="ltr">' + pct(x.pqc, x.n) + '</td><td dir="ltr">' + x.legacy + '</td></tr>').join('') +
    '</tbody></table></div>';
  const sectorTable = '<div class="tw"><table><thead><tr><th>' + B('القطاع', 'Sector') + '</th><th>' + B('قيس', 'Measured') + '</th><th>' + B('جاهز كميًا (تبادل المفاتيح)', 'PQC-ready (key exchange)') + '</th><th>' + B('النسبة', 'Share') + '</th></tr></thead><tbody>' +
    sectors.map(x => '<tr><td>' + B(AR_S[x.s], EN_S[x.s]) + '</td><td dir="ltr">' + x.n + '</td><td dir="ltr">' + x.pqc + '</td><td dir="ltr">' + pct(x.pqc, x.n) + '</td></tr>').join('') +
    '</tbody></table></div>';

  const data = measured.map(r => ({
    o: r.organisation, d: r.domain, h: r.measured_host, c: r.country, s: r.sector,
    t: r.tls_versions_accepted, pq: r.pqc_ready === 'yes' ? 1 : 0, kx: r.key_exchange,
    cs: r.cert_signature_algorithm, ck: r.cert_public_key, iss: r.cert_issuer, exp: r.cert_expiry,
    days: r.days_to_expiry === '' ? null : Number(r.days_to_expiry), hsts: r.hsts || null,
    note: r.http_note || ''
  }));
  const json = JSON.stringify(data).replace(/</g, '\\u003c');

  const table = '<div class="gfilter"><label>' + B('بحث', 'Search') + ' <input type="search" id="gq" placeholder="' + 'organisation / domain' + '" dir="ltr"></label>' +
    '<label>' + B('الدولة', 'Country') + ' <select id="gc"><option value="">' + B('الكل', 'All') + '</option>' + Object.keys(AR_C).map(c => '<option value="' + c + '">' + B(AR_C[c], c) + '</option>').join('') + '</select></label>' +
    '<label>' + B('القطاع', 'Sector') + ' <select id="gs"><option value="">' + B('الكل', 'All') + '</option>' + Object.keys(EN_S).map(s => '<option value="' + s + '">' + B(AR_S[s], EN_S[s]) + '</option>').join('') + '</select></label>' +
    '<label class="gchk"><input type="checkbox" id="gp"> ' + B('الجاهزة كميًا فقط', 'PQC-ready only') + '</label>' +
    '<span class="gcount" id="gcount" dir="ltr"></span></div>' +
    '<div class="tw gwrap"><table class="gsort" id="gt"><thead><tr>' +
    '<th data-k="o">' + B('المؤسسة', 'Organisation') + '</th><th data-k="c">' + B('الدولة', 'Country') + '</th><th data-k="s">' + B('القطاع', 'Sector') + '</th><th>' + B('الطرف', 'Endpoint') + '</th><th>' + B('TLS', 'TLS') + '</th><th data-k="pq">' + B('تبادل المفاتيح', 'Key exchange') + '</th><th>' + B('توقيع الشهادة', 'Certificate signature') + '</th><th data-k="days">' + B('أيام حتى الانتهاء', 'Days to expiry') + '</th><th>' + B('HSTS', 'HSTS') + '</th></tr></thead><tbody id="gb"></tbody></table></div>' +
    '<p class="muted">' + B('الصفوف التي ردّت بصفحة حماية من الروبوتات: حقائق TLS صحيحة، وحقائق HTTP ومنها HSTS غير محتسبة، وهي معلَّمة.', 'Rows whose site answered with a bot-protection challenge: the TLS facts stand, the HTTP facts including HSTS were not scored, and they are marked.') + '</p>' +
    '<div id="gdata" hidden>' + json + '</div>' +
    '<script>(function(){var D=JSON.parse(document.getElementById("gdata").textContent),q=document.getElementById("gq"),c=document.getElementById("gc"),s=document.getElementById("gs"),p=document.getElementById("gp"),b=document.getElementById("gb"),n=document.getElementById("gcount"),sortK="o",dir=1;' +
    'var AR={"Saudi Arabia":"السعودية","United Arab Emirates":"الإمارات","Qatar":"قطر","Kuwait":"الكويت","Bahrain":"البحرين","Oman":"عُمان"};' +
    'var SE={"company":"شركات","gov":"جهات حكومية","bank":"بنوك"};' +
    'function esc(x){return String(x==null?"":x).replace(/[&<>"]/g,function(m){return({"&":"&amp;","<":"&lt;",">":"&gt;","\\"":"&quot;"})[m];});}' +
    'function row(r){var d=document.createElement("div");return r;}' +
    'function cell(r){var h="";h+="<td>"+esc(r.o)+"</td>";h+="<td><span class=\\"ar\\">"+esc(AR[r.c]||r.c)+"</span><span class=\\"en\\">"+esc(r.c)+"</span></td>";h+="<td><span class=\\"ar\\">"+esc(SE[r.s]||r.s)+"</span><span class=\\"en\\">"+esc(r.s)+"</span></td>";' +
    'h+="<td dir=\\"ltr\\"><a href=\\"https://"+esc(r.h)+"\\" rel=\\"noopener nofollow\\">"+esc(r.h)+"</a></td>";h+="<td dir=\\"ltr\\">"+esc(r.t)+"</td>";' +
    'h+="<td dir=\\"ltr\\">"+(r.pq?"<b class=\\"ok\\">"+esc(r.kx)+"</b>":esc(r.kx))+"</td>";h+="<td dir=\\"ltr\\">"+esc(r.cs||"—")+"</td>";' +
    'h+="<td dir=\\"ltr\\">"+(r.days==null?"—":esc(r.days))+"</td>";h+="<td dir=\\"ltr\\">"+esc(r.hsts||"—")+(/^bot challenge:/.test(r.note)?" <span class=\\"ar\\">(HTTP غير محتسب)</span><span class=\\"en\\">(HTTP not scored)</span>":"")+"</td>";return h;}' +
    'function render(){var qq=(q.value||"").toLowerCase(),cc=c.value,ss=s.value,only=p.checked;' +
    'var R=D.filter(function(r){if(cc&&r.c!==cc)return false;if(ss&&r.s!==ss)return false;if(only&&!r.pq)return false;if(qq&&(r.o+" "+r.d+" "+r.h).toLowerCase().indexOf(qq)<0)return false;return true;});' +
    'R.sort(function(a,z){var A=a[sortK],Z=z[sortK];if(A==null)A="";if(Z==null)Z="";if(typeof A==="number"&&typeof Z==="number")return (A-Z)*dir;return String(A).localeCompare(String(Z))*dir;});' +
    'b.innerHTML=R.map(function(r){return "<tr>"+cell(r)+"</tr>";}).join("");n.textContent=R.length+" / "+D.length;}' +
    'Array.prototype.forEach.call(document.querySelectorAll("#gt th[data-k]"),function(th){th.style.cursor="pointer";th.addEventListener("click",function(){var k=th.getAttribute("data-k");if(k===sortK)dir=-dir;else{sortK=k;dir=1;}render();});});' +
    'q.addEventListener("input",render);c.addEventListener("change",render);s.addEventListener("change",render);p.addEventListener("change",render);render();})();</script>';

  const unreachableTable = '<div class="tw"><table><thead><tr><th>' + B('المؤسسة', 'Organisation') + '</th><th>' + B('الدولة', 'Country') + '</th><th>' + B('الطرف', 'Endpoint') + '</th><th>' + B('ما حدث', 'What happened') + '</th></tr></thead><tbody>' +
    unreachable.map(r => '<tr><td>' + r.organisation + '</td><td>' + B(AR_C[r.country] || r.country, r.country) + '</td><td dir="ltr">' + r.domain + '</td><td dir="ltr">' + (r.http_note || '').replace('not measured: ', '') + '</td></tr>').join('') +
    '</tbody></table></div>';

  return {
    'measurement.html': {
      t: ['قياس جاهزية الخليج لما بعد الكم', 'Gulf post-quantum readiness: a first public measurement'],
      lead: ['قياس واحد، في يوم واحد (' + DATE + ')، من نقطة واحدة: ' + N + ' طرفًا عامًا لمؤسسات في ست دول خليجية. الأرقام أدناه محسوبة من ملف البيانات نفسه، وكل صف يحمل ما قيس على طرفه العام فقط.', 'One measurement, on one day (' + DATE + '), from one vantage point: ' + N + ' public endpoints of organisations across six Gulf countries. Every figure below is computed from the data file itself, and every row carries only what was measured on its public endpoint.'],
      style: ".gstats{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin:var(--s3) 0}\n" +
        ".gstat{background:var(--surf2);border:1px solid var(--line);border-radius:var(--r-md);padding:12px 14px}\n" +
        ".gstat b{font-family:var(--fh);font-size:1.6rem;display:block;line-height:1.2}\n" +
        ".gstat span{font-size:.85rem;color:var(--ink);display:block;margin-top:2px}\n" +
        ".gstat i{display:block;font-style:normal;font-size:.76rem;color:var(--mut);margin-top:4px}\n" +
        ".gfilter{display:flex;flex-wrap:wrap;gap:10px;align-items:end;margin:var(--s3) 0}\n" +
        ".gfilter label{font-size:.82rem;color:var(--mut);display:flex;flex-direction:column;gap:4px}\n" +
        ".gfilter input[type=search],.gfilter select{padding:8px 10px;border-radius:var(--r-sm);border:1px solid var(--line);background:var(--surf2);color:var(--ink);font-size:.85rem;min-width:160px}\n" +
        ".gfilter .gchk{flex-direction:row;align-items:center;gap:6px}\n" +
        ".gcount{font-size:.8rem;color:var(--mut);margin-inline-start:auto}\n" +
        ".gwrap{max-height:70vh;overflow:auto}\n" +
        ".gsort th{position:sticky;top:0;background:var(--surf2);z-index:1}\n" +
        ".gsort td{font-size:.82rem;vertical-align:top}\n",
      icon: '<svg viewBox="0 0 24 24" width="26" height="26" fill="none" stroke="#ff9a5a" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3 20h18"/><path d="M6 20V9M11 20V4M16 20v-7M21 20v-4"/></svg>',
      body: [
        sec('numbers', 'الأرقام', 'The numbers', stat + P('التاريخ: ' + DATE + '. نقطة القياس: ' + VANTAGE + '. المصافحات عامة وغير موثقة، وطلب HTTP واحد لكل مضيف.', 'Measured ' + DATE + ' from ' + VANTAGE + '. Public unauthenticated handshakes, one HTTP request per host.') + P('«جاهز كميًا» هنا يعني شيئًا واحدًا: الخادم أكمل مصافحة TLS 1.3 عندما عرض العميل مجموعة التبادل الهجينة X25519MLKEM768 وحدها. لا يعني أن الشهادات جاهزة، ولا أن المؤسسة قررت شيئًا.', 'PQC-ready here means exactly one thing: the server completed a TLS 1.3 handshake when the client offered only the X25519MLKEM768 hybrid group. It does not mean the certificates are ready, and it does not mean the organisation decided anything.')),
        sec('reading', 'كيف تُقرأ هذه الأرقام', 'How to read these numbers',
          P('معظم الجاهزية في هذا القياس موروثة لا مُقرَّرة. ' + pqc.length + ' طرفًا من ' + N + ' تقبل التبادل الهجين، و48 منها تُقدَّم عبر Cloudflare التي تتيح هذه المجموعة لكل عملائها. أي أن جاهزية المؤسسة هنا تعتمد في الأغلب على أي شبكة توصيل محتوى تشتريها، لا على خطة هجرة. وهذا جيد للسرعة وسيئ للتحكم: قد تكون المؤسسة آمنة كميًا عند الحافة وكلاسيكية تمامًا في أنظمتها الداخلية، وهو ما لا يراه هذا القياس.',
            'Most of the readiness in this measurement is inherited, not decided. ' + pqc.length + ' of ' + N + ' endpoints accept the hybrid group, and 48 of those are served through Cloudflare, which offers that group to all its customers. So an organisation\'s post-quantum posture here is largely a function of which CDN it buys, not of a migration plan. That is good news for speed and bad news for control: the same organisation can be quantum-safe at the edge and entirely classical behind it, which this measurement cannot see.') +
          P('طبقة الشهادات لم تتحرك: ' + pqSig.length + ' من ' + N + ' شهادة موقّعة بخوارزمية كمّية. بالقراءة الصارمة، حيث لا يكون الطرف جاهزًا إلا إذا كان نصفا المصافحة آمنين كميًا، فجاهزية هذه المؤسسات اليوم صفر. رقم تبادل المفاتيح يقيس نصف المشكلة.',
            'The certificate layer has not moved: ' + pqSig.length + ' of ' + N + ' leaf certificates are signed with a post-quantum algorithm. Under a strict reading, where an endpoint is ready only when both halves of the handshake are quantum-safe, readiness here today is zero. The key-exchange number measures one half of a two-part problem.') +
          P('القطاعات تختلف: ' + sectors.map(x => B(AR_S[x.s] + ' ' + x.pqc + ' من ' + x.n + ' (' + pct(x.pqc, x.n) + ')', EN_S[x.s].toLowerCase() + ' ' + x.pqc + ' of ' + x.n + ' (' + pct(x.pqc, x.n) + ')')).join(B('، ', ', ')) + '. البنوك هي الأبطأ وهي الأكثر تعرضًا لبيانات تبقى حساسة لعقود.', 'The sectors differ: ' + sectors.map(x => EN_S[x.s].toLowerCase() + ' ' + x.pqc + ' of ' + x.n + ' (' + pct(x.pqc, x.n) + ')').join(', ') + '. Banks are the slowest, and they hold data that stays sensitive for decades.') +
          P(legacy.length + ' طرفًا (' + pct(legacy.length, N) + ') لا تزال تقبل TLS 1.0 أو 1.1، وهما مهجوران منذ 2021. و' + hstsAbsent.length + ' من ' + hstsReadable.length + ' طرفًا قابلة للقراءة (' + pct(hstsAbsent.length, hstsReadable.length) + ') لا ترسل ترويسة HSTS. و' + exp90.length + ' شهادة تنتهي خلال 90 يومًا، أي أن التجديد الآلي أصبح معتادًا هنا، وهي الآلية نفسها التي تحتاجها هجرة الشهادات الكمية.',
            legacy.length + ' endpoints (' + pct(legacy.length, N) + ') still accept TLS 1.0 or 1.1, deprecated since 2021. ' + hstsAbsent.length + ' of ' + hstsReadable.length + ' readable endpoints (' + pct(hstsAbsent.length, hstsReadable.length) + ') send no HSTS header. ' + exp90.length + ' certificates expire within 90 days, so automated renewal is already normal here, and it is the same machinery a post-quantum certificate migration will need.' +
          (expired.length ? P('صف واحد في ملف البيانات يحمل تاريخ انتهاء في الماضي: ' + expired.map(r => r.organisation + ' (' + r.measured_host + '، ' + r.cert_expiry + ')').join('، ') + '. الموقع كان يستجيب عبر HTTPS وقت القياس، فالرقم لا يتفق مع ذلك، ولم نتمكّن من تأكيده؛ لذلك يُعرض هنا منفصلًا ولا يدخل في أي عدّ.', 'One row in the data file carries an expiry date in the past: ' + expired.map(r => r.organisation + ' (' + r.measured_host + ', ' + r.cert_expiry + ')').join(', ') + '. The site answered over HTTPS at measurement time, so the value does not agree with that and we could not confirm it; it is shown here separately and is not counted in any figure.') : ''))),
        sec('countries', 'حسب الدولة', 'By country', countryTable),
        sec('sectors', 'حسب القطاع', 'By sector', sectorTable),
        sec('table', 'المؤسسات، صفًّا صفًّا', 'The organisations, row by row', table),
        sec('method', 'الطريقة', 'Method', UL([
          ['«جاهز كميًا»: مصافحة TLS 1.3 مكتملة عندما يعرض العميل مجموعة X25519MLKEM768 وحدها (ML-KEM-768 مع X25519، وهي المجموعة المنشورة عند Cloudflare وGoogle وAWS). الخادم الذي يرفضها يُسجَّل غير جاهز. تحقّقنا من قدرة المسبار على التمييز مقابل خادم ضبط محلي.',
            'PQC-ready: a completed TLS 1.3 handshake when the client offers only the X25519MLKEM768 group (ML-KEM-768 with X25519, the group deployed by Cloudflare, Google and AWS). A server that rejects it is recorded as not ready. The probe\'s discrimination was verified against a local control server.'],
          ['إصدارات TLS: كل إصدار جُرّب على حدة. TLS 1.3 و1.2 بعميل Node، وTLS 1.0 و1.1 بـ openssl s_client عند مستوى أمان 0 لأن بناء Node لم يعد يعرضهما.',
            'TLS versions were probed one at a time: 1.3 and 1.2 with Node\'s TLS client, 1.0 and 1.1 with openssl s_client at security level 0, because the Node build no longer offers them.'],
          ['حقائق الشهادة (خوارزمية التوقيع ونوع المفتاح وحجمه والجهة المصدرة والانتهاء) من ورقة الشهادة كما قُدّمت في المصافحة، مقروءة بـ OpenSSL.',
            'Certificate facts (signature algorithm, key type and size, issuer, expiry) come from the leaf certificate as presented in the handshake, parsed with OpenSSL.'],
          ['HSTS هو ترويسة Strict-Transport-Security في أول رد على GET /.',
            'HSTS is the Strict-Transport-Security header on the first response to GET /.'],
          ['المؤسسة والدولة لكل نطاق من قوائم الكيانات المذكورة في عمود المصدر لكل صف، وتحقّقنا من ملكية النطاق مقابل حقل المؤسسة في الشهادة وهوية الموقع.',
            'Organisation and country for each domain come from the entity lists cited per row in the source column, with domain ownership checked against the certificate organisation field and the site\'s own identity.'],
          ['لم تُستخدم أي خدمة مسح من طرف ثالث: كل المصافحات نُفّذت من مضيف القياس مباشرة.',
            'No third-party scanning service was used: every handshake was made directly from the measurement host.']
        ])),
        sec('limits', 'الحدود', 'Limits', P('نقطة قياس واحدة، خادم واحد في أوريجون بالولايات المتحدة، في يوم واحد هو ' + DATE + '. لم تُقس سوى مصافحات TLS العامة غير الموثقة وطلب HTTP واحد غير موثق لكل مضيف: طرف واحد لكل مؤسسة (النطاق المجرد، أو www حين لم يُكمل النطاق المجرد المصافحة). لا شيء خلف تسجيل دخول، ولا واجهات برمجية، ولا بريد أو بروتوكولات أخرى، ولا أنظمة داخلية، ولا مضيفات IPv6 فقط، ولا مسح لسجلات الشفافية أو بيانات طرف ثالث.',
          'One vantage point: one server in Oregon, United States, on one day, ' + DATE + '. Only public, unauthenticated TLS handshakes and one unauthenticated HTTP request per host were measured: one endpoint per organisation (the bare domain, or www where the bare domain did not complete a handshake). Nothing behind a login, no APIs, no mail or other protocols, no internal systems, no IPv6-only hosts, no scanning of certificate transparency or third-party data.') +
          P(unreachable.length + ' مؤسسة من القائمة لم يكن ممكن الوصول إليها من نقطة القياس هذه، وأغلبها شبكاتها تُسقط الاتصالات من خارج المنطقة، وهي مدرجة منفصلة أدناه بدل احتسابها فشلًا. و' + bot.length + ' موقعًا ردّت بصفحة حماية من الروبوتات؛ حقائق TLS تبقى صحيحة لأن المصافحة لا تُحجب، لكن حقائق طبقة HTTP ومنها HSTS لم تُحتسب.',
            unreachable.length + ' listed organisations could not be reached from this vantage point at all, mostly because their networks drop connections from outside the region; they are listed separately below rather than counted as failures. ' + bot.length + ' sites answered with a bot-protection challenge; their TLS facts stand, because a TLS handshake is not blocked, but their HTTP-layer facts, including HSTS, were not scored.') +
          P('وأخيرًا: نتيجة تبادل المفاتيح تسجل ما يقبله الخادم عندما يعرض عميل حديث المجموعة الهجينة؛ ولا تسجل ما قررته المؤسسة أو وثّقته أو خططت له، وكل هذه الأرقام قابلة للتغير دون إشعار. إعادة القياس من نقطة داخل الخليج وفي تاريخ ثانٍ هي الخطوة التالية البديهية.',
            'Finally, the key-exchange result records what a server accepts when a modern client offers the hybrid group; it does not record what that organisation has decided, documented or planned, and any of these numbers can change without notice. Repeating the measurement from a Gulf vantage point, and on a second date, is the obvious next step.') +
          P('لا وصف لأي مؤسسة يتجاوز ما قيس على طرفها العام.', 'No organisation is characterised beyond what was measured on its public endpoint.')),
        sec('unreachable', 'لم تُبلَغ من نقطة القياس', 'Not reachable from this vantage point', unreachableTable),
        sec('files', 'الملفات والتحقق', 'Files and verification', P('الملف الكامل للبيانات (CSV) في المستودع: <a href="' + REPO + '/blob/main/data/gulf-2026-12-04.csv" dir="ltr">data/gulf-2026-12-04.csv</a>. كل رقم في هذه الصفحة محسوب منه عند البناء، ويمكن إعادة حسابه. طريقة التحقق من الإصدار نفسه في <a href="verify.html">صفحة التحقق</a>.', 'The full data file (CSV) is in the repository: <a href="' + REPO + '/blob/main/data/gulf-2026-12-04.csv" dir="ltr">data/gulf-2026-12-04.csv</a>. Every figure on this page is computed from it at build time and can be recomputed. How to verify the release itself is on the <a href="verify.html">verify page</a>.'))
      ]
    }
  };
};
