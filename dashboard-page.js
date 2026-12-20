// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The dashboard page body and its script. Every number comes from board.js, which runs the real
// engine at build time; nothing on this page counts, sums or classifies anything itself.
const B = (ar, en) => `<span class="ar">${ar}</span><span class="en">${en}</span>`;
// Digits inside Arabic prose reorder without an isolated run: <bdi dir="ltr"> keeps "Z = 15" a unit.
const bdi = x => `<bdi dir="ltr">${x}</bdi>`;
const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));

const LEVEL = { critical: ['حرج', 'Critical'], high: ['مرتفع', 'High'], medium: ['متوسط', 'Medium'], low: ['منخفض', 'Low'], none: ['لا نتائج', 'No findings'] };
const STATUS = {
  vulnerable: ['ضعيف أمام الكمّي', 'Quantum-vulnerable'], weak: ['مكسور/متقادم اليوم', 'Broken/obsolete today'],
  review: ['للمراجعة', 'Needs review'], ok: ['سليم', 'OK'], pqc: ['مقاوم للكمّي', 'Post-quantum'], hybrid: ['هجين', 'Hybrid'],
};
const TYPE = { tls: ['بروتوكولات', 'Protocols'], cert: ['شهادات', 'Certs/keys'], code: ['كود', 'Code'], other: ['أخرى', 'Other'], weak: ['متقادم', 'Obsolete'] };
const PILL = { P0: 'p1', P1: 'p2', P2: 'p3', P3: 'p4', R: 'p3' };
// The engine's priority codes are not all words: 'R' is review, 'M' is post-quantum or hybrid, and 'none'
// is fine. A reader sees the words; the code stays in data-p so the filter still works.
const PR_LABEL = { R: ['للمراجعة', 'Review'], M: ['هجين أو مقاوم', 'PQC or hybrid'], none: ['سليم', 'OK'] };
const prLabel = pr => PR_LABEL[pr] ? B(PR_LABEL[pr][0], PR_LABEL[pr][1]) : '<span dir="ltr">' + esc(pr) + '</span>';
// Chart labels are short on purpose: the full wording lives in the table, where there is room for it.
const STATUS_SHORT = {
  vulnerable: ['ضعيف كمّيًا', 'Vulnerable'], weak: ['مكسور اليوم', 'Broken today'], review: ['مراجعة', 'Review'],
  ok: ['سليم', 'OK'], pqc: ['مقاوم', 'PQC'], hybrid: ['هجين', 'Hybrid'],
};

function kpis(b) {
  const c = b.counts, pct = b.progress == null ? '—' : b.progress + '%';
  return `<div class="kpis">
<div class="kpi"><span class="k">${B('الأصول المقيَّمة', 'Assets assessed')}</span><b>${c.total}</b><span class="u">${B('بعد إزالة التكرار من ' + c.raw + ' سجلًّا', 'after de-duplication from ' + c.raw + ' records')}</span></div>
<div class="kpi hot"><span class="k">${B('معرّضة', 'Exposed')}</span><b>${c.atRisk}</b><span class="u">${B('على افتراضات موسكا المركزية', 'under the central Mosca assumptions')}</span></div>
<div class="kpi"><span class="k">${B('جاهزية الانتقال', 'Migration readiness')}</span><b>${pct}</b><div class="bar"><i style="width:${b.progress == null ? 0 : b.progress}%"></i></div><span class="u">${B(b.migrated + ' من ' + b.need + ' انتُقلت', b.migrated + ' of ' + b.need + ' migrated')}</span></div>
<div class="kpi"><span class="k">${B('جهد الانتقال', 'Migration effort')}</span><b>${b.days}</b><span class="u">${B('يوم-فرد تقديري، بفريق من ' + bdi(b.settings.team) + '، نحو ' + bdi(b.months) + ' ' + (b.months===1?'شهر':b.months===2?'شهرين':(b.months>=3&&b.months<=10?'أشهر':'شهرًا')), 'est. person-days; a team of ' + bdi(b.settings.team) + ', about ' + bdi(b.months) + ' ' + (b.months === 1 ? 'month' : 'months'))}</span></div>
</div>`;
}

function moscaStrip(b) {
  const m = b.mosca;
  const sc = m.scenarios.map(s => `<div><b dir="ltr">${s.exposed} / ${s.total}</b><span>${B('Z = ' + bdi(s.Z) + (s.flag ? ' · معرّض' : ' · غير معرّض'), 'Z = ' + bdi(s.Z) + (s.flag ? ' · exposed' : ' · not exposed'))}</span></div>`).join('');
  return `<div class="mosca">
<div><b dir="ltr">X = ${m.X} · Y = ${m.Y} · Z = ${m.Z}</b><span>${B('موسكا: أطول عمر بيانات ' + bdi(m.X) + ' + زمن الانتقال ' + bdi(m.Y) + (m.exposed ? ' &gt; ' : ' ≤ ') + 'Z = ' + bdi(m.Z), 'Mosca: longest data lifetime ' + bdi(m.X) + ' + migration time ' + bdi(m.Y) + (m.exposed ? ' &gt; ' : ' ≤ ') + 'Z = ' + bdi(m.Z))}</span></div>
${sc}
<p class="muted small moscanote">${B('رقم «معرّضة» في الأعلى هو الحالة المركزية وحدها: يعدّ أصول موسكا التي يتجاوز مجموعها Z = ' + bdi(m.Z) + '. كل صف هنا يعيد العدّ على Z آخر (' + m.scenarios.map(function (s) { return bdi(s.Z); }).join(' · ') + ') وعلى أصول موسكا فقط، ولذلك يختلف العدد من صف إلى صف.', 'The Exposed figure above is the central case alone: it counts the Mosca assets whose sum passes Z = ' + bdi(m.Z) + '. Each row here recounts at a different Z (' + m.scenarios.map(function (s) { return bdi(s.Z); }).join(' · ') + ') and over the Mosca assets only, which is why the count differs from row to row.')}</p></div>`;
}

function rowsTable(b) {
  // data-l carries the label each cell shows when the table stacks on a phone (design.css table.rt).
  // [English, Arabic] per column: the cell carries both and design.css shows the page's own language, so a
  // stacked label follows the switch instead of staying in the language the page was first drawn in.
  const L = [['Asset', 'الأصل'], ['Priority', 'الأولوية'], ['Status', 'الحالة'], ['Family', 'العائلة'],
             ['Source', 'المصدر'], ['Exposure year', 'سنة التعرّض'], ['Seen', 'تكرار']];
  const rows = b.rows.map(r => `<tr data-p="${esc(r.pr)}" data-f="${esc(r.fam)}" data-s="${esc(r.st)}"><td data-l-ar="${L[0][1]}" data-l-en="${L[0][0]}" dir="ltr">${esc(r.t)}</td><td data-l-ar="${L[1][1]}" data-l-en="${L[1][0]}"><span class="pill ${PILL[r.pr] || 'p4'}">${prLabel(r.pr)}</span></td><td data-l-ar="${L[2][1]}" data-l-en="${L[2][0]}">${B(STATUS[r.st] ? STATUS[r.st][0] : r.st, STATUS[r.st] ? STATUS[r.st][1] : r.st)}</td><td data-l-ar="${L[3][1]}" data-l-en="${L[3][0]}" dir="ltr">${r.famName ? esc(r.famName) : (r.fam === 'other' ? B('لا قاعدة انطبقت', 'No rule matched') : esc(r.fam))}</td><td data-l-ar="${L[4][1]}" data-l-en="${L[4][0]}" dir="ltr">${esc(r.src)}</td><td data-l-ar="${L[5][1]}" data-l-en="${L[5][0]}" dir="ltr">${r.yr == null ? '—' : r.yr}</td><td data-l-ar="${L[6][1]}" data-l-en="${L[6][0]}" dir="ltr">${r.n}</td></tr>`).join('');
  // Family names are rule names and read the same in both languages; the one that is a sentence
  // ("No rule matched") carries an Arabic label so the filter is not English-only in Arabic mode.
  const famAr = { other: 'لا قاعدة انطبقت', aes: 'متماثل/تجزئة', pqc: 'مقاوم للكمّي' };
  const fams = b.families.map(f => `<option value="${esc(f.id)}" data-ar="${esc((famAr[f.id] || f.name) + ' (' + f.n + ')')}" data-en="${esc(f.name + ' (' + f.n + ')')}">${esc(f.name)} (${f.n})</option>`).join('');
  return `<div class="filters">
<label>${B('الأولوية', 'Priority')}<select><option value="" data-ar="الكل" data-en="All">الكل</option><option>P0</option><option>P1</option><option>P2</option><option>P3</option><option value="R" data-ar="للمراجعة" data-en="Review">للمراجعة</option><option value="M" data-ar="هجين أو مقاوم" data-en="PQC or hybrid">هجين أو مقاوم</option><option value="none" data-ar="سليم" data-en="OK">سليم</option></select></label>
<label>${B('عائلة الخوارزمية', 'Algorithm family')}<select><option value="" data-ar="الكل" data-en="All">الكل</option>${fams}</select></label>
<label>${B('الحالة', 'Status')}<select><option value="" data-ar="الكل" data-en="All">الكل</option>${Object.keys(STATUS).map(k => `<option value="${k}" data-ar="${STATUS[k][0]}" data-en="${STATUS[k][1]}">${STATUS[k][0]}</option>`).join('')}</select></label>
</div>
<p class="muted fcount"></p>
<div class="tw ranks"><table class="rank rt"><thead><tr><th>${B('الأصل', 'Asset')}</th><th>${B('الأولوية', 'Priority')}</th><th>${B('الحالة', 'Status')}</th><th>${B('العائلة', 'Family')}</th><th>${B('المصدر', 'Source')}</th><th>${B('سنة التعرّض', 'Exposure year')}</th><th>${B('تكرار', 'Seen')}</th></tr></thead><tbody>${rows}</tbody></table></div><p class="muted">${B('سنة التعرّض في العمود = سنة الأساس + Z = ' + bdi(b.settings.now) + ' + ' + bdi(b.settings.Z) + ' = ' + bdi(b.settings.now + b.settings.Z) + '، أي العام الذي يفترض فيه الحساب حاسوبًا كمّيًا يكسر ما هو معرّض اليوم.', 'The exposure year column = base year + Z = ' + bdi(b.settings.now) + ' + ' + bdi(b.settings.Z) + ' = ' + bdi(b.settings.now + b.settings.Z) + ', the year the arithmetic assumes a quantum computer that breaks what is exposed today.')}</p>`;
}

function provenance(b) {
  const files = b.files.map(f => `<li><code>${esc(f.path)}</code> · ${f.bytes} bytes · ${f.assets == null ? '—' : f.assets} ${B('أصلًا', 'assets')} · sha256 <code>${esc(f.sha256.slice(0, 16))}…</code></li>`).join('');
  return `<p class="prov">${B(
    'كل رقم في هذه الصفحة خرجه محرّك الأداة نفسه، لا حسابًا في كود الرسم: البناء يشغّل وحدات <code>src/</code> على مجموعة البيانات المختارة ويضع الناتج كما هو. لو تغيّر المحرّك ولم تُبنَ الصفحة، يفشل <code>tests/dashboard.test.js</code>.',
    'Every number here is the tool engine\'s own output, not arithmetic in the chart code: the build runs the <code>src/</code> modules over the selected dataset and embeds the result unchanged. If the engine changes and the page is not rebuilt, <code>tests/dashboard.test.js</code> fails.')}</p>
<p class="prov">${B('محرّك', 'Engine')} <code>${b.engine}</code> · ${B('قواعد', 'rules')} <code>${b.rules}</code> · <span dir="ltr">Z=${b.settings.Z} Zopt=${b.settings.Zopt} Zcons=${b.settings.Zcons} Y=${b.settings.Y} team=${b.settings.team}</span></p>
<ul class="prov">${files}</ul>
<p class="prov">${B('أعد إنتاجها بنفسك:', 'Reproduce it yourself:')} <code>node scripts/make-sample-bank.js --check &amp;&amp; node gen-pages.js &amp;&amp; node --test tests/dashboard.test.js</code></p>`;
}

function bodyHtml(boards) {
  const pick = boards.map((x, i) => `<button type="button" class="smp${i === 0 ? ' on' : ''}" data-key="${x.key}">${B(x.label[0], x.label[1])}</button>`).join('');
  const card = (id, ar, en) => `<div class="chart"><h3>${B(ar, en)}</h3><div class="cv" id="${id}" role="img" aria-label="${en}"></div></div>`;
  const wrap = (cls, b, i, inner) => `<div class="${cls}" data-board="${b.key}"${i ? ' hidden' : ''}>${inner}</div>`;
  return `<section class="card" id="board"><h2>${B('اللوحة', 'The board')}</h2>
<div class="chartsample">${pick}</div>
${boards.map((b, i) => wrap('boardwrap', b, i, `<div class="sample">${B('نموذج (SAMPLE): ' + b.what[0], 'SAMPLE: ' + b.what[1])}</div>${kpis(b)}${moscaStrip(b)}`)).join('\n')}
<div class="charts">
${card('c1', 'توزيع الأولويات', 'Priority distribution')}
${card('c2', 'الحالة', 'Status')}
${card('c3', 'الجهد حسب نوع الأصل', 'Effort by asset type')}
${card('c4', 'الأصول حسب عائلة الخوارزمية', 'Assets by algorithm family')}
</div>
</section>
<section class="card" id="assets"><h2>${B('الأصول', 'The assets')}</h2>
<p class="muted">${B('كل صف أصل خرجه المحرّك من المجموعة المختارة، مع مصدره وسنة تعرّضه. الترتيب ترتيب المحرّك: الأولوية ثم أقرب موعد.', 'Every row is an asset the engine produced from the selected set, with its source and exposure year. The order is the engine\'s: priority, then the earliest deadline.')}</p>
${boards.map((b, i) => wrap('boardwrap', b, i, rowsTable(b))).join('\n')}
</section>
<section class="card" id="how"><h2>${B('من أين تأتي هذه الأرقام', 'Where these numbers come from')}</h2>
${boards.map((b, i) => wrap('provwrap', b, i, provenance(b))).join('\n')}
</section>`;
}

// The chart script. It formats and draws; it does not compute. Every series value is read from
// window.BOARDS, written by the build from the engine's report object.
function pageScript(boards) {
  // The chart script gets the numbers it draws and nothing else: the row list and the file list are
  // already rendered as HTML, and shipping them twice would only give two places to disagree.
  const chartData = boards.map(b => {
    const o = Object.assign({}, b);
    delete o.rows; delete o.files; delete o.what;
    return o;
  });
  const json = JSON.stringify({ boards: chartData, status: STATUS, type: TYPE }).replace(/</g, '\\u003c');
  return `var D=${json};
(function(){
var B=D.boards, cur=0, charts={};
var C={P0:'#ff5a3c',P1:'#f26a1b',P2:'#e08a4a',P3:'#8fa8cf',R:'#3f5578',
vulnerable:'#f26a1b',weak:'#ff5a3c',review:'#ffd79a',ok:'#5fbf85',pqc:'#4aa3ff',hybrid:'#7fd1c1'};
var TX='#e8edf7', MU='#98a5bd', LINE='#22304a';
function en(){return document.body.getAttribute('data-lang')==='en'}
function L2(a,e){return en()?e:a}
function base(){return {backgroundColor:'transparent',textStyle:{color:TX,fontFamily:getComputedStyle(document.body).fontFamily,fontSize:11},
 animationDuration:600,animationEasing:'cubicOut'}}
function tip(){return {backgroundColor:'#0e1728',borderColor:LINE,textStyle:{color:TX,fontSize:12},extraCssText:'border-radius:10px'}}
function axX(){return {axisLine:{lineStyle:{color:LINE}},axisTick:{show:false},axisLabel:{color:MU,fontSize:11},splitLine:{show:false}}}
function axY(){return {axisLine:{show:false},axisTick:{show:false},axisLabel:{color:MU,fontSize:11},splitLine:{lineStyle:{color:'rgba(255,255,255,.06)'}}}}
function set(id,opt){var el=document.getElementById(id);if(!el||!window.echarts)return;var c=charts[id];if(!c){c=echarts.init(el,null,{renderer:'canvas'});charts[id]=c}c.setOption(opt,true)}
function draw(){
 var b=B[cur], c=b.counts;
 set('c1',Object.assign(base(),{tooltip:Object.assign({trigger:'item'},tip()),
  legend:{bottom:0,left:'center',type:'scroll',icon:'circle',itemWidth:8,itemHeight:8,itemGap:10,padding:[0,16,0,16],textStyle:{color:MU,fontSize:11}},
  title:{text:String(c.total),subtext:L2('أصلًا','assets'),left:'center',top:'37%',textStyle:{color:TX,fontSize:24,fontWeight:700},subtextStyle:{color:MU,fontSize:11}},
  series:[{type:'pie',radius:['52%','76%'],center:['50%','45%'],itemStyle:{borderColor:'#0e1728',borderWidth:2},label:{show:false},labelLine:{show:false},
   data:[['P0',c.P0],['P1',c.P1],['P2',c.P2],['P3',c.P3],['R',c.R]].filter(function(d){return d[1]>0}).map(function(d){return {name:d[0]==='R'?L2('مراجعة','Review'):d[0],value:d[1],itemStyle:{color:C[d[0]]}}})}]}));
 var st=['vulnerable','weak','review','ok','pqc','hybrid'].map(function(k){return {k:k,v:c[k]}}).filter(function(x){return x.v>0});
 var SS={vulnerable:['ضعيف كمّيًا','Vulnerable'],weak:['مكسور اليوم','Broken today'],review:['مراجعة','Review'],ok:['سليم','OK'],pqc:['مقاوم','PQC'],hybrid:['هجين','Hybrid']};
 set('c2',Object.assign(base(),{grid:{left:8,right:46,top:8,bottom:6,containLabel:true},
  tooltip:Object.assign({trigger:'axis',axisPointer:{type:'shadow'}},tip()),
  xAxis:Object.assign(axY(),{type:'value'}),yAxis:Object.assign(axX(),{type:'category',axisLabel:{color:MU,fontSize:11,width:96,overflow:'truncate'},data:st.map(function(x){return SS[x.k][en()?1:0]})}),
  series:[{type:'bar',barWidth:'56%',data:st.map(function(x){return {value:x.v,itemStyle:{color:C[x.k]||'#8fa8cf'}}}),label:{show:true,position:'right',color:TX,fontSize:11}}]}));
 var ty=Object.keys(b.byType).filter(function(k){return b.byType[k].days>0});
 set('c3',Object.assign(base(),{grid:{left:8,right:14,top:26,bottom:18,containLabel:true},
  tooltip:Object.assign({trigger:'axis'},tip()),
  xAxis:Object.assign(axX(),{type:'category',axisLabel:{color:MU,fontSize:10,interval:0,width:74,overflow:'truncate'},data:ty.map(function(k){return (D.type[k]||[k,k])[en()?1:0]})}),
  yAxis:Object.assign(axY(),{type:'value'}),
  series:[{type:'bar',barWidth:'44%',itemStyle:{color:'#f26a1b',borderRadius:[6,6,0,0]},data:ty.map(function(k){return b.byType[k].days}),label:{show:true,position:'top',color:TX,fontSize:11}}]}));
 var fam=b.families.slice().sort(function(a,z){return z.n-a.n}).slice(0,8);
 var famr=fam.slice().reverse();
 set('c4',Object.assign(base(),{grid:{left:8,right:34,top:8,bottom:6,containLabel:true},
  tooltip:Object.assign({trigger:'axis',axisPointer:{type:'shadow'}},tip()),
  xAxis:Object.assign(axY(),{type:'value'}),
  yAxis:Object.assign(axX(),{type:'category',axisLabel:{color:MU,fontSize:11,width:96,overflow:'truncate'},data:famr.map(function(f){return f.name||f.id})}),
  series:[{type:'bar',barWidth:'56%',itemStyle:{color:'#4aa3ff'},data:famr.map(function(f){return f.n}),label:{show:true,position:'right',color:TX,fontSize:11}}]}));
 Object.keys(charts).forEach(function(k){charts[k].resize()});
}
var fcountRefreshers=[];  // one per board: every board has its own .fcount element
function bindFilters(w){
 var sels=w.querySelectorAll('.filters select'); if(sels.length<3)return;
 var f=sels[0],a=sels[1],s=sels[2],c=w.querySelector('.fcount');
 var rows=[].slice.call(w.querySelectorAll('tbody tr'));
 fcountRefreshers.push(run);
 function run(){var n=0;rows.forEach(function(r){var ok=(!f.value||r.getAttribute('data-p')===f.value)&&(!a.value||r.getAttribute('data-f')===a.value)&&(!s.value||r.getAttribute('data-s')===s.value);r.style.display=ok?'':'none';if(ok)n++});
  if(c)c.textContent=L2('يُعرض '+n+' من '+rows.length+' أصلًا','Showing '+n+' of '+rows.length+' assets')}
 [f,a,s].forEach(function(x){x.onchange=run});run();
}
function show(key){
 for(var i=0;i<B.length;i++)if(B[i].key===key)cur=i;
 document.querySelectorAll('.smp').forEach(function(x){x.classList.toggle('on',x.getAttribute('data-key')===key)});
 document.querySelectorAll('.boardwrap,.provwrap').forEach(function(w){if(w.getAttribute('data-board')===key)w.removeAttribute('hidden');else w.setAttribute('hidden','')});
 draw();
}
document.querySelectorAll('.smp').forEach(function(b){b.addEventListener('click',function(){show(b.getAttribute('data-key'))})});
function relabel(){var l=(document.body.getAttribute('data-lang')||document.documentElement.lang)==='en'?'en':'ar';document.querySelectorAll('option[data-ar]').forEach(function(o){var t=o.getAttribute('data-'+l);if(t)o.textContent=t})}
relabel();
function langSync(){relabel();draw();for(var i=0;i<fcountRefreshers.length;i++)fcountRefreshers[i]()}
window.addEventListener('tahsin:lang',function(){setTimeout(langSync,0)});
window.addEventListener('load',function(){setTimeout(langSync,0)});
window.addEventListener('resize',function(){Object.keys(charts).forEach(function(k){charts[k].resize()})});
function init(){document.querySelectorAll('.boardwrap').forEach(bindFilters);show(B[0].key);
 // The language layer applies after this script when a stored language is not Arabic, and its
 // tahsin:lang event can fire before the listener below exists. One deferred re-run picks up a
 // language that was already applied, so no label is left in Arabic on an English page.
 setTimeout(langSync,0);setTimeout(langSync,60);setTimeout(langSync,300)}
if(document.readyState!=='loading')init();else document.addEventListener('DOMContentLoaded',init);
})();`;
}

module.exports = { bodyHtml, pageScript, kpis, moscaStrip, rowsTable, provenance, LEVEL, STATUS, TYPE };
