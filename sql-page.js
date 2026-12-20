// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The SQL console page: its body and its script. The tables it queries are built from board.js
// output, which is the same engine report the dashboard draws, so a query here and a number on the
// dashboard read the same data and cannot disagree. Nothing on this page counts anything itself.
const B = (ar, en) => `<span class="ar">${ar}</span><span class="en">${en}</span>`;
const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));

// The console's schema, one entry per table, built from engine output. Types are fixed here; the
// rows come from the report.
function tables(boards) {
  // A reader querying this page should not meet the engine's codes: the priority and family columns carry the
  // same words the dashboard shows, and the codes stay beside them in priority_code and family_code for anyone
  // who wants them.
  const prWord = p => p === 'M' ? 'PQC or hybrid' : p === 'none' ? 'OK' : p === 'R' ? 'Review' : p;
  return boards.map(b => {
    const famName = {};
    for (const f of b.families) famName[f.id] = f.name || f.id;
    const assets = { name: 'assets', columns: [
      { name: 'id', type: 'INTEGER' }, { name: 'name', type: 'TEXT' }, { name: 'priority', type: 'TEXT' },
      { name: 'priority_code', type: 'TEXT' },
      { name: 'status', type: 'TEXT' }, { name: 'family', type: 'TEXT' }, { name: 'family_code', type: 'TEXT' },
      { name: 'source', type: 'TEXT' },
      { name: 'exposure_year', type: 'INTEGER' }, { name: 'seen', type: 'INTEGER' }],
      rows: b.rows.map((r, i) => [i + 1, r.t, prWord(r.pr), r.pr, r.st, r.famName || famName[r.fam] || r.fam, r.fam, r.src, r.yr == null ? null : r.yr, r.n]) };
    const plan = { name: 'plan', columns: [
      { name: 'priority', type: 'TEXT' }, { name: 'priority_code', type: 'TEXT' },
      { name: 'assets', type: 'INTEGER' }, { name: 'occurrences', type: 'INTEGER' },
      { name: 'days', type: 'INTEGER' }, { name: 'weeks', type: 'INTEGER' }],
      rows: b.plan.map(p => [prWord(p.pr), p.pr, p.assets, p.occurrences, p.days, p.weeks]) };
    const mosca = { name: 'mosca', columns: [
      { name: 'scenario', type: 'TEXT' }, { name: 'z', type: 'INTEGER' }, { name: 'exposed', type: 'INTEGER' },
      { name: 'total', type: 'INTEGER' }, { name: 'flag', type: 'INTEGER' }],
      rows: b.mosca.scenarios.map(s => [s.id, s.Z, s.exposed, s.total, s.flag ? 1 : 0]) };
    const summary = { name: 'summary', columns: [
      { name: 'sample', type: 'TEXT' }, { name: 'assets', type: 'INTEGER' }, { name: 'raw_records', type: 'INTEGER' },
      { name: 'exposed', type: 'INTEGER' }, { name: 'mosca_flag', type: 'INTEGER' }, { name: 'progress', type: 'INTEGER' },
      { name: 'migrated', type: 'INTEGER' }, { name: 'need', type: 'INTEGER' }, { name: 'effort_days', type: 'INTEGER' },
      { name: 'months', type: 'INTEGER' }, { name: 'level', type: 'TEXT' }],
      rows: [[b.key, b.counts.total, b.counts.raw, b.counts.atRisk, b.mosca.exposed ? 1 : 0, b.progress == null ? null : b.progress,
        b.migrated, b.need, b.days, b.months, b.level]] };
    return { key: b.key, label: b.label, tables: [assets, plan, mosca, summary] };
  });
}

// What the console will run. Returns null when the statement is allowed, or the two-language reason it is
// refused. This same function runs in the worker, which loads this file with importScripts: the worker is
// where the engine is, so the screen has to be there too, and one copy is what keeps the two from drifting.
// (The worker is also why this file must not touch the DOM at load time: only plain functions and the
// export guard below.)
function screenQuery(sql) {
  const strip = s => s.replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/--[^\n]*/g, ' ');
  const bare = strip(String(sql == null ? '' : sql));
  if (!bare.trim()) return { ar: 'اكتب استعلامًا أولًا: اللوحة لا تنفّذ شيئًا فارغًا.', en: 'Type a query first: there is nothing to run.' };
  // String literals and quoted identifiers are blanked before splitting, so a semicolon inside a
  // value is not mistaken for a second statement.
  const noStr = bare.replace(/'(?:[^']|'')*'/g, "''").replace(/"(?:[^"]|"")*"/g, '""');
  const parts = noStr.split(';').map(x => x.trim()).filter(Boolean);
  if (parts.length > 1) return { ar: 'استعلام واحد في كل مرة. الصفحة تنفّذ جملة SELECT واحدة فقط.', en: 'One statement at a time: this console runs a single SELECT.' };
  const m = /^([A-Za-z]+)/.exec(parts[0]);
  if (!m) return { ar: 'لا تبدأ الجملة بأمر معروف. المسموح: SELECT أو WITH يتبعه SELECT.', en: 'The statement does not start with a command. Allowed: SELECT, or WITH followed by SELECT.' };
  const k = m[1].toLowerCase();
  if (k !== 'select' && k !== 'with') return { ar: 'المسموح SELECT فقط (أو WITH ثم SELECT). هذه اللوحة للقراءة ولا تكتب.', en: 'Only SELECT is allowed (or WITH followed by SELECT). This console reads, it does not write.' };
  // A statement that starts with SELECT cannot write: SQLite has no write inside a SELECT. A statement that
  // starts with WITH can ("with x as (select 1) insert into t ..."), so the write verbs are looked for only
  // there, and only outside parentheses. That is what lets a read use replace(), or an alias called release,
  // without being told it changes something it does not.
  if (k === 'with') {
    let outside = noStr;
    for (let i = 0; i < 12; i++) outside = outside.replace(/\([^()]*\)/g, ' ');
    const hit = /\b(insert|update|delete|drop|alter|create|attach|detach|pragma|vacuum|reindex|replace|begin|end|commit|rollback|savepoint|release)\b/i.exec(outside);
    if (hit) return { ar: 'المسموح SELECT فقط: هذه الجملة تحتوي على «' + hit[1] + '» خارج القوسين، أي أنها تكتب لا تقرأ، فتُرفض قبل التنفيذ.', en: 'Only SELECT is allowed: this statement contains "' + hit[1] + '" outside the parentheses, so it writes rather than reads, and it is refused before it runs.' };
  }
  return null;
}

const EXAMPLES = [
  // The priority and family columns already read in words; priority_code and family_code hold the codes.
  ['select priority, count(*) as n from assets group by priority order by n desc;', 'الأولويات', 'Priorities'],
  ['select family, count(*) as n from assets group by family order by n desc limit 8;', 'العائلات', 'Families'],
  ['select * from summary;', 'الملخص', 'The summary row'],
  ['select sum(days) as effort_days from plan;', 'جهد الانتقال', 'Migration effort'],
];

function bodyHtml(boards) {
  const pick = boards.map((x, i) => `<button type="button" class="smp${i === 0 ? ' on' : ''}" data-key="${x.key}">${B(x.label[0], x.label[1])}</button>`).join('');
  const chips = EXAMPLES.map(e => `<button type="button" class="smp q" data-sql="${esc(e[0])}">${B(e[1], e[2])}</button>`).join('');
  const schema = tables(boards)[0].tables.map(t => `<tr><td dir="ltr"><code>${t.name}</code></td><td dir="ltr"><code>${t.columns.map(c => c.name).join(', ')}</code></td><td dir="ltr">${t.rows.length}</td></tr>`).join('');
  return `<section class="card" id="query"><h2>${B('الاستعلام', 'The query')}</h2>
<p class="muted">${B('جداول هذه الصفحة هي ناتج محرّك الأداة نفسه على مجموعة البيانات المختارة، لا جدول مكتوب بيد. اللوحة تقرأ فقط: العامل الذي يحمل قاعدة البيانات يرفض أي جملة ليست SELECT واحدة (أو WITH ثم SELECT)، وقاعدة البيانات مفتوحة للقراءة فوق ذلك، وأي استعلام يتجاوز أربع ثوانٍ يُوقف.', 'The tables on this page are the tool engine\'s own output over the selected dataset, not a hand-written table. The console reads only: the worker that holds the database refuses any statement that is not a single SELECT (or WITH followed by SELECT), the database is opened read-only on top of that, and any query that runs past four seconds is stopped.')}</p>
<div class="chartsample">${pick}</div>
<div class="sqlbox">
<textarea id="sql" dir="ltr" spellcheck="false" rows="4" aria-label="SQL">select priority, count(*) as n from assets group by priority order by n desc;</textarea>
<div class="sqlrow"><button type="button" class="btn" id="run">${B('نفّذ', 'Run')} <span dir="ltr">(Ctrl+Enter)</span></button><span id="status" class="sqlstat"></span><button type="button" class="btn ghost" id="csv" hidden>${B('تنزيل CSV', 'Download CSV')}</button></div>
<div class="sqlchips">${chips}</div>
</div>
<div id="err" class="sqlerr" hidden></div>
<div class="tw ranks" id="out"></div>
<p class="muted">${B('تُعرض أول 200 صف في الصفحة، والتنزيل يحمل كل الصفوف. عدد الصفوف والزمن يظهران بعد كل تنفيذ.', 'The page shows the first 200 rows; the download carries all of them. The row count and the time are shown after every run.')}</p>
</section>
<section class="card" id="tables"><h2>${B('الجداول', 'The tables')}</h2>
<p class="muted">${B('أربعة جداول، وكلها من ناتج المحرّك: الأصول، وخطة الترحيل، وسيناريوهات موسكا، وصف الملخص الذي تُقرأ منه أرقام اللوحة.', 'Four tables, all from engine output: the assets, the migration plan, the Mosca scenarios, and the summary row the dashboard figures come from.')}</p>
<div class="tw ranks"><table class="rank"><thead><tr><th>${B('الجدول', 'Table')}</th><th>${B('الأعمدة', 'Columns')}</th><th>${B('الصفوف', 'Rows')}</th></tr></thead><tbody>${schema}</tbody></table></div>
</section>
<section class="card" id="prov"><h2>${B('من أين تأتي هذه الجداول', 'Where these tables come from')}</h2>
<p class="prov">${B('الصفحة لا تحسب شيئًا: البناء يشغّل وحدات <code>src/</code> على مجموعة البيانات ويضع ناتج المحرّك كما هو، ثم يبني منه هذه الجداول. تحقّق من رقم في اللوحة باستعلام هنا: <code dir="ltr">select * from summary;</code> يعطي الأصول والمعرّضة وجاهزية الانتقال وجهد الانتقال كما تظهر في البطاقات.', 'The page computes nothing: the build runs the <code>src/</code> modules over the dataset, embeds the engine output unchanged, and builds these tables from it. Check a figure from the dashboard with a query here: <code dir="ltr">select * from summary;</code> returns the assets, exposed, readiness and effort numbers exactly as the cards show them.')}</p>
<p class="prov">${B('sql.js داخل عامل منفصل (worker) لأن الاستعلام الذي لا يعود يجب أن يُقطع فعلًا: عند التجاوز تُغلق الصفحة العامل وتبدأ واحدًا جديدًا. محرك SQL في المتصفح، ولا يخرج أي شيء إلى أي خادم.', 'sql.js runs in a separate worker because a query that never returns has to be interrupted for real: past the limit the page stops the worker and starts a new one. The SQL engine is in your browser, and nothing leaves for any server.')}</p>
</section>`;
}

function pageScript(boards) {
  const DATA = JSON.stringify(tables(boards).map(t => ({ key: t.key, tables: t.tables })));
  // The screen runs in the page, so its source is shipped rather than re-implemented: one function,
  // one set of rules, and tests/sql.test.js can call the same function directly.
  const SCREEN = 'var SCREEN=' + screenQuery.toString() + ';';
  return `(function(){
${SCREEN}
var T=${DATA};
var LIMIT=4000, MAXROWS=200, cur=0, worker=null, seq=0, waiting=null, timer=null, last=null;
var $=function(id){return document.getElementById(id)};
function lang(){return document.body.getAttribute('data-lang')==='en'?'en':'ar'}
function say(ar,en){return '<span class="ar">'+ar+'</span><span class="en">'+en+'</span>'}
function count(n){var ar=n===1?'صف واحد':(n===2?'صفان':(n>=3&&n<=10?'صفوف':'صفًا'));var en=n===1?'row':'rows';return '<span class="ar"><b>'+n+'</b> '+ar+'</span><span class="en"><b>'+n+'</b> '+en+'</span>'}
function spawn(){
 if(worker)try{worker.terminate()}catch(e){}
 worker=new Worker('sql-worker.js');
 worker.onmessage=function(e){var m=e.data||{};if(m.type==='ready'){status(say('قاعدة البيانات جاهزة','Database ready')+' · '+m.tables.map(function(t){return t.name+' '+t.rows}).join(' · '));enable(true)}
  else if(m.type==='fatal'){fail(say('تعذّر تحميل محرك SQL: ','Could not load the SQL engine: ')+m.message);enable(false)}
  else if(m.type==='refused'&&waiting&&m.id===waiting){stop();waiting=null;enable(true);fail('<b>'+esc(m[lang()]||m.en)+'</b>')}
  else if(m.type==='result'&&waiting&&m.id===waiting){done(m)}
  else if(m.type==='error'&&waiting&&m.id===waiting){stop();failEngine(m.message);waiting=null}};
 worker.onerror=function(e){stop();fail(say('تعذّر تشغيل العامل: ','The worker failed to start: ')+(e.message||''))};
 worker.postMessage({type:'init',tables:T[cur].tables});
}
function enable(on){var b=$('run');b.disabled=!on;b.classList.toggle('off',!on)}
function status(html){$('status').innerHTML=html}
function fail(html){var e=$('err');e.hidden=false;e.innerHTML=html;status('');enable(true)}
// The engine answers in English. An Arabic reader gets the reason in Arabic and the engine's own words
// kept underneath, in a details block, because that text is evidence of what happened.
var lastErr=null;
function errText(raw){
 var m=String(raw||''),near=(m.match(/near "([^"]*)"/)||[])[1]||'';
 if(/no such table/i.test(m))return['لا يوجد جدول بهذا الاسم في هذه القاعدة.','There is no table with that name in this database.'];
 if(/no such column/i.test(m))return['لا يوجد عمود بهذا الاسم.','There is no column with that name.'];
 if(/no such function/i.test(m))return['لا توجد دالة بهذا الاسم في هذه القاعدة.','There is no function with that name in this database.'];
 if(/ambiguous column/i.test(m))return['اسم العمود موجود في أكثر من جدول؛ أضف اسم الجدول قبله.','That column name exists in more than one table; put the table name before it.'];
 if(/datatype mismatch/i.test(m))return['نوع القيمة لا يطابق نوع العمود.','The value type does not match the column type.'];
 if(/syntax error/i.test(m))return['صياغة الاستعلام غير صحيحة'+(near?' عند «'+near+'»':'')+'.','The query syntax is wrong'+(near?' at "'+near+'"':'')+'.'];
 if(/incomplete input/i.test(m))return['الاستعلام غير مكتمل.','The query is incomplete.'];
 return['تعذّر تنفيذ الاستعلام.','The query could not run.'];
}
function failEngine(raw){
 lastErr=String(raw||'');
 var e=$('err'),t=errText(lastErr);e.hidden=false;
 e.innerHTML='<b>'+say(t[0],t[1])+'</b><details><summary>'+say('نص المحرك كما وصل','The engine message as received')+'</summary><code dir="ltr" style="white-space:pre-wrap;word-break:break-word">'+esc(lastErr)+'</code></details>';
 status('');enable(true);
}
function clearErr(){$('err').hidden=true;$('err').innerHTML='';lastErr=null}
function stop(){if(timer){clearTimeout(timer);timer=null}}
function done(m){
 stop();
 if(m.results&&m.results.length){
  var r=m.results[0], rows=r.values||[], cols=r.columns||[];
  last={cols:cols,rows:rows,key:T[cur].key};
  render(cols,rows);
  status(count(rows.length)+' · <b>'+m.ms+' ms</b>'+(rows.length>MAXROWS?' · '+say('تُعرض '+MAXROWS+' صفًا في الصفحة','showing the first '+MAXROWS):''));
  $('csv').hidden=!rows.length;
 } else {
  last=null;$('csv').hidden=true;$('out').innerHTML='';
  status(say('لا صفوف: الاستعلام صحيح ولا يعيد شيئًا.','No rows: the query is valid and returns nothing.')+' · <b>'+m.ms+' ms</b>');
 }
 waiting=null;enable(true);
}
function render(cols,rows){
 var h='<table class="rank"><thead><tr>'+cols.map(function(c){return '<th dir="ltr">'+esc(c)+'</th>'}).join('')+'</tr></thead><tbody>';
 rows.slice(0,MAXROWS).forEach(function(r){h+='<tr>'+r.map(function(v){return '<td dir="ltr">'+(v==null?'<span class="muted">null</span>':esc(String(v)))+'</td>'}).join('')+'</tr>'});
 h+='</tbody></table>';
 $('out').innerHTML=h;
}
function esc(s){return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')}
function run(){
 var sql=$('sql').value, why=SCREEN(sql);
 clearErr();
 if(why){fail('<b>'+why[lang()]+'</b>');return}
 if(!worker){spawn();return}
 waiting=++seq;enable(false);
 status(say('جارٍ التنفيذ…','Running…'));
 worker.postMessage({type:'run',id:waiting,sql:sql});
 timer=setTimeout(function(){
  waiting=null;enable(false);
  fail('<b>'+say('أُوقف الاستعلام بعد '+LIMIT/1000+' ثانية.','Stopped after '+(LIMIT/1000)+' s.')+'</b> '+say('أُغلق العامل الذي كان ينفّذه وأُعيد تحميل قاعدة البيانات، فلا يبقى استعلام يعمل في الخلفية.','The worker running it was closed and the database reloaded, so no query is left running in the background.'));
  spawn();
 },LIMIT);
}
function csv(){
 if(!last||!last.rows.length)return;
 var head=last.cols.slice(), out=[head.join(',')];
 last.rows.forEach(function(r){out.push(r.map(function(v){
  if(v==null)return '';
  var s=String(v);
  if(/^[=+\\-@\\t\\r]/.test(s))s="'"+s;
  return /[",\\n]/.test(s)?'"'+s.replace(/"/g,'""')+'"':s;
 }).join(','))});
 var blob=new Blob(['\\ufeff'+out.join('\\r\\n')+'\\r\\n'],{type:'text/csv;charset=utf-8'});
 var a=document.createElement('a');a.href=URL.createObjectURL(blob);
 a.download='tahsin-query-'+last.key+'-'+head.length+'cols.csv';document.body.appendChild(a);a.click();
 setTimeout(function(){URL.revokeObjectURL(a.href);a.remove()},0);
}
function pick(i){cur=i;document.querySelectorAll('.smp[data-key]').forEach(function(b){b.classList.toggle('on',b.getAttribute('data-key')===T[i].key)});clearErr();$('out').innerHTML='';$('csv').hidden=true;last=null;spawn()}
document.querySelectorAll('.smp[data-key]').forEach(function(b){b.addEventListener('click',function(){for(var i=0;i<T.length;i++)if(T[i].key===b.getAttribute('data-key'))pick(i)})});
document.querySelectorAll('.smp.q').forEach(function(b){b.addEventListener('click',function(){$('sql').value=b.getAttribute('data-sql');$('sql').focus();run()})});
$('run').addEventListener('click',run);
$('csv').addEventListener('click',csv);
$('sql').addEventListener('keydown',function(e){if((e.ctrlKey||e.metaKey)&&e.key==='Enter'){e.preventDefault();run()}});
window.addEventListener('tahsin:lang',function(){setTimeout(function(){if(lastErr!==null)failEngine(lastErr)},0)});
function start(){enable(false);status(say('تحميل محرك SQL…','Loading the SQL engine…'));spawn()}
if(document.readyState!=='loading')start();else document.addEventListener('DOMContentLoaded',start);
})();`;
}

// A worker has no module object: importScripts() of this file must not throw, and in the worker the
// function above is simply a global, which is all the worker needs.
if (typeof module !== 'undefined' && module.exports) module.exports = { bodyHtml, pageScript, tables, screenQuery, EXAMPLES };
