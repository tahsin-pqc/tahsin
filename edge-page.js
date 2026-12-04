// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// The optional "scan from Vercel's edge" dashboard on deep.html. One place for the endpoints, so the page text,
// the CSP and the tests cannot name different hosts. Nothing runs until the visitor presses the button, and the
// only things sent are the name they typed, to these two functions. What the edge can honestly see is one TLS
// handshake per version and one GET to "/" on port 443; ports and exposed-file probing stay in the local tool.
const ORIGIN = 'https://vercel-handshake-1.vercel.app';
const ENDPOINT = ORIGIN + '/api/handshake';
const HEADERS_ENDPOINT = ORIGIN + '/api/headers';

const HEADER_ROWS = [
  ['strict-transport-security', 'HSTS'],
  ['content-security-policy', 'CSP'],
  ['x-frame-options', 'X-Frame-Options'],
  ['x-content-type-options', 'X-Content-Type-Options'],
  ['referrer-policy', 'Referrer-Policy'],
  ['permissions-policy', 'Permissions-Policy'],
  ['cross-origin-opener-policy', 'COOP'],
  ['cross-origin-embedder-policy', 'COEP'],
  ['cross-origin-resource-policy', 'CORP'],
];

function section(sec, P) {
  const css = `<style>
.edgedash{margin-top:16px}
.edgesum{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:8px;margin:0 0 14px}
.edgesum div{background:rgba(255,255,255,.05);border:1px solid rgba(255,255,255,.14);border-radius:10px;padding:8px 10px}
.edgesum b{display:block;font-size:12px;opacity:.75;font-weight:600;margin-bottom:3px}
.edgesum span{font-size:14px;word-break:break-word}
.edgepanel{border:1px solid rgba(255,255,255,.14);border-radius:12px;padding:10px 12px;margin:0 0 12px;background:rgba(255,255,255,.03)}
.edgepanel h3{margin:0 0 8px;font-size:15px}
.edgepanel h4{margin:12px 0 4px;font-size:13px;opacity:.85}
.edgerow{display:flex;flex-wrap:wrap;gap:6px;align-items:baseline;padding:5px 0;border-bottom:1px solid rgba(255,255,255,.07);font-size:13px}
.edgerow:last-child{border-bottom:0}
.edgerow code{font-size:12px;word-break:break-all}
.tag{font-size:11px;padding:1px 7px;border-radius:999px;border:1px solid currentColor;white-space:nowrap}
.ok{color:#5fd39a}.warn{color:#ffc45c}.bad{color:#ff8080}.mut{color:#a9b4c4}
.edgecard{border:1px solid rgba(255,255,255,.14);border-radius:10px;padding:8px 10px;margin:0 0 8px;font-size:13px}
.edgecard dl{display:grid;grid-template-columns:auto 1fr;gap:2px 10px;margin:0}
.edgecard dt{opacity:.75;font-size:12px}
.edgecard dd{margin:0;word-break:break-all}
.edgefoot{margin-top:12px;font-size:12px;opacity:.8}
</style>`;
  return sec('edge', 'فحص أعمق من حافة Vercel (اختياري)', 'A deeper scan from the Vercel edge (optional)',
    P('هذا الموقع صفحة ثابتة ولا يفتح اتصال TLS بنفسه. لذلك نشرنا دالتين مجانيتين على Vercel تفتحان ما يستطيعه زائر عادي: مصافحة TLS لكل إصدار، وطلب HTTPS واحد إلى جذر الموقع. <b>الفحص يجري من حافة Vercel، لا من جهازك</b>، ويعيد ما رأته في لوحة واحدة. جرّبنا قبلها عاملًا على Cloudflare Workers فرفض وقت التشغيل نفسه إعادة الشهادة ولا يستطيع الوصول إلى نطاقات خلف Cloudflare، فسُحب (السبب مكتوب في <a href="https://github.com/tahsin-pqc/tahsin/tree/main/worker" dir="ltr">worker/</a>). ملف الدالتين في <a href="https://github.com/tahsin-pqc/tahsin/tree/main/worker/vercel" dir="ltr">worker/vercel/</a>.',
      'This site is a static page and does not open a TLS connection itself. So we put two small free functions on Vercel that open what an ordinary visitor can open: a TLS handshake per version, and one HTTPS request to the site root. <b>The scan runs from the Vercel edge, not from your machine</b>, and returns what it saw in one dashboard. Before it we tried a Cloudflare Worker, and that runtime itself refused to return the certificate and cannot reach hosts behind Cloudflare, so it was withdrawn (the reason is written in <a href="https://github.com/tahsin-pqc/tahsin/tree/main/worker" dir="ltr">worker/</a>). Both functions are in <a href="https://github.com/tahsin-pqc/tahsin/tree/main/worker/vercel" dir="ltr">worker/vercel/</a>.') +
    P('<b>ما يُرسل ومتى:</b> لا شيء يُرسل حتى تضغط الزر. عند الضغط يُرسل اسم النطاق الذي كتبته إلى <span dir="ltr">' + ORIGIN.replace('https://', '') + '</span>، وترى عنوان IP لجهازك كما يراه أي موقع تفتحه، ثم تفتح الدالتان اتصالات إلى المنفذ 443 فقط على ذلك النطاق. لا نخزّن النتيجة. والرد <b>ملاحظة خارجية</b> سجّلتها الدالة، لا إفادة من مالك النطاق، وتحصين لا يتحقق منها.',
      '<b>What is sent, and when:</b> nothing is sent until you press the button. When you do, the domain you typed goes to <span dir="ltr">' + ORIGIN.replace('https://', '') + '</span>, which sees your IP address the way any site you open does, and the two functions then open connections to port 443 only on that domain. We do not store the result. The answer is an <b>external observation</b> the function recorded, not a statement by the domain owner, and Tahsin does not verify it.') +
    P('<b>ما تراه الحافة وما لا تراه:</b> ترى ما يراه أي زائر من الإنترنت: الشهادة، وما تفاوض عليه الخادم، ورؤوس الرد وإعادة التوجيه. هذا ليس وصولًا مميزًا ولا إفادة من المالك. <b>ولا تفعل الحافة ما يلي، ويبقى في الأداة المحلية:</b> فحص المنافذ، والبحث عن ملفات مكشوفة مثل <span dir="ltr">.git</span> أو <span dir="ltr">.env</span>. هذان هجومان على موقع قد لا يكون لك، ويخالفان شروط الاستضافة المجانية ويمكن أن تُغلق الحساب، فمكانهما <code dir="ltr">pqcheck</code> على جهازك وبعد إقرارك بأنك المالك أو مراقب مُفوَّض.',
      '<b>What the edge sees, and what it does not:</b> it sees what any visitor on the internet sees: the certificate, what the server negotiated, the response headers and the redirects. That is not privileged access and not a statement by the owner. <b>The edge does not do the following, and they stay in the local tool:</b> port scanning, and looking for exposed files such as <span dir="ltr">.git</span> or <span dir="ltr">.env</span>. Those two are attacks on a site that may not be yours, they break the free host terms and can close the account, so they belong in <code dir="ltr">pqcheck</code> on your machine, after you declare that you are the owner or an authorized observer.') +
    P('<b>حدود أخرى بصراحة:</b> الأسماء المجرّدة التي ترفض SNI مثل <span dir="ltr">cibeg.com</span> قد تفشل بينما <span dir="ltr">www.cibeg.com</span> يعمل. الدالتان تقبلان طلبات هذا الموقع فقط عبر CORS، وهي قاعدة متصفح لا تفويض. حدّ المعدّل خمسة طلبات في الدقيقة لكل عنوان، <b>لكل نسخة تشغيل</b> لا للنشر كله. وخطة Vercel Hobby مجانية للاستعمال الشخصي غير التجاري وقد تتغير. وإصدارا TLS 1.1 و1.0 يظهران «غير قابلين للاختبار هنا» لأن Node هناك لا يعرضهما، وليس رفضًا من الخادم.',
      '<b>Other limits, plainly:</b> bare names that reject SNI, such as <span dir="ltr">cibeg.com</span>, may fail while <span dir="ltr">www.cibeg.com</span> works. Both functions answer this site only, through CORS, which is a browser rule and not authorization. The rate limit is five requests a minute per address, <b>per running instance</b> and not for the whole deployment. Vercel Hobby is free for personal, non-commercial use and can change. And TLS 1.1 and 1.0 show as "not testable here" because that Node does not offer them; that is not a refusal by the server.') +
    css +
    '<div class="edgedash"><form class="edgeform" id="edgeform">' +
      '<label for="edgehost" style="display:block;margin-bottom:6px"><span class="ar">اسم النطاق (مثال: www.example.com، بلا http ولا منفذ)</span><span class="en">Domain name (for example www.example.com, no http, no port)</span></label>' +
      '<input id="edgehost" type="text" dir="ltr" inputmode="url" autocomplete="off" autocapitalize="off" spellcheck="false" maxlength="253" placeholder="www.example.com" style="display:block;width:100%;box-sizing:border-box;margin:0 0 10px;padding:12px;font:inherit;color:inherit;background:rgba(255,255,255,.06);border:1px solid rgba(255,255,255,.25);border-radius:10px">' +
      '<button type="button" id="edgego" class="btn"><span class="ar">افحص من حافة Vercel</span><span class="en">Scan from the Vercel edge</span></button></form>' +
    '<div id="edgeout" aria-live="polite" style="margin-top:14px;overflow-wrap:anywhere"></div></div>');
}

// Runs in the page. Text only (textContent), never innerHTML: every value comes from outside.
// No apostrophes anywhere in this block: it is emitted inside a template literal.
const script = `(function(){
var H_=${JSON.stringify(ENDPOINT)},R_=${JSON.stringify(HEADERS_ENDPOINT)};
var ROWS=${JSON.stringify(HEADER_ROWS)};
var T={
 wait:{ar:'جارٍ الفحص من حافة Vercel، قد يستغرق حتى نصف دقيقة…',en:'Scanning from the Vercel edge, this can take up to half a minute…'},
 bad:{ar:'اكتب اسم نطاق فقط، مثل www.example.com: بلا http ولا منفذ ولا مسار.',en:'Type a domain name only, such as www.example.com: no http, no port, no path.'},
 net:{ar:'تعذّر الوصول إلى الدالتين (الشبكة أو الخدمة أو حظر). لم تصل نتيجة.',en:'Could not reach the functions (network, service or a block). No result came back.'},
 rate:{ar:'تجاوزت حدّ الطلبات. انتظر دقيقة وأعد المحاولة.',en:'Too many requests. Wait a minute and try again.'},
 srv:{ar:'ردّت الدالة بخطأ: ',en:'The function answered with an error: '},
 partial:{ar:'وصل جزء من النتيجة فقط: ',en:'Only part of the result came back: '},
 sum:{ar:'الملخص',en:'Summary'},host:{ar:'النطاق',en:'Host'},status:{ar:'الحالة',en:'Status'},final:{ar:'الوجهة النهائية',en:'Final URL'},
 proto:{ar:'الإصدار المتفاوض عليه',en:'Negotiated protocol'},cipher:{ar:'التشفير',en:'Cipher'},auth:{ar:'التحقق من السلسلة',en:'Chain validated'},
 valid:{ar:'صالحة',en:'validated'},invalid:{ar:'لم تتحقق: ',en:'did not validate: '},unknown:{ar:'غير معروف',en:'unknown'},
 tls:{ar:'TLS',en:'TLS'},tested:{ar:'مختبَرة',en:'tested'},accepted:{ar:'مقبولة',en:'accepted'},notest:{ar:'غير قابلة للاختبار هنا',en:'not testable here'},
 refused:{ar:'مرفوضة',en:'refused'},chain:{ar:'سلسلة الشهادة',en:'Certificate chain'},nochain:{ar:'لم تصل سلسلة شهادة: لم يقبل الخادم أي إصدار اختُبر.',en:'No certificate chain came back: the server accepted no version that was tested.'},
 subj:{ar:'الموضوع',en:'Subject'},iss:{ar:'المُصدر',en:'Issuer'},validto:{ar:'صالحة حتى',en:'Valid to'},days:{ar:'يومًا متبقيًا',en:'days left'},
 fp:{ar:'البصمة',en:'Fingerprint'},san:{ar:'الأسماء البديلة',en:'SANs'},soon:{ar:'قريبة الانتهاء',en:'expiring soon'},
 hdr:{ar:'الرؤوس الأمنية',en:'Security headers'},present:{ar:'موجود',en:'present'},absent:{ar:'غائب',en:'absent'},weak:{ar:'ضعيف',en:'weak'},
 absentnote:{ar:'غياب الرأس نتيجة تُذكر، لا نجاح.',en:'An absent header is a finding, not a pass.'},
 nonefour:{ar:'لم يُرجع الخادم أيًّا من الرؤوس الأربعة الأهم: HSTS وCSP وX-Frame-Options وX-Content-Type-Options. هذه حقيقة مسجَّلة من الرد نفسه، لا عطل في القراءة: كل الرؤوس التي وردت مدوَّنة أدناه.',en:'The server returned none of the four headers that matter most: HSTS, CSP, X-Frame-Options and X-Content-Type-Options. That is a recorded fact from the reply itself, not a reading failure: every header that came back is written below.'},
 rawhdr:{ar:'كل الرؤوس التي وردت (قِيَم الكوكيز ممسوحة)',en:'Every header that came back (cookie values wiped)'},
 interst:{ar:'ردّت حماية الموقع من الروبوتات بصفحة تحدي بدلًا من الصفحة نفسها. الرؤوس أدناه تصف صفحة التحدي لا الموقع، فلا يُقرأ منها أي حكم على الموقع.',en:'The bot protection of the site answered with a challenge page instead of the page itself. The headers below describe the challenge page, not the site, so nothing in them is a finding about the site.'},
 noraw:{ar:'لم يصل أي رأس إطلاقًا.',en:'No header came back at all.'},
 hsts:{ar:'HSTS',en:'HSTS'},maxage:{ar:'max-age',en:'max-age'},subd:{ar:'يشمل النطاقات الفرعية',en:'includeSubDomains'},prel:{ar:'preload',en:'preload'},
 redir:{ar:'إعادة التوجيه',en:'Redirects'},hops:{ar:'القفزات',en:'Hops'},down:{ar:'تنزل إلى http غير المشفّر',en:'Downgrades to plain http'},
 nodown:{ar:'لا نزول إلى http',en:'No downgrade to http'},stoph:{ar:'توقفت لأن',en:'Stopped because'},nored:{ar:'لا إعادة توجيه: الطلب الأول هو الوجهة.',en:'No redirect: the first request is the destination.'},
 foot:{ar:'كل ما فوق ملاحظة خارجية من حافة Vercel عن اتصالات إلى المنفذ 443 فقط وطلب واحد إلى جذر الموقع: ما يراه أي زائر، لا وصول مميز ولا إفادة من المالك، وتحصين لا تتحقق منه. ما لا تراه الحافة ويبقى في pqcheck على جهازك: فحص المنافذ والبحث عن ملفات مكشوفة، لأنهما هجومان على موقع قد لا يكون لك ويخالفان شروط الاستضافة المجانية.',en:'Everything above is an external observation from the Vercel edge of connections to port 443 only and one request to the site root: what any visitor sees, not privileged access and not a statement by the owner, and Tahsin does not verify it. What the edge does not see, and stays in pqcheck on your machine: port scanning and looking for exposed files, because those are attacks on a site that may not be yours and break the free host terms.'},
 v_inter:{ar:'ما وصل صفحة تحدي الحماية لا الموقع، فلا حكم على الموقع من هذا الفحص.',en:'What came back is the protection challenge page, not the site, so this scan says nothing about the site.'},
 v_ok:{ar:'الشهادة سليمة والاتصال مشفّر بالإصدار الحديث.',en:'The certificate validates and the connection uses a modern protocol.'},
 v_warn:{ar:'الاتصال يعمل لكن فيه ما يستحق النظر: رأس أمني غائب أو شهادة قريبة الانتهاء.',en:'The connection works but something deserves a look: a missing security header or a certificate close to expiry.'},
 v_bad:{ar:'ثمة مشكلة في الثقة أو في النقل: الشهادة لم تتحقق أو أن هناك نزولًا إلى http.',en:'There is a trust or transport problem: the certificate did not validate, or something downgrades to http.'}
};
function L(){return document.body.dataset.lang==='en'?'en':'ar';}
function t(k){return T[k][L()];}
var host=document.getElementById('edgehost'),go=document.getElementById('edgego'),out=document.getElementById('edgeout');
if(!host||!go||!out)return;
function el(tag,txt,cls){var e=document.createElement(tag);if(txt!=null)e.textContent=txt;if(cls)e.className=cls;return e;}
function say(msg,cls){out.textContent='';out.appendChild(el('p',msg,cls||'note'));}
function panel(title){var s=el('section','','edgepanel');s.appendChild(el('h3',title));return s;}
function row(parent,label,value,state,stateCls){var r=el('div','','edgerow');r.appendChild(el('b',label));r.appendChild(el('code',String(value)));if(state)r.appendChild(el('span',state,'tag '+(stateCls||'mut')));parent.appendChild(r);return r;}
function cn(o){if(!o)return '';if(typeof o==='string')return o;return o.CN||o.O||JSON.stringify(o);}
function daysTo(s){var d=Date.parse(s);if(isNaN(d))return null;return Math.floor((d-Date.now())/86400000);}
function verdict(hs,hd){
 if(!hs)return {k:'v_warn',c:'warn'};
 if(hd&&hd.downgrades_to_http)return {k:'v_bad',c:'bad'};
 if(hs.authorized===false)return {k:'v_bad',c:'bad'};
 if(hd&&hd.likely_interstitial)return {k:'v_inter',c:'warn'};
 if(hd){var miss=ROWS.filter(function(r){return !(hd.headers||{})[r[0]];}).length;if(miss>2)return {k:'v_warn',c:'warn'};}
 return {k:'v_ok',c:'ok'};
}
function render(hs,hd,hostName){
 out.textContent='';
 var v=verdict(hs,hd);
 var sum=el('div','','edgesum');
 out.appendChild(el('h3',t('sum')));
 function cell(l,val){var d=el('div');d.appendChild(el('b',l));d.appendChild(el('span',val));sum.appendChild(d);}
 cell(t('host'),hostName);
 cell(t('status'),hd?String(hd.final_status):'-');
 cell(t('final'),hd?String(hd.final_url):'-');
 cell(t('proto'),hs&&hs.best?String(hs.best.protocol):'-');
 cell(t('cipher'),hs&&hs.best&&hs.best.cipher?String(hs.best.cipher.name):'-');
 cell(t('auth'),hs?(hs.authorized?t('valid'):t('invalid')+String(hs.authorization_error||'')):t('unknown'));
 out.appendChild(sum);
 out.appendChild(el('p',t(v.k),'tag '+v.c));

 var tp=panel(t('tls'));
 if(hs&&hs.per_version){
  hs.per_version.forEach(function(r){
   var st,cls;
   if(r.tested===false){st=t('notest');cls='mut';}
   else if(r.accepted){st=t('accepted');cls='ok';}
   else {st=t('refused');cls='bad';}
   row(tp,r.version,(r.cipher&&r.cipher.name)?String(r.cipher.name):(r.error||r.note||'-'),st,cls);
  });
  if(hs.versions_not_testable_here&&hs.versions_not_testable_here.length)tp.appendChild(el('p',t('notest')+': '+hs.versions_not_testable_here.join(', ')+' - '+(L()==='en'?'the server was not asked':'لم يُسأل الخادم'),'mut'));
 } else tp.appendChild(el('p','-','mut'));
 out.appendChild(tp);

 var cp=panel(t('chain'));
 if(hs&&hs.certificate_chain&&hs.certificate_chain.length){
  hs.certificate_chain.forEach(function(c){
   var card=el('div','','edgecard');var dl=el('dl');
   function kv(k,val){dl.appendChild(el('dt',k));dl.appendChild(el('dd',String(val)));}
   kv(t('subj'),cn(c.subject));kv(t('iss'),cn(c.issuer));
   var d=daysTo(c.valid_to);
   kv(t('validto'),String(c.valid_to)+(d==null?'':' ('+d+' '+t('days')+')'));
   kv(t('fp'),String(c.fingerprint256||''));kv(t('san'),String(c.subjectaltname||''));
   card.appendChild(dl);
   if(d!=null&&d<30)card.appendChild(el('span',t('soon'),'tag '+(d<0?'bad':'warn')));
   cp.appendChild(card);
  });
 } else cp.appendChild(el('p',t('nochain'),'mut'));
 out.appendChild(cp);

 var hp=panel(t('hdr'));
 if(hd){
  var h=hd.headers||{};
  ROWS.forEach(function(r){
   var val=h[r[0]];
   var state=val?t('present'):t('absent');
   var cls=val?'ok':'bad';
   if(val&&r[0]==='strict-transport-security'&&hd.hsts&&(hd.hsts.max_age===null||hd.hsts.max_age<15552000)){state=t('weak');cls='warn';}
   row(hp,r[1],val||'-',state,cls);
  });
  if(hd.hsts)hp.appendChild(el('p',t('hsts')+': '+t('maxage')+' '+String(hd.hsts.max_age)+' - '+t('subd')+': '+(hd.hsts.include_subdomains?'yes':'no')+' - '+t('prel')+': '+(hd.hsts.preload?'yes':'no'),'mut'));
  var FOUR=['strict-transport-security','content-security-policy','x-frame-options','x-content-type-options'];
  if(hd.likely_interstitial){hp.appendChild(el('p',t('interst'),'warn'));}
  else {
   if(FOUR.every(function(k){return !h[k];}))hp.appendChild(el('p',t('nonefour'),'bad'));
   hp.appendChild(el('p',t('absentnote'),'mut'));
  }
  var raw=hd.raw_headers||{},names=Object.keys(raw);
  hp.appendChild(el('h4',t('rawhdr')));
  if(names.length)names.forEach(function(k){row(hp,k,raw[k],null,'mut');});
  else hp.appendChild(el('p',t('noraw'),'mut'));
 } else hp.appendChild(el('p','-','mut'));
 out.appendChild(hp);

 var rp=panel(t('redir'));
 if(hd){
  rp.appendChild(el('p',t('hops')+': '+String(hd.redirect_count)+' - '+(hd.downgrades_to_http?t('down'):t('nodown')),hd.downgrades_to_http?'tag bad':'tag ok'));
  if(hd.redirects&&hd.redirects.length>1){
   hd.redirects.forEach(function(r){row(rp,String(r.status==null?'-':r.status),r.url+(r.not_followed?' ('+r.not_followed+')':''),r.scheme,r.scheme==='http'?'bad':'mut');});
  } else rp.appendChild(el('p',t('nored'),'mut'));
  if(hd.stopped_because)rp.appendChild(el('p',t('stoph')+': '+String(hd.stopped_because),'mut'));
 } else rp.appendChild(el('p','-','mut'));
 out.appendChild(rp);

 out.appendChild(el('p',t('foot'),'edgefoot'));
}
function run(){
 var h=(host.value||'').trim().toLowerCase().replace(/\\.$/,'');
 if(!/^[a-z0-9.-]{4,253}$/.test(h)||h.indexOf('.')<0||/^[0-9.]+$/.test(h)){say(t('bad'),'note');return;}
 go.disabled=true;say(t('wait'),'note');
 var ctl=new AbortController(),tm=setTimeout(function(){ctl.abort();},50000);
 function get(u){return fetch(u+'?host='+encodeURIComponent(h),{method:'GET',credentials:'omit',referrerPolicy:'no-referrer',cache:'no-store',signal:ctl.signal})
  .then(function(r){return r.json().catch(function(){return null;}).then(function(j){return {s:r.status,j:j};});});}
 Promise.all([get(H_).catch(function(e){return {s:0,e:e};}),get(R_).catch(function(e){return {s:0,e:e};})])
 .then(function(a){
  var hs=a[0],hd=a[1];
  if((hs.s===429)||(hd.s===429)){say(t('rate'),'note');return;}
  var hsj=hs.s===200?hs.j:null,hdj=hd.s===200?hd.j:null;
  if(!hsj&&!hdj){
   if(!hs.s&&!hd.s){say(t('net'),'note');return;}
   say(t('srv')+(hs.s!==200?String(hs.s):String(hd.s))+' - '+String((hs.j&&hs.j.error)||(hd.j&&hd.j.error)||''),'note');return;
  }
  render(hsj,hdj,h);
  if(!hsj||!hdj){
   var missing=!hsj?'TLS':(L()==='en'?'headers and redirects':'الرؤوس وإعادة التوجيه');
   out.insertBefore(el('p',t('partial')+missing,'note'),out.firstChild.nextSibling);
  }
 })
 .catch(function(){say(t('net'),'note');})
 .then(function(){clearTimeout(tm);go.disabled=false;});
}
go.addEventListener('click',run);
host.addEventListener('keydown',function(e){if(e.key==='Enter'){e.preventDefault();run();}});
var fm=document.getElementById('edgeform');if(fm&&fm.addEventListener)fm.addEventListener('submit',function(e){e.preventDefault();});
})()`;

module.exports = { ORIGIN, ENDPOINT, HEADERS_ENDPOINT, HEADER_ROWS, section, script };
