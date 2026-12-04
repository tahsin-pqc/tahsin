'use strict';
// The optional "handshake from Vercel's edge" panel on deep.html. One place for the endpoint, so the page
// text, the CSP and the tests cannot name different hosts. Nothing here runs until the visitor presses the
// button, and the only thing sent is the name they typed.
const ORIGIN = 'https://vercel-handshake-1.vercel.app';
const ENDPOINT = ORIGIN + '/api/handshake';

function section(sec, P) {
  return sec('edge', 'مصافحة TLS من حافة Vercel (اختيارية)', 'A TLS handshake from Vercel\'s edge (optional)',
    P('هذا الموقع صفحة ثابتة ولا يفتح اتصال TLS بنفسه. لذلك نشرنا دالة صغيرة مجانية على Vercel تفتح المصافحة <b>من حافة Vercel، لا من جهازك</b>، وتعيد ما رأته: سلسلة الشهادة، وما تفاوض عليه الخادم، وأي إصدارات TLS قبلها. جرّبنا قبلها عاملًا على Cloudflare Workers فرفض وقت التشغيل نفسه إعادة الشهادة ولا يستطيع الوصول إلى نطاقات خلف Cloudflare، فسُحب (السبب مكتوب في <a href="https://github.com/tahsin-pqc/tahsin/tree/main/worker" dir="ltr">worker/</a>). ملف الدالة في <a href="https://github.com/tahsin-pqc/tahsin/tree/main/worker/vercel" dir="ltr">worker/vercel/</a>.',
      'This site is a static page and does not open a TLS connection itself. So we put a small free function on Vercel that opens the handshake <b>from Vercel\'s edge, not from your machine</b>, and returns what it saw: the certificate chain, what the server negotiated, and which TLS versions it accepted. Before it we tried a Cloudflare Worker, and that runtime itself refused to return the certificate and cannot reach hosts behind Cloudflare, so it was withdrawn (the reason is written in <a href="https://github.com/tahsin-pqc/tahsin/tree/main/worker" dir="ltr">worker/</a>). The function file is in <a href="https://github.com/tahsin-pqc/tahsin/tree/main/worker/vercel" dir="ltr">worker/vercel/</a>.') +
    P('<b>ما يُرسل ومتى:</b> لا شيء يُرسل حتى تضغط الزر. عند الضغط يُرسل اسم النطاق الذي كتبته إلى <span dir="ltr">' + ORIGIN.replace('https://', '') + '</span>، وهو يرى عنوان IP لجهازك كما يراه أي موقع تفتحه، ثم يفتح أربعة اتصالات إلى المنفذ 443 فقط من النطاق المكتوب، ولا يقرأ أي صفحة. لا نخزّن النتيجة. الرد <b>ملاحظة خارجية</b> سجّلتها الدالة، لا إفادة من مالك النطاق، وتحصين لا يتحقق منها.',
      '<b>What is sent, and when:</b> nothing is sent until you press the button. When you do, the domain you typed goes to <span dir="ltr">' + ORIGIN.replace('https://', '') + '</span>, which sees your IP address the way any site you open does, and then opens four connections to port 443 only on that domain and reads no page. We do not store the result. The answer is an <b>external observation</b> the function recorded, not a statement by the domain\'s owner, and Tahsin does not verify it.') +
    P('<b>حدودها بصراحة:</b> (1) الأسماء المجرّدة التي ترفض SNI مثل <span dir="ltr">cibeg.com</span> تفشل، بينما <span dir="ltr">www.cibeg.com</span> يعمل: اكتب الاسم الذي يخدمه الموقع فعلًا. (2) تقبل الدالة طلبات من هذا الموقع (<span dir="ltr">tahsin-pqc.github.io</span>) فقط عبر CORS، وCORS قاعدة متصفح لا تفويض. (3) حدّ المعدّل خمسة طلبات في الدقيقة لكل عنوان، <b>لكل نسخة تشغيل</b> وليس للنشر كله، فهو يحدّ ولا يمنع. (4) خطة Vercel Hobby مجانية للاستعمال الشخصي غير التجاري، فقد تتوقف أو تتغير شروطها. (5) إصدارا TLS 1.1 و1.0 يظهران «غير قابلين للاختبار هنا» لأن Node هناك لا يعرضهما، وهذا ليس رفضًا من الخادم. وما زال الفحص العميق على جهازك يفعل أكثر: الرؤوس والملفات المكشوفة والمنافذ.',
      '<b>Its limits, plainly:</b> (1) Bare names that reject SNI, such as <span dir="ltr">cibeg.com</span>, fail while <span dir="ltr">www.cibeg.com</span> works: type the name the site actually serves. (2) The function answers browser requests from this site (<span dir="ltr">tahsin-pqc.github.io</span>) only, through CORS, and CORS is a browser rule, not authorization. (3) The rate limit is five requests a minute per address, <b>per running instance</b> and not for the whole deployment, so it limits and does not prevent. (4) Vercel\'s Hobby plan is free for personal, non-commercial use, so it can stop or change its terms. (5) TLS 1.1 and 1.0 show as "not testable here" because that Node does not offer them; that is not a refusal by the server. The deep scan on your own machine still does more: headers, exposed files and ports.') +
    '<form class="edgeform" id="edgeform" style="margin-top:14px" onsubmit="return false"><label for="edgehost" style="display:block;margin-bottom:6px">' +
      '<span class="ar">اسم النطاق (مثال: www.example.com، بلا http ولا منفذ)</span><span class="en">Domain name (for example www.example.com, no http, no port)</span></label>' +
      '<input id="edgehost" type="text" dir="ltr" inputmode="url" autocomplete="off" autocapitalize="off" spellcheck="false" maxlength="253" placeholder="www.example.com" style="display:block;width:100%;box-sizing:border-box;margin:0 0 10px;padding:12px;font:inherit;color:inherit;background:rgba(255,255,255,.06);border:1px solid rgba(255,255,255,.25);border-radius:10px">' +
      '<button type="button" id="edgego" class="btn"><span class="ar">شغّل المصافحة من حافة Vercel</span><span class="en">Run the handshake from Vercel\'s edge</span></button></form>' +
    '<div id="edgeout" aria-live="polite" style="margin-top:12px;overflow-wrap:anywhere"></div>');
}

// Runs in the page. Text only (textContent), never innerHTML: the answer comes from outside.
const script = `(function(){
var URL_=${JSON.stringify(ENDPOINT)};
var T={
 wait:{ar:'جارٍ المصافحة من حافة Vercel، قد تستغرق حتى نصف دقيقة…',en:'Running the handshake from Vercel\\'s edge, it can take up to half a minute…'},
 bad:{ar:'اكتب اسم نطاق فقط، مثل www.example.com: بلا http ولا منفذ ولا مسار.',en:'Type a domain name only, such as www.example.com: no http, no port, no path.'},
 net:{ar:'تعذّر الوصول إلى الدالة (الشبكة أو الخدمة أو حظر). لم يصل شيء من النتيجة.',en:'Could not reach the function (network, service or a block). No result came back.'},
 rate:{ar:'تجاوزت حدّ الطلبات. انتظر دقيقة وأعد المحاولة.',en:'Too many requests. Wait a minute and try again.'},
 srv:{ar:'ردّت الدالة بخطأ: ',en:'The function answered with an error: '},
 label:{ar:'ملاحظة خارجية من حافة Vercel، لا من جهازك ولا إفادة من مالك النطاق. تحصين لا يتحقق منها.',en:'An external observation from Vercel\\'s edge, not from your machine and not a statement by the domain\\'s owner. Tahsin does not verify it.'},
 tested:{ar:'نسخ TLS المختبَرة',en:'TLS versions tested'},acc:{ar:'نسخ TLS المقبولة',en:'TLS versions accepted'},nt:{ar:'غير قابلة للاختبار هناك (لم يُسأل الخادم، وليست رفضًا)',en:'Not testable there (the server was not asked; this is not a refusal)'},
 none:{ar:'لا شيء',en:'none'},best:{ar:'ما تفاوض عليه',en:'Negotiated'},chain:{ar:'سلسلة الشهادة',en:'Certificate chain'},
 nochain:{ar:'لم تعد الدالة سلسلة شهادة: لم يقبل الخادم أي إصدار اختُبر.',en:'The function returned no certificate chain: the server accepted no version that was tested.'},
 auth:{ar:'التحقق من السلسلة',en:'Chain validation'},ok:{ar:'صالحة',en:'validated'},err:{ar:'لم تتحقق: ',en:'did not validate: '},
 until:{ar:'صالحة حتى',en:'valid to'},iss:{ar:'المُصدر',en:'issuer'}
};
function L(){return document.body.dataset.lang==='en'?'en':'ar';}
function t(k){return T[k][L()];}
var host=document.getElementById('edgehost'),go=document.getElementById('edgego'),out=document.getElementById('edgeout');
if(!host||!go||!out)return;
function el(tag,txt,cls){var e=document.createElement(tag);if(txt!=null)e.textContent=txt;if(cls)e.className=cls;return e;}
function say(msg,cls){out.textContent='';out.appendChild(el('p',msg,cls||'note'));}
function names(a){return a&&a.length?a.join(L()==='en'?', ':'، '):t('none');}
function cn(o){if(!o)return '';if(typeof o==='string')return o;return o.CN||o.O||JSON.stringify(o);}
function render(j){
 out.textContent='';
 out.appendChild(el('p',t('label'),'note'));
 var d=el('div');d.setAttribute('dir','ltr');
 var host_=el('p',String(j.host)+':'+String(j.port),'');host_.style.fontWeight='700';d.appendChild(host_);
 var rows=[[t('tested'),names(j.versions_tested)],[t('acc'),names(j.versions_accepted)],[t('nt'),names(j.versions_not_testable_here)]];
 if(j.best)rows.push([t('best'),[j.best.version,j.best.protocol,j.best.cipher&&j.best.cipher.name,j.best.alpn].filter(Boolean).join(' · ')]);
 var ul=el('ul');rows.forEach(function(r){ul.appendChild(el('li',r[0]+': '+r[1]));});d.appendChild(ul);
 if(j.certificate_chain&&j.certificate_chain.length){
  d.appendChild(el('h3',t('chain')));
  var ol=el('ol');
  j.certificate_chain.forEach(function(c){var li=el('li',cn(c.subject)+'  ('+t('iss')+': '+cn(c.issuer)+'; '+t('until')+' '+String(c.valid_to)+')');ol.appendChild(li);});
  d.appendChild(ol);
  d.appendChild(el('p',t('auth')+': '+(j.authorized?t('ok'):t('err')+String(j.authorization_error||''))));
 } else d.appendChild(el('p',t('nochain')));
 out.appendChild(d);
}
function run(){
 var h=(host.value||'').trim().toLowerCase().replace(/\\.$/,'');
 if(!/^[a-z0-9.-]{4,253}$/.test(h)||h.indexOf('.')<0||/^[0-9.]+$/.test(h)){say(t('bad'),'note');return;}
 go.disabled=true;say(t('wait'),'note');
 var ctl=new AbortController(),tm=setTimeout(function(){ctl.abort();},45000);
 fetch(URL_+'?host='+encodeURIComponent(h),{method:'GET',credentials:'omit',referrerPolicy:'no-referrer',cache:'no-store',signal:ctl.signal})
 .then(function(r){return r.json().catch(function(){return null;}).then(function(j){return {s:r.status,j:j};});})
 .then(function(x){
  if(x.s===429)say(t('rate'),'note');
  else if(x.s!==200||!x.j)say(t('srv')+x.s+(x.j&&x.j.error?' - '+String(x.j.error):''),'note');
  else render(x.j);
 })
 .catch(function(){say(t('net'),'note');})
 .then(function(){clearTimeout(tm);go.disabled=false;});
}
go.addEventListener('click',run);
host.addEventListener('keydown',function(e){if(e.key==='Enter'){e.preventDefault();run();}});
})()`;

module.exports = { ORIGIN, ENDPOINT, section, script };
