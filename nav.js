// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
const { i18nFragment } = require('./i18n-lib.js');
// The top menu and the footer sitemap, defined once. gen-pages.js, build.js and scripts/apply-design.js
// all render them from here, so every page carries the same links in the same order. The bilingual
// spans pass through the language layer's fragment converter, so what every page carries is already
// keyed data-i18n markup and the strings land in i18n/en.json and i18n/ar.json.
const B = (ar, en) => `<span class="ar">${ar}</span><span class="en">${en}</span>`;
// The module hash note: the SHA-256 of the built tahsin.mjs, printed in the footer of the pages that
// carry it (index.html, and verify.html where the reader is already checking hashes). It cannot go on
// every page: the note changes the page, and the page's own hash is in the manifest.
const moduleNote = () => {
  let m = null;
  try { m = require('./integrity').moduleInfo(); } catch (e) { m = null; }
  if (!m) return '';
  return '<div style="flex-basis:100%;margin-top:10px;font-size:.8rem;opacity:.8"><span class="ar">بصمة ملف <code dir="ltr">tahsin.mjs</code> (SHA-256، نسخة الشجرة ' + m.version + '): <code dir="ltr">' + m.sha256 + '</code> — قارنها <a href="trust.html">بصفحة الثقة</a> وبصفحة الإصدار.</span><span class="en">SHA-256 of <code dir="ltr">tahsin.mjs</code> (tree version ' + m.version + '): <code dir="ltr">' + m.sha256 + '</code> — compare it on the <a href="trust.html">trust page</a> and the release page.</span></div>';
};
// The two footer marks are inline SVG: the privacy page promises the site makes no third-party
// request, so nothing here may load from an icon CDN or an icon font, and the CSP names no icon host.
// fill="currentColor" makes each mark take the footer link colour, and the <title> element keeps a
// name on the link for a reader who cannot see the icon (aria-label names it for the screen reader).
const ICON_LINKEDIN = '<svg viewBox="0 0 24 24" width="20" height="20" fill="currentColor" aria-hidden="true" focusable="false"><title>LinkedIn</title><circle cx="4.6" cy="4.5" r="2.3"/><rect x="2.4" y="8.6" width="4.4" height="12.9" rx="0.4"/><path d="M9.4 8.6h4.2v1.8c.8-1.3 2.1-2.1 4-2.1 3 0 4.9 1.9 4.9 5.6v6.2h-4.4v-5.6c0-1.6-.6-2.6-2-2.6s-2.3 1-2.3 2.6v5.6H9.4z"/></svg>';
const ICON_GITHUB = '<svg viewBox="0 0 24 24" width="20" height="20" fill="currentColor" aria-hidden="true" focusable="false"><title>GitHub</title><path d="M12 .3a12 12 0 0 0-3.8 23.4c.6.1.8-.3.8-.6v-2c-3.3.7-4-1.6-4-1.6-.6-1.4-1.4-1.8-1.4-1.8-1.1-.7.1-.7.1-.7 1.2.1 1.8 1.2 1.8 1.2 1.1 1.8 2.8 1.3 3.5 1 .1-.8.4-1.3.8-1.6-2.7-.3-5.5-1.3-5.5-5.9 0-1.3.5-2.4 1.2-3.2-.1-.3-.5-1.5.1-3.2 0 0 1-.3 3.3 1.2a11.5 11.5 0 0 1 6 0C17.3 4.7 18.3 5 18.3 5c.7 1.7.2 2.9.1 3.2.8.8 1.2 1.9 1.2 3.2 0 4.6-2.8 5.6-5.5 5.9.4.4.8 1.1.8 2.2v3.3c0 .3.2.7.8.6A12 12 0 0 0 12 .3"/></svg>';
const MARK = '<svg viewBox="0 0 64 64" xmlns="http://www.w3.org/2000/svg" aria-hidden="true"><defs><linearGradient id="gm" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#ff8f45"/><stop offset="1" stop-color="#e5500a"/></linearGradient></defs><path d="M32 3.5 56 12v18.5C56 45 46 56 32 61 18 56 8 45 8 30.5V12z" fill="url(#gm)"/><circle cx="32" cy="27" r="7" fill="#fff"/><rect x="29.5" y="30" width="5" height="14" rx="2.5" fill="#fff"/></svg>';
// Every page on the site, grouped so the menu panel and the footer sitemap read as sections.
const GROUPS = [
  ['الأداة والعمل', 'Tool and work', [
    ['index.html', 'الأداة', 'Tool'], ['dashboard.html', 'اللوحة', 'Dashboard'], ['readiness-map.html', 'خريطة الجاهزية', 'Readiness map'], ['sql.html', 'وحدة SQL', 'SQL console'], ['tools.html', 'الأدوات', 'Tools'],
    ['services.html', 'الخدمات', 'Services'], ['measurement.html', 'قياس الخليج', 'Gulf measurement'], ['pqcheck.html', 'ثبّت الأداة', 'Install the tool'], ['verify.html', 'التحقق', 'Verify'], ['quantum.html', 'محاكي Shor', 'Shor demo'], ['domain.html', 'فحص النطاق', 'Domain check'], ['witness.html', 'وثيقة شاهد', 'Witness document'], ['deep.html', 'الفحص العميق', 'Deep scan'], ['island.html', 'وضع الجزيرة', 'Island mode']]],
  ['الوحدات', 'Modules', [
    ['commitment.html', 'الالتزام الموقّع', 'Signed commitment'], ['disclosure.html', 'الإفصاح الانتقائي', 'Selective disclosure'],
    ['scan-diff.html', 'مقارنة الفحص', 'Scan diff'], ['migration-plan.html', 'خطة الترحيل', 'Migration plan'], ['rehearsal.html', 'بروفة الترحيل', 'Migration rehearsal'], ['blast.html', 'نطاق التأثير', 'Blast radius'],
    ['evidence-pack.html', 'حزمة الأدلة', 'Evidence pack'], ['attestation/', 'شهادة الجاهزية', 'Readiness attestation'], ['readiness-badge.html', 'شارة الجاهزية', 'Readiness badge'], ['presenter.html', 'لوحة العرض', 'Presenter']]],
  ['المعرفة', 'Learn', [
    ['docs.html', 'التوثيق', 'Docs'], ['checklist.html', 'قائمة الإصلاح', 'Checklist'], ['playbook.html', 'دليل الترحيل', 'Playbook'],
    ['glossary.html', 'المسرد', 'Glossary'], ['faq.html', 'الأسئلة الشائعة', 'FAQ'], ['i18n.html', 'اللغات والترجمة', 'Languages and translation']]],
  ['الثقة والحقوق', 'Trust and legal', [
    ['trust.html', 'الثقة', 'Trust'], ['crosscheck.html', 'محركان، قرار واحد', 'Two engines, one decision'], ['developers.html', 'للمطوّرين', 'Developers'], ['api.html', 'واجهة البرمجة', 'API'],
    ['privacy.html', 'الخصوصية', 'Privacy'], ['terms.html', 'الشروط', 'Terms'], ['copyright.html', 'حقوق النشر', 'Copyright'],
    ['about.html', 'عن المشروع', 'About'], ['sitemap.html', 'خريطة الموقع', 'Sitemap']]],
  // The pages that explain the product as a whole: the path in five steps, its stages, and the
  // commercial and trust pages that belong to it. They were written before they had a place in the
  // menu, so they were reachable only by direct link; this group is that place.
  ['الموقع', 'Site', [
    ['platform.html', 'المنصة', 'Platform'], ['assessment.html', 'التقييم', 'Assessment'], ['cbom.html', 'قائمة المواد', 'CBOM'],
    ['risk.html', 'تقييم المخاطر', 'Risk scoring'], ['migration.html', 'الترحيل', 'Migration'], ['reports.html', 'التقارير', 'Reports'],
    ['security.html', 'الأمان', 'Security'], ['pricing.html', 'الأسعار', 'Pricing'], ['contact.html', 'اتصل بنا', 'Contact']]],
];
const NAV = GROUPS.flatMap(g => g[2]).filter(x => x[0] !== 'services.html');
const MORE = GROUPS[1][2].concat(GROUPS[3][2].filter(x => x[0] !== 'sitemap.html'));
const FILE_JS = `<script>(function(){function name(el){var f=el.files,i,n=[];if(f)for(i=0;i<f.length;i++)n.push(f[i].name);return n.join('، ');}function bind(el){if(el.__fn)return;el.__fn=1;el.addEventListener('change',function(){var s=el.parentNode&&el.parentNode.querySelector('.fname');if(!s){s=document.createElement('span');s.className='fname';el.parentNode&&el.parentNode.appendChild(s);}s.textContent=name(el);s.title=name(el);});}function scan(r){if(!r.querySelectorAll)return;r.querySelectorAll('input[type=file]').forEach(bind);}if(document.readyState!=='loading')scan(document);else document.addEventListener('DOMContentLoaded',function(){scan(document);});try{new MutationObserver(function(ms){ms.forEach(function(m){m.addedNodes&&m.addedNodes.forEach(function(x){if(x.nodeType===1){if(x.matches&&x.matches('input[type=file]'))bind(x);scan(x);}});});}).observe(document.documentElement,{childList:true,subtree:true});}catch(e){}})()</script>`;
const MENU_JS = `<script>(function(){var b=document.getElementById('mbtn'),p=document.getElementById('mpanel');if(!b||!p)return;function set(o){p.classList.toggle('open',o);b.setAttribute('aria-expanded',o?'true':'false');}function close(){set(false);}b.addEventListener('click',function(e){e.stopPropagation();set(!p.classList.contains('open'));});document.addEventListener('click',function(e){if(p.classList.contains('open')&&!p.contains(e.target)&&e.target!==b&&!b.contains(e.target))close();});document.addEventListener('keydown',function(e){if(e.key==='Escape'&&p.classList.contains('open')){close();b.focus();}});p.querySelectorAll('a').forEach(function(a){a.addEventListener('click',close);});})()</script>`;
function navHtml(file, langIds) {
  const groups = GROUPS.map(g => `<div class="mg"><b>${B(g[0], g[1])}</b>${g[2].map(n => `<a${n[0] === file ? ' class="on" aria-current="page"' : ''} href="${n[0]}">${B(n[1], n[2])}</a>`).join('')}</div>`).join('');
  return i18nFragment(`<a class="skip" href="#main">${B('تجاوز إلى المحتوى', 'Skip to content')}</a><nav><div class="wrap"><a class="logo" href="index.html">${MARK}<span class="lgtxt"><span class="lgw">Tahsin · تحصين</span><span class="lgn ar">تحصين</span><span class="lgn en">Tahsin</span><small>${B('جاهزية التشفير الكمّي', 'Quantum readiness')}</small></span></a>` +
    `<button class="mbtn" id="mbtn" type="button" aria-expanded="false" aria-controls="mpanel" aria-label="القائمة Menu"><span class="mico"><span class="mbar"></span><span class="mbar"></span><span class="mbar"></span></span><span class="msr">${B('القائمة', 'Menu')}</span></button>` +
    `<span class="sp"></span><div class="lang" id="langs" role="group" aria-label="اللغة Language"></div>` +
    `<div class="mpanel" id="mpanel" role="dialog" aria-label="القائمة Menu"><div class="mpanel-in">${groups}</div></div></div></nav>${MENU_JS}${FILE_JS}`, { write: false });
}
function footerHtml(file, extra) {
  const groups = GROUPS.map(g => `<div class="fg"><b>${B(g[0], g[1])}</b>${g[2].map(n => `<a${n[0] === file ? ' class="on"' : ''} href="${n[0]}">${B(n[1], n[2])}</a>`).join('')}</div>`).join('');
  return i18nFragment(`<footer><div class="wrap"><div class="fgrid">${groups}</div>${extra || (file === 'verify.html' ? moduleNote() : '')}<div class="fbot"><span>Tahsin · تحصين</span><span>${B('أنشأه أسامة محمد ويملكه — <a href="about.html">عن المشروع</a>', 'Created and owned by Osama Mohamed — <a href="about.html">About</a>')}</span><span>${B('أداة مجانية للاستخدام. ملفاتك تُعالج في متصفحك.', 'Free to use. Your files are processed in your browser.')}</span><span class="sp"></span><a href="sitemap.xml" dir="ltr">sitemap.xml</a><a class="ficon" href="https://www.linkedin.com/in/osama-mohamed-95414b347" aria-label="LinkedIn">${ICON_LINKEDIN}</a><a class="ficon" href="https://github.com/tahsin-pqc/tahsin" aria-label="GitHub">${ICON_GITHUB}</a></div>${file === 'quantum.html' ? '<div class="fnote">' + B('الأجهزة الكمّية الحقيقية في هذه الصفحة توفّرها منصة Quantum Inspire (QuTech / جامعة دلفت). لا تؤيّد Quantum Inspire مشروع تحصين ولا ترعاه ولا تتحمّل أي مسؤولية عنه أو عن أي نشاط لطرف ثالث.', 'The real quantum hardware shown on this page is provided by Quantum Inspire (QuTech / TU Delft). Quantum Inspire does not endorse or sponsor Tahsin and takes no responsibility for Tahsin or any third-party activity.') + '</div>' : ''}</div></footer>`, { write: false });
}
module.exports = { NAV, MORE, GROUPS, MARK, navHtml, footerHtml };
