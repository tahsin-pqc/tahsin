// The top menu, defined once. gen-pages.js, build.js and scripts/apply-design.js all render it from here,
// so every page carries the same links in the same order, with Sitemap always visible.
const NAV = [['dashboard.html', 'اللوحة', 'Dashboard'], ['index.html', 'الأداة', 'Tool'], ['tools.html', 'الأدوات', 'Tools'], ['verify.html', 'التحقق', 'Verify'], ['quantum.html', 'محاكي Shor', 'Shor demo'], ['docs.html', 'التوثيق', 'Docs'], ['checklist.html', 'قائمة الإصلاح', 'Checklist'], ['playbook.html', 'دليل الترحيل', 'Playbook'], ['trust.html', 'الثقة', 'Trust'], ['sitemap.html', 'خريطة الموقع', 'Sitemap']];
const MORE = [['commitment.html', 'الالتزام الموقّع', 'Signed commitment'], ['disclosure.html', 'الإفصاح الانتقائي', 'Selective disclosure'], ['scan-diff.html', 'مقارنة الفحص', 'Scan diff'], ['migration-plan.html', 'خطة الترحيل', 'Migration plan'], ['evidence-pack.html', 'حزمة الأدلة', 'Evidence pack'], ['readiness-badge.html', 'شارة الجاهزية', 'Readiness badge'], ['developers.html', 'للمطوّرين', 'Developers'], ['api.html', 'واجهة البرمجة', 'API'], ['privacy.html', 'الخصوصية', 'Privacy'], ['terms.html', 'الشروط', 'Terms'], ['copyright.html', 'حقوق النشر', 'Copyright']];
const B = (ar, en) => `<span class="ar">${ar}</span><span class="en">${en}</span>`;
const MARK = '<svg viewBox="0 0 64 64" xmlns="http://www.w3.org/2000/svg" aria-hidden="true"><defs><linearGradient id="gm" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#ff8f45"/><stop offset="1" stop-color="#e5500a"/></linearGradient></defs><path d="M32 3.5 56 12v18.5C56 45 46 56 32 61 18 56 8 45 8 30.5V12z" fill="url(#gm)"/><circle cx="32" cy="27" r="7" fill="#fff"/><rect x="29.5" y="30" width="5" height="14" rx="2.5" fill="#fff"/></svg>';
// file: the page being rendered (marks the current link). langIds: also give the language buttons ids (the home page script uses them).
function navHtml(file, langIds) {
  const links = NAV.map(n => `<a class="l${n[0] === file ? ' on' : ''}" href="${n[0]}">${B(n[1], n[2])}</a>`).join('') +
    `<details class="more"><summary>${B('المزيد', 'More')}</summary><div class="mm">${MORE.map(n => `<a${n[0] === file ? ' class="on"' : ''} href="${n[0]}">${B(n[1], n[2])}</a>`).join('')}</div></details>`;
  const id = (x) => langIds ? ` id="l${x}"` : '';
  return `<nav><div class="wrap"><a class="logo" href="index.html">${MARK}<span>Tahsin · تحصين<small>${B('جاهزية التشفير الكمّي', 'Quantum readiness')}</small></span></a><div class="nl">${links}</div><span class="sp"></span><div class="lang"><button class="lba"${id('ar')} data-l="ar">عربي</button><button class="lbe"${id('en')} data-l="en">English</button></div></div></nav>`;
}
module.exports = { NAV, MORE, MARK, navHtml };
