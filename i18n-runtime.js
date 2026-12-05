// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
/* tahsin-i18n-runtime */
/* Tahsin language layer, runtime half. i18n-lib.js inlines this file unchanged into the <head> of
   every page at build time, so the CSP script hash covers it like every other inline block.
   No library, no build step in the browser, no network beyond this site's own i18n/*.json files,
   no tracking. The choice persists in localStorage under 'tahsin.lang' (the key the site already used).
   Default language is Arabic: the pages ship with Arabic inline, so for Arabic nothing is fetched
   and nothing flashes. */
(function () {
  var STORE = 'tahsin.lang', DEF = 'ar';
  // Right-to-left languages the layer knows about. A language file can override this in its meta.dir.
  var RTL = { ar: 1, he: 1, fa: 1, ur: 1 };
  var FALLBACK = { languages: [
    { code: 'ar', name: 'عربي', dir: 'rtl', locale: 'ar-u-nu-latn' },
    { code: 'en', name: 'English', dir: 'ltr', locale: 'en' }
  ] };
  var cur = DEF, dicts = {}, manifest = null, pending = {}, pseudo = false;
  var doc = document, de = doc.documentElement;
  try { var v = localStorage.getItem(STORE); if (v && /^[a-z]{2,3}(-[a-zA-Z0-9]+)?$/i.test(v)) cur = v; } catch (e) {}
  try { pseudo = /[?&]pseudo=1(?![0-9])/.test(location.search); } catch (e) {}

  function meta(code) {
    var l = (manifest || FALLBACK).languages;
    for (var i = 0; i < l.length; i++) if (l[i].code === code) return l[i];
    return null;
  }
  function testOK() { try { return /[?&]testlang=1(?![0-9])/.test(location.search); } catch (e) { return false; } }
  function isTest(code) { var m = meta(code); return !!(m && m.test); }
  function dirFor(code) { var m = meta(code); return (m && m.dir) || (RTL[code] ? 'rtl' : 'ltr'); }
  function localeFor(code) { var m = meta(code); return (m && m.locale) || code; }

  // Set the document language and direction as early as possible so the first paint already
  // flows the right way. body.dataset.lang drives the font and visibility rules in the CSS.
  de.lang = cur; de.dir = dirFor(cur);

  // Pseudo-localization for layout testing: ?pseudo=1 accents Latin letters and pads strings by
  // roughly a third, the expansion German or Finnish typically need. Never a shipped language.
  var PSEUDO_MAP = { a: 'à', e: 'ë', i: 'ï', o: 'ö', u: 'ü', A: 'À', E: 'Ë', I: 'Ï', O: 'Ö', U: 'Ü', c: 'ç', n: 'ñ', C: 'Ç', N: 'Ñ', s: 'š', S: 'Š', y: 'ÿ', Y: 'Ÿ' };
  function pseudoText(s) {
    return '⟦' + s.replace(/[aeiouAEIOUcnCNsSyY]/g, function (ch) { return PSEUDO_MAP[ch]; }) + '⟧' + ' ‾'.repeat(Math.max(1, Math.min(10, Math.round(s.length / 14))));
  }
  function pseudoHtml(s) {
    return s.split(/(<[^>]+>)/g).map(function (p, i) { return i % 2 ? p : pseudoText(p); }).join('');
  }

  function getJSON(url) {
    if (pending[url]) return pending[url];
    pending[url] = fetch(url).then(function (r) { if (!r.ok) throw new Error(url + ': ' + r.status); return r.json(); });
    return pending[url];
  }
  function dict(code) {
    if (dicts[code]) return Promise.resolve(dicts[code]);
    return getJSON('i18n/' + code + '.json').then(function (j) {
      dicts[code] = (j && j.strings) || {};
      if (j && j.meta) {
        var l = (manifest || FALLBACK).languages;
        for (var i = 0; i < l.length; i++) if (l[i].code === code) { l[i] = j.meta; break; }
      }
      return dicts[code];
    });
  }
  // A key missing from the active language falls back to English, then to the Arabic the page
  // shipped with. A translator can therefore ship a partial file and nothing renders blank.
  function lookup(k, done) {
    var d = dicts[cur];
    if (d && d[k] != null) return done(d[k]);
    if (cur === 'en' || cur === DEF) return done(null);
    dict('en').then(function (en) { done(en[k] != null ? en[k] : null); }, function () { done(null); });
  }

  function fmtNum(n, o) { try { return new Intl.NumberFormat(localeFor(cur), o).format(n); } catch (e) { return String(n); } }
  function fmtPct(x, o) { try { return new Intl.NumberFormat(localeFor(cur), Object.assign({ style: 'percent' }, o)).format(x); } catch (e) { return String(x); } }
  function fmtDate(iso, o) {
    try { return new Intl.DateTimeFormat(localeFor(cur), Object.assign({ dateStyle: 'long' }, o)).format(new Date(iso)); } catch (e) { return String(iso); }
  }

  function applyEl(el) {
    var k = el.getAttribute('data-i18n');
    if (k) lookup(k, function (v) {
      if (v == null) return;
      replaced = true;
      // The build leaves the old language class on the element so the page works without JavaScript;
      // once dictionary text is in place the class would only fight the CSS, so it goes.
      if (el.classList) { el.classList.remove('ar'); el.classList.remove('en'); }
      if (pseudo) v = pseudoHtml(v);
      if (el.tagName === 'TITLE') el.textContent = v.replace(/<[^>]+>/g, '');
      else { el.innerHTML = v; if (v.indexOf('data-i18n') > -1) apply(el); }
    });
    k = el.getAttribute('data-i18n-ph');
    if (k) lookup(k, function (v) { if (v != null) el.setAttribute('placeholder', pseudo ? pseudoText(v.replace(/<[^>]+>/g, '')) : v.replace(/<[^>]+>/g, '')); });
    k = el.getAttribute('data-i18n-tip');
    if (k) lookup(k, function (v) {
      if (v == null) return;
      v = v.replace(/<[^>]+>/g, '');
      if (pseudo) v = pseudoText(v);
      if (el.tagName === 'OPTION') { el.textContent = v; return; }
      el.setAttribute('aria-label', v); el.setAttribute('data-tip', v);
    });
    if (el.hasAttribute('data-num')) el.textContent = fmtNum(parseFloat(el.getAttribute('data-num')));
    if (el.hasAttribute('data-pct')) el.textContent = fmtPct(parseFloat(el.getAttribute('data-pct')));
    if (el.hasAttribute('data-date')) { var iso = el.getAttribute('data-date'); el.setAttribute('datetime', iso); el.textContent = fmtDate(iso); }
  }
  function apply(root) {
    root = root || doc;
    var els = root.querySelectorAll('[data-i18n],[data-i18n-ph],[data-i18n-tip],[data-num],[data-pct],[data-date]');
    for (var i = 0; i < els.length; i++) applyEl(els[i]);
  }

  function setTitle() {
    var b = doc.body;
    if (!b || !b.getAttribute) return;
    // The title is a string like any other: it lives in the language file under the key the build
    // put on <body data-i18n-title>. data-t-ar / data-t-en stay as the no-JavaScript default.
    var k = b.getAttribute('data-i18n-title');
    if (k) { lookup(k, function (v) { if (v != null) doc.title = pseudo ? pseudoText(v.replace(/<[^>]+>/g, '')) : v.replace(/<[^>]+>/g, ''); }); return; }
    var t = b.getAttribute('data-t-' + cur) || b.getAttribute('data-t-en') || b.getAttribute('data-t-ar');
    if (t) doc.title = pseudo ? pseudoText(t) : t;
  }

  function buildSwitcher() {
    var box = doc.getElementById('langs');
    if (!box) return;
    box.textContent = '';
    // A language file marked "test": true is machinery proof, not shipped translation: it stays out
    // of the menu, and refused by setLang and by a stored choice, unless the page is opened with ?testlang=1.
    var allowTest = testOK();
    (manifest || FALLBACK).languages.forEach(function (l) {
      if (l.test && !allowTest) return;
      var b = doc.createElement('button');
      b.type = 'button'; b.className = 'lsw'; b.textContent = l.name; b.setAttribute('dir', 'auto');
      b.setAttribute('lang', l.code);
      b.setAttribute('aria-pressed', l.code === cur ? 'true' : 'false');
      if (l.code === cur) b.classList.add('on');
      b.addEventListener('click', function () { setLang(l.code); });
      box.appendChild(b);
    });
  }

  // A browser draws its own file control in its own language, so an Arabic page shows "Choose File"
  // in English. Put a label the page can translate in front of every file input that has none, keep
  // the input in the tab order but out of sight, and show the chosen file's name beside it. Pages that
  // already ship this pattern (label.fbtn with the input's id) are left alone.
  function fileLabels() {
    var txt = cur === 'ar'
      ? { pick: 'اختر ملفًا', none: 'لم يتم اختيار ملف', many: 'ملفات' }
      : { pick: 'Choose a file', none: 'No file chosen', many: 'files' };
    var els = doc.querySelectorAll('input[type=file]');
    for (var i = 0; i < els.length; i++) {
      var inp = els[i];
      if (!inp.getAttribute('data-fup')) {
        if (inp.id && doc.querySelector('label.fbtn[for="' + inp.id + '"]')) { inp.setAttribute('data-fup', '1'); continue; }
        if (!inp.id) inp.id = 'f' + Math.random().toString(36).slice(2, 8);
        inp.setAttribute('data-fup', '1');
        var lab = doc.createElement('label');
        lab.className = 'btn s sm fbtn'; lab.setAttribute('for', inp.id); lab.setAttribute('data-fup-auto', '1');
        lab.textContent = txt.pick;
        var nm = doc.createElement('span'); nm.className = 'fname'; nm.setAttribute('data-fup-auto', '1');
        nm.textContent = txt.none;
        inp.parentNode.insertBefore(lab, inp);
        inp.parentNode.insertBefore(nm, inp.nextSibling);
        inp.classList.add('vh');
        inp.addEventListener('change', function () {
          var f = this.files, n = (f && f.length) || 0, nx = this.nextSibling;
          if (!nx || nx.className !== 'fname') return;
          var T = cur === 'ar' ? { none: 'لم يتم اختيار ملف', many: 'ملفات' } : { none: 'No file chosen', many: 'files' };
          nx.textContent = n ? (n === 1 ? f[0].name : n + ' ' + T.many) : T.none;
        });
      }
    }
    // The language may have changed since the labels were written.
    var auto = doc.querySelectorAll('[data-fup-auto]');
    for (var j = 0; j < auto.length; j++) {
      var el = auto[j];
      if (el.classList.contains('fbtn')) el.textContent = txt.pick;
      else if (!el.textContent || el.textContent === 'لم يتم اختيار ملف' || el.textContent === 'No file chosen') el.textContent = txt.none;
    }
  }

  function present() {
    de.lang = cur; de.dir = dirFor(cur);
    if (doc.body) doc.body.dataset.lang = cur;
    apply(doc); setTitle(); buildSwitcher(); fileLabels();
    de.classList.remove('iw');
    try { window.dispatchEvent(new CustomEvent('tahsin:lang', { detail: { lang: cur, dir: dirFor(cur) } })); } catch (e) {}
  }

  var replaced = false; // true once dictionary text has been written into the page
  function setLang(code, save) {
    // Only a language a file backs can be chosen: an unknown code would request a file that is not
    // there and leave the page in a language nothing can name.
    if (!meta(code)) return;
    if (isTest(code) && !testOK()) return;
    if (save !== false) try { localStorage.setItem(STORE, code); } catch (e) {}
    cur = code;
    de.lang = cur; de.dir = dirFor(cur);
    // Back to Arabic before anything was swapped in: the page still holds its shipped Arabic.
    if (cur === DEF && !pseudo && !replaced) { present(); return; }
    dict(cur).then(present, function () { cur = DEF; present(); });
  }

  // Hide keyed text only while a non-default language is on its way, so a visitor never watches
  // Arabic swap out from under them. The safety timer always reveals the page again.
  if (cur !== DEF || pseudo) {
    de.classList.add('iw');
    var st = doc.createElement('style');
    st.textContent = 'html.iw [data-i18n],html.iw [data-i18n-ph],html.iw [data-i18n-tip]{visibility:hidden}';
    (doc.head || de).appendChild(st);
    setTimeout(function () { de.classList.remove('iw'); }, 1500);
  }

  function init() {
    getJSON('i18n/languages.json').then(function (m) { manifest = m; }, function () {}).then(function () {
      // A stored choice that names a test language is dropped unless ?testlang=1 is present.
      if (cur !== DEF && isTest(cur) && !testOK()) { cur = DEF; de.lang = DEF; de.dir = dirFor(DEF); try { localStorage.removeItem(STORE); } catch (e) {} }
      if (cur === DEF && !pseudo) { present(); return; }
      dict(cur).then(present, function () { cur = DEF; present(); });
    });
  }
  if (doc.readyState === 'loading') doc.addEventListener('DOMContentLoaded', init); else init();

  window.TahsinI18n = {
    lang: function () { return cur; },
    dir: function (code) { return dirFor(code || cur); },
    setLang: setLang,
    t: function (k, cb) { lookup(k, cb); },
    apply: apply,
    num: fmtNum, pct: fmtPct, date: fmtDate,
    languages: function () { return (manifest || FALLBACK).languages.slice(); }
  };
})();
