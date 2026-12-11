// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Readiness map: one sunburst over the assets of a document the visitor loads. Every segment is a
// set of asset rows the engine produced from that document; the page stores nothing, sends nothing
// and averages nothing. It draws two rings and no score:
//   inner ring - the readiness class the engine gave each asset (src/core.js, src/analyze.js)
//   outer ring - the asset type the document itself declares (algorithm, certificate, key, ...)
// A ring the data cannot fill is not drawn. The labels the chart prints are read from the page's
// own keyed elements, so a language change redraws them from i18n/*.json rather than from a second
// copy of the words in this file.
(function () {
  'use strict';
  var M = window.PQCM;
  var STATUS = ['vulnerable', 'weak', 'review', 'ok', 'pqc', 'hybrid'];
  var TYPE_ORDER = ['algorithm', 'certificate', 'key', 'key material', 'cipher suite', 'protocol', 'asset'];
  // The same six colours the dashboard uses, so a class reads the same on both pages.
  var COLOR = { vulnerable: '#f26a1b', weak: '#ff5a3c', review: '#ffd79a', ok: '#5fbf85', pqc: '#4aa3ff', hybrid: '#7fd1c1' };
  // A fill pattern per class, so the chart is readable without colour: solid, hatch, cross-hatch,
  // rules, dots, bars. An unknown class is drawn solid in the neutral grey and named as it came.
  var PAT = {
    vulnerable: { rot: 45, gap: 6, w: 1.8 }, weak: { cross: true, gap: 5, w: 1.3 },
    review: { rot: 0, gap: 7, w: 1.4 }, ok: { dots: true, gap: 7, r: 1.5 },
    pqc: null, hybrid: { rot: 90, gap: 6, w: 1.5 }
  };
  var GREY = '#8fa8cf';
  var CX = 170, CY = 170, R0 = 54, R1 = 100, R2 = 104, R3 = 152;
  var MAX_ROWS = 300;
  var S = { res: null, name: '', sel: null, sample: false };

  function $(id) { return document.getElementById(id); }
  function lang() { try { return (window.TahsinI18n && window.TahsinI18n.lang()) || 'ar'; } catch (e) { return 'ar'; } }
  function esc(s) { return String(s).replace(/[&<>"]/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]; }); }
  // One string per label, from the page: the language layer owns the words, this file owns the use.
  function lbl(name, fb) {
    var el = document.querySelector('[data-lbl="' + name + '"]');
    var t = el && el.textContent ? el.textContent.trim() : '';
    return t || fb || name;
  }
  function fill(tpl, map) { return String(tpl).replace(/\{(\w+)\}/g, function (m, k) { return map[k] == null ? '' : String(map[k]); }); }
  // A file name or a format token is Latin text inside an Arabic sentence: isolate it so the
  // browser cannot reorder it into the numbers around it.
  function bd(v) { return '<bdi dir="ltr">' + esc(v) + '</bdi>'; }
  function stName(st) { return lbl('st:' + st, st); }
  // A table cell's label on a phone comes from the header the page already prints, so the stacked
  // table and the header cannot disagree.
  function th(i) {
    var els = document.querySelectorAll('#at thead th');
    return els[i] ? els[i].textContent.trim() : '';
  }
  function tyName(ty) { return ty === 'asset' ? lbl('ty:asset', 'asset') : lbl('ty:' + ty, ty); }

  // ---- reading a document ------------------------------------------------------------------
  function analyze(text, name) {
    return M.analyze.analyze({ sources: [{ label: name, text: text }] });
  }
  function take(file) {
    if (!file) return;
    var fr = new FileReader();
    fr.onerror = function () { say('err', lbl('ui:errread')); };
    fr.onload = function () {
      var text = String(fr.result || '');
      if (!text.trim()) { say('err', lbl('ui:errempty')); return; }
      try { show(analyze(text, file.name), file.name); } catch (e) { say('err', esc(lbl('ui:err') + ' ' + (e && e.message ? e.message : ''))); }
    };
    fr.readAsText(file);
  }
  function say(kind, text) {
    var el = $('status');
    if (!el) return;
    el.className = 'info' + (kind === 'err' ? ' err' : '');
    el.innerHTML = text || '';
  }

  // ---- the shape of what was read ----------------------------------------------------------
  // Nothing is grouped beyond the two fields the engine and the document already carry. A status
  // or a type this page has no word for keeps the token the data came with.
  function shape(res) {
    var sts = [], seen = {}, types = {}, extra = [];
    res.list.forEach(function (it) {
      var st = String(it.status || '');
      var ty = String(it.type || '');
      if (!seen[st]) { seen[st] = { st: st, n: 0, types: {} }; sts.push(seen[st]); }
      seen[st].n++;
      if (!seen[st].types[ty]) seen[st].types[ty] = 0;
      seen[st].types[ty]++;
      types[ty] = (types[ty] || 0) + 1;
    });
    var order = function (s) { var i = STATUS.indexOf(s); return i < 0 ? 100 : i; };
    sts.sort(function (a, b) { return order(a.st) - order(b.st) || a.st.localeCompare(b.st); });
    sts.forEach(function (s) {
      if (STATUS.indexOf(s.st) < 0) extra.push(s.st);
      s.list = Object.keys(s.types).map(function (t) { return { ty: t, n: s.types[t] }; })
        .sort(function (a, b) { return b.n - a.n || tOrder(a.ty) - tOrder(b.ty); });
    });
    var tlist = Object.keys(types).map(function (t) { return { ty: t, n: types[t] }; })
      .sort(function (a, b) { return b.n - a.n || tOrder(a.ty) - tOrder(b.ty); });
    return { sts: sts, types: types, tlist: tlist, extra: extra, total: res.list.length, raw: res.counts.raw };
  }
  function tOrder(t) { var i = TYPE_ORDER.indexOf(t); return i < 0 ? 99 : i; }

  // ---- geometry ----------------------------------------------------------------------------
  var f = function (n) { return Math.round(n * 100) / 100; };
  function pt(r, a) { return [f(CX + r * Math.cos(a)), f(CY + r * Math.sin(a))]; }
  function sector(r0, r1, a0, a1) {
    if (a1 - a0 >= Math.PI * 2 - 1e-6) a1 = a0 + Math.PI * 2 - 1e-4;
    var large = (a1 - a0) > Math.PI ? 1 : 0;
    var p0 = pt(r1, a0), p1 = pt(r1, a1), p2 = pt(r0, a1), p3 = pt(r0, a0);
    return 'M' + p0[0] + ' ' + p0[1] + 'A' + r1 + ' ' + r1 + ' 0 ' + large + ' 1 ' + p1[0] + ' ' + p1[1] +
      'L' + p2[0] + ' ' + p2[1] + 'A' + r0 + ' ' + r0 + ' 0 ' + large + ' 0 ' + p3[0] + ' ' + p3[1] + 'Z';
  }
  function rgba(hex, a) {
    var h = hex.replace('#', '');
    var n = parseInt(h.length === 3 ? h.replace(/(.)/g, '$1$1') : h, 16);
    return 'rgba(' + ((n >> 16) & 255) + ',' + ((n >> 8) & 255) + ',' + (n & 255) + ',' + a + ')';
  }
  function patternDef(st, color) {
    var p = PAT[st];
    if (!p) return '';
    var id = 'pat-' + String(st).replace(/[^a-z0-9-]/gi, '_');
    var body = '<rect width="' + (p.cross || p.dots ? p.gap : p.gap) + '" height="' + p.gap + '" fill="' + rgba(color, 0.26) + '"/>';
    if (p.dots) body += '<circle cx="' + p.gap / 2 + '" cy="' + p.gap / 2 + '" r="' + p.r + '" fill="' + color + '"/>';
    else if (p.cross) {
      body += '<path d="M0 0V' + p.gap + 'M0 0H' + p.gap + '" stroke="' + color + '" stroke-width="' + p.w + '"/>';
    } else {
      body += '<line x1="0" y1="0" x2="0" y2="' + p.gap + '" stroke="' + color + '" stroke-width="' + p.w + '"/>';
    }
    var rot = p.cross ? 45 : (p.rot || 0);
    return '<pattern id="' + id + '" width="' + p.gap + '" height="' + p.gap + '" patternUnits="userSpaceOnUse" patternTransform="rotate(' + rot + ')">' + body + '</pattern>';
  }
  function fillOf(st, color) {
    return PAT[st] ? 'url(#pat-' + String(st).replace(/[^a-z0-9-]/gi, '_') + ')' : rgba(color, 0.55);
  }

  // ---- drawing -----------------------------------------------------------------------------
  function draw(g) {
    var total = g.total || 1, a = -Math.PI / 2, defs = '', body = '';
    g.sts.forEach(function (s) {
      var color = COLOR[s.st] || GREY;
      defs += patternDef(s.st, color);
      var span = s.n / total * Math.PI * 2;
      var on = S.sel && S.sel.st === s.st && !S.sel.ty;
      var seg = sector(R0, R1, a, a + span);
      body += '<g class="wedge' + (on ? ' on' : '') + '" data-st="' + esc(s.st) + '" tabindex="0" role="button"' +
        ' aria-label="' + esc(stName(s.st) + ' — ' + fill(lbl('ui:seg'), { n: s.n })) + '">' +
        '<title>' + esc(stName(s.st) + ' — ' + fill(lbl('ui:seg'), { n: s.n })) + '</title>' +
        '<path d="' + seg + '" fill="' + fillOf(s.st, color) + '" stroke="#0e1728" stroke-width="1"/></g>';
      if (span > 0.30) {
        var c = pt((R0 + R1) / 2, a + span / 2);
        body += '<text class="num" x="' + c[0] + '" y="' + (c[1] + 4) + '">' + s.n + '</text>';
      }
      // outer ring: the types the document states, inside this class
      var b = a;
      s.list.forEach(function (t) {
        var tsp = t.n / total * Math.PI * 2;
        var onT = S.sel && S.sel.ty === t.ty && (!S.sel.st || S.sel.st === s.st);
        var label = stName(s.st) + ' · ' + tyName(t.ty) + ' — ' + fill(lbl('ui:seg'), { n: t.n });
        body += '<g class="wedge' + (onT ? ' on' : '') + '" data-st="' + esc(s.st) + '" data-ty="' + esc(t.ty) + '" tabindex="0" role="button"' +
          ' aria-label="' + esc(label) + '"><title>' + esc(label) + '</title>' +
          '<path d="' + sector(R2, R3, b, b + tsp) + '" fill="' + fillOf(s.st, color) + '" fill-opacity=".62" stroke="#0e1728" stroke-width="1"/></g>';
        if (tsp > 0.42) {
          var c2 = pt((R2 + R3) / 2, b + tsp / 2);
          body += '<text class="num" x="' + c2[0] + '" y="' + (c2[1] + 4) + '">' + t.n + '</text>';
        }
        b += tsp;
      });
      a += span;
    });
    var centre = '<text class="ctr" x="' + CX + '" y="' + (CY - 2) + '">' + g.total + '</text>' +
      '<text class="ctr2" x="' + CX + '" y="' + (CY + 14) + '">' + esc(lbl('ui:assets')) + '</text>';
    return '<svg viewBox="0 0 340 340" role="img" aria-label="' + esc(lbl('ui:aria')) + '">' +
      '<defs>' + defs + '</defs>' + body + centre + '</svg>';
  }

  function classLegend(g) {
    var rows = g.sts.map(function (s) {
      var color = COLOR[s.st] || GREY;
      var on = S.sel && S.sel.st === s.st && !S.sel.ty;
      return '<button type="button" class="lg" data-st="' + esc(s.st) + '" aria-pressed="' + (on ? 'true' : 'false') + '">' +
        swatch(s.st, color) + '<span class="nm">' + esc(stName(s.st)) + '</span><b>' + s.n + '</b></button>';
    });
    // A class the page has no word for is shown with the token it came with, not renamed.
    return rows.join('');
  }
  // The outer ring has no colour of its own: a segment is a type by where it sits and how much
  // room it takes. The list therefore carries a neutral ring mark, never a class colour.
  function typeLegend(g) {
    return g.tlist.map(function (t) {
      var on = S.sel && S.sel.ty === t.ty && !S.sel.st;
      return '<button type="button" class="lg" data-ty="' + esc(t.ty) + '" aria-pressed="' + (on ? 'true' : 'false') + '">' +
        '<svg class="sw" viewBox="0 0 16 16" aria-hidden="true"><path d="M8 1.6a6.4 6.4 0 0 1 6.4 6.4" fill="none" stroke="#8fa8cf" stroke-width="3"/></svg>' +
        '<span class="nm">' + esc(tyName(t.ty)) + '</span><b>' + t.n + '</b></button>';
    }).join('');
  }
  function swatch(st, color) {
    var def = patternDef(st, color), fillc = fillOf(st, color);
    var id = 'sw-' + String(st).replace(/[^a-z0-9-]/gi, '_');
    if (def) def = def.replace(/id="pat-/, 'id="' + id + '-').replace(/url\(#pat-/, 'url(#' + id + '-');
    return '<svg class="sw" viewBox="0 0 16 16" aria-hidden="true"><defs>' + def + '</defs>' +
      '<rect width="16" height="16" rx="3" fill="' + (def ? 'url(#' + id + '-' + String(st).replace(/[^a-z0-9-]/gi, '_') + ')' : fillc) + '" stroke="' + color + '" stroke-opacity=".6"/></svg>';
  }

  // ---- the table ---------------------------------------------------------------------------
  function rows(g) {
    var out = S.res.list.filter(function (it) {
      if (!S.sel) return true;
      if (S.sel.st && String(it.status) !== S.sel.st) return false;
      if (S.sel.ty && String(it.type) !== S.sel.ty) return false;
      return true;
    });
    return out;
  }
  function table(list) {
    var body = $('atbody');
    if (!body) return 0;
    var shown = list.slice(0, MAX_ROWS);
    body.innerHTML = shown.map(function (it) {
      var pr = String(it.pr || '');
      var prTxt = pr.charAt(0) === 'P' ? pr : lbl('pr:' + pr, pr);
      return '<tr><td data-l="' + esc(th(0)) + '" dir="auto">' + esc(it.text) + '</td>' +
        '<td data-l="' + esc(th(1)) + '">' + esc(tyName(String(it.type))) + '</td>' +
        '<td data-l="' + esc(th(2)) + '">' + esc(stName(String(it.status))) + '</td>' +
        '<td data-l="' + esc(th(3)) + '" dir="ltr">' + esc(prTxt) + '</td>' +
        '<td data-l="' + esc(th(4)) + '" class="mono" dir="ltr">' + esc(it.where || '—') + '</td>' +
        '<td data-l="' + esc(th(5)) + '" dir="ltr">' + esc(it.src || '—') + '</td></tr>';
    }).join('');
    return shown.length;
  }

  function caption(g) {
    var el = $('cap');
    if (!el) return;
    var parts = [fill(lbl('ui:read'), { f: bd(S.name), n: g.total, r: g.raw, m: bd(S.res.srcInfo[0] ? S.res.srcInfo[0].mode : '—') })];
    if (S.sel) {
      var s = (S.sel.st ? stName(S.sel.st) : '') + (S.sel.ty ? (S.sel.st ? ' · ' : '') + tyName(S.sel.ty) : '');
      var n = rows(g).length;
      parts.push(fill(lbl('ui:filter'), { s: esc(s), n: n, m: g.total }));
    }
    // Two sentences, not one run-on: what the document said, then what the reader narrowed it to.
    el.innerHTML = parts.join('. ');
    var clr = $('clear');
    if (clr) clr.hidden = !S.sel;
  }

  function notes(g) {
    var box = $('notes');
    if (!box) return;
    var out = [];
    if ((S.res.issues || []).some(function (i) { return /truncat/.test(i.code); }))
      out.push('<p class="alert warn">' + esc(lbl('ui:capped')) + '</p>');
    // Each count is said only when there is something to count: "0 entries could not be read" next to a
    // real number reads as filler, and the page is meant to carry only what the document produced.
    var un = (S.res.unparsed || []).length, non = S.res.nonCrypto || 0;
    if (un && non) out.push('<p class="muted small">' + esc(fill(lbl('ui:skipped'), { u: un, c: non })) + '</p>');
    else if (un) out.push('<p class="muted small">' + esc(fill(lbl('ui:unread'), { u: un })) + '</p>');
    else if (non) out.push('<p class="muted small">' + esc(fill(lbl('ui:noncrypto'), { c: non })) + '</p>');
    if (g.extra.length) out.push('<p class="muted small">' + esc(fill(lbl('ui:extra'), { s: g.extra.join(', ') })) + '</p>');
    box.innerHTML = out.join('');
  }

  function render() {
    var wrap = $('sbwrap'), lg = $('legend'), lg2 = $('legend2'), legs = $('legs'), note = $('samplenote');
    if (note) note.hidden = !S.sample;
    if (!S.res) {
      if (legs) legs.hidden = true;
      if (wrap) wrap.innerHTML = '<p class="muted empty">' + esc(lbl('ui:none')) + '</p>';
      if (lg) lg.innerHTML = '';
      if (lg2) lg2.innerHTML = '';
      return;
    }
    var g = shape(S.res);
    if (legs) legs.hidden = !g.total;
    if (!g.total) {
      if (wrap) wrap.innerHTML = '<p class="muted empty">' + esc(lbl('ui:noassets')) + '</p>';
      if (lg) lg.innerHTML = '';
      if (lg2) lg2.innerHTML = '';
      $('assets').hidden = true;
      return;
    }
    if (wrap) wrap.innerHTML = draw(g);
    if (lg) lg.innerHTML = classLegend(g);
    if (lg2) lg2.innerHTML = typeLegend(g);
    $('assets').hidden = false;
    var list = rows(g);
    var shown = table(list);
    var cnt = $('count');
    if (cnt) cnt.textContent = fill(lbl('ui:shown'), { n: shown, m: list.length });
    caption(g);
    notes(g);
    bind();
  }

  // ---- interaction -------------------------------------------------------------------------
  function bind() {
    Array.prototype.forEach.call(document.querySelectorAll('#sbwrap .wedge'), function (el) {
      el.addEventListener('click', function () { pick(el.getAttribute('data-st'), el.getAttribute('data-ty')); });
      el.addEventListener('keydown', function (e) {
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); pick(el.getAttribute('data-st'), el.getAttribute('data-ty')); }
      });
    });
    Array.prototype.forEach.call(document.querySelectorAll('#legend .lg'), function (el) {
      el.addEventListener('click', function () { pick(el.getAttribute('data-st'), null); });
    });
    Array.prototype.forEach.call(document.querySelectorAll('#legend2 .lg'), function (el) {
      el.addEventListener('click', function () { pick(null, el.getAttribute('data-ty')); });
    });
  }
  function pick(st, ty) {
    st = st || null; ty = ty || null;
    if (S.sel && S.sel.st === st && S.sel.ty === ty) S.sel = null;
    else S.sel = { st: st, ty: ty };
    render();
  }

  function show(res, name) {
    S.res = res; S.name = name || ''; S.sel = null; S.sample = false;
    render();
    var g = shape(res);
    say('ok', fill(lbl('ui:loaded'), { f: bd(S.name), n: g.total }));
  }

  // ---- the sample document ------------------------------------------------------------------
  // The page ships a small CBOM of its own so a first visit shows the shape instead of a sentence
  // about a shape. It is fetched from this site only, named as a sample in the caption and in the
  // notice above the chart, and any document the visitor loads replaces it.
  var SAMPLE = 'sample-cbom.json';
  function loadSample() {
    if (!window.fetch) return;
    fetch(SAMPLE, { cache: 'no-cache' }).then(function (r) { return r.ok ? r.text() : null; }).then(function (text) {
      if (!text || !text.trim() || S.res) return;
      var res = analyze(text, SAMPLE);
      if (!res.list.length) return;
      S.res = res; S.name = SAMPLE; S.sample = true; S.sel = null;
      render();
      say('ok', fill(lbl('ui:loaded'), { f: bd(S.name), n: shape(res).total }));
    }, function () {});
  }

  // ---- wiring ------------------------------------------------------------------------------
  function wire() {
    var file = $('file'), ta = $('ta'), go = $('go'), drop = $('drop'), clr = $('clear');
    if (file) file.addEventListener('change', function () { take(file.files && file.files[0]); });
    if (drop) {
      ['dragenter', 'dragover'].forEach(function (ev) { drop.addEventListener(ev, function (e) { e.preventDefault(); drop.classList.add('over'); }); });
      ['dragleave', 'drop'].forEach(function (ev) { drop.addEventListener(ev, function (e) { e.preventDefault(); drop.classList.remove('over'); }); });
      drop.addEventListener('drop', function (e) {
        var f0 = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
        if (f0) take(f0);
      });
    }
    if (go) go.addEventListener('click', function () {
      var text = ta ? ta.value : '';
      if (!text.trim()) { say('err', lbl('ui:errempty')); return; }
      try { show(analyze(text, lbl('ui:pasted')), lbl('ui:pasted')); } catch (e) { say('err', esc(lbl('ui:err') + ' ' + (e && e.message ? e.message : ''))); }
    });
    if (clr) clr.addEventListener('click', function () { S.sel = null; render(); });
    window.addEventListener('tahsin:lang', function () { render(); if (S.res) say('ok', fill(lbl('ui:loaded'), { f: bd(S.name), n: S.res.list.length })); });
  }

  if (document.readyState !== 'loading') wire(); else document.addEventListener('DOMContentLoaded', wire);
  // The page ships a dash where the chart will be. Replace it with the sentence that says why the
  // chart is empty, then fetch the sample that fills it, so a first visit is not a blank box.
  render();
  loadSample();
  // A stored language is applied by the layer after this file runs; one deferred paint picks it up.
  setTimeout(function () { if (S.res) render(); }, 80);
})();
