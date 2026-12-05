// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// A textarea on paper shows only the lines that happened to be scrolled into view, so a printed
// diff could carry half of what the reader pasted and look complete. Before printing, every
// textarea that holds text is replaced by a flowing block carrying all of it, labelled as the
// reader's own input, and the control itself stays off the page. The page is put back as it was
// when printing ends, so nothing changes on screen.
// The label matters: a block of scan text under a heading could be read as the tool's output.
//
// The code between the two markers below is also carried inline in the pages that must load no
// external script (commitment, disclosure, evidence-pack, readiness-badge). tests/print-inline.test.js
// fails if the two copies ever differ, so edit them together or not at all.
/* print-input-inline:begin */
(function () {
  'use strict';
  var made = [];

  // Two labels, never swapped: the reader's input and the tool's own output print whole, and each says
  // which one it is. An auditor reading a printed page must be able to tell them apart at a glance.
  function note(out) {
    var p = document.createElement('p');
    p.className = 'print-in-note';
    p.innerHTML = out
      ? '<span class="ar">المخرجات كما أنتجتها الأداة، بنصها الكامل.</span>' +
        '<span class="en">The output as the tool produced it, in full.</span>'
      : '<span class="ar">المدخل كما لصقته أنت، بنصه الكامل. ليس مخرجات الأداة.</span>' +
        '<span class="en">The input as you pasted it, in full. Not the tool\'s output.</span>';
    return p;
  }

  function expand() {
    var tas = document.querySelectorAll('textarea');
    for (var i = 0; i < tas.length; i++) {
      var ta = tas[i];
      if (ta.getAttribute('data-print-block') === '1') continue;
      // A result box is not the reader's input: labelling its contents as pasted input would be a
      // new lie in place of the old one. A box inside a closed panel prints nothing, so skip it too.
      if (ta.disabled) continue;   // a disabled box is neither the reader's input nor usable output
      // A result box is not the reader's input, and it is not dropped either: it prints whole under its
      // own label. Labelling it as pasted input would be a lie, and leaving it out would hide the result.
      var out = !!ta.readOnly || (ta.hasAttribute && ta.hasAttribute('data-print-out'));
      if (!ta.getClientRects().length) continue;
      var v = ta.value;
      if (!v || !v.replace(/\s+/g, '')) continue;   // an empty box prints as nothing at all
      var pre = document.createElement('pre');
      pre.className = 'print-in';
      pre.setAttribute('dir', ta.getAttribute('dir') || 'ltr');
      pre.textContent = v;
      var n = note(out);
      ta.parentNode.insertBefore(n, ta.nextSibling);
      ta.parentNode.insertBefore(pre, n.nextSibling);
      ta.setAttribute('data-print-block', '1');
      made.push([ta, n, pre]);
    }
  }

  function restore() {
    for (var i = 0; i < made.length; i++) {
      var m = made[i];
      if (m[1].parentNode) m[1].parentNode.removeChild(m[1]);
      if (m[2].parentNode) m[2].parentNode.removeChild(m[2]);
      m[0].removeAttribute('data-print-block');
    }
    made = [];
  }

  // Browsers announce printing twice over: beforeprint where it is supported, and a change on the
  // print media query where it is not. Listen for both; expand() is idempotent, so a double fire
  // costs nothing.
  window.addEventListener('beforeprint', expand);
  window.addEventListener('afterprint', restore);
  if (window.matchMedia) {
    var mq = window.matchMedia('print');
    var onMedia = function () { if (mq.matches) expand(); else restore(); };
    if (mq.addEventListener) mq.addEventListener('change', onMedia);
    else if (mq.addListener) mq.addListener(onMedia);
  }
})();
/* print-input-inline:end */
