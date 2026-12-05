// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// A textarea on paper shows only the lines that happened to be scrolled into view, so a printed
// diff could carry half of what the reader pasted and look complete. Before printing, every
// textarea that holds text is replaced by a flowing block carrying all of it, labelled as the
// reader's own input, and the control itself stays off the page. The page is put back as it was
// when printing ends, so nothing changes on screen.
// The label matters: a block of scan text under a heading could be read as the tool's output.
(function () {
  'use strict';
  var made = [];

  function note() {
    var p = document.createElement('p');
    p.className = 'print-in-note';
    p.innerHTML = '<span class="ar">المدخل كما لصقته أنت، بنصه الكامل. ليس مخرجات الأداة.</span>' +
      '<span class="en">The input as you pasted it, in full. Not the tool\'s output.</span>';
    return p;
  }

  function expand() {
    var tas = document.querySelectorAll('textarea');
    for (var i = 0; i < tas.length; i++) {
      var ta = tas[i];
      if (ta.getAttribute('data-print-block') === '1') continue;
      var v = ta.value;
      if (!v || !v.replace(/\s+/g, '')) continue;   // an empty box prints as nothing at all
      var pre = document.createElement('pre');
      pre.className = 'print-in';
      pre.setAttribute('dir', ta.getAttribute('dir') || 'ltr');
      pre.textContent = v;
      var n = note();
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
