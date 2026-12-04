// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Small helpers shared by the two commitment pages (inlined into each page by commit-build.js).
var $ = function (id) { return document.getElementById(id); };
function esc(s) { return String(s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); }
function B(ar, en) { return '<span class="ar">' + esc(ar) + '</span><span class="en">' + esc(en) + '</span>'; }
function msg(el, kind, ar, en) { el.className = 'msg ' + kind; el.innerHTML = B(ar, en); el.hidden = false; }
function dl(name, text, mime) {
  var a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([text], { type: mime || 'application/json' }));
  a.download = name; document.body.appendChild(a); a.click(); a.remove(); setTimeout(function () { URL.revokeObjectURL(a.href); }, 4000);
}
function dlb(name, bytes, mime) {
  var a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([bytes], { type: mime || 'application/octet-stream' }));
  a.download = name; document.body.appendChild(a); a.click(); a.remove(); setTimeout(function () { URL.revokeObjectURL(a.href); }, 4000);
}
function readFile(input, cb) {
  var f = input.files && input.files[0]; if (!f) return;
  if (f.size > 40 * 1024 * 1024) { cb(null, 'size'); return; }
  var r = new FileReader(); r.onload = function () { cb(String(r.result)); }; r.onerror = function () { cb(null, 'read'); }; r.readAsText(f);
}
function copy(text, btn) {
  var done = function () { var o = btn.innerHTML; btn.innerHTML = B('نُسخ', 'Copied'); setTimeout(function () { btn.innerHTML = o; }, 1400); };
  if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(done, function () { });
}
