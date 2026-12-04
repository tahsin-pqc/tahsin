// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Shared helpers: escaping, number clamping, CSV cells. No DOM access.
(function (root) {
  const M = root.PQCM = root.PQCM || {};
  // Escape every character that can start markup or break out of an attribute.
  const esc = s => String(s == null ? '' : s).replace(/[&<>"'`]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;' }[c]));
  // A field the user cleared is "not given", not zero: Number('') and Number(null) are both 0, which
  // used to clamp an empty input to the minimum (a blank Z became 1, a blank Y became 0) and put a
  // made-up assumption into the report without saying so.
  const num = (v, min, max, def) => {
    if (v == null) return def;
    if (typeof v === 'string' && v.trim() === '') return def;
    if (typeof v !== 'number' && typeof v !== 'string') return def;
    const n = Number(v);
    return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : def;
  };
  // CSV cell with spreadsheet formula-injection guard (cells starting with = + - @ are prefixed).
  // Asset names come from uploaded files, so they can carry invisible characters that reorder the
  // text on screen (bidi overrides, zero-width spaces) or raw control bytes. Strip those at ingest so
  // a name cannot be displayed as something other than what the file says. ZWNJ/ZWJ stay: they are
  // real letters in Arabic and Persian.
  const BIDI = /[\u061C\u200B\u200E\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g;
  const CTRL = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]/g;
  // NFC first, so two spellings of the same Arabic or accented name compare equal.
  const cleanName = s => String(s == null ? '' : s).normalize('NFC').replace(BIDI, '').replace(CTRL, '');
  // Locations come from the same files: same cleaning, plus a length cap (a path or host name is short).
  const cleanWhere = s => cleanName(s).slice(0, 200);
  // Display length cap for a table cell; the full name stays in the CSV/JSON/CBOM exports.
  const shortName = (s, n) => { s = String(s == null ? '' : s); n = n || 200; return s.length > n ? s.slice(0, n) + '…' : s; };
  const csvCell = v => { let s = String(v == null ? '' : v).replace(/\r?\n/g, ' '); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return /[",;]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s; };
  // Arabic prose that carries Latin text needs each Latin run isolated, or bidi moves its brackets:
  // "ML-KEM-768 (FIPS 203)" reaches the reader as "(FIPS (203". Escaped HTML, runs in <bdi dir="ltr">.
  const LTR_RUN = /\(?[A-Za-z][A-Za-z0-9().,+\/*=<>%_\-]*(?: [A-Za-z0-9().,+\/*=<>%_\-]+)*\)?/g;
  // A short Latin run also keeps its own spaces non-breaking: in a narrow Arabic table cell the run used to
  // wrap between "(FIPS" and "203)", which reads as a broken parenthesis. Long runs (a cipher-suite name)
  // stay breakable so they cannot overflow the cell.
  const ltrRuns = (s, brk) => {
    const src = String(s == null ? '' : s); let out = '', last = 0, m; LTR_RUN.lastIndex = 0;
    const soft = t => brk ? t.replace(/([\/|])/g, '$1<wbr>') : t;
    while ((m = LTR_RUN.exec(src))) {
      if (m.index > last) out += soft(esc(src.slice(last, m.index)));
      const run = m[0]; let inner = esc(run);
      if (run.length <= 48) inner = inner.replace(/ /g, '\u00a0');
      out += '<bdi dir="ltr">' + soft(inner) + '</bdi>';
      last = m.index + run.length;
    }
    return out + soft(esc(src.slice(last)));
  };
  M.util = { esc, num, csvCell, cleanName, cleanWhere, shortName, ltrRuns };
})(typeof window !== 'undefined' ? window : globalThis);
