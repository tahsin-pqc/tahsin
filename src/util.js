// Shared helpers: escaping, number clamping, CSV cells. No DOM access.
(function (root) {
  const M = root.PQCM = root.PQCM || {};
  // Escape every character that can start markup or break out of an attribute.
  const esc = s => String(s == null ? '' : s).replace(/[&<>"'`]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;' }[c]));
  const num = (v, min, max, def) => { v = Number(v); return Number.isFinite(v) ? Math.min(max, Math.max(min, v)) : def; };
  // CSV cell with spreadsheet formula-injection guard (cells starting with = + - @ are prefixed).
  const csvCell = v => { let s = String(v == null ? '' : v).replace(/\r?\n/g, ' '); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return /[",;]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s; };
  M.util = { esc, num, csvCell };
})(typeof window !== 'undefined' ? window : globalThis);
