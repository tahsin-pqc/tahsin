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
  const csvCell = v => { let s = String(v == null ? '' : v).replace(/\r?\n/g, ' '); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return /[",;]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s; };
  M.util = { esc, num, csvCell };
})(typeof window !== 'undefined' ? window : globalThis);
