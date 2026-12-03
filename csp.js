// Adds a Content-Security-Policy meta tag (script hashes for every inline script) and a no-referrer policy.
// GitHub Pages cannot send HTTP headers, so a meta CSP is the available mechanism (frame-ancestors is not supported in meta).
const crypto = require('crypto');
module.exports = function addCsp(html, opts) {
  opts = opts || {};
  const hashes = [];
  // Hashes cover inline scripts only: a browser ignores a hash for a script that has a src, so a page
  // that loads its scripts as files gets 'self' instead of a hash list it could never satisfy.
  let external = false;
  html.replace(/<script(\s[^>]*)?>([\s\S]*?)<\/script>/g, (m, attrs, body) => {
    if (attrs && /\ssrc=/i.test(attrs)) { external = true; return m; }
    hashes.push("'sha256-" + crypto.createHash('sha256').update(body, 'utf8').digest('base64') + "'"); return m;
  });
  const scriptSrc = [external ? "'self'" : null].concat(hashes).filter(Boolean).join(' ') || "'none'";
  const csp = ["default-src 'none'", 'script-src ' + scriptSrc, "style-src 'self' 'unsafe-inline'", "font-src 'self'",
    "img-src 'self' data:", "connect-src " + (opts.connect && opts.connect.length ? opts.connect.join(' ') : "'none'"), "form-action 'none'", "base-uri " + (opts.base ? "'self'" : "'none'"), "object-src 'none'"].join('; ');
  const tag = '<meta http-equiv="Content-Security-Policy" content="' + csp + '"><meta name="referrer" content="no-referrer">';
  return html.replace(/<meta charset="utf-8">/, m => m + tag);
};
