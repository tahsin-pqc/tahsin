// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Adds a Content-Security-Policy meta tag (script hashes for every inline script) and a no-referrer policy.
// GitHub Pages cannot send HTTP headers, so a meta CSP is the available mechanism (frame-ancestors is not supported in meta).
const crypto = require('crypto'), fs = require('fs');
// Every page passes through the language layer first: bilingual spans become keyed data-i18n
// elements, the runtime is inlined into <head>, and its hash lands in script-src below like any
// other inline block.
const { i18nify } = require('./i18n-lib.js');
module.exports = function addCsp(html, opts) {
  html = i18nify(html);
  opts = opts || {};
  const hashes = [];
  // Hashes cover inline scripts only: a browser ignores a hash for a script that has a src, so a page
  // that loads its scripts as files gets 'self' instead of a hash list it could never satisfy.
  let external = false;
  html.replace(/<script(\s[^>]*)?>([\s\S]*?)<\/script>/g, (m, attrs, body) => {
    if (attrs && /\ssrc=/i.test(attrs)) { external = true; return m; }
    // Executable inline scripts only, which is how check-pages.js and csp-hash.js count them: a
    // <script type="application/json"> block is data the page reads, the browser never applies script-src
    // to it, and hashing it here put a hash in the policy that no script matched, so the page failed its
    // own staleness check. An empty block runs nothing and is not counted either.
    if (attrs && /\btype\s*=\s*["'](?!text\/javascript|module|application\/javascript)/i.test(attrs)) return m;
    if (!body.trim()) return m;
    hashes.push("'sha256-" + crypto.createHash('sha256').update(body, 'utf8').digest('base64') + "'"); return m;
  });
  // An external script is pinned by its own bytes: sha384 over the file, on the tag and in script-src,
  // so a swapped file on the same origin is refused.
  const sri = [];
  html = html.replace(/<script\s+src="([^"]+)"\s*><\/script>/g, (m, src) => {
    const h = 'sha384-' + crypto.createHash('sha384').update(fs.readFileSync(src)).digest('base64');
    sri.push("'" + h + "'");
    return '<script src="' + src + '" integrity="' + h + '"></script>';
  });
  // A page that compiles WebAssembly needs 'wasm-unsafe-eval' in script-src, and a page that starts a
  // worker needs worker-src 'self' (worker-src falls back to script-src, which here holds only hashes).
  // Both are opt-in per page, so the pages that need neither keep the tighter policy.
  const extra = (opts.scriptExtra && opts.scriptExtra.length) ? opts.scriptExtra : [];
  // Every external script is pinned, so script-src needs no 'self': naming the exact file is stricter
  // than allowing any same-origin file that ever lands in the tree. A page that references a script this
  // pass could not pin is an error, never a fallback to 'self': a silent fallback is how the widening got
  // there in the first place.
  const referenced = (html.match(/<script[^>]*\ssrc=/g) || []).length;
  if (referenced !== sri.length) throw new Error('csp: ' + (referenced - sri.length) + ' external script tag(s) could not be pinned; refusing to fall back to \'self\'');
  const scriptSrc = sri.concat(hashes, extra).join(' ') || "'none'";
    // connect-src always carries 'self': the language runtime fetches this site's own i18n/*.json.
    const connect = ["'self'"].concat(opts.connect || []);
  const csp = ["default-src 'none'", 'script-src ' + scriptSrc, opts.worker ? "worker-src 'self'" : null, "style-src 'self' 'unsafe-inline'", "font-src 'self'",
    "img-src 'self' data:", "connect-src " + connect.join(' '), "form-action 'none'", "base-uri " + (opts.base ? "'self'" : "'none'"), "object-src 'none'"].filter(Boolean).join('; ');
  const tag = '<meta http-equiv="Content-Security-Policy" content="' + csp + '"><meta name="referrer" content="no-referrer">';
  return html.replace(/<meta charset="utf-8">/, m => m + tag);
};
