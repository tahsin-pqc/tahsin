# Web security headers: what is in place, what cannot be, and what that costs

Status: TAH-014 is a documented limitation, not applied headers. Nothing in this repository sets a
response header; what follows is what GitHub Pages allows and what that costs.

TAH-014. The brief asks for CSP enforce, `frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`,
`Referrer-Policy`, `Permissions-Policy`, HSTS only after HTTPS and subdomains are settled, and a real
response check after deploy.

The site is served by GitHub Pages from this repository. GitHub Pages serves static files and does not
let a repository set response headers: there is no `_headers` file, no edge configuration, and no
server-side hook. Anything a page declares about itself it must declare in a `<meta>` tag, and two of
the requested headers have no meta equivalent at all.

## In place today (meta, per page)
- `Content-Security-Policy` in every page: `default-src 'none'`, `script-src` limited to the page's own
  inline scripts by sha256 hash, `style-src 'self' 'unsafe-inline'`, `font-src 'self'`,
  `img-src 'self' data:`, `connect-src 'self'` plus the three lookup endpoints the tools use
  (crt.sh, api.certspotter.com, dns.google, cloudflare-dns.com), `form-action 'none'`,
  `base-uri 'none'`, `object-src 'none'`.
- `Referrer-Policy: no-referrer` as `<meta name="referrer">`.
- The site is HTTPS only and has no subdomains of its own. GitHub Pages itself sends
  `strict-transport-security: max-age=31556952` on the response; the repository does not set it and
  cannot change it.

## Not possible on GitHub Pages
- `frame-ancestors` is ignored in a `<meta>` CSP by specification. Clickjacking protection therefore
  cannot be delivered here at all, and `X-Frame-Options` has no meta form either.
- `X-Content-Type-Options: nosniff` is a header-only instruction. It cannot be set from the page.
- `Permissions-Policy` is header-only as well.
- HSTS is header-only and the repository cannot set it. GitHub Pages sends its own value, one year,
  on the path this site is served from. That value is the host's, not a decision this repository made,
  and nothing here can add `includeSubDomains` or `preload` to it.

## What that means in practice
A visitor's browser still gets the CSP and the referrer policy, because those two work as meta. It does
not get clickjacking protection, MIME sniffing protection, or a permissions policy. Those three are
the cost of hosting on GitHub Pages, and the acceptance tests the brief lists for them
("an iframe from an unauthorized origin fails", "nosniff and Referrer-Policy are present with the
intended values") cannot pass on this host, whatever the repository does.

## What would change it, and why it is not done
Serving the same files behind an edge layer that allows header rules (a reverse proxy, a CDN with a
header configuration, or a host that reads a `_headers` file) would close all four. That is a hosting
change with its own cost and its own domain decision, and the owner's standing rule is zero spend and
no deployment change without his own word. So this document states the limit instead of papering over
it, and the site keeps the two headers it can actually deliver.

## How to check what a visitor really gets
From any machine, not from the page itself:

    curl -sI https://tahsin-pqc.github.io/tahsin/ | grep -iE 'content-security|x-content-type|referrer|permissions|strict-transport'

Checked on 2026-12-05, the response carried `strict-transport-security: max-age=31556952` and none of
the other four. That is the whole picture: HSTS from the host, CSP and referrer policy from the page's
own meta tags, and clickjacking, nosniff and permissions policy from nowhere.
