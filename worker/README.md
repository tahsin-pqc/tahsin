# Tahsin handshake probe: a Worker you deploy yourself

The public site is static. A static page cannot open a TLS connection to another host, so the
handshake section on the deep scan page has always said so and sent the reader to the command
line. This Worker closes that gap: it opens the connection from Cloudflare's edge and returns
what the handshake showed. It is optional. The deep scan on your own machine still does more:
it reads headers and exposed files and can scan ports, which this does not.

Nobody deploys this for you. It runs under your own Cloudflare account, on the free plan, with no
card and no command line.

## Deploy it in the dashboard, in about five minutes

1. Open https://dash.cloudflare.com/sign-up and make a free account. No card is asked for on the
   Workers free plan.
2. In the left sidebar choose **Workers & Pages**, then **Create**, then **Worker**.
3. Give it a name, for example `tahsin-handshake`, and choose **Deploy**. A starter "Hello World"
   worker is deployed; that is expected.
4. Choose **Edit code**. Delete everything in the editor and paste the whole of
   [`handshake.js`](https://raw.githubusercontent.com/tahsin-pqc/tahsin/main/worker/handshake.js).
5. Choose **Deploy**. The worker is now live at
   `https://tahsin-handshake.<your-subdomain>.workers.dev`.
6. Check it: open `https://tahsin-handshake.<your-subdomain>.workers.dev/handshake?host=example.com`
   in a browser. You should get JSON with `versions_accepted`, `certificate_chain` and `best`.

Send that base URL (without `/handshake?host=...`) to whoever runs the site, and the deep scan
page can call it.

## What it accepts

- `GET /handshake?host=<dns name>` only. Anything that is not a DNS name (a scheme, a port, a
  path, an IP address, userinfo) is refused with a 400.
- Port 443 only, an 8 second timeout, one handshake per protocol version: TLS 1.3, then 1.2,
  then 1.1, then 1.0.
- CORS is limited to `https://tahsin-pqc.github.io`, so another site cannot use your worker as a
  proxy from a browser.
- Answers are cached per host for an hour at the edge, so a repeated lookup costs one request.

## What the answer says, and what it does not

The JSON carries the peer certificate chain, the negotiated protocol and cipher, ALPN, whether the
chain would have validated (`authorized` and `authorization_error`), the ephemeral key parameters
when the runtime exposes them, and which of the four versions were accepted. TLS 1.0 and 1.1 are
often not testable at all on modern runtimes, because OpenSSL 3 no longer offers them; those
entries come back with `tested: false` and a note rather than a false "refused".

It reads no HTTP response, follows no links, scans no other port, and keeps no store of hosts
beyond that one hour of edge cache. It records what one handshake showed. Tahsin does not verify
the answer, and the certificate chain is reported, not judged.

## Using wrangler instead

`wrangler.toml` is here for anyone who prefers the CLI: `npx wrangler deploy` from this directory.
The two settings that matter are `compatibility_flags = ["nodejs_compat"]`, without which
`node:tls` is unavailable, and `main = "handshake.js"`.

## Licence

MIT, part of Tahsin. Copyright (c) 2026 Osama Mohamed.
