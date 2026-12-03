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
  path, an IP address, userinfo, or a reserved name like `.local` or `.internal`) is refused with
  a 400.
- Port 443 only. It is a constant in the file and there is no port parameter: a request that
  carries one is refused with a 400 rather than ignored. This is a handshake to the port a
  browser would use, not a port scan, and the answer says so in its `method` and `note` fields.
- An 8 second timeout, one handshake per protocol version: TLS 1.3, then 1.2, then 1.1, then 1.0,
  stopping at whichever the runtime can offer.
- A per-IP rate limit of 5 requests a minute, and at most 2 probes running at once in a Worker
  isolate. Both are best-effort: an isolate is short-lived and there can be many of them, so they
  bound one isolate's work, not the whole edge. See "A hard global limit" below for the free way to
  bound it properly.
- Answers are cached per host for an hour at the edge, so a repeated lookup costs one request and
  does not spend a caller's budget.
- CORS is limited to `https://tahsin-pqc.github.io`. That is a browser rule, not authorization: it
  stops another site's page from reading answers in a visitor's browser, and does nothing about a
  caller that is not a browser. The rate limit is what bounds that caller.

## What the answer is labelled

Every answer carries `observation: "external"` and `declared_by_owner: false`, and the `note` says
it is an external observation, not a statement by the host's owner. The site's reports distinguish
the two: an owner-declared finding is something the operator says about their own host, and this is
what an outside party saw in one handshake.

## A hard global limit

The in-worker limiter is per isolate. For a limit that holds across the whole edge, add a
Cloudflare rate limiting rule on the worker's route, which is free:

1. In the dashboard, open your zone (or, for a `workers.dev` address, **Workers & Pages** → your
   worker → **Settings** → **Domains & Routes**).
2. Choose **Security** → **WAF** → **Rate limiting rules** → **Create rule**.
3. Match the worker's path (`/handshake`), set 10 requests per minute per IP, and choose **Block**
   for the action.

That rule runs before the worker, so a flood never reaches the code. The in-worker limiter then
covers what the rule does not, and neither is a substitute for the other.

## What the answer says, and what it does not

The JSON carries the peer certificate chain, the negotiated protocol and cipher, ALPN, whether the
chain would have validated (`authorized` and `authorization_error`), and the ephemeral key
parameters when the runtime exposes them.

On TLS versions it reports three separate lists and does not merge them:
`versions_tested` (the versions the runtime could offer here), `versions_accepted` (the ones the
host accepted) and `versions_not_testable_here` (the ones this runtime could not offer at all).
TLS 1.0 and 1.1 are often in the third list, because OpenSSL 3 no longer offers them and a Worker
runs on whatever its runtime provides, not on what this repository chooses. Those entries come back
with `tested: false` and a note, never as "refused", and the top-level `note` names them. So the
answer never says four versions were tested when two of them were not tested at all.

It reads no HTTP response, follows no links, scans no other port, and keeps no store of hosts
beyond that one hour of edge cache. It records what one handshake showed. Tahsin does not verify
the answer, and the certificate chain is reported, not judged.

## Using wrangler instead

`wrangler.toml` is here for anyone who prefers the CLI: `npx wrangler deploy` from this directory.
The two settings that matter are `compatibility_flags = ["nodejs_compat"]`, without which
`node:tls` is unavailable, and `main = "handshake.js"`.

## Licence

MIT, part of Tahsin. Copyright (c) 2026 Osama Mohamed.
