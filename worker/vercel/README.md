# The same handshake on a full Node runtime (Vercel Hobby)

Cloudflare's `node:tls` is not Node's. It throws `ERR_OPTION_NOT_IMPLEMENTED` on `ALPNProtocols` and
silently drops `minVersion` and `maxVersion` ([cloudflare/workerd#8605](https://github.com/cloudflare/workerd/issues/8605)),
and on a deployed Worker the handshake can come back without a peer certificate at all. So the Worker
in `../handshake.js` cannot answer "which TLS versions does this host accept", and it says so instead of
guessing.

A full Node runtime can answer it. This directory is that function: `api/handshake.js`, the same probe
with `minVersion`/`maxVersion` pinned per version, ALPN offered, and `getPeerCertificate(true)` for the
chain.

## Why Vercel Hobby and not Netlify

- **Vercel Hobby**: free, no card, 1,000,000 function invocations a month, 300 second maximum duration,
  full Node with `node:tls` (https://vercel.com/docs/plans/hobby). The catch: Hobby is for personal,
  non-commercial use, and the address is `<project>.vercel.app`.
- **Netlify**: free tier is credit-based now (300 credits a month, 15 credits per production deploy,
  10 credits per GB-hour of compute), which is a poor fit for a project that ships often
  (https://netlify.com/pricing).

So: Vercel Hobby for the handshake function, if the operator accepts the non-commercial term.

## Deploy it

1. Make a free Vercel account with GitHub, no card.
2. **Add New** → **Project** → import the `tahsin` repository.
3. Set **Root Directory** to `worker/vercel`, framework preset **Other**, and deploy.
4. The function is at `https://<project>.vercel.app/api/handshake?host=example.com`.

The `vercel.json` here raises the function's maximum duration to 40 seconds, because four sequential
handshakes with an 8 second timeout each do not fit in a shorter default.

## What it gives up

- The connection leaves from Vercel's edge, so the address the host sees is Vercel's, not the visitor's.
- The per-IP limit is in memory in one function instance. Vercel runs several and recycles them, so it
  bounds one instance; for a hard limit, put Vercel's own rate limiting in front of the route.
- Hobby is personal, non-commercial. If Tahsin ever becomes a business, this route has to move.
- It is a second free account and a second hostname for the same project, which the site says plainly
  rather than hiding.

## Licence

MIT, part of Tahsin. Copyright (c) 2026 Osama Mohamed.

## The two endpoints

| Route | What it answers | Bounds |
| --- | --- | --- |
| `/api/handshake?host=<name>` | One TLS handshake per protocol version (1.3, 1.2, 1.1, 1.0), the chain, what each version did | port 443 only, no port parameter, 4 connections |
| `/api/headers?host=<name>` | One HTTPS `GET /` on a connection whose certificate chain validated, the redirect chain, the security headers, HSTS parsed, and the chain and protocol from the same connection. When the chain does not validate the answer is `502` with the reason and no header at all: a browser refuses such a host, so a header read over an unverified connection would not be what any visitor sees | port 443 only, path `/` only, at most 5 redirect hops, no port or path parameter |

Neither is a scanner. There is no port list and no file list: probing ports or well-known paths such as `.git` or
`.env` is an attack on a site the visitor may not own, it breaks this host's terms, and it stays in the local tool
behind the owner/observer declaration. A `GET /` is what any visitor's browser does.
