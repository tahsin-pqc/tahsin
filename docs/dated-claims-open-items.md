# Dated claims: what is still open

Written 2026-12-11 for the 1.29.60 release. Two things about ISO dates on this site are decided
here so the next person does not have to rediscover them.

## What is done

A date that closes a sentence is read on a phone, and an ISO date breaks at its hyphens: "2026-"
ends one line and "12-10)" starts the next. Every claim stamp now prints its date inside
`<span dir="ltr" style="white-space:nowrap">`, in the page and in the English string, so it is one
token in both languages and the parenthesis lands on the correct side in Arabic. `scripts/claims.js`
does it for the stamps it writes, and `gen-pages.js` does it through one helper, `nb(d)`, for every
macOS date the generator prints. `tests/dated-claims.test.js` holds the source invariants for claim
stamps and renders every page that carries one at phone width in both languages.

## What is open, and its scope

Dates that are **not** claim stamps - prose dates in tables, logs and sentences - are not covered by
the source test. deep.html broke that way and was fixed at the generator. A test that watches only
the pages you last fixed is not a test, so the follow-up is:

**Wrap every rendered date, once, in the build.**

- Scope: text a reader can see. Wrap each `YYYY-MM-DD` in rendered text at build time, in one pass,
  so a new date cannot arrive unwrapped and no page needs hand-editing.
- Explicitly excluded: dates inside `<script>` bodies, JSON blobs, log strings and `data-*`
  attributes. verify.html carries 171 of the 263 unwrapped occurrences today and most of them are
  script data a reader never sees; wrapping those would be noise at best and a behaviour change at
  worst.
- Proven by: `tests/dated-claims.test.js` render test, extended from claim stamps to every date in
  rendered text.
- Why it is not in 1.29.60: it touches the generators across 263 sites in a tree that was hours from
  a release decision, and the regression risk on verify.html - the page a security reviewer actually
  reads - outweighed an unwrapped prose date.

## How the render test behaves without a browser

In a release verification run (CI, where proof.yml runs `npm test`) a missing Chrome is a failure,
not a skip. A local developer run without a browser skips it, and the source invariants still run.
