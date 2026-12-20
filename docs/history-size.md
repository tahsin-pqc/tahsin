# Repository size, and why its history is not rewritten

The repository is about 95 MB. Almost none of that is source: it is one generated file's history.
This note records the measurement, the reason the obvious fix was rejected, and what to do if it
grows again, so the same proposal does not have to be made and rejected a second time.

## The measurement

Taken 2026-12-19 on a mirror of `main` at `14b82ad`:

| | |
|---|---|
| pack | 94.74 MiB, 14,091 objects |
| largest file in history | `verify-bundle.json`, 65.0 to 67.2 MB per version |
| distinct versions of it | 213 |
| their total uncompressed size | 7,235 MB |
| the same repository with those 213 blobs removed | 18.52 MiB |

Delta compression is why 7.2 GB of uncompressed JSON is only 95 MB on disk: each version differs
from the one before it by very little.

Reproduce it with:

```sh
git clone --mirror https://github.com/tahsin-pqc/tahsin.git
cd tahsin.git
git count-objects -vH
# distinct versions, and their total size
git rev-list --objects --all | awk '$2 ~ /verify-bundle\.json$/ {print $1}' | sort -u \
  | git cat-file --batch-check='%(objectsize)' | awk '{s+=$1} END {print s/1048576 " MB"}'
# the counterfactual: every object except those blobs
git rev-list --objects --all | grep -v 'verify-bundle\.json' \
  | git pack-objects --stdout --quiet | wc -c
```

The last number is in bytes; divide by 1048576 for the 18.52 MiB above.

## How the bundle got into history, and how it stopped

`verify-bundle.json` was committed like any other generated file until v1.29.42. Commit `16382bc`
made it a release asset instead. Since then it is in `.gitignore` (line 11) and it is not in the
tree; `git ls-tree HEAD -- verify-bundle.json` prints nothing. The forward fix is in place and needs
no further work.

## Decision: do not rewrite the history

A history rewrite would take the repository from about 95 MB to about 19 MB. It was considered and
rejected on 2026-12-19, for this reason:

The signed manifest names a commit. `proof/manifest.json` carries a `commit` field (`1c6b6e89…` at
the time of writing), and a release record names its commit too (`RELEASE_READINESS.md`). Rewriting
history changes every commit SHA from the first affected commit onward, so every tag moves, and
every signed record that names a commit then names a commit that no longer exists. The product's
claim is that a reader can follow a release back to the commit that produced it. A 95 MB repository
is a cost; a broken chain of custody is a defect. The cost stays.

This is not a deferral to a later release. It is the answer: a rewrite is off the table for as long
as the signed chain names commits.

## If it grows again

1. Measure first, with the commands above. Do not act on the number the hosting page shows: it
   includes everything the pack holds, not the tree.
2. If a large generated file was committed, remove it forward in a normal commit, add it to
   `.gitignore`, and check whether anything that reads it can read it from a release asset instead.
   That is exactly what v1.29.42 did.
3. Do not rewrite history, and do not `git gc --aggressive` hoping to reclaim it: the objects are
   reachable from commits that the tags and the signed records still point at.
