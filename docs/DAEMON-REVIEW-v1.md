# Daemon review v1: the embedded daemon against the published one

Scope: `daemon/islandd.py` and `daemon/islandwrap.py` as they stand at commit `a26eb20` (tag v1.29.29),
against the two files that preceded them: the daemon this repository used to publish, and the daemon the
verifier used to carry inside itself. This is review v1. It answers one question: did reconciling the two
lineages lose anything.

## The three trees

| tree | file | lines | sha256 (first 16) |
| --- | --- | --- | --- |
| old published daemon | `daemon/islandd.py` before 33b6898 | 835 | 91d862fd3edc1eaa |
| old embedded daemon | payload inside `verify-on-host.sh` before 33b6898 | 1382 | 5c85b0e996b8a56b |
| current daemon | `daemon/islandd.py` at a26eb20 | 1440 | d6afa6cf7e645719 |

## Method

Both files were parsed with Python's `ast`, every top-level function and class was extracted, its body
had comments and whitespace normalised away, and the normalised body was hashed. Two functions are
"same" when those hashes match; "changed" when they do not. Nothing was compared by eye that could be
compared mechanically, and every "changed" function was then read by hand and is listed below with its
reason.

This method proves structure and identity, not correctness: a function can be identical and still be
wrong. What it does prove is that no function disappeared and which ones differ.

## Result

- Functions in the old published daemon: 28. Functions in the old embedded daemon: 47. Functions now: 48.
- Dropped from the old published daemon: **none**.
- Dropped from the old embedded daemon: **none**.
- Identical between the embedded daemon and the current one: 45 of 47.
- Changed: `run_wrap` and `cutover`, both deliberately. Added: `undo_backups`.
- `islandwrap.py` (150 lines before, 167 now): nothing dropped, `wrap_file` changed (the public-key pin and
  an fsync of the directory), `_fsync_dir` added. The current `islandwrap.py` is byte-identical to the one
  the verifier used to embed (sha256 426baaf8...).

## Every function, and where it stands

| function | lines now | old repo daemon | old embedded payload | current | note |
| --- | --- | --- | --- | --- | --- |
| `main` | 177 | changed | same | same | changed: discover/reapply/subcommands |
| `Log` | 89 | changed | same | same | rewritten: hash chain + fsync + spool (payload lineage) |
| `Watcher` | 87 | same | same | same |  |
| `cutover` | 75 | changed | changed | same | changed: dry-run/verify/timer; plus undo_backups on load failure |
| `cmd_run` | 73 | changed | same | same | changed: cut verification, wrap gate, status each poll |
| `run_wrap` | 62 | changed | changed | same | changed: v1.29.25 fix ported into the payload version |
| `verify_cut` | 58 | absent | same | same |  |
| `restore` | 52 | changed | same | same | changed: data_state and outcome reporting |
| `Island` | 52 | same | same | same |  |
| `proceed_after_cut` | 48 | absent | same | same |  |
| `write_status` | 44 | changed | same | same | changed: extra fields |
| `gen_ruleset` | 39 | same | same | same |  |
| `run_probe` | 35 | absent | same | same |  |
| `State` | 28 | changed | same | same | rewritten: atomic replace (payload lineage) |
| `reconcile` | 28 | absent | same | same |  |
| `return_ready` | 25 | changed | same | same | changed: cut/wrap gates |
| `reapply_cut` | 22 | absent | same | same |  |
| `probe_targets` | 22 | absent | same | same |  |
| `undo_backups` | 20 | absent | absent | same | added (mine): put DNS files back when nft refuses the ruleset |
| `stays_reachable` | 18 | absent | same | same |  |
| `refresh_baseline` | 14 | absent | same | same |  |
| `strip_block` | 14 | same | same | same |  |
| `read_conns` | 13 | same | same | same |  |
| `load_cfg` | 11 | changed | same | same | changed: probe and wrap pin defaults |
| `tx_bytes` | 11 | same | same | same |  |
| `handle` | 11 | same | same | same |  |
| `write_dns_files` | 10 | absent | same | same |  |
| `kernel_cut` | 10 | absent | same | same |  |
| `trivial_check` | 10 | absent | same | same |  |
| `dns_plan` | 9 | same | same | same |  |
| `apply_backups` | 8 | absent | same | same |  |
| `dek_states` | 8 | absent | same | same |  |
| `probe_label` | 7 | absent | same | same |  |
| `wrapped_ok` | 7 | absent | same | same |  |
| `wrap_plan` | 7 | same | same | same |  |
| `hex_ip` | 7 | same | same | same |  |
| `split_cidrs` | 6 | same | same | same |  |
| `set_retry` | 6 | absent | same | same |  |
| `sha256_file` | 6 | same | same | same |  |
| `merge` | 5 | same | same | same |  |
| `verify_wrap` | 5 | absent | same | same |  |
| `probe_role` | 4 | absent | same | same |  |
| `run_nft` | 3 | same | same | same |  |
| `in_nets` | 3 | same | same | same |  |
| `need_confirm` | 3 | same | same | same |  |
| `now` | 2 | same | same | same |  |
| `probe_ip` | 2 | absent | same | same |  |
| `nets` | 2 | same | same | same |  |

## The changed functions, read by hand

`run_wrap` - the current version is the embedded lineage's (pinned public key, cut evidence, wrap only
after a verified cut) with the v1.29.25 fix from the published lineage ported into it. The fix is that a
DEK already wrapped and a DEK that is nowhere are two different results: the first is a skip that still
counts as complete, the second is an error that marks the wrap incomplete. Both behaviours are asserted
in `daemon/test/test_wrap_cycle.py` (checks: "a valid wrapped record with no plaintext is a skip", "a DEK
that is nowhere is an error, not a skip", "the log marks the wrap complete", "the incomplete wrap is
logged as incomplete").

`cutover` - the embedded lineage added the dry-run plan, the timer for a timed restore, and the
verification handoff. On top of that, this review's fix (TAH-006) adds `undo_backups()` on the path where
`nft -f` refuses the ruleset, so the DNS files are put back instead of being left island-shaped with no
rules loaded. Asserted in `daemon/test/test_restore.py` (checks: "a ruleset that will not load does not
leave island DNS behind", "does not leave the island hosts block behind", "the log says the DNS files
were put back").

`undo_backups` - new, and only called from the load-failure path.

## Regression coverage for what moved or was rewritten

| changed or added | test | what it asserts |
| --- | --- | --- |
| `run_wrap` | `daemon/test/test_wrap_cycle.py`, 15 checks | pin required, pin passed to the wrap, plaintext removed, skip vs missing, no wrap without a verified cut |
| `cutover` load-failure path | `daemon/test/test_restore.py`, case 5 | returns False, nothing loaded, state not cut, DNS put back, `dns_undone` logged |
| `restore` | `daemon/test/test_restore.py`, cases 1-3 | table removed, files restored, failed delete reported, files restored even when nft fails |
| `cmd_run` stop path | `daemon/test/test_restore.py`, case 6 | stopping mid-cut leaves the cut and says so |
| timer in `cutover` | `daemon/test/test_restore.py`, case 4 | `--on-active=5m` requested, rc recorded, "not yet verified" note |
| the whole daemon, on a kernel | island-verify CI | ruleset loaded in a network namespace, packets dropped, control answered, wrap round-trip |

## What this review does not claim

- **The reviewer is not independent.** This review was written by the same agent that made the merge it
  reviews. That is a real limitation: it is a structural comparison plus tests, not a second opinion.
  An independent reviewer, human or otherwise, has not looked at these lines.
- It does not claim every one of the 1440 lines is correct. It claims that nothing was removed and that
  the functions that differ are the ones listed, with reasons.
- The embedded lineage's newer features (the probe API `vhelper.py` depends on, the AF_UNIX control
  channel, `islanddiscover`) are now published, but they are covered by the island CI run and not by unit
  tests. That is a gap in test depth, not a claim of coverage.
- The three tests that would cross-check ML-DSA signatures between the page and Python are skipped in CI
  because the runner has no `cryptography` build with ML-DSA-65 (see the v1.29.29 test log). Signature
  interoperability is therefore not verified in CI.
