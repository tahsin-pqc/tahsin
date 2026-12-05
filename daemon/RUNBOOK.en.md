# Tahsin · تحصين | Island mode: install and restore runbook (English)

Companion to README.md. Fill in every FILL_IN before you rely on this page. Nothing here is guessed for you.

## 1. Before you install
- Host: Linux with nftables and systemd, root access, and **a console or out-of-band path** that does not depend on the network you will cut.
- Decide `inside_cidrs`: the subnets that must stay reachable. Your admin network must be in it. FILL_IN.
- For each local service, write what it needs to survive the cut (the map on the page helps): local database, local DNS or hosts entries, a local time source, local authentication that works without the outside. A service that needs an outside identity provider, API or storage will degrade or stop. The daemon never touches the service.
- Decide the return checks: commands that exit 0 only when it is safe to reconnect. FILL_IN. Without them the network never returns by itself.
- Layer 2 (optional): on a different machine run `islandwrap.py keygen`. Keep the private seed there, offline. Copy only the public key to the host. Record the public key hash somewhere other than the host.

## 2. Install
Follow "Install" in README.md. The service starts **disarmed**. Run `islandd dry-run` and read the rules. Test `islandd restore` from your console path on a test machine first.

## 3. Arm: the one human decision
`islandd arm --yes --permanent`. From now on, detection, cutover and (if enabled) key wrapping are automatic with no human step. Who may arm: FILL_IN. To stop automatic cutovers: `islandd disarm`.

## 4. What happens on a trigger
1. A heuristic signal fires and is logged with its evidence and a note that it is a heuristic.
2. The daemon checks the rules with `nft -c`. If the check fails it changes nothing and logs why.
3. It loads the default-deny rules, then edits resolv.conf and the hosts file (backups kept).
4. If layer 2 is enabled it wraps the listed DEKs and deletes the plaintext copies.
5. It logs `cutover_applied`. Local services keep running. Outside connections stop.

## 5. What stays readable and what does not
- **Readable to the host during the island:** the active working set and the keys running services use. A live attacker with code execution on the host can read it. Island mode and wrapping do not change that.
- **Unreadable to the host itself:** DEKs for archives, backups and cold stores that you listed, after wrapping, if the data is really encrypted under them.
- **Not covered:** anything copied before the cut, a public key replaced before the wrap, data not encrypted under a listed DEK.

## 6. Verify the core functions still work
For each core function, run the test you wrote and record the result. FILL_IN. If a function the map says continues fails, treat the map as wrong for that row.

## 7. Return: gated on checks, not on a timer
The daemon runs your `return_checks` every `return_check_seconds`. It restores only after they pass `return_consecutive` times in a row. This is deliberate: an automatic return while the attack is still live reopens the door. A passing check is only as good as the check. With no checks configured, a person runs `islandd restore`.

Wrapped keys do **not** come back with the network. A person with the offline private seed runs `islandwrap.py unwrap` on the offline machine and returns the key, after deciding it is safe. Return it to the exact path listed in `wrap.deks`; the next cutover wraps it again and replaces the old wrapped record. If a listed DEK is neither on the host nor validly wrapped, the cutover still cuts the network but reports `wrap_complete: false` (in the log, in `last_cutover` and as `wrap.last_wrap_complete` in `status.json`) and prints a warning.

## 8. Manual restore (any time)
`islandd restore`. It deletes the table, restores resolv.conf and removes the hosts block. If that fails, `nft delete table inet tahsin_island` and copy back `/var/lib/tahsin-island/resolv.backup`.

## 9. After
Run `islandd verify-log`. Read the trigger evidence. Decide whether the trigger was right. Tune thresholds or `allow_egress`. Review what broke that the map did not predict.
