# §6 Restore — build spec (2026-12-10)

Source: SPEC-computer-jobs-r2 §6 (Layers 2 + 4 only — Layer 3 deferred by D21), checks 43, 44, 56, 57;
§4 review deferrals B3/B4 (no test yet opens a delivered copy with the real `age` CLI). Follows SPEC-s4.
Owner 12-10: "finish this fast".

## Cut (owner OK 12-10 ~19:15 PT)
`recover` OPENS and CHECKS a copy on the owner's own computer and writes the backup file there. It does **not**
connect to a server, hold an emergency key, or run a restore script. Putting the file back on a server stays
the documented manual step (RESTORE.md for ours; the customer's own steps for theirs). Reason: the r2 §6
server-push part (emergency key, host-key record, bootstrap list, installing a restore script on a fresh
server) is most of the risk and most of the work, and the owner prefers simple/manual. Checks 44's "streams to
a fresh server" and 57's host-key / "no restore script runs" parts are deferred with it.

## What gets built

**Kit tag (provenance without anything extra for the owner to save)**
1. At approval the browser derives `kit_key = HKDF-SHA256(ikm = backup key text, salt = "", info =
   "wundervault-backup-kit-v1", 32 bytes)` and puts it (base64) in `file.backup.kit_key` of the sealed order.
   It can't be turned back into the backup key. Replace re-seals it like the rest of the backup block.
2. After each delivered copy the helper rewrites `<job name>.<job id>.copies.json` in deliver_to (temp + rename):
   `{ v:1, job, profile, copies: [{ file, sealed_sha256, plain_sha256, bytes, made_at, job, profile, tag }] }`,
   newest first. Each entry carries the job name and profile it was tagged under (a renamed job's older copies
   still verify). `tag = HMAC-SHA256(kit_key, "wv-copy-v1\n" + job + "\n" + profile + "\n" + file + "\n" +
   sealed_sha256 + "\n" + plain_sha256 + "\n" + bytes + "\n" + made_at)`. Before the new copy is renamed in,
   the list names it AND every copy still on disk; after pruning, only the kept ones (a crash never leaves a
   kept copy unlisted). `--recover` looks in every `*.copies.json` beside the copy. Never the key, never content.
3. A job without kit_key (none exist: §4 is unreleased) is refused like any malformed backup block.

**Layer 2 — "Test a copy" (owner, vault up)**
4. Backup job card: "Test a copy" → card text: "Your computer will open the newest copy with the backup key,
   run the checks again and delete the opened file. The key is used for this test and then forgotten." →
   passkey → the browser opens the job's backup key entry and seals a one-time order `cjob-test`
   `{ order_id, job_id, backup_key, expires (1 h), reply_key }` to the computer, owner-tagged like `cjob-set`.
5. Helper: refuses if expired / wrong job / job has no backup / no kept copy. Opens the newest sealed copy in
   its own job folder by streaming decryption to a temp file in the job folder (room check first),
   requires its SHA-256 = the run record's, re-runs the profile's content checks (no shrink/stale compare),
   deletes the temp file in all outcomes. The key exists only in memory for that order; the order is never
   written to disk. Reply (sealed) + plain state: "Opened and checked: copy from <date>, <size>" or the reason.
6. Site: on `done` of a `cjob-test`, job `tested_at` = now. Card: "Opened and checked 10 Dec" (never "Restore
   tested"). Reminder on the card and home "Needs you" when a backup job has a kept copy and no test in 31 days.
7. Startup clean-up: leftover test temp files in job folders are deleted (as §4's crash leftovers).

**Layer 4 — `wundervault-agent --recover FILE.age` (owner's computer, vault down)**
8. No network, no helper state, no running daemon needed. Reads `<job>.copies.json` beside the file
   (or `--copies PATH`). Asks for the backup key with a hidden prompt (or reads it from stdin when piped).
9. Refuses, before writing anything: list missing / unreadable; the file's name or SHA-256 not in the list;
   the entry's tag doesn't verify with the key's kit_key ("This copy isn't one your helper app made, or the
   list was changed"); wrong key ("This backup key doesn't open this copy"); not enough free disk for the
   opened file + 1 GB.
10. Opens to `--out PATH` (default: beside the copy, `<file without .age>.tgz`/`.file` by profile; never
    overwrites — refuses if it exists), temp name + rename, file mode 0600. Requires plain SHA-256 = the
    list's. Re-runs the profile's content checks; prints a plain summary (size, members, databases ok, row
    totals) and the next step: "To put it back on a server, follow your restore steps (ours: RESTORE.md)."
    Any failure removes the partial output.

**Help**
11. "Backups" article gets "Test a copy" and "If the vault is down" (save the backup key; keep the copies
    list with the copies; `wundervault-agent --recover`; plain `age -d` still works). Word limit kept.

## Acceptance checks
1. A copy delivered by the helper opens with the **real `age` CLI (v1.3+)** and the saved key text to the
   exact bytes the server sent (SHA-256) — BB80 test with an age binary.
2. Kit tag: same key text → same kit_key in browser (JS test) and helper (vitest) — shared test vector.
3. copies.json after 3 runs with keep 2: two entries, newest first, each tag verifies; a foreign file in the
   folder is not listed; the file never contains the key or kit_key.
4. Test a copy: passes on a good copy and sets tested_at; leaves no temp file (success, failed check,
   wrong key, killed mid-way then restarted); the key is not in the store, run records, logs or job folder
   afterwards (grep for the key text and kit-derived bytes).
5. Test a copy refused: expired order, order without a valid owner tag, job with no backup, no kept copy,
   wrong key, copy whose SHA-256 doesn't match its record.
6. recover with the vault and helper daemon stopped (no network): opens to the expected bytes, prints the
   check summary, file mode 0600.
7. recover refuses with its message and writes nothing: list missing; file not in list; list entry edited
   (sha / bytes / name); copy swapped for another copy sealed to the same key; wrong key; output exists;
   not enough disk (injected).
8. Card shows "Opened and checked <date>" only after a done test; reminder after 31 days (frozen clock); no
   "Restore tested" text anywhere.
9. Jobs without backup and §4 behaviour otherwise unchanged (existing suites pass).
