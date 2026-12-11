# SPEC — batch 2b: helper heartbeat, log gaps, admin window line (2026-12-08)

Plan: ~/wv-build/server-alerts/PLAN-server-alerts-and-fixes-2026-12-08.html (owner approved A–L), items
A3 (helper half), H, I (helper line). Site half of A3/I is batch 2a (branch feat/batch2-alerts-quiet).
Helper 2.10.0 → 2.11.0. Ships with the rest of batch 2 in one grouped release.

## A3 — the background check becomes a quiet heartbeat

Today `listingState()` (src/server.ts) asks the broker for `tools_state` + `list_entries` every 60 s
per connected agent, and `list_entries` is GET /agent/vault/secrets, which the site logs as "Listed
its secrets". So Activity fills with rows nobody asked for.

1. New broker op `entry_kinds` → `BrokerOps.entryKinds()` → `api.entryKinds()` = GET
   /agent/vault/kinds (site 2a; answers `{kinds: string[], vault_locked: bool}`, not logged).
   Ungated (like `list_entries`, `tools_state`).
2. Old site (404 on /agent/vault/kinds): fall back to `listSecrets()` and return the modes from it,
   in the same shape. Any other error is an error (no fallback), so a site outage never turns into
   the logged listing.
3. `listingState()` uses `entry_kinds`, not `list_entries`. `vault_locked: true` → modes `null`
   (unknown: tools listed by the switches alone, as a locked listing did — a locked vault must not
   hide the tools; the broker still refuses what it must).
4. The idle watch runs every 5 minutes (300 000 ms), not 60 s. Not 10: the site shows an agent as
   active only if seen in the last 600 s, so 10 would make "active" flicker.
5. The agent's own `vault_list_entries` tool still calls `list_entries` (logged every time).

## H — the helper's signed log fills its gaps

New record kinds, each one line through `BrokerOps.record()` (or the daemon's sink), fields within
the existing caps (extra ≤ 12 keys, strings ≤ 200). A log write never changes what an operation
returns and never throws into it. Viewer (src/log-viewer.ts) shows plain words for each new kind
and its extra fields, never a raw kind name.

6. **Change check result** (kind `server`, reason `change check`): after each change check the
   helper runs (agent.ts afterPoll), outcome `changed` / `unchanged` / `failed`; extra: `new` count,
   `gone` count, and the first changes in short form (`c1`..`c6`, each a NEW/GONE line with tabs
   turned into " · "), plus `more` when there were more than 6. Server named in `address`
   (`ssh://admin@host[:port]`). A check that could not run (3rd try) logs `failed` with the reason.
   Only logged when the result is sent to the site (not on the 1st/2nd silent retries).
7. **Accept** (kind `server`, reason `accept`): outcome `sent` (ok) / `failed`; names the exact
   changes it approved = the NEW/GONE lines of the LAST change check this helper ran for that admin
   key (kept in memory per admin entry, with its time), as `c1`..`c6` + `more`, plus `checked_at`.
   If this helper holds no check for it (restarted since), extra says
   `changes: not known (the helper restarted since the check)`.
8. **Remove** (kind `server`, reason `remove key`): outcome sent/failed; extra `user`, `fp`.
9. **Done** (kind `done`): when the agent says it is done (`done` op): outcome `sent` / `error`;
   extra `ended` (approvals ended), `setting` (end/keep), `ssh_closed`.
10. **Update now** (kind `update`): when an update order is handed to the updater: outcome
    `sent`, extra `version` (the version asked for), `order` (first 12 chars of the id). An order
    that fails to open or is refused (bad seal, replay, id mismatch, no spool) logs outcome
    `refused` with the reason. Written by the daemon before the updater replaces it. Not logged
    again by the relay (a restart would repeat it).
11. **Pairing** (kind `pairing`): `--pair` success (outcome `sent`, extra `fingerprint`,
    `account`), `--unpair` (outcome `removed`); an agent account added on this computer by a
    setup link (`enrol`) or a repair (`enrol_claim`) (outcome `sent`, extra `how`: link / repair,
    `added` / `replaced`); an agent account removed (`remove_profile`, outcome `removed`).
    `agent` = that account's name. The CLI writes to the same log file through the same
    cross-process lock (ActivityLog), signed with the broker key when one exists.
12. Computer jobs (item 42): nothing here; already in the computer-jobs r2 spec.

## I — admin window line (helper half)

13. Site (batch 2a branch): GET /agent/vault/admin-access/{entry_id}?last=1 (the plain 3-second
    poll is unchanged) runs the expired-window sweep for that owner first (so a window whose time ran out is closed
    now, not at the hourly sweep) and adds `last_window`: the most recent ENDED admin window of
    this agent on this key: `{id, opened_at, ended_at, allowed_minutes, used_minutes|null,
    ended_how, words}`; `words` = the same sentence Activity got. Absent when there is none.
    Given even while a NEW window is open (so the previous end is not lost). A paused key or an
    ended entry answers `paused: true` (access off, window not necessarily over).
    Status stays `touch=False` and returns no secret.
14. Helper: whenever an admin session of this helper closes (however), it asks the status once more (then again at 5 s, 30 s, 2 min until `last_window` is
    there and ended no earlier than that session opened, less 5 min for clock skew; if the window
    is still open or paused, it watches instead (15)) and writes ONE line (kind
    `admin_window`, outcome `ended`): reason = the site's words; extra `allowed_min`, `used_min`
    (or `not used`), `ended` (agent / you / setup / rules / time), `window` (id). Once per window
    id (remembered, capped 64). An old site (no `last_window`) → one line saying the site did not
    give the details.
15. A window still running when its session closed (agent closed ssh, the session's own limit,
    paused, the vault not answering) gets a light watch on that
    key (every 30 s, at most one per key, stops when the window ends or after 61 min) so the
    window's end is still written. `admin_access_unconfirmed` (poll failures) does not count as
    the window ending.

## Checks the build must pass

C1. With two agents connected and idle, the helper makes no GET /agent/vault/secrets calls; it
    calls /agent/vault/kinds every 5 minutes per agent (test with a fake API + fake timers).
C2. Against a site that 404s /agent/vault/kinds, the heartbeat falls back to the listing and the
    tool list is unchanged from 2.10.0 behaviour. A 500 does not fall back.
C3. vault_locked → tools listed by switches (a key-kind tool such as vault_pay is NOT hidden).
C4. The `vault_list_entries` tool still calls list_entries (one /vault/secrets per call).
C5. A change check with 2 NEW + 1 GONE lines writes one `server` line: changed, new 2, gone 1,
    the three lines in c1..c3; a clean check writes `unchanged`; the 3rd failed try writes
    `failed`; the 1st and 2nd silent retries write nothing.
C6. Accept after that check names the same three changes and checked_at; Accept with no check in
    memory says "not known"; Remove logs user + fp; failures log `failed`.
C7. `done` writes one `done` line with ended/setting/ssh_closed.
C8. An update order handed over writes one `update` line (version, order); a replayed / bad-seal
    order writes `refused`; a status relay after restart writes nothing new.
C9. enrol (link) and enrol_claim (repair) write a `pairing` line naming the agent and how;
    remove_profile writes `removed`; --pair / --unpair write their lines.
C10. Admin window: session open, site says not open with last_window (allowed 15, used 5, agent)
    → exactly one `admin_window` line with those values; a second session on the same window
    adds no second line; time-ran-out via the timer path gets its line after the retry finds
    last_window; unconfirmed does not log.
C11. Site: status for an ended window returns last_window with the same words as the Activity
    row; a window whose time ran out but was not yet swept is swept by the status call.
C12. The log viewer renders every new kind in words (no raw `server`/`admin_window` labels, no
    `c1: NEW…` dumps) and still verifies the chain; every new line passes the existing caps.
C13. Full helper test suite passes (npm test) and tsc builds; tests run on BB80.
