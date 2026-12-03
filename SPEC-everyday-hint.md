# SPEC — Agents learn the right login for each SSH key (owner 2026-12-02)

Helper 2.9.0 (~/wv-build/mcp-agentasks) + a browser-only site part (next site release). 2 /buildreview rounds each part.

## Why
Owner: "how do we make sure that the product tells the agent how to correctly use the everyday key". 2026-12-02 an
agent (Claude) used the Oracle EVERYDAY key as opc@ (the admin key's login) instead of wv-agent@, got a bare
"Permission denied (publickey)", concluded the key wasn't set up, and pulled the owner in for admin access. Nothing
the product showed the agent named the login: vault_entries_list gives name/kind/id; the admin line says "use an
everyday key for anything that only reads" without saying which or where; legacy keys' ssh_hosts hold only addresses,
and the helper checks only the host, never the login.

## What the agent must see
1. **vault_entries_list**, per SSH key, the destinations it is for, as `user@host[:port]`, and its role on that
   server: e.g.
   `OracleAgentKey0511 · everyday [948e…] (SSH key → vault_ssh_exec as wv-agent@129.146.202.158 · everyday key)`
   `OracleAgentKey0511 [59pr…] (SSH key → vault_ssh_exec as opc@129.146.202.158 · ADMIN key: needs admin access …;
    for reads use OracleAgentKey0511 · everyday [948e…] as wv-agent@129.146.202.158)`
   Sources, in order: the key's own sealed setup if it names user@host; else the owner's Servers record linking that
   key (sealed: accounts, secret_ids {admin, everyday[], emergency[], job[], other[]}, everyday_account); else host only
   (as today). All opened by the helper on the owner's computer; the site never sees a login or address.
2. **A refused login explains itself**: when ssh exits 255 with "Permission denied (publickey" and the destination's
   user differs from the login known for that key on that host, append: `This key is set up for wv-agent@<host>; you
   connected as opc@<host>.` (Never when the logins match; never reveal anything the list above wouldn't.)
3. **Check the login, not just the host**, when the login is known (from 1): a destination whose user differs is
   refused before connecting, with the same sentence as 2. Unknown login (no setup, no record) = today's host check.
   Off-list approval flow (Part C / ask-on-first-use) unchanged: it already pins user@host.
4. vault_ssh_exec help: "Use the destination shown for the key in vault_entries_list; an everyday key and an admin key
   on the same server usually log in as different users."

## v2 (2026-12-02, after checking the keys): the helper CANNOT open Servers records
Each agent has its own vault key; Servers records are sealed under the OWNER's escrow key, which agents never get
(good). So the login must live in the key's OWN setup, which is re-sealed per agent: ssh_hosts entries as
`user@host[:port]` (the vault already parses that form: vault-app.js sshTargets, vault-server.js).
5. Site (browser only): the guided server setup writes the admin key as `<admin account>@host` and the everyday key as
   `<everyday_account>@host`; the Servers page backfills existing linked keys once (it can open the record and the
   key's setup), re-sending the setup to the key's agents the way an edit does. Owner sees what changed.
6. Helper: ssh_hosts entries may carry a user. Host-only entries: today's check, unchanged. `user@host` entries: the
   destination must match user AND host (and port); a mismatch is refused before connecting with "This key is set up
   for wv-agent@<host>; you connected as opc@<host>." vault_entries_list shows each SSH key's `as user@host` (fetched
   with the entry's metadata, SSH keys only) and, for an admin key, the everyday key on the same host.
7. No site route; nothing new leaves the owner's computer or the agent's helper.
## Acceptance checks
1. List shows `as wv-agent@…` for the everyday key and `as opc@…` + the everyday partner line for the admin key, from a
   fixture record (two-user test: another owner's record never appears).
2. Destination with the wrong user for a known login → refused before connecting, sentence names the right login.
3. Unknown login → today's behaviour exactly (host check; existing tests unchanged).
4. ssh 255 + publickey with a mismatching user (login unknown at connect time but known after) → hint appended.
5. GET /agent/vault/servers returns only records linked to this agent's admin keys; a revoked/paused entry's record
   is not returned; non-broker callers 403.
6. Nothing new reaches the site: no login, address or key name in any request body or log line (assert on the fake
   server's received bodies).
7. Docs: vault_ssh_exec help, README, /mcp tool text, llms.txt.

## v3 (2026-12-02 ~16:00 PT, after reading the code) — HELPER PART, this build. Supersedes checks 1-7 above for the helper.
Found: today BOTH sides refuse `user@host` in ssh_hosts — site delivery.py validate_ssh_hosts and vault-setup.js
("give the server only; the user goes in the command"), and helper 2.8.0 compares ssh_hosts to the destination's HOST
only (ssh-agent.ts checkSshDestination: `allowedHosts.includes(hostOf(dest))`), so a `wv-agent@h` entry never matches.
Compatibility rule: the site part (later) writes BOTH `h` and `wv-agent@h` for a key. A 2.8.0 helper matches `h` and
behaves as today; a 2.9.0 helper applies the login rule. Ports stay out of ssh_hosts (unchanged).

H1. ssh_hosts entry = `host` or `user@host` (user per normalizeSshTarget's user rule; host lower-cased, no port).
    Anything else in the list is ignored for login purposes (host check unchanged for it).
H2. Host check: permitted hosts = bare-host entries ∪ host parts of `user@host` entries. (A list of only `user@host`
    entries now works; today it authorises nothing.)
H3. Login check, inside checkSshDestination so every caller (legacy branch, Part C offList, notListedOnly, jobs) gets
    it: for EACH host the op connects to (ssh destination; every rsync remote argument; every git URL), if the list has
    ≥1 `user@host` entry for that host, the connecting user must equal one of them. A destination with no user, or a
    different one, is refused before connecting: `Refused: this key is set up for wv-agent@h; you connected as opc@h.`
    (or `...; you gave no login. Write the destination as wv-agent@h.`). Several logins for a host: list them all,
    `wv-agent@h or deploy@h`. No user@host entry for that host → exactly today's behaviour.
    Part C must NOT turn a wrong login on a listed host into an owner question: it stays a refusal.
    Ask-on-first-use keys (setup.ask) don't use ssh_hosts: unchanged.
H4. vault_entries_list: each SSH key whose ssh_hosts has `user@host` entries shows ` · as wv-agent@h` (all, comma-
    separated, max 5 then "and N more"). An admin key additionally names, for each of its hosts, the non-admin SSH keys
    in the same list with a login on that host: `; for reads use "<name>" [<id>] as wv-agent@h`. The login list is
    added to the list entry as `ssh_logins: string[]` (SSH keys only; sealed setups; never sent anywhere — the list
    is built by the broker from what it already opened). Sealed setups only: the site's server validator refuses '@' in an unsealed entry's ssh_hosts, so an unsealed entry never has a login (r1 F2).
H5. A failed ssh/rsync (exit 255, stderr contains `Permission denied (publickey`) gets one more line after the stderr:
    `The server refused the key for <user@host>. Use the destination shown for this key in vault_entries_list; an
    everyday key and an admin key on the same server usually log in as different users.` Never on other failures.
H6. Docs: vault_ssh_exec help (tool-help.ts) — destination rule + the sentence above; README; CHANGELOG 2.9.0;
    package.json 2.9.0 (+ server.json / other version stamps the release script checks).

### Acceptance checks (helper 2.9.0)
A1. ['1.2.3.4'] + 'opc@1.2.3.4' → ok (today's behaviour; all existing tests pass unchanged).
A2. ['wv-agent@1.2.3.4'] + 'wv-agent@1.2.3.4' → ok; + 'opc@1.2.3.4' → refused with the exact sentence; + '1.2.3.4'
    (no user) → refused naming wv-agent@1.2.3.4.
A3. ['1.2.3.4','wv-agent@1.2.3.4'] (the compat form) + 'opc@1.2.3.4' → refused (login rule wins over the bare host).
A4. rsync with a remote arg 'opc@1.2.3.4:/x' under ['wv-agent@1.2.3.4'] → refused; 'wv-agent@1.2.3.4:/x' → ok.
    git URL ssh://opc@1.2.3.4/r.git under the same → refused.
A5. Part C (broker): a sealed key with ssh_hosts ['wv-agent@h'], destination opc@h → HOST_NOT_ALLOWED refusal, the
    owner is NOT asked (no approval request sent to the fake server). Destination opc@other-host → still asks (Part C).
A6. List: everyday key ['h','wv-agent@h'] shows `as wv-agent@h`; admin key ['h','opc@h'] shows `as opc@h` and
    `for reads use "<everyday name>" [<id>] as wv-agent@h`; a host-only key shows neither (today's line exactly).
A7. Hint: exit 255 + 'Permission denied (publickey)' → hint line present with the destination; exit 1, or 255 with
    'Connection refused' → absent.
A8. Nothing new reaches the site: assert the fake server received no request bodies containing a login or ssh_hosts
    value during list/exec (two-user: a second agent's entries never appear in the first's partner line).
A9. Docs/version: help text contains the destination sentence; CHANGELOG 2.9.0 entry; version 2.9.0 everywhere the
    release check looks.

### Clarifications after review round 2 (2026-12-02)
- H1: the SITE writes hosts lower-cased. The helper's host allowlist check stays exact (as in 2.8.0, fails closed on
  case); only the login lookup ignores case, so case can never get past a login.
- Site part requirement (from r2 B1): write `user@host` ONLY for the admin key and its everyday key(s). Emergency and
  job keys keep host-only entries, so the list never offers them "for reads".

## v4 (2026-12-02 ~17:30 PT) — the real keys keep their login in the sealed APPROVALS, not ssh_hosts
Found: guided server setup (site vault-server.js runSetup) saves the everyday key with ssh_hosts [] + ask on first use,
and seals an approval {ssh:{user: everyday_user, host, port, host_key}} into the key's policy. So on 12-02, opc@ on the
everyday key was NOT a host mismatch: it was "a new user@host" and asked the owner. v3 (ssh_hosts user@host) stays as
built but is not the main path; the SITE part of v3 (writing user@host, backfill) is DROPPED — nothing to backfill.
V1. Site: GET /agent/vault/secrets includes policy_ciphertext/policy_nonce for each SEALED entry that has them (opaque;
    the same blob each entry's own fetch already serves). Only the calling agent's entries (existing filter).
V2. Helper list: for an SSH key, logins = ssh_hosts user@host entries + every approved item's ssh user@host[:port]
    from the sealed policy (readPolicy, kind stamped, bound to the entry id). Unreadable policy = no logins shown,
    entry still listed. Display only.
V3. Helper connect (ask / Part C branch) — OWNER DECISION 12-02 "refuse, it seems like we should know the login":
    when NO approval matches user+host+port but an approval exists for the same host+port with another user, refuse
    before scanning or asking: `Refused: this key is set up for wv-agent@h; you connected as opc@h. If this key really
    should sign in as opc, your owner can add that server on the key's page. No signing session was opened.`
    (HOST_NOT_ALLOWED). Another host or port: asked as before. No approvals yet: asked as before.
Checks: V-A1 list shows `as wv-agent@203.0.113.7` from a sealed approval; another entry's policy (wrong entry_id) shows
nothing; junk policy shows nothing and the entry stays. V-A2 approved debian@example.com: opc@example.com refused, no
keyscan, no approveStamp; debian@ connects; :2222 and another host still ask; empty approvals ask. V-A3 site list
two-user test: own sealed entry carries its policy; unsealed entry doesn't; another owner's entry/policy never appears.
