# Step 1 — agent tools: fixes, Tools page, leaner helper (spec, 2026-12-01)

Builds on the overnight branches (site + helper `feat/agent-asks`). Send-files (step 2) and the helper
browser (step 3) are NOT in this release. Nothing is deployed or released without the owner.
Decisions come from the 12-01 morning discussion and Astra's critique
(~/wv-build/critique-astra-tools-2026-12-01.md).

## In plain words
1. A waiting admin call runs only when you approve that call.
2. A new server for an SSH key: "connect once" is the default; "add to this key's servers" is a separate button.
3. "Type a value for an agent": off unless you switch it on; the card says plainly the agent can read it and
   suggests a limited token; the file deletes itself (1 hour by default).
4. The SSH tool's copy mode stays (our own deploys use it) but only accepts a fixed list of copy options.
5. The 2FA card names the account from the vault, not from the agent's text; the signing card warns plainly
   when the data can't be shown as text.
6. Settings → Tools: every tool, one plain line, on/off. The vault refuses switched-off tools; agents don't see them.
   Turning one on needs your passkey.
7. A leaner helper: shorter directions, one help tool, only the tools this agent can actually use are listed,
   and two job tools become one. Target: about half the tokens agents load today.

## Changes in detail

### Fixes to the overnight build
- **D1 (Part D).** A held call never runs because the owner opened admin access for another reason. Built as:
  opening admin access from the key's page while that agent has a call waiting asks "Let it run / Decline it"
  (the server refuses to open without the choice; anything but Let it run declines). The key page shows
  "<agent> has a call waiting". (Changed from "only approving the request releases it": the window is per
  agent + key, so a later retry would pass through an open window anyway; an explicit choice is the honest fix.) At release time the helper re-checks the request's expiry,
  agent, key, destination and arguments against what was approved; any change → refused.
- **C1 (Part C).** The new-server card has two choices: **Connect once** (default, this call only, nothing saved)
  and **Add to this key's servers** (saved, as today). A changed server identity is still refused without asking.
- **B1 (Part B).** `vault_request_secret` is off by default (Tools page). Card copy adds: "The agent will be able
  to read this. If you can, give it a limited token rather than your main password."
- **B1a (wording, owner 12-01).** The owner-facing name is "one-time secret", matching /one-time. Card title:
  "One-time secret for <agent>, sent to its computer"; Tools page line: "One-time secrets your agents ask for";
  Needs-you and docs use the same words. "Type a value" wording is removed. (Tool name vault_request_secret stays.)
- **B2.** The written file is deleted by the helper after `delete_after_minutes` (default 60, min 1, max 1440),
  also on helper restart (pending deletions are persisted). The tool result says when.
- **B3.** Remove the pointer added to every value refusal. The connect-time instruction keeps "never ask for a
  secret in chat", and names vault_request_secret only when the tool is switched on.
- **R1 (released bug).** `vault_ssh_exec` `rsync_args`: only listed options; everything else is refused before
  any connection. Exact list as built (review r2 F1 reconciled the spec to it): short letters
  `avrlptgoDzcnRiuhPHSxqdWOJmkKLAXEyC` (combined freely; none of them takes a value); long flags archive, verbose,
  quiet, recursive, links, copy-links, safe-links, keep-dirlinks, hard-links, perms, executability, acls, xattrs,
  owner, group, devices, specials, times, omit-dir-times, compress, checksum, dry-run, list-only, dirs, relative,
  no-relative, no-implied-dirs, mkpath, update, existing, ignore-existing, size-only, ignore-times, whole-file,
  partial, sparse, one-file-system, numeric-ids, prune-empty-dirs, cvs-exclude, fuzzy, delete, delete-after,
  itemize-changes, progress, stats, human-readable, no-perms/owner/group/times/links/recursive/compress, no-motd;
  valued (= form only) files-from, exclude, include, exclude-from, include-from, chmod, out-format, max-size,
  min-size, bwlimit, timeout, compress-level, info, modify-window. `--devices`/`--specials` stay because `-a`
  (archive, used by every real deploy) already means them. Refused include `-e`/`--rsh`, `--rsync-path`, `-M`/
  `--remote-option`, `--server`, `--daemon`, `--config`, `--password-file`, `--remove-source-files`,
  `--delete-excluded`, `--inplace`. `--files-from=`/`--exclude-from=` must be local files. The refusal lists the
  allowed options. Every option our past deploys used still passes (test). Scope: this keeps what the log says
  true; it is not a wall against an agent running ssh itself with the session's socket (the host pin is).
- **T1.** `vault_2fa_code` approval card shows the account name/site from the vault entry; the agent's purpose
  text is shown separately, marked as the agent's words.
- **S1.** `vault_sign` with data that is not valid text: the card says "This can't be shown as text — only
  approve if you know exactly what it is," above the hash.
- **A1 (approval cards, general).** On every approval card, the title, key, destination, amount and effects
  come from the parsed request; anything the agent wrote (purpose/why/label) sits in one clearly marked
  "The agent says:" area and cannot set the title.

### Settings → Tools
- **P1.** A Tools tab in Settings lists every helper tool: name in plain words, one line, on/off.
- **P2.** Defaults: every tool released today ON, except `vault_2fa_code` (owner 12-01: no use found yet) and
  `vault_request_secret`, both OFF. An existing account that has already used `vault_2fa_code` (any use in its
  log) keeps it ON, so nobody's working setup breaks. (Send-files and the browser
  arrive later with their own switches, OFF.)
- **P3.** Enforced by the vault: a call that needs the vault for a switched-off tool is refused with
  "turned off in your Settings → Tools", logged. The helper also refuses it locally and does not list it.
  Jobs: a job whose tool is switched off does not run (refused, logged, shown on the job page).
- **P4.** Turning a tool ON needs the owner's passkey (the same check as other sensitive settings). Turning OFF
  does not. Per account (all agents) in this release.
- **P5.** Two-user test: account A switching a tool off has no effect on account B.

### Leaner helper
- **L1.** Merge `vault_job_status` into `vault_jobs` (optional `request_id` or `job_id`). Old name answers with a
  pointer for one release.
- **L2.** Each tool description at most ~2 sentences: what it does, when to use it. Rules and edge cases move into
  the refusal message, which says how to fix the call.
- **L3.** Parameter descriptions only where the name isn't enough; no long option lists in schemas
  (the refusal lists them).
- **L4.** New `vault_help(tool)` returns the full instructions for one tool.
- **L5.** List only what this agent can use: tools switched off on the Tools page are never listed; tools whose
  entry kind the agent holds none of (wallet → vault_pay; SSH key → ssh/git/jobs; signing key → vault_sign;
  authenticator → vault_2fa_code; Cloudflare token → vault_send_secret) are not listed. The list refreshes
  (tools/list_changed) when access changes; clients that ignore that see it on the next start.
- **L6.** Budget, enforced by a test: full list (every tool on, every kind held) ≤ 20 tools and ≤ 4,000 tokens
  (chars/4); today 16 tools, ~6,500.

## Acceptance checks
1. A held admin call does NOT run when the admin window is opened from the key's page; it runs after the owner
   approves that request; a changed argument between hold and approval is refused.
2. "Connect once" connects once and saves nothing (a second call asks again); "Add" saves; changed identity refused.
3. With the value-request tool OFF (default): the agent doesn't see it, a direct call is refused by the helper
   AND by the vault. Turning it on asks for the passkey.
4. A written value file is gone after delete_after_minutes, including across a helper restart.
5. No value refusal carries the request pointer; with the tool on, the connect instructions mention it once.
6. rsync with `-e`, `--rsh=…`, `--rsync-path=…`, `--server` is refused before any connection; the Oracle deploy
   argument list passes; a real rsync with allowed options to a test sshd works.
7. 2FA card shows the vault entry's account; agent text is in the marked area and cannot change the title.
8. Signing non-text data shows the warning.
9. Tools tab: all tools listed with the right defaults; off → refused + logged + not listed; on → passkey;
   job using an off tool doesn't run; two-user check passes.
10. vault_jobs answers request and job status; old vault_job_status name gives the pointer.
11. Token budget test passes (≤ 20 tools, ≤ 4,000 tokens full list); an agent holding only an API key sees
    ≤ 7 tools (built: help, done, list, call, save, new key, send to Workers). Measured: all on 16 tools ~2,160
    tokens; API key only 7 tools ~760; API + SSH keys, default switches, 12 tools ~1,710 (was 16 tools ~6,500).
12. Real-agent check, before and after the trim: the same set of tasks (save a secret, an API call, git push,
    an SSH command, propose a job, request a value) — count wrong calls and retries; after must be no worse.
13. Full site and helper suites pass; browser e2e for Tools tab, the new-server card and the admin hold.
14. Two /buildreview rounds with triage files.
