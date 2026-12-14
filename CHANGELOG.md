# Changelog

Changes to `@wundervault/mcp-server`: the MCP server, the broker (`wundervault-agent`) and the
installers. The full history, with the website's changes beside it, is at
<https://wundervault.com/changelog>.

## [2.14.0] — 2026-12-14

### Added
- **Update now for a computer with no agent.** A device that only runs jobs (a NAS, a server) now takes
  Update now from its own card: the owner signs the order and seals it to that device; the site only relays it.
- **Add the step a job runs, from the vault.** `wv-setup.sh add-step` / `remove-step`, run inside an admin access
  the owner approves. A backup step lets the jobs account *ask* for a backup that the server makes as root and
  deletes once collected; the jobs account never gets sudo. A task step installs the owner-approved script
  (its SHA-256 is signed into the order and checked again on the server). A step never replaces a different
  one of the same name.
- **A task step can bring its code, Python packages and a folder it writes.** `step.code: {folder}` is packed on the
  agent's computer (hidden files and `__pycache__` left out, 512 KB) and kept by the helper; the order signs its
  fingerprint and file list. `python`: exact pins listing the whole environment (installed `--no-deps`, then checked).
  `writes`: a folder the jobs account may write, never a system folder or a home; taking the step out takes that back.
- **Stand-in keys for any web API**: `standins: [{profile: "web", entry_id, host, header}]`, usable only on that one
  website; the task gets `WV_STANDIN_URL` and `WV_API_KEY`.
- **Job requests can carry their step and their keys.** `vault_device_job_request` takes `step` (installed by the
  owner's same approval, shown in full on the card) and `standins` (vault keys a task uses through stand-ins).

### Fixed
- **Site backups pass their check.** The check wanted `.env` and `MANIFEST`; the site's backup names them `env`
  and `ORACLE_MANIFEST`, so the first nightly backup was thrown away. A test now builds the real backup.

## [2.13.2] — 2026-12-13

### Fixed
- **A backup request keeps its delivery folder.** 2.13.1 let `backup` into `vault_device_job_request`, but the
  helper dropped it on the way to the vault, so the owner's card said copies stay on the device. The tool, the
  check and the helper now share one list of fields, and a test sends a request through that path.

## [2.13.1] — 2026-12-13

### Fixed
- **Backup requests can say where the copies go.** 2.13.0 added `backup` to `vault_device_job_request`, but the
  tool still refused it. It now takes every field it lists.

## [2.13.0] — 2026-12-13

### Added
- **An agent's backup request can say where the copies go.** `vault_device_job_request` takes an optional
  `backup` for an export job: the backup kind and, if wanted, the folder on your device that keeps the sealed
  copies. The vault shows them on the request card, so approving it needs one button and nothing typed but
  the backup key check.

## [2.12.1] — 2026-12-11

### Fixed
- **Trusting your vault works in the order the vault shows it.** `--trust-vault` now shows this device's
  fingerprint first and waits while you compare it in the vault, then picks up the code. Before, it looked
  for the code straight away and said "Not found." because the vault makes the code only after you confirm
  the fingerprints match.

## [2.12.0] — 2026-12-11

Jobs that belong to you, run by your own computers. Needs vault 1.14.0.

### Added
- **Computer jobs.** A paired computer runs the jobs you approve in your vault: on itself, or on your servers.
  Every job and every change is signed by you; the computer refuses anything that isn't. Each run gets a
  short-lived pass to a jobs account that can only run the task you set up.
- **Run jobs on this device.** Pairing asks whether this computer should run jobs on itself, and sets that up.
  `--run-jobs` turns it on or off later.
- **Backups.** A backup job checks each copy (its files, its databases, that nothing shrank or went stale),
  seals it with a backup key only you hold, keeps the last few and can deliver them to a folder.
- **Get a backup back without the vault.** `--recover COPY.age` opens and checks a copy with your backup key,
  on your own computer. **Test a copy** in the vault has the computer open the newest copy and report back.
- **Remove everything** from a device you're done with: it deletes its jobs, saved copies and jobs key, and
  servers stop trusting it.
- **Replace a computer**: a new computer takes over an old one's jobs on your servers.
- **Stand-in keys**: a job can use a key without the task ever seeing it.
- New schedules: some days of the week, every few hours or minutes, monthly.
- Agents can propose a job for one of your devices; you approve it in the vault.
- The computer tells your vault its SSH host keys, the room it has for copies, and whether it trusts your vault.

### Fixed
- Secret requests from agents work again with vault 1.12.0 and later.
- A secret request card shows the label, reason and agent name exactly as the helper sent them.

## [2.11.0] — 2026-12-08

Calmer alerts and a fuller log on your computer. Works with any vault; best with vault 1.13.0.

### Changed
- The helper's check-in reads only which kinds of key you have (`GET /agent/vault/kinds`, every 5 minutes), so it
  no longer fills your Activity. Against an older vault (404) it falls back to the old list.

### Added
- The log on your computer also notes each server change check and its result, each accepted change or removed
  key, the end of each admin access window (from the vault's admin status), Update now, and pairing.
- `--destinations` shows these lines in plain words.

## [2.10.0] — 2026-12-03

Post-quantum sealing. Needed for vault 1.12.0.

### Security

- **A post-quantum key beside the pairing key.** The helper app makes an ML-KEM-768 key (FIPS 203,
  `@noble/post-quantum` 0.7.1), stored as a 64-byte seed in `broker-kem.seed` beside `broker-key.pem`
  with the same checks (owner-only, no links). Its public half is signed by the P-256 pairing key and
  published to the vault after `--pair` and whenever the helper starts (retried every 30 minutes).
- **Hybrid opening.** A key the vault sends for an agent (claim blob `WVB2`) and a value the owner types
  for an agent are opened with both keys: P-256 ECDH and ML-KEM-768, combined through HKDF-SHA256 bound
  to the whole exchange, then AES-256-GCM. Breaking one of the two is not enough. Older P-256-only
  claim blobs still open.
- **Typed values** use a one-off ML-KEM-768 key pair per request, in memory only, beside the P-256 one.
- Opening a claim never makes a new seed: a missing seed says so and how to recover (restart, then
  repair the agent). Seed creation is atomic.

## [2.9.0] — 2026-12-02

Agents use the right login for each SSH key.

### New

- **`vault_entries_list` shows each SSH key's login** (`as wv-agent@203.0.113.7`) when the key's servers are
  saved with one, and for an admin key, which everyday key to use for reading on the same server.
- **A key set up for a login refuses any other before connecting**, and says which login to use. Keys whose
  servers are saved without a login behave exactly as before.
- **A refused sign-in explains itself**: "Permission denied (publickey)" adds a line saying to use the
  destination shown in the list, since the everyday and admin keys usually log in as different users.

## [2.8.0] — 2026-12-02

Update from the vault: Computers › Update now. Needs the site's 1.10.0 vault for the new switches.

### New

- **Settings → Agent tools.** The owner switches each tool on or off in the vault. A tool that is off
  isn't listed to the agent, and the helper app refuses it (jobs that use it don't run); the vault
  refuses it too where it can tell. Turning a tool on asks for the owner's passkey. Every tool starts
  on except `vault_2fa_code` (kept on for accounts that already used it) and `vault_request_secret`.
- **`vault_request_secret`**: the agent asks the owner to type a one-time value it must use itself (an
  installer's password). The helper writes it to a file in the agent's home and deletes the file after
  60 minutes by default (1 minute to 24 hours), even across a restart. Off until the owner turns it on.
- **`vault_help`** gives one tool's full instructions. Tool descriptions are much shorter, and an agent is
  shown only the tools its secrets can use: a typical agent's tool list went from about 6,500 tokens
  to about 1,700.
- **Admin-key calls wait for the owner.** A call with an admin key while admin access is off asks the
  owner and waits up to 5 minutes for them to open it, then runs. The agent no longer has to be told
  "done".
- **A new server for an SSH key asks instead of failing.** The owner can **Connect once** (this call
  only, nothing saved) or add the server to the key's list.

### Changed

- `vault_jobs` takes `request_id` to follow a job request; `vault_job_status` still works as another
  name for it.
- `vault_ssh_exec` accepts only a fixed list of rsync options; `-e`/`--rsh`, `--rsync-path`, `--server`
  and similar are refused before any connection.
- No refusal tells an agent to ask for a secret in the chat.

## [2.7.1] — 2026-11-24

Update from the vault: Computers › Update now.

### Fixed

- In 2.7.0, `vault_job_request` dropped its `file` setting on the way to the helper, so a backup job was
  saved as an ordinary job: its output was cut at 1 MB and the run still reported as working. Every
  setting the tool takes is now passed on, and a test checks each one. If you asked for a file job on
  2.7.0, delete it and ask again.

## [2.7.0] — unreleased

Update from the vault: Computers › Update now.

### New: jobs that bring back a file (backups)

- `vault_job_request` takes `file: { max_bytes, keep }`. The job's command writes the file to its
  output; the helper app streams it into one file in its own folder on its computer (a name it
  chooses, never one the server sends), keeping the last `keep` copies (default 7). Agents can't read
  that folder. Files are not encrypted there; turn on disk encryption on that computer.
- A copy is kept only when the whole run worked. A run that passes `max_bytes`, runs out of time,
  fails, or would leave the drive below its reserve (1 GB or 5%, whichever is more) keeps nothing new;
  earlier copies stay, and the run is reported as failed.
- The request is refused when the computer hasn't room for `keep` + 1 copies above the reserve.
- Deleting a job keeps its copies until you remove them.

### Changed

- A job may ask for up to 6 hours (was 600 seconds) and up to 1 TB per file; you see both before you
  approve. A run must be shorter than the time between runs, and the missed-run grace is raised to
  cover the longest run. The signing session lasts as long as the run.
- A job's output folder owned by another account is refused, never taken over.

### Fixed

- An approval that was already used no longer leaves an agent waiting on it: the owner is asked again.
  Two identical calls at once ask once.

## [2.6.0] — 2026-11-24

Update from the vault: Computers › Update now. This release includes the security fixes that were
prepared as 2.5.1 (never released on its own). Then, on each server you set up for admin access, run
**Set up everyday access** once more (it is safe to repeat) so the server gets the fixed change check.
Setup first lists anything that changed on the server since its last check (a long list is also saved
on the server, and the result says where); read it, because setup then records the server as it is
now as normal.

### New: scheduled jobs the helper app runs for you

- A backup, sync or report that has to run at 3 AM no longer needs a key left in a file. An agent asks
  for a job with `vault_job_request` (key, server, exact command, schedule, why); you approve the exact
  command on the vault's new **Jobs** page with your passkey. The helper app then runs it on schedule by
  itself, with no agent involved, and writes every run to its activity log as "job: <name>". Only
  everyday keys that run without asking can be used; changing anything is a new request.
- A failed run's last 20 lines are sealed so only your browser can read them. A missed run is reported
  by the site, which knows the schedule (a job cannot report its own absence). New tools:
  `vault_job_request`, `vault_job_status`, `vault_jobs`, `vault_job_run_now`.
- The activity log also records a job being saved, refused, paused, resumed or deleted on this computer.
- Server pages list every sign-in key on the server, and removing one takes your passkey each time.

### Security

- Server setup, key removal and the change check now read and write each account's sign-in key file
  as that account, never as the administrator. Before, someone with an account on a set-up server
  could make the change check show pieces of a protected file (such as the password file), or, while
  you ran setup or removed a key, have it change a file they should not be able to change. Setup and
  key removal are fixed as soon as the helper app updates; the change check on a server is fixed when
  you run the setup there again.
- Setup and key removal now check the key file again just before writing and stop, changing nothing,
  if it changed since they read it (a change in the last instant before the write can still be lost), and
  refuse a key file over 1 MB; the change check reports such a file instead of reading it line by line.

- Updated the MCP library (`@modelcontextprotocol/sdk` 1.29.0 → 1.32.2) and the parts it brings in
  (`zod`, `proxy-addr`, `body-parser`, `qs`, `ip-address`, `fast-uri`, `@hono/node-server` and others).
  `npm audit --omit=dev` went from 10 advisories (1 critical, 6 high) to none. The fixed problems are in the
  library's web-server and sign-in parts, which the helper app does not use (it talks to agents over
  stdin/stdout only), so no known attack reached it; this keeps it that way.

## [2.5.0] — 2026-11-13

Update from the vault: Computers › Update now. Needs wundervault.com 1.5.0 (live with this release).

### Added

- **`vault_new_key`**: makes a new key at a service and puts it straight into the owner's vault, encrypted
  for the owner's browser. The agent gets the key's id and name at the service, never the key. Built-in
  recipes: Resend, Cloudflare (user and account tokens), SendGrid, OpenAI (admin keys, project service
  accounts), Twilio, OpenRouter (`RECIPES-new-key.md`). `vault_call` refuses those addresses.
  `replaces_entry_id` rotates: the new key replaces that secret's value once the owner saves it.
- **`vault_save_secret`**: saves a secret the agent already has (a file, a command's output, or given)
  into the vault as waiting, without reading it into the chat.
- **`vault_send_secret`**: puts vaulted secrets into Cloudflare Worker secrets. One card per send
  covers every pairing, Ask-me-first values included.

### Changed

- Too many approval requests waiting (10 per agent): the agent gets the site's plain sentence
  (`TOO_MANY_WAITING`), not raw HTTP 429 JSON.

## [2.4.0] — 2026-11-11

Update from the vault: Computers › Update now.

### Added

- **Admin access for minutes at a time.** An admin key works only while the owner allows it: 5, 15 or
  60 minutes, for one agent. When the time is up, or the owner presses End now, the helper app closes
  that agent's admin connections (short-lived SSH certificates plus a server-side session check). An agent
  that tries without it gets `ADMIN_ACCESS_REQUIRED`, and the owner gets the request.
- **Server setup.** From the vault, the helper app sets a Linux server up with an everyday key and an
  admin key (`packaging/server/`), then checks its sign-in keys and accounts for changes after each admin
  session and reports them.
- **`vault_done`**: an agent says it has finished, which ends its approvals if the owner has set it to.

### Changed

- One use of an "ask me first" secret asks the owner once, not twice.
- This computer's admin key (`packaging/admin-key.sh`) follows the same cut-off; make it again after
  updating. It takes the vault's public key and never prints a private one.
- `vault_entries_list` marks admin keys.

## [2.3.0] — 2026-11-07

The broker is now called the helper app on every owner-facing screen. Update from the vault:
Computers › Update now.

### Added

- **`vault_2fa_code`**: the current authenticator-app code for an Authenticator code secret, or a login
  with its setup key. The setup key never leaves the helper app; a code about to expire is replaced by
  the next one.
- **`vault_git`**: git push, pull, fetch, clone and ls-remote over SSH with a vaulted key. Every address
  git would use is checked before the key signs; no submodules, no hooks. Linux and macOS.
- **Sign-ins to routers and apps** (`vault_call` `request.sign_in`): the helper app signs in, keeps the
  session in memory, and strips it and the password from every reply. Approved once per address; a
  device's own certificate can be pinned (`request.trust_certificate`).
- **Admin (sudo) access**: `packaging/admin-key.sh` makes a root key usable only from this computer; agents
  run admin commands through `vault_ssh_exec` to `root@localhost`, never with the sudo password.
- **How it's sent, approved on first use**: a key saved without a way is refused with `NEEDS_PLACEMENT`
  until the agent proposes `request.send_as` and the owner approves it for that address. An SSH key saved
  without servers asks for each new server, pins its identity, and signs only for the approved user name.

### Changed

- The installer says "Wundervault helper app" and tells an owner who is updating to skip pairing.
- Tool descriptions explain first-use approval for web keys, SSH and git.

## [2.2.0] — 2026-11-06

The last update installed by hand: from this version on, brokers update from the vault.

### Added

- **Update now.** A root updater installs updates the owner starts from the vault (Computers ›
  Update now, one passkey check). The browser seals the order to the broker; the server relays it and
  cannot read or forge it. The updater checks a release record signed with the owner's release key
  (`src/release-keys.ts`) and every file's sha256, installs beside the running version, switches,
  restarts and checks health, and rolls back by itself if the new version is unhealthy. Updates are
  forward-only. Node.js is bundled and checked against the Node.js release team's signatures
  (`packaging/node-release-keys/`).
- **Install root.** Code and the bundled Node live in a root-owned folder, separate from broker data:
  `/opt/wundervault` on Linux and macOS, `C:\Program Files\Wundervault` on Windows. Pair with
  `sudo /opt/wundervault/current/node /opt/wundervault/current/app/bin/wundervault-agent --pair` (the installers print it).
- **Sealed setups.** The broker reads each secret's setup (placements, addresses, approval rules) from a
  copy sealed to it and the owner's browser, refuses a changed or older one, and pins the newest it has
  seen. Approval details for payments, signatures and recipes are sealed on locked accounts.
- **Keys with named parts.** An ID and a secret (or more parts) each go where the setup says; AWS
  SigV4 and exchange HMAC stamps take an ID and a secret.

### Fixed

- Signed requests to an address with a non-default port signed a `Host` without the port.
- Windows: a local client that reset its connection during the broker's hello crashed the broker.
- Windows: install root setup and the updater's health check (both new in this release) work on a
  real Windows machine, not only in simulation.

## [2.1.0] — 2026-10-29

### Security

- **Reinstalling the broker keeps root's writes inside root's own folders.** The installers create
  the broker's keys in a folder only root can enter and move them into place in one step, so a link
  left where a key belongs is refused or replaced, never followed. On a Mac, `/var/lib/wundervault`
  now belongs to root (the broker only passes through it), so its `state` and `run` folders cannot be
  swapped before an install runs, and an access list left on it is removed. On Linux, an empty key file,
  or a folder where a key belongs, is no longer taken for a key. A state folder mounted on its own is
  refused, because keys could not be moved into it in one step.
- **The fix for an exposed sudo no longer opens an editor as root.** When sudo on your computer looks
  commands up in a folder your account can change, the installers now print four commands that add
  the safe `secure_path` line, each naming its tool by full path, and check the file before sudo
  reads it. The old advice, `visudo -f`, starts an editor as root, and which editor can come from the
  very settings that are exposed.

### Fixed

- **Linux `--uninstall` waits for the broker to stop**, for up to 15 seconds, and removes the service
  only once systemd says it has. If it is still running, or systemd does not answer, nothing is
  removed, and you are told what to run. The Mac's uninstall has worked this way since 2.0.2.
- **The pairing hint is quicker on a slow disk.** Working out which `node` and broker to print checks
  each folder once, within five seconds in all.

### Added

- **Signed requests for X and other OAuth 1.0a services.** A secret marked "stamped" can now hold
  the four values X gives you (API key and secret, access token and secret), stored together as
  `{"api_key": "…", "api_secret": "…", "access_token": "…", "access_token_secret": "…"}`. Agents ask
  for `request.stamp: {"builtin": "oauth1"}` and the broker signs every request itself, with a
  fresh one-time code and the current time, so you approve it once per address and each later post
  goes through. The same option works for Tumblr and Flickr, and, with HMAC-SHA256 and a realm, for
  NetSuite. None of the four values reaches the agent, and the two secret ones are removed from
  anything the service sends back.
- **Those four values are never sent as one token.** A secret holding them that is still set to
  "Bearer token" — which is how 1.0's upgrade left an X key saved before it — is now refused with a
  note to switch it to "Signed requests", instead of being sent whole to the service.

## [2.0.3] — 2026-10-28

### Security

- **The broker installers run only the system's own tools.** They are the one step that runs as root,
  and they found tools such as `launchctl` and `id` on the PATH of whoever ran `sudo`. On a Mac that
  PATH usually starts with `/opt/homebrew/bin`, a folder your account (and so every agent) can write,
  so a program planted there could have run as root. The installers now use only `/usr/bin`, `/bin`,
  `/usr/sbin` and `/sbin`, and use your PATH only to find `node` and `wundervault-agent`.
- **Node and the broker must be reachable only through things root alone can change**: the file,
  every folder above it, and every link on the way and the folder each sits in. A root-owned file in a
  folder your account can write can be swapped, and the service starts it by that path. Every file
  in the broker's package must be root's too, and a folder whose access list lets someone else change
  it is refused, as is any link in the package — or in a folder one of its links leads to — that passes
  through a folder someone else can change. The service file each installer writes from (the macOS
  plist, the Linux unit) is held to the same rule: it decides what the service runs. A check that
  cannot finish (a folder it cannot read) is a refusal, never a pass. The Linux installer now checks
  all of this too, before it runs `node` at all. If yours does not pass, the installer says which file
  or folder and how to install somewhere safe.
- **The installers start over with an empty environment**, so nothing you exported (`NODE_OPTIONS`, a
  dynamic-loader or OpenSSL setting) can make the tools they run load other code. Until that is done
  they run nothing by name: the Mac's `sh` turns shell functions passed in the environment into
  commands — even one called `[` — so the first lines use only what such a function cannot replace.
- **The installers tell you when sudo itself is exposed.** If the PATH that sudo uses on your computer
  includes a folder someone other than root can change (on a Mac, usually `/opt/homebrew/bin`; an empty
  entry or an empty PATH, which means whatever folder you are in, counts too), every
  `sudo` command you type — `sudo npm install` included — could run a program an agent put there. The
  installers are not affected, but they now say so, name the folder, and give the one line to add to
  sudo's settings (`Defaults secure_path=…`) that closes it.
- **The Linux service names its `node`**, like the macOS one: before, systemd looked `node` up on its
  own PATH at every start, so a `node` someone put later in an earlier folder of that PATH would have
  become the broker's interpreter.
- **Every `sudo` command the broker and its installers print names `node` and the broker by their full
  paths**, and so do the README's pairing steps. `sudo` may look a name up on your own PATH, and the
  broker's launcher finds `node` the same way (`#!/usr/bin/env node`), so naming the broker alone was
  not enough. A command is printed only when both pass the same root-only check as the installers
  (access lists included); otherwise the message points to the command your installer printed.

## [2.0.2] — 2026-10-28

### Improved

- **Your broker's log looks like Wundervault.** `sudo wundervault-agent --destinations` opens a page in
  the site's design: the Wundervault header, a Light / Dark / Auto switch, and the check result in words
  ("Checks out", "Problem found", "Not confirmed"). It still loads nothing and cannot reach the network,
  and it now says that it is a snapshot: run the command again for newer activity.
- **The log shows hidden direction characters.** If text an agent wrote contains invisible
  right-to-left controls, the page shows them as visible codes (for example `⟨U+202E⟩`), so an address
  or a reason cannot display as something other than what was recorded.
- **The log's tables can be reached and scrolled with the keyboard.**
- **Demo mode (`WUNDERVAULT_MOCK=1`) needs no agent name, and any number of copies can run at once**,
  each with all five vault tools. Directories that scan MCP servers now see the full set.
- **The MCP Registry entry describes version 2**: the broker, and enrolling with `wundervault-agent --enrol`.

### Fixed

- `sudo wundervault-agent --destinations` works on macOS. It looked up your account with a Linux-only
  tool and stopped before opening the page.
- The macOS uninstaller (`install-daemon-macos.sh --uninstall`) waits up to 15 seconds for the broker to
  stop, instead of refusing while it is still closing its connections.
- `--destinations` gives up root completely before it writes the page: if root's extra groups cannot be
  dropped as well as its user, it stops instead of carrying on with them.
- A damaged record in the destination store shows as a damaged value; it no longer stops the page from
  showing the rest of the log.
- A request that changes something (a POST, a payment) and loses its connection now always says it may
  already have taken effect. On a connection kept open from an earlier call it read as a plain failure,
  which invites sending it again.
- CI runs on Node.js 22 and 24, the versions 2.0 supports (it was still testing Node.js 20).

## [2.0.1] — 2026-10-27

### Improved

- **When an approval doesn't come in time, the agent is told plainly.** A secret that asks the owner
  first now ends the wait with one of three messages, the same for web calls, SSH and signing: the
  owner hasn't answered yet (the request stays open in the vault; the same call goes through once
  it's approved), the owner declined, or the request expired. Each names the secret and says nothing
  was sent. Before, an SSH call returned the server's raw refusal, naming an address the agent can't use.
- **The Linux and macOS broker installers install the copy they came with**, not the first
  `wundervault-agent` on `PATH`, which could be an older copy left in `/usr/local`. They say when they
  skip one, and their next steps then use the installed copy's full path.
- **The installers end with the next steps, in order**: pair this computer (with `sudo`), then, only if
  it ran version 1, migrate (without). The migrate line used to come last on its own and read as the
  pairing step.
- **The "older copy" message is plain English**: which agent, which process and since when, and the
  fix (quit and reopen the agent app, then reconnect). A same-named agent under another user account,
  or a different agent on the same place, each get their own message.
- **README:** Linux installs with `sudo npm install -g`.

### Fixed

- A lock test could collide with the test before it on Linux CI (`EADDRINUSE`). Each test now uses
  its own agent name, so its own address.

## [2.0.0] — 2026-10-27

The broker release, with Wundervault 1.0: agents use secrets without receiving them. See
<https://wundervault.com/releases/1-0>.
