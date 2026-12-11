# §8a Clean-up tools — build spec (2026-12-10)

Source: SPEC-computer-jobs-r2 §8a, D15 (owner 12-10: TWO buttons — "Unpair" stays as today; "Remove everything
from this computer" is new), D21 (no restore keys), D22. Follows SPEC-s6. Owner 12-10: "finish this fast".

Idea: crypto-shredding. Every backup copy is useless without its backup key, so copies don't have to be chased.

## What gets built

**1. "Where your secrets are"** (a panel on the Devices page; owner only; built from records the vault already has)
- Each device: its jobs; the stand-in keys sealed to it (key names); "Can run jobs on" servers (from finished
  allow/stop/swap orders).
- Each backup job: delivery folder, copies made (count of sealed runs), newest copy date, its backup key's name,
  "Opened and checked" date.
- Each backup key entry: which jobs use it; "retired" keys no longer exist (deleted), so old copies show
  "locked with a retired key" when the job's key changed since that copy (run made before key change).
- No new data collected; one GET endpoint returns names, dates and counts only (no values, no ciphertext).

**2. "Remove everything from this computer"** (Devices → device → button beside Unpair; one passkey)
- Card text: what will be deleted on the computer, which servers stop trusting it, that copies in delivery
  folders stay (sealed) and to retire their backup key if the computer is lost.
- Browser: owner-signed, sealed `cjob-wipe` order `{ v, type, broker, order_id, issued_at, expires_at (90 d) }`
  + a `stop-jobs` order for every server that currently lets this computer run jobs (existing mechanism, sent
  through the admin key's helper, as Allow jobs does). Site, in the same request: files them, marks every job of
  that computer deleted, and revokes the device (as Unpair).
- Helper on `cjob-wipe` (owner signature checked, for this computer, not expired): deletes every computer job
  from its store, the computer-job output folder (sealed copies, run records), and its jobs key file; answers
  with its state `done` and a plain line of counts ("Wiped: 3 jobs, 14 saved copies, the jobs key") — counts only,
  like the copy test's answer, so no sealed reply (decided in review r1). It never deletes while a job is still
  running: the order stays open and is tried again. A computer already wiped answers "Wiped: nothing was left".
- A revoked device may still sign in for ONE purpose: fetch and answer its own open `cjob-wipe` order (nothing
  else). Offline / stolen computer: servers and vault sides happen at once; the device row shows
  "Not wiped yet: BB80 hasn't been online since" and the order waits 90 days.
- Unpair is unchanged.

**3. "Retire this backup key"** (backup job card; one passkey)
- Makes a new key pair, shows it once with the D22 step (type the last 6), saves it as a new "Backup key: …"
  entry, sends a new job version sealed to the new key (new kit key), then deletes the old key entry.
- Card text first: "Every copy made with the old key becomes unreadable — including any you moved elsewhere.
  Delete your saved copy of the old key too." Old copies show "locked with a retired key".
- tested_at clears (key changed, as §6).

**Help:** "Clean up" section in the Devices article (or Backups for retire): the two buttons, retire, and what
can't be promised (unlocked data copied by hand outside the vault). Word limit kept.

## Acceptance checks
1. Inventory lists, for a test owner with 2 devices / 3 jobs / 2 backup keys / 1 server: every device, job,
   stand-in key name, server trust, delivery folder with count + newest date, key → jobs. No secret value,
   ciphertext or key text in the response (grep).
2. Two-owner: owner B's inventory, wipe and retire never touch or reveal owner A's records (404s).
3. Wipe on the helper: store has no computer jobs, output folder gone, jobs key gone, reply lists counts; agent
   jobs and the pairing key untouched; order without valid owner signature / for another computer / expired →
   refused, nothing deleted.
4. Site on wipe: device revoked, its jobs deleted, a stop-jobs order filed per server that allowed it, the wipe
   order offered to the revoked device; the revoked device can't fetch anything else (jobs, other orders, facts).
5. Offline device: after the request, servers' orders and revocation exist; device shows "Not wiped yet"; when it
   comes back it wipes and the row shows "Wiped <date>: …".
6. Retire: new job version sealed to a new recipient + kit key; old key entry deleted; a copy made before opens
   with the old key text only, a copy made after opens with the new one only (real age); tested_at cleared.
7. Unpair behaves exactly as before.

## Decided during review (r1, 12-10)
- One passkey for everything (owner 12-10): the vault opens each server's 5-minute admin access itself.
- A server whose admin key only the removed device holds is left to the owner by hand (named on the card).
- Servers a helper is letting the device into right now count as trusting it (a stop is filed for them).
- Retire refuses a key another job also uses ("change it to its own key first").
- "Locked with a retired key" counts copies made before the device took the new-key version.
