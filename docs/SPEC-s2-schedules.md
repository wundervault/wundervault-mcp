# SPEC §2 — Schedules: weekdays, every 15/30 minutes, monthly (2026-12-10)

Parent: SPEC-computer-jobs-r2-2026-12-04.md §2. Applies to BOTH job kinds (agent jobs, r1; computer
jobs, r2) — one schedule format, one set of rules, on both sides.

## The four kinds

| kind | fields | owner words |
|---|---|---|
| `daily` | `time` "HH:MM", `tz`, `days?` = sorted unique subset of `mon tue wed thu fri sat sun`, 1–6 entries; absent = every day | "Every day at 06:20" · "Mon–Fri at 13:30" · "Mondays at 05:00" · "Mon, Wed, Fri at 08:00" |
| `every` | `hours` 1–24, `tz` | "Every 6 hours" (unchanged) |
| `minutes` | `every` ∈ {15, 30}, `offset` 0..every−1, `tz` | "Every 15 minutes (:07, :22, :37, :52)" |
| `monthly` | `day` 1–28, `time`, `tz` | "On the 1st of each month at 04:30" |

- `days` with all 7 is refused (send no `days`); an empty list is refused. Exact field sets: any other
  key refuses the schedule ("bad schedule"), as today.
- Weekly = `daily` with one day.
- The form offers the offset; default = a random minute in range (spreads load), shown in the words.

## Running (helper)

- DST: a skipped wall time runs at the next valid minute for daily/monthly; a repeated hour runs once for them. `minutes` follow real time (review s2 r1 F1, r2 B2): a skipped wall minute has no slot, and a repeated one runs twice, an hour apart.
- Some days (`days`): a run, on time, late or made up, happens only on its own local date (r1 B2, r2 F1).
- Pause/resume (r2 B3): resuming restarts the schedule from that moment; runs that fell while paused are neither made up by the helper nor reported missed by the site.
- Words use the owner-approved 12-hour clock ("Every day at 6:20 AM"); the 24-hour examples in the table are superseded (r2 F2).
- `minutes` slots are wall minutes in `tz` where (minute − offset) mod every = 0.
- No backlog: after downtime at most ONE catch-up run (the latest missed slot), as today, for
  `daily`/`every`/`monthly`. `minutes` jobs NEVER catch up: a slot more than `every` minutes old is
  recorded as passed and not run.
- Overlap, computer jobs: the server's `wv-job` holds a lock and exits 75 when the previous run is
  still going. The run record is unchanged (ok=false, exit_code 75); the SITE reads exit 75 on a
  COMPUTER job as "Skipped: still running": shown so, no failure alert, and it counts as the slot's
  run for the missed-run check. (Agent jobs: exit 75 is the remote command's own code, not ours, so
  it stays a failure.)
- Overlap, agent jobs: the helper never starts a job that is still running (existing lock). A slot
  that passes meanwhile follows the catch-up rule below (so a `minutes` slot is simply not run).
- A job's timeout must be shorter than its period: `minutes` → timeout_s < every×60; `every` → as today.

## Site

- Stores the schedule in plain view (as today, so missed runs can be noticed without the key):
  `schedule_kind`, `schedule_time`, `schedule_hours` (as today) plus `schedule_days` (text, "mon,wed"),
  `schedule_every` (15/30), `schedule_offset`, `schedule_day` (1–28). Same validation as the helper.
- One Python module `app/schedules.py`: `validate(fields)`, `last_slot(job, now)`, `next_slot(job, now)`,
  (words live in the browser, vault-schedule.js; the site has no Python words(), r2 F3); `_is_missed` and home_summary use it (no per-kind code left in jobs.py/home_summary.py).
- Missed: the latest slot that is past grace has no run (or skipped run) at/after it − 5 min; slots
  within 1 h of saving don't count (was 12 h; r2 B1) — for `minutes`, within 2× every.
  Default grace: `minutes` 60, others 30.
- One JS module `vault-schedule.js`: words, the form's schedule fieldset, reading it. Used by the
  computer-job form, the agent-job pages, D19 proposal cards, Jobs list and Home.

## Form

"When" offers: Every day / Some days (7 day toggles) / Every N hours / Every 15 or 30 minutes /
Monthly (day 1–28 + time). Review sentence uses the same words. Editing a job keeps its kind.

## Acceptance checks

1. Helper and site each accept exactly the four kinds with their exact fields, and refuse: 7 days,
   empty days, duplicate/unsorted days, unknown day names, `every` 10, offset ≥ every, `day` 29,
   extra keys, missing tz.
2. `daily` with days runs only on those days (test: Mon–Fri job, Saturday 09:00 not due; Monday due).
3. `monthly` runs on its day at its time; months with fewer days are never an issue (day ≤ 28).
4. `minutes` 15 offset 7 is due at :07 :22 :37 :52 local; after 3 h down it does NOT run a catch-up.
5. `daily`/`monthly`/`every` after downtime run exactly one catch-up (existing rule kept).
6. DST spring-forward: a 02:30 daily job runs at 03:00 that day; fall-back: 01:30 runs once.
   For `minutes`: no slot in the skipped hour; the repeated hour's slots both run (every real 15/30 minutes).
7. Overlap: a computer-job run with exit 75 shows "Skipped: still running", counts as run for
   missed-run purposes, and sends no failure alert; an agent-job run with exit 75 is still a failure.
8. Site `_is_missed` is right for each kind (missed and not-missed cases), incl. a Saturday for a
   Mon–Fri job not being missed, and `minutes` grace 60.
9. Words: the four example phrases above render exactly, on the form review, Jobs list, job card and
   Home "Upcoming".
10. The form creates each kind; editing keeps it; the review sentence matches; D19 proposals with the
   new kinds show and approve.
11. Timeout vs period refused for `minutes` (timeout ≥ every×60).
12. Old jobs (daily/every saved before this) keep working with no change.
