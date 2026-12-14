#!/bin/sh
# Wundervault guided setup for a Linux server (site SPEC-admin-access §5a, D13, D14, D15).
#
# Run by the helper app over SSH as root (sudo sh -s -- STEP ARGS < this file), inside an
# admin access the owner approved. Fixed script: every input is checked against a strict
# pattern before use and never evaluated. Idempotent: running a step again is safe.
#
#   prepare ADMIN_USER EVERYDAY_USER ADMIN_CA_PUB EVERYDAY_PUB EMERGENCY_PUB [logs]
#       Everyday account (no sudo/wheel/docker/adm), its key, the admin home locked (700),
#       the session check and change check installed, the admin key trusted AS A CERTIFICATE
#       AUTHORITY next to (not instead of) whatever already works, the emergency key added,
#       the change-check baseline recorded. Nothing that works today is removed.
#   finalize ADMIN_USER ADMIN_CA_PUB
#       Only after the helper proved a certificate login: the admin key's plain (always-on)
#       line is removed, so it works only inside admin access. Other keys are left alone and
#       reported. The baseline is recorded again.
#   status ADMIN_USER EVERYDAY_USER
#       Read-only self-test lines (PASS/FAIL ...).
#   remove-key USER FINGERPRINT
#       D14 "Remove": take out exactly the authorized_keys line of USER whose change-check
#       fingerprint (first 16 hex of its sha256) is FINGERPRINT. Never the certificate-authority
#       line or the emergency key (that would lock the owner out). The baseline is NOT recorded
#       again, so any other change still shows on the next check.
#   accept
#       D14 "Accept as normal": record the baseline again.
#   allow-jobs EVERYDAY_USER JOBS_CA_PUB COMPUTER_FP
#       SPEC-computer-jobs §4: install the job dispatcher, make ~/wv-export and ~/wv-tasks for the
#       everyday account, and trust one computer's jobs key on the EVERYDAY account only, as a
#       certificate authority for principal wv-job, restricted to the dispatcher. Re-running
#       replaces that computer's line. Never the admin account; never a key setup protects.
#       §1: also makes (or checks) the jobs account wv-jobs and trusts the same line there.
#   stop-jobs EVERYDAY_USER COMPUTER_FP
#       Remove that computer's jobs line from the everyday account and wv-jobs. Nothing else.
#   jobs-here EVERYDAY_USER JOBS_CA_PUB DEVICE_FP
#       SPEC-d18: run by the helper on its OWN device (pairing or --run-jobs). The everyday account
#       is made if missing (no password, no admin groups; an existing one is checked, not changed), then exactly the allow-jobs work for
#       this device's own jobs key, then /etc/wundervault/jobs-here records the account and the SSH port.
#   jobs-here-off EVERYDAY_USER DEVICE_FP
#       stop-jobs for this device on that account and /etc/wundervault/jobs-here removed. The account stays.
#   add-step export NAME PROFILE [FOLDER]
#       SPEC-1.20 C2: a backup the jobs account can ASK for but never runs as root: the producer
#       exports/NAME (PROFILE site-wundervault = this server's wv-backup; folder = a tar of FOLDER), the
#       systemd pair wv-export@NAME (.path watches the request, .service runs wv-export-run as root), the
#       spool /var/lib/wundervault-exports/NAME (ask/ the jobs account may write, out/ it may only read)
#       and the task export-NAME. Needs systemd and allowed jobs; nothing is installed otherwise.
#   add-step task NAME SHA256 SCRIPT_BASE64
#       SPEC-1.20 C3: the owner-approved script as the task NAME (root 755); runs as wv-jobs, no sudo.
#       Its SHA-256 must match; at most 32 KB; it must start with #!.
#       SPEC-1.20 G: the task may bring what it needs, each optional, all checked before anything is installed:
#         code SHA256   the code bundle (tar.gz, at most 512 KB, 16 MB unpacked) the helper sent ahead in $WV_CODE; unpacked
#                       root-owned and read-only to the jobs account in $LIB/code/NAME
#         python PIN... exact pins (name==version, at most 20), wheels only, no unlisted dependencies
#                       (installed --no-deps, then pip check): the card shows the whole environment
#         writes FOLDER an absolute folder at least two deep, outside the system's folders, that the jobs
#                       account may write (an ACL; a new folder without ACLs gets the jobs group instead)
#       The task script is installed last, so a task never runs without its pieces.
#   remove-step task|export NAME
#       C6: takes out what add-step made for that kind and NAME only (a task, or a backup's task, producer
#       and spool). Nothing else. add-step never replaces a different step of the same name: it refuses.
set -eu
umask 077
LIB=/usr/local/lib/wundervault
STATE=/var/lib/wundervault
# That folder is ALSO where the helper app keeps its state when it runs as its own account
# (install-daemon.sh makes it 0700 wundervault). Server state is trusted there only while root owns
# it; otherwise it lives in its own folder, so a step here never takes the helper's folder from it
# and never reads a file the helper's account could have written (SPEC-d18).
if [ -L "$STATE" ] || { [ -e "$STATE" ] && [ "$(stat -c %u -- "$STATE")" != 0 ]; }; then STATE=/var/lib/wundervault-server; fi

die() { echo "FAIL $*"; exit 2; }
ok() { echo "PASS $*"; }
[ "$(id -u)" = 0 ] || die "setup must run as root (sudo)"
[ "$(uname -s)" = Linux ] || die "guided setup supports Linux servers only"

user_ok() { printf '%s' "$1" | grep -Eq '^[a-z_][a-z0-9_-]{0,31}$'; }
key_ok() { printf '%s' "$1" | grep -Eq '^ssh-ed25519 [A-Za-z0-9+/]{68}$'; }
home_of() { getent passwd "$1" | cut -d: -f6; }

step=${1:-}; shift || true

# Every folder above the programs must be root's and closed to others, or a non-root user could
# swap the folder out and have root run their copy (whole-build review r2 F2).
safe_ancestors() {
  _d=$1; _want=${2:-0}
  while :; do
    if [ -e "$_d" ] || [ -L "$_d" ]; then
      [ -L "$_d" ] && return 1
      _m=$(ls -ldn "$_d" | awk '{print $1}'); _o=$(ls -ldn "$_d" | awk '{print $3}')
      [ "$_o" = 0 ] || [ "$_o" = "$_want" ] || return 1
      # Writable by others only with the sticky bit (like /tmp): then no one else can rename
      # what is inside it.
      case $_m in ?????????[tT]*) ;; ?????w*|????????w*) return 1;; esac
    fi
    [ "$_d" = / ] && return 0
    _d=$(dirname "$_d")
  done
}
# The two server-side programs are embedded below, so the helper sends one fixed file.
install_programs() {
  safe_ancestors "$(dirname "$LIB")" || die "a folder above $LIB can be changed by someone other than root; refusing"
  install -d -o root -g root -m 755 "$LIB"
  install -d -o root -g root -m 700 "$STATE"
  cat > "$LIB/wv-admin-session.new" <<'WVSESSION'
#!/bin/sh
# Wundervault admin access: the server's half of the cut-off (SPEC-admin-access D13).
#
# Admin sign-ins use a short-lived SSH certificate signed by the helper app. The certificate
# carries "force-command=/usr/local/lib/wundervault/wv-admin-session <end> [<tag>]", where <end>
# is when the owner's admin access ends (Unix seconds) and <tag> names the helper's signing
# session. The signature covers both, so the agent cannot change them. sshd itself refuses the
# certificate after its valid-before; this script ends the session that is already open at the
# same moment, including one the agent opened with its own ssh client and multiplexed sessions
# started later on that connection.
#
# "end-now <tag>" (whole-build review F1): when the owner ends admin access EARLY (End now, done,
# a revoke), the helper signs one last certificate whose forced command is this mode, and every
# session opened under that tag is ended now instead of at <end>.
#
# Fails closed: if this file is missing or broken, the forced command fails and the admin
# session does not start; if its timer cannot start, the session does not start either.
# The everyday account and the emergency key do not pass through here.
set -u
tag_ok() { case ${1:-} in ''|*[!0-9a-f]*) return 1;; esac; [ ${#1} -le 32 ]; }
# Tags ended early. A connection the agent already holds open (an ssh ControlMaster with no
# command yet) starts every later command through this script, which refuses a marked tag
# (whole-build review r2 F1). Kept for two hours: a certificate lives at most one.
ENDED=${HOME:-/tmp}/.wundervault-ended

if [ "${1:-}" = end-now ]; then
  tag_ok "${2:-}" || { echo "wundervault: no session to end." >&2; exit 2; }
  mkdir -p "$ENDED" 2>/dev/null; chmod 700 "$ENDED" 2>/dev/null
  : > "$ENDED/$2" || { echo "wundervault: could not record the end." >&2; exit 1; }
  find "$ENDED" -type f -mmin +120 -exec rm -f {} + 2>/dev/null
  # The timers of that tag end their sessions on this signal (same account, so allowed);
  # each timer also sees the mark within a second if the signal is missed.
  pkill -USR1 -f "wv-cutoff-$2 " 2>/dev/null
  echo "ended"
  exit 0
fi

end=${1:-}
case $end in ''|*[!0-9]*) echo "wundervault: admin access has no valid end time; refused." >&2; exit 126;; esac
tag=${2:-none}
tag_ok "$tag" || tag=none
if [ "$tag" != none ] && [ -e "$ENDED/$tag" ]; then
  echo "wundervault: admin access was ended; ask your owner to allow it again." >&2
  exit 126
fi
now=$(date +%s)
left=$((end - now))
if [ "$left" -le 0 ]; then
  echo "wundervault: admin access has ended; ask your owner to allow it again." >&2
  exit 126
fi
# sshd made this process the leader of a new session (setsid) for this channel. At the end
# time, kill every process still in that session: the command, an interactive shell and
# whatever they started without detaching. Detached daemons are outside it (spec §6 limits;
# the change check reports new services and scheduled jobs). macOS has no session ids in ps:
# there the timer kills this process and everything descended from it instead.
sid=$(ps -o sid= -p $$ 2>/dev/null | tr -d ' ')
case $sid in ''|*[!0-9]*) sid=;; esac
f=
if [ -n "$sid" ]; then
  # Made HERE, not in the timer: a full or read-only /tmp refuses the session instead of
  # leaving it without a cut-off (whole-build review F3).
  f=$(mktemp 2>/dev/null) || { echo "wundervault: the admin session check could not start; refused." >&2; exit 126; }
fi
# The timer is its own small process. It stops early once nothing else is left in this
# session, so a finished command leaves nothing behind; at the end time (or on end-now) it
# kills the rest.
# shellcheck disable=SC2016
sh -c '
  end=$1; sid=$2; root=$3; f=$4; mark=$5
  [ -n "$f" ] && trap "rm -f \"$f\"" EXIT
  kill_all() {
    if [ -n "$sid" ]; then pkill -KILL -s "$sid"; return; fi
    set -- "$root"; all=$(ps -A -o pid= -o ppid=); grew=1
    while [ "$grew" = 1 ]; do
      grew=0
      for p in $(printf "%s\n" "$all" | awk -v s=" $* " "index(s, \" \" \$2 \" \") && !index(s, \" \" \$1 \" \") {print \$1}"); do
        set -- "$@" "$p"; grew=1
      done
    done
    for p in "$@"; do [ "$p" = "$$" ] || kill -KILL "$p" 2>/dev/null; done
  }
  trap "kill_all; exit 0" USR1
  while [ "$(date +%s)" -lt "$end" ]; do
    if [ -n "$mark" ] && [ -e "$mark" ]; then kill_all; exit 0; fi
    if [ -n "$sid" ]; then
      # A failed write (a full disk) is not "empty": keep watching and cut off at the end.
      if pgrep -s "$sid" > "$f" 2>/dev/null && [ -s "$f" ]; then grep -qvx "$$" "$f" || exit 0; fi
    else
      kill -0 "$root" 2>/dev/null || exit 0
    fi
    sleep 1
  done
  kill_all
' "wv-cutoff-$tag " "$end" "$sid" "$$" "$f" "$( [ "$tag" != none ] && echo "$ENDED/$tag" )" </dev/null >/dev/null 2>&1 &
if [ -n "${SSH_ORIGINAL_COMMAND:-}" ]; then
  exec "${SHELL:-/bin/sh}" -c "$SSH_ORIGINAL_COMMAND"
fi
exec "${SHELL:-/bin/sh}" -l
WVSESSION
  cat > "$LIB/wv-check.new" <<'WVCHECK'
#!/bin/sh
# Wundervault change check (site SPEC-admin-access D14). Root-owned, installed by setup.
#
#   wv-check baseline   record the server as it is now (root only; setup and finalize run it)
#   wv-check report     what is NEW or GONE since the baseline (everyday account, through sudo;
#                       it never prints a key or a secret, only short fingerprints, names
#                       and comments)
#   wv-check health     up time, load, disk and memory (everyday account, through sudo)
#   wv-check keys       every sign-in key's account, fingerprint, comment and protection
#                       (everyday account, through sudo; never prints a key body)
#
# Honest limit: whoever has root can change this program and its baseline too. It catches
# mistakes and careless agents, not a determined one.
set -eu
umask 077
STATE=/var/lib/wundervault
# That folder is ALSO where the helper app keeps its state when it runs as its own account
# (install-daemon.sh makes it 0700 wundervault). Server state is trusted there only while root owns
# it; otherwise it lives in its own folder, so a step here never takes the helper's folder from it
# and never reads a file the helper's account could have written (SPEC-d18).
if [ -L "$STATE" ] || { [ -e "$STATE" ] && [ "$(stat -c %u -- "$STATE")" != 0 ]; }; then STATE=/var/lib/wundervault-server; fi
LIB=/usr/local/lib/wundervault

fp() { sha256sum | cut -c1-16; }
fp_file() { [ -f "$1" ] && sha256sum "$1" | cut -c1-16 || echo none; }

# Read an account's key file AS THAT ACCOUNT, never as root (vault jobs review r1 B2, r2 F1): a
# link to /etc/shadow, made before or swapped in during the read, then simply fails to open. Only
# a plain file is read, with a time limit, so a FIFO cannot hang the check (r3 F2). A link is also
# skipped up front so the list can say so. A file that cannot be read is SAID, never treated as
# empty (r3 B1).
as_user() {
  u=$1; shift
  if command -v runuser >/dev/null 2>&1; then runuser -u "$u" -- "$@"
  elif command -v setpriv >/dev/null 2>&1; then setpriv --reuid="$u" --regid="$(id -g "$u")" --init-groups -- "$@"
  else return 1; fi
}
ak_link() { [ -L "$1/.ssh/authorized_keys" ] || [ -L "$1/.ssh" ]; }
ak_read() {
  as_user "$1" timeout 10 sh -c '[ -f "$1" ] && [ ! -L "$1" ] || exit 3; exec head -c 1048577 -- "$1"' wv-read "$2/.ssh/authorized_keys" 2>/dev/null
}
# A key file too big to be real is reported, not processed line by line (2.5.1 review r27 B1).
too_big() { [ "${#1}" -gt 1048576 ] || [ "$(printf '%s\n' "$1" | wc -l)" -gt 2000 ]; }

# The key body and comment of an authorized_keys line, tab-separated: the field after the key type,
# then every field after that. Quoted option values are dropped first, so a key-type word inside
# command="..." is never taken for the key (r2 F2). Prints NOTAKEY for a line with no key type
# (r1 F1: the last field of a comment-less line is the key body itself).
key_parts() {
  sed -E 's/"([^"\\]|\\.)*"//g' | awk '{ for (i = 1; i <= NF; i++) if ($i ~ /^(ssh-(ed25519|rsa|dss)|ecdsa-sha2-|sk-ssh-|sk-ecdsa-)/) {
           c = ""; for (j = i + 2; j <= NF; j++) c = c (c == "" ? "" : " ") $j; printf "%s\t%s\n", $(i + 1), c; found = 1; exit }
         } END { if (!found) print "NOTAKEY" }'
}

# Key bodies setup installed and protects (r2 B1, r3 F3): a line is protected because it carries
# THAT key, whatever its comment or spacing. Servers set up before this record fall back to the
# comment.
PROTECTED=$STATE/protected-keys
is_protected() {
  if [ -f "$PROTECTED" ]; then [ -n "$1" ] && grep -qxF -- "$1" "$PROTECTED"
  else case $2 in *wundervault-admin-ca*|*wundervault-emergency*) return 0;; esac; return 1; fi
}

snapshot() {
  # Every account that can hold SSH keys: a fingerprint and comment per authorized key line.
  getent passwd | while IFS=: read -r name _ uid _ _ home _; do
    ak_link "$home" && continue
    [ -e "$home/.ssh/authorized_keys" ] || continue
    if ! content=$(ak_read "$name" "$home"); then printf 'key\t%s\tunreadable\t-\n' "$name"; continue; fi
    if too_big "$content"; then printf 'key\t%s\ttoo-large\t-\n' "$name"; continue; fi
    printf '%s\n' "$content" | grep -Ev '^[[:space:]]*(#|$)' | while IFS= read -r line; do
      comment=$(printf '%s' "$line" | awk '{print $NF}' | tr -cd 'A-Za-z0-9@._:-' | cut -c1-60)
      printf 'key\t%s\t%s\t%s\n' "$name" "$(printf '%s' "$line" | fp)" "$comment"
    done
  done
  # uid and primary group too (whole-build review F4): an account moved to uid 0, or to a
  # privileged primary group, keeps its name and shell. Any account at uid 0 is listed.
  getent passwd | awk -F: '$3 >= 1000 || $3 == 0 { print "account\t" $1 "\t" $3 ":" $4 "\t" $7 }'
  for g in sudo wheel docker adm root; do
    members=$(getent group "$g" | cut -d: -f4)
    [ -n "$members" ] && printf '%s\n' "$members" | tr ',' '\n' | sed "s/^/group\t$g\t/"
  done
  for f in /etc/passwd /etc/group /etc/sudoers /etc/sudoers.d/* /etc/ssh/sshd_config /etc/ssh/sshd_config.d/* /etc/crontab /etc/cron.d/* \
           /var/spool/cron/crontabs/* /var/spool/cron/*; do
    [ -f "$f" ] && printf 'file\t%s\t%s\n' "$f" "$(fp_file "$f")"
  done
  for d in /etc/systemd/system; do
    [ -d "$d" ] && find "$d" -maxdepth 2 \( -name '*.service' -o -name '*.timer' \) -type f 2>/dev/null |
      while read -r f; do printf 'unit\t%s\t%s\n' "$f" "$(fp_file "$f")"; done
  done
  for f in "$LIB/wv-admin-session" "$LIB/wv-check"; do printf 'program\t%s\t%s\n' "$f" "$(fp_file "$f")"; done
  admin=$(cat "$STATE/admin_user" 2>/dev/null || true)
  if [ -n "$admin" ]; then
    # Programs the admin account left running on their own (parent is init: a daemon or an
    # orphan). Names only; a new one shows as NEW after admin access.
    # On systemd servers orphans are adopted by the user's own "systemd --user", not PID 1.
    ps -e -o pid=,comm= 2>/dev/null > "$STATE/.ps.$$" || true
    ps -u "$admin" -o ppid=,comm= 2>/dev/null | awk -v psf="$STATE/.ps.$$" '
      BEGIN { while ((getline l < psf) > 0) { split(l, a, " "); name[a[1]] = a[2] } }
      $1 == 1 || name[$1] == "systemd" { print $2 }' | sort -u | sed "s/^/process\t$admin\t/"
    rm -f "$STATE/.ps.$$"
  fi
}

case ${1:-} in
baseline)
  [ "$(id -u)" = 0 ] || { echo "baseline needs root" >&2; exit 2; }
  install -d -o root -g root -m 700 "$STATE"
  snapshot | sort -u > "$STATE/baseline.new"
  mv -f "$STATE/baseline.new" "$STATE/baseline"
  echo "baseline recorded ($(wc -l < "$STATE/baseline") items)"
  ;;
report)
  [ -f "$STATE/baseline" ] || { echo "NO-BASELINE run setup again"; exit 0; }
  now=$(mktemp "$STATE/.now.XXXXXX"); trap 'rm -f "$now"' EXIT
  snapshot | sort -u > "$now"
  comm -13 "$STATE/baseline" "$now" | sed 's/^/NEW\t/'
  comm -23 "$STATE/baseline" "$now" | grep -v '^process' | sed 's/^/GONE\t/' || true
  echo "END"
  ;;
health)
  printf 'uptime\t%s\n' "$(cut -d' ' -f1 /proc/uptime)"
  printf 'load\t%s\n' "$(cut -d' ' -f1-3 /proc/loadavg)"
  df -P / | awk 'NR == 2 { print "disk\t" $5 }'
  awk '/MemTotal/ { t = $2 } /MemAvailable/ { a = $2 } END { printf "memory\t%d%%\n", (t - a) * 100 / t }' /proc/meminfo
  ;;
keys)
  getent passwd | while IFS=: read -r name _ uid _ _ home _; do
    if ak_link "$home"; then printf 'NOTE\tskipped-link\t%s\n' "$name"; continue; fi
    [ -f "$home/.ssh/authorized_keys2" ] && printf 'NOTE\tother-file\t%s\n' "$name"
    [ -e "$home/.ssh/authorized_keys" ] || continue
    if ! content=$(ak_read "$name" "$home"); then printf 'NOTE\tunreadable\t%s\n' "$name"; continue; fi
    if too_big "$content"; then printf 'NOTE\ttoo-large\t%s\n' "$name"; continue; fi
    # Keep the original line, including whitespace: remove-key hashes those exact bytes too.
    printf '%s\n' "$content" | while IFS= read -r line; do
      printf '%s\n' "$line" | grep -Eq '^[[:space:]]*(#|$)' && continue
      parts=$(printf '%s' "$line" | key_parts)
      [ "$parts" = NOTAKEY ] && continue
      blob=${parts%%"$(printf '\t')"*}
      comment=$(printf '%s' "${parts#*"$(printf '\t')"}" | tr -cd 'A-Za-z0-9@._:-' | cut -c1-60)
      kfp=$(printf '%s' "$line" | fp)
      protected=no; is_protected "$blob" "$line" && protected=yes
      printf 'KEY\t%s\t%s\t%s\t%s\n' "$name" "$kfp" "$comment" "$protected"
    done
  done
  # Sign-in keys this list cannot see (r1 B3): a key command, trusted certificate authorities, or
  # key files other than ~/.ssh/authorized_keys.
  if command -v sshd >/dev/null 2>&1; then
    sshd -T 2>/dev/null | awk '
      $1 == "authorizedkeyscommand" && $2 != "none" { print "NOTE\tother-command\t" }
      $1 == "trustedusercakeys" && $2 != "none" { print "NOTE\tca-keys\t" }
      $1 == "authorizedkeysfile" { for (i = 2; i <= NF; i++)
        if ($i != ".ssh/authorized_keys" && $i != ".ssh/authorized_keys2" && $i != "%h/.ssh/authorized_keys") print "NOTE\tother-config\t" }' | sort -u
  fi
  echo "END"
  ;;
*) echo "usage: wv-check baseline | report | health | keys" >&2; exit 2;;
esac
WVCHECK
  for f in wv-admin-session wv-check; do
    chown root:root "$LIB/$f.new"; chmod 755 "$LIB/$f.new"; mv -f "$LIB/$f.new" "$LIB/$f"
  done
}

# The job dispatcher (SPEC-computer-jobs §4), only where jobs are allowed.
install_job_program() {
  safe_ancestors "$(dirname "$LIB")" || die "a folder above $LIB can be changed by someone other than root; refusing"
  install -d -o root -g root -m 755 "$LIB"
  cat > "$LIB/wv-job.new" <<'WVJOB'
#!/bin/sh
# wv-job: the ONLY program a Wundervault job certificate can run (site SPEC-computer-jobs §4).
#
# The everyday account's authorized_keys trusts a computer's jobs key as a certificate authority
# for principal "wv-job", with `restrict` (no pty, no forwarding) and command= this file. sshd
# runs it whatever the client asked for and puts the request in SSH_ORIGINAL_COMMAND, which is
# read here as DATA: a fixed character set, single quotes dropped (the helper quotes each word),
# exactly three words, each checked against its own pattern. Nothing is evaluated.
#
#   fetch-file NAME LIMIT   the newest plain file in ~/wv-export/NAME/ is written to stdout
#   run-task NAME LIMIT     ~/wv-tasks/NAME runs in ~/wv-tasks/NAME.work/ with a clean environment;
#                           as wv-jobs (§1): /etc/wundervault/tasks/wv-jobs/NAME (root-owned) in ~/wv-work/NAME/
#   export-file NAME LIMIT  as wv-jobs only (SPEC-s4): /etc/wundervault/tasks/wv-jobs/export-NAME (root-owned)
#                           runs in ~/wv-work/export-NAME/ and its stdout IS the backup, streamed back.
#   run-task-keys NAME LIMIT  the same, with stand-in keys (SPEC-stand-in-keys): ONE line is read from
#                           stdin, `WV1 lse|web PORT SK [SK…]`, and becomes the task's LSE_* (or WV_API_KEY*) variables. The
#                           stand-ins never appear on a command line (ps is world-readable). A missing or
#                           malformed line: exit 65, the task does not start.
#
# LIMIT is seconds (1-21600): the run is ended HERE when it passes, because the certificate's
# expiry stops new logins only, never a command already running. One run per (type, name) at a
# time: a second one exits 75 at once. It runs as the everyday account, so it can do nothing an
# everyday sign-in could not; what it adds is that a job pass can do ONLY this.
set -u
umask 077
PATH=/usr/local/bin:/usr/bin:/bin
export PATH
refuse() { echo "wv-job: $1" >&2; exit "${2:-64}"; }

cmd=${SSH_ORIGINAL_COMMAND:-}
[ -n "$cmd" ] || refuse "no job named"
[ "${#cmd}" -le 200 ] || refuse "refused"
case $cmd in *[!a-z0-9_\'\ -]*) refuse "refused";; esac
cmd=$(printf '%s' "$cmd" | tr -d "'")
set -f
# shellcheck disable=SC2086
set -- $cmd
set +f
[ $# -eq 3 ] || refuse "refused"
kind=$1; name=$2; limit=$3
case $kind in fetch-file|run-task|run-task-keys|export-file) ;; *) refuse "unknown job type";; esac
printf '%s' "$name" | grep -Eq '^[a-z0-9][a-z0-9_-]{0,47}$' || refuse "bad name"
printf '%s' "$limit" | grep -Eq '^[1-9][0-9]{0,4}$' || refuse "bad time limit"
[ "$limit" -le 21600 ] || refuse "bad time limit"

me=$(id -u)
home=$(getent passwd "$(id -un)" | cut -d: -f6)
[ -n "$home" ] && [ -d "$home" ] || refuse "no home folder" 66
# A folder this account owns and that is not a link.
own_dir() { [ -d "$1" ] && [ ! -L "$1" ] && [ "$(stat -c %u -- "$1")" = "$me" ]; }
command -v flock >/dev/null 2>&1 || refuse "this server has no flock" 69
command -v timeout >/dev/null 2>&1 || refuse "this server has no timeout" 69

# A task root installed for the jobs account: it and every folder above it root-owned, not writable by
# group or others, never a link (SPEC-s1-jobs-account, Astra 1).
root_task() {
  d=$1
  while :; do
    [ -L "$d" ] && refuse "no such task" 66
    [ -e "$d" ] || refuse "no such task" 66
    [ "$(stat -c %u -- "$d")" = 0 ] || refuse "no such task" 66
    case $(stat -c %A -- "$d") in ?????w*|????????w*) refuse "no such task" 66;; esac
    [ "$d" = / ] && break
    d=$(dirname -- "$d")
  done
  [ -f "$1" ] && [ -x "$1" ] || refuse "no such task" 66
}

locks=$home/.wv-job-locks
[ -e "$locks" ] || mkdir -m 700 -- "$locks" || refuse "cannot make the lock folder" 73
own_dir "$locks" || refuse "the lock folder is not this account's" 73
exec 9>>"$locks/$kind-$name.lock" || refuse "cannot open the lock" 73
flock -n 9 || refuse "already running" 75
# The work runs as a CHILD with the lock closed (9>&-): this shell holds the lock until the work
# ends, and nothing the work leaves behind can keep holding it (review r1 B1).

case $kind in
fetch-file)
  base=$home/wv-export
  own_dir "$base" && own_dir "$base/$name" || refuse "no such folder" 66
  # Plain files only (find does not follow links; -type f is false for one), and only names of
  # safe characters, filtered by find itself: a name with a newline in it never reaches the list
  # as a second line (review r1 F1). Newest first.
  file=$(find "$base/$name" -mindepth 1 -maxdepth 1 -type f -user "$me" ! -name '*[!A-Za-z0-9._-]*' \
    -printf '%T@ %f\n' 2>/dev/null | grep -E '^[0-9.]+ [A-Za-z0-9._-]{1,200}$' | sort -rn | head -n 1 | cut -d' ' -f2-)
  [ -n "$file" ] || refuse "the folder has no file to bring back" 66
  dir=$(readlink -f -- "$base/$name") || refuse "no such folder" 66
  # Open it FIRST, then check what was opened (review r1 F2): a link swapped in after the checks
  # above would make the opened file resolve somewhere else, and is refused.
  exec 3<"$dir/$file" || refuse "the file changed; try again" 66
  [ "$(readlink "/proc/$$/fd/3")" = "$dir/$file" ] && [ -f "/proc/$$/fd/3" ] || refuse "the file changed; try again" 66
  echo "wv-job: bringing back $file" >&2
  # The file's age, for the helper's stale check (SPEC-s4).
  echo "wv-job: file-mtime $(stat -L -c %Y "/proc/$$/fd/3")" >&2
  timeout -k 30 "$limit" cat <&3 9>&-
  exit $?
  ;;
export-file)
  # SPEC-s4: a backup made by a task root installed, streamed straight back; nothing is kept here by us.
  [ "$(id -un)" = wv-jobs ] || refuse "backups run only as the jobs account" 77
  task=/etc/wundervault/tasks/wv-jobs/export-$name
  root_task "$task"
  base=$home/wv-work
  own_dir "$base" || refuse "no work folder" 66
  work=$base/export-$name
  [ -e "$work" ] || mkdir -m 700 -- "$work" || refuse "cannot make the work folder" 73
  own_dir "$work" || refuse "the work folder is not this account's" 73
  cd "$work" || refuse "cannot enter the work folder" 73
  timeout -k 30 "$limit" env -i HOME="$home" USER="$(id -un)" LOGNAME="$(id -un)" \
    PATH="$PATH" LANG=C.UTF-8 "$task" </dev/null 9>&-
  exit $?
  ;;
run-task|run-task-keys)
  # Stand-in keys first, before anything else is looked at: the helper sends one line and closes.
  kvs=
  if [ "$kind" = run-task-keys ]; then
    line=$(timeout 10 head -c 600) || refuse "no stand-in keys" 65
    [ "${#line}" -le 512 ] || refuse "bad stand-in keys" 65
    nl='
'
    case $line in *"$nl"*) refuse "bad stand-in keys" 65;; esac
    printf '%s' "$line" | grep -Eqx 'WV1 (lse|web) [1-9][0-9]{3,4}( wvsk_[A-Za-z0-9_-]{43}){1,4}' || refuse "bad stand-in keys" 65
    set -f
    # shellcheck disable=SC2086
    set -- $line
    set +f
    prof=$2; port=$3
    [ "$port" -ge 1024 ] && [ "$port" -le 65535 ] || refuse "bad stand-in keys" 65
    url=http://127.0.0.1:$port
    shift 3
    # SPEC-1.20 G2: web = one website the owner approved; its keys are WV_API_KEY, WV_API_KEY_2…
    if [ "$prof" = web ]; then kvs="WV_STANDIN_URL=$url"; kn=WV_API_KEY
    else kvs="WV_STANDIN_URL=$url${nl}LSE_DATA_URL=$url${nl}LSE_VAULT_URL=$url/vault"; kn=LSE_API_KEY; fi
    n=1
    for sk in "$@"; do
      if [ "$n" = 1 ]; then kvs="$kvs${nl}$kn=$sk"; else kvs="$kvs${nl}${kn}_$n=$sk"; fi
      n=$((n + 1))
    done
  fi
  if [ "$(id -un)" = wv-jobs ]; then
    # §1: the jobs account runs only tasks root installed (SPEC-s1-jobs-account): the task and every
    # folder above it root-owned, not writable by group or others, never a link. A task in its own home
    # is never run: anything this account can write, a job running as it could change (Astra 1).
    task=/etc/wundervault/tasks/wv-jobs/$name
    root_task "$task"
    base=$home/wv-work
    own_dir "$base" || refuse "no work folder" 66
    work=$base/$name
  else
  base=$home/wv-tasks
  own_dir "$base" || refuse "no tasks folder" 66
  task=$base/$name
  [ -f "$task" ] && [ ! -L "$task" ] && [ -x "$task" ] && [ "$(stat -c %u -- "$task")" = "$me" ] || refuse "no such task" 66
  work=$base/$name.work
  fi
  [ -e "$work" ] || mkdir -m 700 -- "$work" || refuse "cannot make the work folder" 73
  own_dir "$work" || refuse "the work folder is not this account's" 73
  cd "$work" || refuse "cannot enter the work folder" 73
  # A task is this account's own program: swapping it needs this account, which could run anything
  # anyway, so there is nothing to gain from a race here (review r1 F2, by design).
  if [ -z "$kvs" ]; then
    timeout -k 30 "$limit" env -i HOME="$home" USER="$(id -un)" LOGNAME="$(id -un)" \
      PATH="$PATH" LANG=C.UTF-8 "$task" </dev/null 9>&-
    exit $?
  fi
  # The stand-ins reach the task through file descriptor 3 (a here-document), read by a fixed inner
  # script: never through any process's arguments, which every account on the machine can list.
  timeout -k 30 "$limit" env -i HOME="$home" USER="$(id -un)" LOGNAME="$(id -un)" \
    PATH="$PATH" LANG=C.UTF-8 /bin/sh -c 'while IFS= read -r kv <&3; do export "$kv"; done; exec 3<&-; exec "$0"' \
    "$task" </dev/null 9>&- 3<<WVKEYS
$kvs
WVKEYS
  exit $?
  ;;
esac
WVJOB
  chown root:root "$LIB/wv-job.new"; chmod 755 "$LIB/wv-job.new"; mv -f "$LIB/wv-job.new" "$LIB/wv-job"
}
# What changed since the last check is said first (NOTE lines, kept on the server), then the
# server as it is now becomes normal: a jobs step must never hide an earlier change unseen.
report_then_baseline() {
  if [ -f "$STATE/baseline" ] && [ -x "$LIB/wv-check" ]; then
    drift=$("$LIB/wv-check" report 2>/dev/null | grep -E '^(NEW|GONE)' | tr '\t' ' ')
    if [ -n "$drift" ]; then
      n=$(printf '%s\n' "$drift" | wc -l | tr -d ' ')
      kept="$STATE/changes-before-jobs-$(date -u +%Y%m%dT%H%M%SZ).txt"
      printf '%s\n' "$drift" > "$kept"; chmod 600 "$kept"
      echo "NOTE $n change(s) since the last check, now recorded as normal; review them:"
      printf '%s\n' "$drift" | head -n 15 | sed 's/^/NOTE changed: /'
      [ "$n" -gt 15 ] && echo "NOTE and $((n - 15)) more: the whole list is in $kept on the server (root only)"
    fi
    "$LIB/wv-check" baseline >/dev/null
  fi
}
fp_ok() { printf '%s' "$1" | grep -Eq '^[0-9A-Z]{4}(-[0-9A-Z]{4}){3}$'; }
everyday_ok() {
  getent passwd "$1" >/dev/null || die "everyday account $1 does not exist; set up everyday access first"
  [ -f "$STATE/admin_user" ] && [ "$(cat "$STATE/admin_user")" = "$1" ] && die "that is the admin account; jobs run on the everyday account only"
  [ "$1" = root ] && die "jobs never run as root"
  for g in sudo wheel docker adm root lxd libvirt; do
    if id -nG "$1" | tr ' ' '\n' | grep -qx "$g"; then die "$1 is in group $g; jobs need an account without admin groups"; fi
  done
}
# Drop every line of FILE (as OWNER) whose LAST field is exactly TAG; sets $gone to how many went.
# Not run in $( ): a die inside must end the script with its FAIL line, not vanish into a variable.
ak_drop_tag() {
  file=$1; tag=$2; owner=$3
  ak_link "$file" && die "$file is a link; refusing to touch it"
  src=$(work); out=$(work)
  ak_take "$owner" "$file" "$src" || { rm -f "$src" "$out"; die "could not read $file as $owner"; }
  awk -v tag="$tag" '$NF != tag' "$src" > "$out"
  gone=$(awk -v tag="$tag" '$NF == tag' "$src" | wc -l | tr -d ' ')
  if [ "$gone" -gt 0 ]; then
    ak_unchanged "$owner" "$file" "$src" || { rm -f "$src" "$out"; exit 2; }
    ak_write "$owner" "$file" < "$out" || { rm -f "$src" "$out"; die "could not write $file as $owner"; }
  fi
  rm -f "$src" "$out"
}

# Replace or add one exact line in a root-written copy, then move it into place.
ak_file() { echo "$(home_of "$1")/.ssh/authorized_keys"; }
# Every read AND write of an account's key file runs AS THAT ACCOUNT (vault jobs review r2 F1,
# r3 F1). Root only checks and decides; it never opens, creates, chowns or chmods anything in a
# folder the account can change, so a link swapped in there reaches only what the account could
# already change itself. Root's own working copies live in $STATE (root only).
as_user() {
  u=$1; shift
  if command -v runuser >/dev/null 2>&1; then runuser -u "$u" -- "$@"
  elif command -v setpriv >/dev/null 2>&1; then setpriv --reuid="$u" --regid="$(id -g "$u")" --init-groups -- "$@"
  else die "this server has neither runuser nor setpriv"; fi
}
ak_link() { [ -L "$1" ] || [ -L "$(dirname "$1")" ]; }
# Prints the file (empty when there is none yet); fails on a FIFO, a link, or a read error.
ak_read() {
  as_user "$1" timeout 10 sh -c '[ -e "$1" ] || exit 0; [ -f "$1" ] && [ ! -L "$1" ] || exit 3; exec head -c 1048577 -- "$1"' wv-read "$2"
}
# Read into a root-only working copy; refuse a file over 1 MB (no real key file is that big).
ak_take() {
  ak_read "$1" "$2" > "$3" || return 1
  [ "$(wc -c < "$3")" -le 1048576 ] || { echo "FAIL $2 is over 1 MB; refusing to work on it"; return 1; }
}
# Before writing back: the file must still be what was read, so an edit made meanwhile by another
# tool is not lost (2.5.1 review r27 B2; a change in the last instant before the write still can be).
ak_unchanged() {
  c=$(work); ak_read "$1" "$2" > "$c" || { rm -f "$c"; return 1; }
  if cmp -s "$c" "$3"; then rm -f "$c"; return 0; fi
  rm -f "$c"; echo "FAIL $2 changed while this was working; nothing was changed, run it again"; return 1
}
# Replace the file with stdin: made beside it and moved into place, all by the account.
ak_write() {
  as_user "$1" sh -c 'set -e; umask 077; d=$(dirname "$1"); mkdir -p "$d"; chmod 700 "$d" 2>/dev/null || true
    t=$(mktemp "$d/.wv-ak.XXXXXX"); cat > "$t"; chmod 600 "$t"; mv -f "$t" "$1"' wv-write "$2"
}
work() { install -d -o root -g root -m 700 "$STATE"; mktemp "$STATE/.ak.XXXXXX"; }
# The key body of a line (the field after its key type, quoted option values ignored), or nothing.
key_blob() {
  sed -E 's/"([^"\\]|\\.)*"//g' | awk '{ for (i = 1; i <= NF; i++) if ($i ~ /^(ssh-(ed25519|rsa|dss)|ecdsa-sha2-|sk-ssh-|sk-ecdsa-)/) { print $(i + 1); exit } }'
}
# Key bodies setup installed and protects (review r2 B1, r3 F3): protected because a line carries
# THAT key, whatever its comment or spacing; never by comment, which anyone can copy.
protect() {
  w=$(work)
  { [ -f "$STATE/protected-keys" ] && cat "$STATE/protected-keys"; printf '%s\n' "$1" | cut -d' ' -f2; } | sort -u > "$w"
  mv -f "$w" "$STATE/protected-keys"
}
ak_add() {
  file=$1; line=$2; owner=$3
  ak_link "$file" && die "$file is a link; refusing to touch it"
  w=$(work); orig=$(work)
  ak_take "$owner" "$file" "$orig" || { rm -f "$w" "$orig"; die "could not read $file as $owner"; }
  if grep -Fqx -- "$line" "$orig"; then rm -f "$w" "$orig"; return 0; fi
  cat "$orig" > "$w"
  [ -s "$w" ] && [ -n "$(tail -c1 "$w")" ] && echo >> "$w"
  printf '%s\n' "$line" >> "$w"
  ak_unchanged "$owner" "$file" "$orig" || { rm -f "$w" "$orig"; exit 2; }
  ak_write "$owner" "$file" < "$w" || { rm -f "$w" "$orig"; die "could not write $file as $owner"; }
  rm -f "$w" "$orig"
}

# §1 (SPEC-s1-jobs-account): the jobs account. Agents never sign in to it; only job passes do.
JOBS=wv-jobs
TASKS=/etc/wundervault/tasks/$JOBS
# Every line of FILE is a Wundervault jobs line (tag wundervault-jobs-ca:<fp>, the fixed options), or none.
jobs_lines_only() {
  awk -v lib="$LIB" '
    /^[[:space:]]*$/ || /^[[:space:]]*#/ { next }
    {
      tag = $NF
      if (tag !~ /^wundervault-jobs-ca:[0-9A-Z]{4}(-[0-9A-Z]{4}){3}$/) bad = 1
      want = "cert-authority,principals=\"wv-job\",restrict,command=\"" lib "/wv-job\""
      if ($1 != want || $2 != "ssh-ed25519" || NF != 4) bad = 1
    }
    END { exit bad }' "$1"
}
# The SSH server lets USER in (AllowUsers/AllowGroups/DenyUsers/DenyGroups), as far as sshd -T says.
sshd_admits() {
  u=$1; bin=$(command -v sshd 2>/dev/null || echo /usr/sbin/sshd)
  conf=$("$bin" -T -C "user=$u,host=localhost,addr=127.0.0.1" 2>/dev/null) || { echo "NOTE could not read the SSH server's settings to check that $u can sign in"; return 0; }
  groups=$(id -nG "$u" 2>/dev/null)
  in_list() { # NAME PATTERNS...: NAME matches one pattern (user@host patterns: the user part)
    _n=$1; shift
    for _p in "$@"; do
      case $_p in *@*) case $_n in ${_p%%@*}) HOSTRULE=1;; esac;; esac
      _p=${_p%%@*}; case $_n in $_p) return 0;; esac
    done; return 1
  }
  HOSTRULE=
  any_group() { _l=$1; for _g in $groups; do set -f; set -- $_l; set +f; in_list "$_g" "$@" && return 0; done; return 1; }
  v() { printf '%s\n' "$conf" | awk -v k="$1" '$1 == k { $1 = ""; print }' | tr '\n' ' '; }
  du=$(v denyusers); dg=$(v denygroups); au=$(v allowusers); ag=$(v allowgroups)
  # A deny rule with an address shuts wv-jobs out only from there: said below, not judged.
  case " $du " in *"$u@"*) HOSTRULE=1;; esac
  du=$(set -f; for _p in $du; do case $_p in *@*) ;; *) printf "%s " "$_p";; esac; done)
  set -f
  # shellcheck disable=SC2086
  if [ -n "${du# }" ] && in_list "$u" $du; then set +f; return 1; fi
  set +f
  if [ -n "${dg# }" ] && any_group "$dg"; then return 1; fi
  set -f
  # shellcheck disable=SC2086
  if [ -n "${au# }" ] && ! in_list "$u" $au; then set +f; return 1; fi
  set +f
  if [ -n "${ag# }" ] && ! any_group "$ag"; then return 1; fi
  # A rule naming wv-jobs with an address (review s1 r1 F2): which address the jobs come from is not
  # known here, so it is said, not judged.
  [ -n "$HOSTRULE" ] && echo "NOTE the SSH server lets $u in only from certain addresses; the computer running jobs must connect from one of them"
  # Match blocks can say otherwise for other addresses (review s1 r2 F3): said, not judged.
  if cat /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null | grep -Eqi '^[[:space:]]*match[[:space:]]'; then
    echo "NOTE the SSH server has Match rules; make sure they let $u in from the computer running jobs"
  fi
  # Other ways in than its own key file (review s1 r2 B2): agents must not hold one of them.
  for _k in authorizedkeyscommand trustedusercakeys authorizedprincipalsfile authorizedprincipalscommand; do
    _v=$(v "$_k" | tr -d ' ')
    case $_v in ''|none) ;; *) echo "NOTE the SSH server also lets accounts in through $_k; make sure it gives agents nothing for $u";; esac
  done
  return 0
}
jobs_account() {
  if ! getent passwd "$JOBS" >/dev/null; then
    # An empty skeleton (review s1 r1 F1): nothing from /etc/skel, which could hold someone's keys.
    install -d -o root -g root -m 700 "$STATE"
    sk=$(mktemp -d "$STATE/.skel.XXXXXX")
    useradd -m -k "$sk" -s /bin/sh -c "Wundervault jobs (agents can't sign in)" "$JOBS" || { rmdir "$sk"; die "could not make the account $JOBS"; }
    rmdir "$sk"
    ok "made the jobs account $JOBS (no password, no admin groups)"
  fi
  # Made just now or there before: the same checks either way, and an existing one is never changed
  # (its keys and password are not ours to touch).
  {
    [ "$(id -u "$JOBS")" != 0 ] || die "$JOBS has user id 0; refusing"
    # Its own user id (review s1 r1 B2): an account sharing it could read everything it can.
    [ "$(getent passwd | awk -F: -v u="$(id -u "$JOBS")" '$3 == u' | wc -l | tr -d ' ')" = 1 ] \
      || die "another account has the same user id as $JOBS; refusing"
    # A shell sshd can run the dispatcher with (review s1 r1 B1; a nologin shell stops it).
    jsh=$(getent passwd "$JOBS" | cut -d: -f7)
    case $jsh in */nologin|*/false|'') die "$JOBS's shell ($jsh) can't run jobs; it needs /bin/sh";; esac
    [ -x "$jsh" ] || die "$JOBS's shell ($jsh) does not exist"
    [ -f "$STATE/admin_user" ] && [ "$(cat "$STATE/admin_user")" = "$JOBS" ] && die "$JOBS is the admin account; refusing"
    for g in sudo wheel docker adm root lxd libvirt; do
      if id -nG "$JOBS" | tr ' ' '\n' | grep -qx "$g"; then die "$JOBS is in group $g; the jobs account must have no admin groups"; fi
    done
    # A sudo rule naming it directly, or through some other group (review s1 r2 B1).
    if command -v sudo >/dev/null 2>&1 && sudo -n -l -U "$JOBS" 2>/dev/null | grep -qi 'may run'; then
      die "$JOBS may run commands with sudo; the jobs account must have none"
    fi
    pw=$(getent shadow "$JOBS" 2>/dev/null | cut -d: -f2)
    case $pw in ''|'!'*|'*'*) ;; *) die "$JOBS has a password; the jobs account must have none";; esac
    w=$(work); ak_take "$JOBS" "$(ak_file "$JOBS")" "$w" || { rm -f "$w"; die "could not read $JOBS's keys"; }
    jobs_lines_only "$w" || { rm -f "$w"; die "$JOBS has sign-in keys that are not Wundervault job lines; remove them first"; }
    rm -f "$w"
    # sshd also reads authorized_keys2 by default.
    w=$(work); ak_take "$JOBS" "$(home_of "$JOBS")/.ssh/authorized_keys2" "$w" || { rm -f "$w"; die "could not read $JOBS's keys"; }
    [ -s "$w" ] && { rm -f "$w"; die "$JOBS has an authorized_keys2 file; remove it first"; }
    rm -f "$w"
  }
  jhome=$(home_of "$JOBS"); [ -d "$jhome" ] && [ ! -L "$jhome" ] || die "$JOBS has no home folder"
  [ "$(stat -c %u -- "$jhome")" = "$(id -u "$JOBS")" ] || die "$JOBS's home belongs to someone else"
  chmod 700 "$jhome"
  as_user "$JOBS" sh -c 'set -e; umask 077; cd "$1"; for d in wv-export wv-import wv-work; do [ -L "$d" ] && exit 3; [ -d "$d" ] || mkdir -m 700 "$d"; chmod 700 "$d"; done' wv-dirs "$jhome" \
    || die "could not make ~/wv-export, ~/wv-import and ~/wv-work for $JOBS"
  safe_ancestors /etc/wundervault || die "/etc/wundervault can be changed by someone other than root; refusing"
  # Checked BEFORE install -d, which follows a link and would change its target (review s1 r2 F1).
  for _p in /etc/wundervault /etc/wundervault/tasks "$TASKS"; do
    [ -L "$_p" ] && die "$_p is a link; refusing"
  done
  install -d -o root -g root -m 755 /etc/wundervault /etc/wundervault/tasks "$TASKS"
  # install -d follows a link already there (review s1 r1 F3): the whole path must be root's own folders.
  safe_ancestors "$TASKS" && [ ! -L /etc/wundervault/tasks ] && [ ! -L "$TASKS" ] \
    || die "$TASKS is a link or can be changed by someone other than root; refusing"
  ok "the jobs account $JOBS is ready: its tasks live in $TASKS (root only can change them)"
  sshd_admits "$JOBS" || die "the SSH server's AllowUsers/AllowGroups/DenyUsers/DenyGroups keep $JOBS out; add it there, then run this again"
}

EXPORTS=/var/lib/wundervault-exports
step_name_ok() { printf '%s' "$1" | grep -Eqx '[a-z0-9][a-z0-9_-]{0,47}'; }
# Jobs allowed first: the jobs account and its tasks folder exist and are root's alone (SPEC-1.20 C).
steps_ready() {
  getent passwd "$JOBS" >/dev/null || die "jobs aren't allowed on this server yet; allow them first"
  [ -d "$TASKS" ] && [ ! -L "$TASKS" ] && safe_ancestors "$TASKS" || die "$TASKS is missing or not root's alone; allow jobs first"
  [ -x "$LIB/wv-job" ] || die "the job dispatcher isn't installed; allow jobs first"
}
# Copy file $2 to $1 as root with mode $3, atomically; never through a link.
put_root() {
  [ -L "$1" ] && die "$1 is a link; refusing"
  _t=$(mktemp "$(dirname "$1")/.wvstep.XXXXXX") || die "could not write $1"
  cat "$2" > "$_t"; chown root:root "$_t"; chmod "$3" "$_t"; mv -f "$_t" "$1"
}
add_export() {
  name=$1; profile=$2; folder=${3:-}
  command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ] || die "this server doesn't run systemd, which backups ask through; nothing was installed"
  command -v runuser >/dev/null 2>&1 || command -v setpriv >/dev/null 2>&1 || die "this server has neither runuser nor setpriv; nothing was installed"
  install -d -o root -g root -m 700 "$STATE"
  w=$(mktemp "$STATE/.prod.XXXXXX")
  case $profile in
    site-wundervault)
      [ -z "$folder" ] || { rm -f -- "${w:?}"; die "arguments"; }
      [ -f "$LIB/wv-backup" ] && [ ! -L "$LIB/wv-backup" ] && [ "$(stat -c %u -- "$LIB/wv-backup")" = 0 ] \
        || { rm -f -- "${w:?}"; die "this server has no Wundervault site backup ($LIB/wv-backup); nothing was installed"; }
      printf '#!/bin/sh\n# Wundervault site backup (add-step export %s site-wundervault)\nexec %s\n' "$name" "$LIB/wv-backup" > "$w";;
    folder)
      # Absolute, plain characters, no "..", an existing folder that isn't a link, not / itself: tarred as root.
      if ! printf '%s' "$folder" | grep -Eqx '/[A-Za-z0-9._/-]{1,255}' || printf '%s' "$folder" | grep -Eq '(^|/)\.{1,2}(/|$)' || printf '%s' "$folder" | grep -q '//' \
          || [ ! -d "$folder" ] || [ -L "$folder" ] || [ "$folder" = / ]; then
        rm -f -- "${w:?}"; die "the folder must be an existing absolute folder path (not / itself)"
      fi
      printf "#!/bin/sh\n# Wundervault folder backup (add-step export %s folder)\nexec tar -C '%s' -czf - .\n" "$name" "$folder" > "$w";;
    *) rm -f -- "${w:?}"; die "unknown backup kind";;
  esac
  for _p in "$LIB/exports" "$EXPORTS" "$EXPORTS/$name" "$EXPORTS/$name/ask" "$EXPORTS/$name/out"; do
    [ -L "$_p" ] && { rm -f -- "${w:?}"; die "$_p is a link; refusing"; }
  done
  # Review 1.20 r1 F6: a backup step of this name made some other way (or for another folder) is never replaced.
  if [ -e "$TASKS/export-$name" ] || [ -L "$TASKS/export-$name" ]; then
    if [ ! -f "$LIB/exports/$name" ] || [ -L "$LIB/exports/$name" ] || ! cmp -s "$w" "$LIB/exports/$name"; then
      rm -f -- "${w:?}"; die "a different backup step named $name is already on this server; take it out first"
    fi
  fi
  install -d -o root -g root -m 755 "$LIB/exports"
  put_root "$LIB/exports/$name" "$w" 755
  cat > "$w" <<'WVEXPORTRUN'
#!/bin/sh
# wv-export-run NAME: run by root (systemd wv-export@NAME.service) when the jobs account asks for a
# backup (SPEC-1.20 C2). The jobs account never gets root: it can only drop a request in ask/ and
# read the finished copy in out/. What root runs is fixed by the admin, in exports/NAME.
# The request's only content is a token, read AS the jobs account (never as root), echoed back in
# out/result so the task knows the copy is the one it asked for.
set -u
umask 027
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH
name=${1:-}
printf '%s' "$name" | grep -Eqx '[a-z0-9][a-z0-9_-]{0,47}' || { echo "wv-export-run: bad name" >&2; exit 64; }
LIB=/usr/local/lib/wundervault
D=/var/lib/wundervault-exports/$name
prog=$LIB/exports/$name
req=$D/ask/request
[ -d "$D/ask" ] && [ -d "$D/out" ] && [ ! -L "$D/ask" ] && [ ! -L "$D/out" ] || { echo "wv-export-run: $name is not set up" >&2; exit 66; }
[ -f "$prog" ] && [ ! -L "$prog" ] && [ "$(stat -c %u -- "$prog")" = 0 ] || { echo "wv-export-run: no producer for $name" >&2; exit 66; }
# The task collected its copy (it left ask/done): delete it. A separate file from the request, so a new
# run's request is never taken for this (review 1.20 r2 F2).
if [ -e "$D/ask/done" ] || [ -L "$D/ask/done" ]; then
  rm -f -- "${D:?}/ask/done" "${D:?}/out/backup" "${D:?}/out/result"
fi
token=; asked=
if [ -e "$req" ] || [ -L "$req" ]; then
  asked=1
  if command -v runuser >/dev/null 2>&1; then
    token=$(runuser -u wv-jobs -- head -c 64 -- "$req" 2>/dev/null || true)
  else
    token=$(setpriv --reuid=wv-jobs --regid=wv-jobs --init-groups head -c 64 -- "$req" 2>/dev/null || true)
  fi
  rm -f -- "${req:?}"
fi
[ -n "$asked" ] || exit 0   # no request: only a collected copy to delete
printf '%s' "$token" | grep -Eqx '[A-Za-z0-9]{16,64}' || token=none
# A copy nobody collected (its job was ended) is not kept for the next one either.
rm -f -- "${D:?}/out/backup"
# Root writes only in out/, which the jobs account can read but never change.
tmp=$(mktemp "$D/out/.backup.XXXXXX") || exit 73
started=$(date +%s)
if "$prog" > "$tmp" 2>/dev/null; then
  chgrp wv-jobs -- "$tmp"; chmod 640 -- "$tmp"; mv -f -- "$tmp" "$D/out/backup"
  r="ok $token $started $(date +%s)"
else
  code=$?; rm -f -- "${tmp:?}"; r="failed $token $started $code"
fi
w=$(mktemp "$D/out/.result.XXXXXX") || exit 73
printf '%s\n' "$r" > "$w"; chgrp wv-jobs -- "$w"; chmod 640 -- "$w"; mv -f -- "$w" "$D/out/result"
WVEXPORTRUN
  put_root "$LIB/wv-export-run" "$w" 755
  install -d -o root -g root -m 755 "$EXPORTS" "$EXPORTS/$name"
  # ask/: the jobs account drops a request (sticky). out/: root writes, the jobs account only reads.
  install -d -o root -g "$JOBS" -m 1770 "$EXPORTS/$name/ask"
  install -d -o root -g "$JOBS" -m 750 "$EXPORTS/$name/out"
  printf '[Unit]\nDescription=Wundervault backup request %%i\n\n[Path]\nPathExists=%s/%%i/ask/request\nPathExists=%s/%%i/ask/done\nUnit=wv-export@%%i.service\n\n[Install]\nWantedBy=multi-user.target\n' "$EXPORTS" "$EXPORTS" > "$w"
  put_root /etc/systemd/system/wv-export@.path "$w" 644
  printf '[Unit]\nDescription=Wundervault backup %%i (asked for by the jobs account)\n\n[Service]\nType=oneshot\nTimeoutStartSec=21600\nExecStart=%s/wv-export-run %%i\n' "$LIB" > "$w"
  put_root /etc/systemd/system/wv-export@.service "$w" 644
  # The path unit first (review 1.20 r2 B3): if it can't run, no task is installed that would wait forever.
  systemctl daemon-reload
  systemctl enable --now "wv-export@$name.path" >/dev/null 2>&1 || { rm -f -- "${w:?}"; die "could not start wv-export@$name.path; the job's task was not installed"; }
  cat > "$w" <<WVEXPORTTASK
#!/bin/sh
# Wundervault backup step $name (add-step export): asks root for the copy, waits, streams it.
# The job's own time limit ends the wait.
set -u
D=$EXPORTS/$name
token=\$(tr -dc A-Za-z0-9 < /dev/urandom | head -c 32)
printf '%s' "\$token" > "\$D/ask/request" || { echo "could not ask for the backup" >&2; exit 73; }
while :; do
  if [ -r "\$D/out/result" ]; then
    set -- \$(cat "\$D/out/result")
    if [ "\${2:-}" = "\$token" ]; then
      [ "\$1" = ok ] || { echo "the backup failed on the server (code \${4:-?})" >&2; exit 70; }
      cat "\$D/out/backup"; rc=\$?
      # Collected: root deletes the copy now, so it never waits on the server for anyone else (review 1.20 r1 B2).
      : > "\$D/ask/done" 2>/dev/null
      exit \$rc
    fi
  fi
  sleep 2
done
WVEXPORTTASK
  put_root "$TASKS/export-$name" "$w" 755
  rm -f -- "${w:?}"
  ok "backup step $name installed: the jobs account can ask for it, never run it as root"
}
CODE_MAX=524288
pin_ok() { printf '%s' "$1" | grep -Eqx '[A-Za-z0-9][A-Za-z0-9._-]{0,99}==[A-Za-z0-9][A-Za-z0-9.+!-]{0,49}'; }
# SPEC-1.20 G8: a folder the jobs account may write. Never a system folder, a home, the vault's own, or a link.
writes_ok() {
  printf '%s' "$1" | grep -Eqx '/[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)+' || return 1
  printf '%s' "$1" | grep -Eq '(^|/)\.{1,2}(/|$)' && return 1
  case $1 in
    /bin/*|/boot/*|/dev/*|/etc/*|/home/*|/lib/*|/lib32/*|/lib64/*|/libx32/*|/proc/*|/root/*|/run/*|/sbin/*|/sys/*|/usr/*|/var/*|/snap/*) return 1;;
  esac
  return 0
}
code_sum() { [ -f "$LIB/code/.$1.sha256" ] && cat "$LIB/code/.$1.sha256"; }
# Checks only: the bundle is the approved one and holds only plain files and folders with plain names.
check_code() {
  name=$1; sum=$2; f=${WV_CODE:-}
  [ -n "$f" ] && [ -f "$f" ] && [ ! -L "$f" ] || die "the code bundle didn't arrive; nothing was installed"
  [ "$(wc -c < "$f")" -le "$CODE_MAX" ] || die "the code bundle is over 512 KB; nothing was installed"
  [ "$(sha256sum "$f" | cut -d' ' -f1)" = "$sum" ] || die "the code bundle isn't the one you approved (its fingerprint differs); nothing was installed"
  if [ -e "$LIB/code/$name" ] || [ -L "$LIB/code/$name" ]; then
    [ -d "$LIB/code/$name" ] && [ ! -L "$LIB/code/$name" ] && [ "$(code_sum "$name")" = "$sum" ] && return 0
    die "different code named $name is already on this server; take the step out first"
  fi
  tar --version 2>/dev/null | head -1 | grep -q 'GNU tar' || die "this server's tar isn't GNU tar, which code bundles need; nothing was installed"
  _l=$(tar -tvzf "$f" 2>/dev/null) || die "the code bundle isn't a readable tar.gz; nothing was installed"
  [ "$(printf '%s\n' "$_l" | wc -l)" -le 2000 ] || die "the code bundle has over 2000 files; nothing was installed"
  printf '%s\n' "$_l" | grep -Eqv '^[-d]' && die "the code bundle holds a link or a special file; nothing was installed"
  printf '%s\n' "$_l" | grep -Eq ' (->|link to) ' && die "the code bundle holds a link; nothing was installed"
  [ "$(printf '%s\n' "$_l" | awk '{t += $3} END {print t + 0}')" -le 16777216 ] || die "the code bundle unpacks to over 16 MB; nothing was installed"
  # Each name printed when it is bad (a loop's status would be its last test's, not a verdict).
  _bad=$(tar -tzf "$f" | while IFS= read -r _n; do
    _n=${_n#./}; _n=${_n%/}
    [ -z "$_n" ] && continue
    if ! printf '%s' "$_n" | grep -Eqx '[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*' || printf '%s' "$_n" | grep -Eq '(^|/)\.{1,2}(/|$)'; then echo bad; fi
  done)
  [ -z "$_bad" ] || die "the code bundle holds a name that isn't a plain relative path; nothing was installed"
  return 0
}
install_code() {
  name=$1; sum=$2; f=$WV_CODE
  if [ -d "$LIB/code/$name" ] && [ "$(code_sum "$name")" = "$sum" ]; then ok "code $name is already installed (the same bundle)"; return 0; fi
  [ -L "$LIB/code" ] && die "$LIB/code is a link; refusing"
  install -d -o root -g root -m 755 "$LIB/code"
  _d=$(mktemp -d "$LIB/code/.new.XXXXXX") || die "could not unpack the code"
  tar -xzf "$f" -C "$_d" --no-same-owner --no-same-permissions --no-overwrite-dir 2>/dev/null || { rm -rf -- "${_d:?}"; die "the code didn't unpack; nothing was installed"; }
  # Checked again after unpacking: anything but plain files and folders and nothing is installed.
  [ -z "$(find "$_d" ! -type f ! -type d | head -1)" ] || { rm -rf -- "${_d:?}"; die "the code bundle held a link or a special file; nothing was installed"; }
  chown -R root:root "$_d"
  find "$_d" -type d -exec chmod 755 {} +
  find "$_d" -type f -perm /111 -exec chmod 755 {} +
  find "$_d" -type f ! -perm /111 -exec chmod 644 {} +
  mv -T -- "$_d" "$LIB/code/$name" || { rm -rf -- "${_d:?}"; die "could not install the code"; }
  printf '%s\n' "$sum" > "$LIB/code/.$name.sha256"; chmod 644 "$LIB/code/.$name.sha256"
  ok "code $name installed ($(printf '%s' "$sum" | cut -c1-12)) in $LIB/code/$name, read-only to $JOBS"
}
venv_pins() { [ -f "$LIB/venv/.$1.pins" ] && cat "$LIB/venv/.$1.pins"; }
check_venv() {
  name=$1; pins=$2
  if [ -e "$LIB/venv/$name" ] || [ -L "$LIB/venv/$name" ]; then
    [ -d "$LIB/venv/$name" ] && [ ! -L "$LIB/venv/$name" ] && [ "$(venv_pins "$name")" = "$pins" ] && return 0
    die "different Python packages named $name are already on this server; take the step out first"
  fi
  command -v python3 >/dev/null 2>&1 || die "this server has no python3; nothing was installed"
  python3 -c 'import venv, ensurepip' 2>/dev/null || die "this server's Python can't make a virtual environment (install python3-venv); nothing was installed"
}
install_venv() {
  name=$1; pins=$2
  if [ -d "$LIB/venv/$name" ] && [ "$(venv_pins "$name")" = "$pins" ]; then ok "Python packages for $name are already installed"; return 0; fi
  [ -L "$LIB/venv" ] && die "$LIB/venv is a link; refusing"
  install -d -o root -g root -m 755 "$LIB/venv"
  _v=$LIB/venv/$name
  # Wheels only (no package runs code while it installs), no pip config read, readable by the jobs account.
  # Review G r2 F1: the check after it starts the new environment (a package's .pth runs then), so it runs as
  # the jobs account, never as root.
  # shellcheck disable=SC2086
  if ! ( umask 022; python3 -m venv -- "$_v" && PIP_CONFIG_FILE=/dev/null "$_v/bin/python" -m pip install --isolated --no-input \
        --disable-pip-version-check --no-cache-dir --only-binary :all: --no-deps -- $pins ) > "$STATE/.pip-$name.log" 2>&1 \
      || ! { chown -R root:root "$_v" && chmod -R go-w "$_v"; } \
      || ! as_user "$JOBS" env -i PATH=/usr/bin:/bin HOME=/ "$_v/bin/python" -m pip check --disable-pip-version-check >> "$STATE/.pip-$name.log" 2>&1; then
    tail -n 3 "$STATE/.pip-$name.log" | tr -cd '\11\12\40-\176' | cut -c1-150 | sed 's/^/NOTE pip: /'
    rm -rf -- "${_v:?}" "$STATE/.pip-$name.log"
    die "the Python packages didn't install; nothing more was installed"
  fi
  rm -f -- "$STATE/.pip-$name.log"
  chown -R root:root "$_v"
  printf '%s\n' "$pins" > "$LIB/venv/.$name.pins"; chmod 644 "$LIB/venv/.$name.pins"
  ok "Python packages for $name installed: $pins"
}
check_writes() {
  name=$1; folder=$2
  writes_ok "$folder" || die "the folder a job writes must be absolute, at least two folders deep, and outside the system's folders and homes"
  if [ -f "$STATE/writes/$name" ]; then
    [ "$(head -1 "$STATE/writes/$name")" = "$folder" ] || die "step $name already writes to another folder; take it out first"
  fi
  # The nearest folder that exists, and every folder above it, must be root's and closed to others.
  _a=$folder; while [ ! -e "$_a" ] && [ ! -L "$_a" ]; do _a=$(dirname "$_a"); done
  [ -L "$_a" ] && die "$_a is a link; refusing"
  [ -d "$_a" ] || die "$_a isn't a folder; refusing"
  if [ "$_a" = "$folder" ]; then safe_ancestors "$(dirname "$folder")" || die "a folder above $folder can be changed by someone other than root; refusing"
  else safe_ancestors "$_a" || die "a folder above $folder can be changed by someone other than root; refusing"; fi
}
grant_writes() {
  name=$1; folder=$2; _new=0
  if [ ! -e "$folder" ]; then ( umask 022; mkdir -p -- "$folder" ) || die "could not make $folder"; _new=1; fi
  [ -d "$folder" ] && [ ! -L "$folder" ] || die "$folder isn't a folder; refusing"
  _mode=acl
  if command -v setfacl >/dev/null 2>&1 && setfacl -m "u:$JOBS:rwx" -- "$folder" 2>/dev/null; then
    setfacl -R -P -m "u:$JOBS:rwX" -m "d:u:$JOBS:rwX" -- "$folder" || die "could not let $JOBS write in $folder"
  elif [ "$_new" = 1 ]; then
    chgrp "$JOBS" -- "$folder" && chmod 2770 -- "$folder" || die "could not let $JOBS write in $folder"; _mode=group
  else
    die "$folder's filesystem doesn't take ACLs and the folder already exists; choose a new folder"
  fi
  as_user "$JOBS" test -w "$folder" || die "$JOBS still can't write in $folder (a folder above it is closed to it)"
  install -d -o root -g root -m 700 "$STATE/writes"
  printf '%s\n%s\n' "$folder" "$_mode" > "$STATE/writes/$name"
  ok "$JOBS can write in $folder (for step $name)"
}
# Review G r3 F1: a step's write grant is taken back only once no step writes that folder, one inside it or one
# above it (a recursive take-back would reach theirs). Until then its record is held, and settled with the last one.
overlaps() { case "$1/" in "$2/"*) return 0;; esac; case "$2/" in "$1/"*) return 0;; esac; return 1; }
take_back() {
  folder=$1; _mode=$2
  [ -d "$folder" ] && [ ! -L "$folder" ] || return 0
  # Review G r1 F7: what the jobs account made there becomes root's, so it can't change it any more.
  # Review G r3 B2: no -xdev, so it reaches every filesystem the grant reached.
  find "$folder" -user "$JOBS" -exec chown -h root -- {} + 2>/dev/null || true
  # Review G r2 F6: a take-back that can't be done is said, and the record stays for the next try.
  if [ "$_mode" = acl ]; then
    command -v setfacl >/dev/null 2>&1 && setfacl -R -P -x "u:$JOBS" -x "d:u:$JOBS" -- "$folder" \
      || die "could not take back $JOBS's access to $folder (setfacl); the step's record is kept, try again"
  else
    find "$folder" -group "$JOBS" -exec chgrp -h root -- {} + && chmod 755 -- "$folder" \
      || die "could not take back $JOBS's access to $folder; the step's record is kept, try again"
  fi
}
settle_writes() {
  for _h in "$STATE"/writes/.held-*; do
    [ -f "$_h" ] || continue
    _hf=$(sed -n 1p "$_h"); _hm=$(sed -n 2p "$_h"); _busy=
    for _o in "$STATE"/writes/*; do
      [ -f "$_o" ] && overlaps "$_hf" "$(sed -n 1p "$_o")" && { _busy=$(basename "$_o"); break; }
    done
    if [ -n "$_busy" ]; then ok "$_hf stays writable: step $_busy writes there or inside it"; continue; fi
    take_back "$_hf" "$_hm"
    rm -f -- "$_h"
    ok "$JOBS can no longer write in $_hf (the files stay, now the administrator's)"
  done
}
revoke_writes() {
  name=$1
  [ -f "$STATE/writes/$name" ] && mv -f -- "$STATE/writes/$name" "$STATE/writes/.held-$name"
  settle_writes
}
add_task() {
  name=$1; sum=$2; b64=$3; code=${4:-}; pins=${5:-}; writes=${6:-}
  # Review 1.20 r2 F4: export-NAME is where backup NAME's task lives; a task may never take that name.
  case $name in export-*) die "a task's name can't start with export- (that is where backups live)";; esac
  printf '%s' "$sum" | grep -Eqx '[0-9a-f]{64}' || die "arguments"
  [ "${#b64}" -le 44000 ] || die "the script is over 32 KB"
  install -d -o root -g root -m 700 "$STATE"
  w=$(mktemp "$STATE/.task.XXXXXX")
  printf '%s' "$b64" | base64 -d > "$w" 2>/dev/null || { rm -f -- "${w:?}"; die "the script didn't decode"; }
  [ "$(sha256sum "$w" | cut -d' ' -f1)" = "$sum" ] || { rm -f -- "${w:?}"; die "the script isn't the one you approved (its fingerprint differs)"; }
  [ "$(wc -c < "$w")" -le 32768 ] || { rm -f -- "${w:?}"; die "the script is over 32 KB"; }
  [ "$(head -c 2 "$w")" = '#!' ] || { rm -f -- "${w:?}"; die "the script must start with #!"; }
  # Review 1.20 r1 F6: another job may run a step of this name; it is never replaced unseen.
  same=0
  if [ -e "$TASKS/$name" ] || [ -L "$TASKS/$name" ]; then
    if [ -f "$TASKS/$name" ] && [ ! -L "$TASKS/$name" ] && [ "$(sha256sum "$TASKS/$name" | cut -d' ' -f1)" = "$sum" ]; then same=1
    else rm -f -- "${w:?}"; die "a different task named $name is already on this server; take it out first"; fi
  fi
  # G: every piece is checked before any is installed; the task script goes in last.
  [ -z "$code" ] || check_code "$name" "$code"
  [ -z "$pins" ] || check_venv "$name" "$pins"
  [ -z "$writes" ] || check_writes "$name" "$writes"
  [ -z "$code" ] || install_code "$name" "$code"
  [ -z "$pins" ] || install_venv "$name" "$pins"
  [ -z "$writes" ] || grant_writes "$name" "$writes"
  if [ "$same" = 1 ]; then rm -f -- "${w:?}"; ok "task step $name is already installed (the same script)"; return 0; fi
  put_root "$TASKS/$name" "$w" 755
  rm -f -- "${w:?}"
  ok "task step $name installed ($(printf '%s' "$sum" | cut -c1-12)); it runs as $JOBS, with no admin rights"
}
# Review 1.20 r1 F7: a task and a backup may share a name; only the kind named is taken out.
remove_step() {
  kind=$1; name=$2
  if [ "$kind" = task ]; then
    case $name in export-*) die "arguments";; esac
    rm -f -- "${TASKS:?}/${name:?}"
    # G: and what the task brought: its code, its Python packages, its right to write a folder.
    if [ -d "$LIB/code/$name" ] && [ ! -L "$LIB/code/$name" ]; then rm -rf -- "${LIB:?}/code/${name:?}"; fi
    rm -f -- "${LIB:?}/code/.${name:?}.sha256"
    if [ -d "$LIB/venv/$name" ] && [ ! -L "$LIB/venv/$name" ]; then rm -rf -- "${LIB:?}/venv/${name:?}"; fi
    rm -f -- "${LIB:?}/venv/.${name:?}.pins"
    revoke_writes "$name"
    ok "task step $name removed"; return 0
  fi
  if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl disable --now "wv-export@$name.path" >/dev/null 2>&1 || true
  fi
  rm -f -- "${TASKS:?}/export-${name:?}" "${LIB:?}/exports/${name:?}"
  if [ -L "${EXPORTS:?}/${name:?}" ]; then rm -f -- "${EXPORTS:?}/${name:?}"
  elif [ -d "${EXPORTS:?}/${name:?}" ]; then rm -r -f -- "${EXPORTS:?}/${name:?}"; fi
  ok "backup step $name removed"
}

# The allow-jobs work, shared by allow-jobs (admin window) and jobs-here (the device itself).
allow_jobs() {
  everyday=$1; ca=$2; fp=$3
  blob=$(printf '%s' "$ca" | cut -d' ' -f2)
  if [ -f "$STATE/protected-keys" ] && grep -qxF -- "$blob" "$STATE/protected-keys"; then
    die "that is the admin or emergency key; a jobs key must be its own"
  fi
  # The jobs account first: if it can't be used, nothing else is changed.
  jobs_account
  install_job_program
  ok "job dispatcher installed ($LIB/wv-job)"
  ehome=$(home_of "$everyday"); [ -d "$ehome" ] || die "everyday home missing"
  as_user "$everyday" sh -c 'set -e; umask 077; cd "$1"; for d in wv-export wv-tasks; do [ -L "$d" ] && exit 3; [ -d "$d" ] || mkdir -m 700 "$d"; done' wv-dirs "$ehome" \
    || die "could not make ~/wv-export and ~/wv-tasks for $everyday"
  ok "folders ready: ~/wv-export (files to bring back) and ~/wv-tasks (tasks to run)"
  tag="wundervault-jobs-ca:$fp"
  file=$(ak_file "$everyday")
  ak_drop_tag "$file" "$tag" "$everyday"
  ak_add "$file" "cert-authority,principals=\"wv-job\",restrict,command=\"$LIB/wv-job\" $ca $tag" "$everyday"
  ok "jobs from computer $fp allowed on $everyday (job passes only; no shell, no forwarding)"
  jfile=$(ak_file "$JOBS")
  ak_drop_tag "$jfile" "$tag" "$JOBS"
  ak_add "$jfile" "cert-authority,principals=\"wv-job\",restrict,command=\"$LIB/wv-job\" $ca $tag" "$JOBS"
  ok "jobs from computer $fp allowed on $JOBS (results only you can read)"
}
# Remove one computer's jobs line from both accounts; $gone = lines removed in all.
stop_jobs() {
  _total=0
  # wv-jobs first (review s1 r2 F2): a problem with the everyday account's key file must not leave the
  # jobs account trusting this computer.
  for _u in "$JOBS" "$1"; do
    getent passwd "$_u" >/dev/null || continue
    ak_drop_tag "$(ak_file "$_u")" "wundervault-jobs-ca:$2" "$_u"
    _total=$((_total + gone))
  done
  gone=$_total
}

# SPEC-replace-a-computer: one computer's jobs access moves to the computer that replaces it.
# Replace, never append: the new line goes in first (allow_jobs; a failure there exits before
# anything is taken off), then the old computer's line comes off both accounts, then both files are
# read back and must hold no line tagged with the old computer.
swap_jobs() {
  everyday=$1; ca=$2; newfp=$3; oldfp=$4
  allow_jobs "$everyday" "$ca" "$newfp"
  stop_jobs "$everyday" "$oldfp"
  for _u in "$JOBS" "$everyday"; do
    getent passwd "$_u" >/dev/null || continue
    _c=$(work)
    ak_take "$_u" "$(ak_file "$_u")" "$_c" || { rm -f "$_c"; die "could not read back the key file of $_u"; }
    if awk -v tag="wundervault-jobs-ca:$oldfp" '$NF == tag { found = 1 } END { exit !found }' "$_c"; then
      rm -f "$_c"; die "computer $oldfp is still allowed on $_u"
    fi
    rm -f "$_c"
  done
  ok "jobs from computer $oldfp moved to computer $newfp on $everyday and $JOBS"
}

case $step in
prepare)
  admin=${1:-}; everyday=${2:-}; ca=${3:-}; daily=${4:-}; emergency=${5:-}; logs=${6:-}
  user_ok "$admin" || die "admin account name"
  user_ok "$everyday" || die "everyday account name"
  [ "$admin" != "$everyday" ] || die "the everyday account must be a different account"
  key_ok "$ca" && key_ok "$daily" && key_ok "$emergency" || die "keys must be single ed25519 public keys"
  getent passwd "$admin" >/dev/null || die "admin account $admin does not exist"
  ahome=$(home_of "$admin"); [ -d "$ahome" ] || die "admin home missing"

  # 0. Setup ends by recording the server as normal. On a server set up before, first say what
  # changed since the last check, so running setup again never hides an earlier change unseen
  # (2.5.1 review r27 B3). The fixed check is installed first so it does the reading. The whole
  # list is kept on the server: after this the check compares with the new normal (r28 F2).
  if [ -f "$STATE/baseline" ]; then
    install_programs
    drift=$("$LIB/wv-check" report 2>/dev/null | grep -E '^(NEW|GONE)' | grep -Ev '^(NEW|GONE)[[:space:]]program[[:space:]]' | tr '\t' ' ')
    if [ -n "$drift" ]; then
      n=$(printf '%s\n' "$drift" | wc -l | tr -d ' ')
      kept="$STATE/changes-before-setup-$(date -u +%Y%m%dT%H%M%SZ).txt"
      printf '%s\n' "$drift" > "$kept"; chmod 600 "$kept"
      echo "NOTE $n change(s) since the last check, now recorded as normal; review them:"
      printf '%s\n' "$drift" | head -n 15 | sed 's/^/NOTE changed: /'
      [ "$n" -gt 15 ] && echo "NOTE and $((n - 15)) more: the whole list is in $kept on the server (root only)"
    fi
  fi

  # 1. The everyday account: no sudo, no admin groups.
  if ! getent passwd "$everyday" >/dev/null; then
    useradd -m -s /bin/bash -c "Wundervault everyday access" "$everyday"
  fi
  for g in sudo wheel docker adm root lxd libvirt; do
    if id -nG "$everyday" | tr ' ' '\n' | grep -qx "$g"; then die "$everyday is in group $g; remove it and run setup again"; fi
  done
  if [ -n "$logs" ] && getent group systemd-journal >/dev/null; then usermod -aG systemd-journal "$everyday"; fi
  ak_add "$(ak_file "$everyday")" "$daily wundervault-everyday" "$everyday"

  # 2. Lock the admin account's home so the everyday account cannot read .env, data or keys.
  chmod 700 "$ahome"

  # 3. Programs, then trust the admin key as a certificate authority for principal wv-admin.
  install_programs
  ak_add "$(ak_file "$admin")" "cert-authority,principals=\"wv-admin\" $ca wundervault-admin-ca" "$admin"
  protect "$ca"
  # 4. The emergency key: a plain key, never given to an agent, outside the session check.
  ak_add "$(ak_file "$admin")" "$emergency wundervault-emergency" "$admin"
  protect "$emergency"

  # 5. The everyday account may run exactly three read-only checks as root.
  printf '%s ALL=(root) NOPASSWD: %s/wv-check report, %s/wv-check health, %s/wv-check keys\n' "$everyday" "$LIB" "$LIB" "$LIB" > /etc/sudoers.d/.wv-new
  chmod 440 /etc/sudoers.d/.wv-new
  visudo -cf /etc/sudoers.d/.wv-new >/dev/null || { rm -f /etc/sudoers.d/.wv-new; die "sudoers rule did not validate"; }
  mv -f /etc/sudoers.d/.wv-new /etc/sudoers.d/wundervault

  printf '%s\n' "$admin" > "$STATE/admin_user"
  "$LIB/wv-check" baseline >/dev/null
  ok "prepared (nothing that worked before was removed)"
  ;;
finalize)
  admin=${1:-}; ca=${2:-}
  user_ok "$admin" && key_ok "$ca" || die "arguments"
  file=$(ak_file "$admin")
  ak_link "$file" && die "$file is a link; refusing to touch it"
  src=$(work); out=$(work)
  ak_take "$admin" "$file" "$src" || { rm -f "$src" "$out"; die "could not read $file as $admin"; }
  [ -s "$src" ] || { rm -f "$src" "$out"; die "no authorized_keys for $admin"; }
  grep -Fq "cert-authority,principals=\"wv-admin\" $ca" "$src" || { rm -f "$src" "$out"; die "run prepare first"; }
  grep -Fq "wundervault-emergency" "$src" || { rm -f "$src" "$out"; die "the emergency key is missing; refusing to finalize"; }
  blob=$(printf '%s' "$ca" | cut -d' ' -f2)
  # Drop only lines that use the admin key PLAINLY (any options), keep everything else.
  awk -v blob="$blob" '{ plain = 0; for (i = 1; i <= NF; i++) if ($i == blob) { plain = ($0 !~ /^cert-authority/) } if (!plain) print }' "$src" > "$out"
  ak_unchanged "$admin" "$file" "$src" || { rm -f "$src" "$out"; exit 2; }
  ak_write "$admin" "$file" < "$out" || { rm -f "$src" "$out"; die "could not write $file as $admin"; }
  others=$(grep -Ev 'wundervault-admin-ca|wundervault-emergency|^[[:space:]]*(#|$)' "$out" | wc -l | tr -d ' ')
  rm -f "$src" "$out"
  "$LIB/wv-check" baseline >/dev/null
  ok "finalized: the admin key now works only inside admin access"
  [ "$others" = 0 ] || echo "NOTE $others other key(s) can still sign in to $admin; review them on the Server card"
  ;;
status)
  admin=${1:-}; everyday=${2:-}
  user_ok "$admin" && user_ok "$everyday" || die "arguments"
  [ "$(stat -c %a "$(home_of "$admin")")" = 700 ] && ok "admin home is locked (700)" || echo "FAIL admin home is not 700"
  if id -nG "$everyday" | tr ' ' '\n' | grep -Eqx 'sudo|wheel|docker|adm|root'; then echo "FAIL $everyday is in an admin group"; else ok "$everyday has no admin groups"; fi
  [ -x "$LIB/wv-admin-session" ] && ok "session check installed" || echo "FAIL session check missing"
  ak=$(work)
  ak_link "$(ak_file "$admin")" && { rm -f "$ak"; die "the admin key file is a link"; }
  ak_take "$admin" "$(ak_file "$admin")" "$ak" || { rm -f "$ak"; die "could not read the admin key file"; }
  grep -q 'cert-authority,principals="wv-admin"' "$ak" && ok "admin key trusted as certificate authority only" || echo "FAIL no certificate trust"
  grep -q wundervault-emergency "$ak" && ok "emergency key installed" || echo "FAIL emergency key missing"
  rm -f "$ak"
  ;;
remove-key)
  user=${1:-}; want=${2:-}
  user_ok "$user" || die "account name"
  printf '%s' "$want" | grep -Eq '^[0-9a-f]{16}$' || die "fingerprint"
  getent passwd "$user" >/dev/null || die "no such account"
  file=$(ak_file "$user")
  ak_link "$file" && die "$file is a link; refusing to touch it"
  src=$(work); out=$(work)
  ak_take "$user" "$file" "$src" || { rm -f "$src" "$out"; die "could not read $file as $user"; }
  [ -s "$src" ] || { rm -f "$src" "$out"; die "no authorized_keys for that account"; }
  found=0
  while IFS= read -r line || [ -n "$line" ]; do
    if [ "$(printf '%s' "$line" | sha256sum | cut -c1-16)" = "$want" ]; then
      if [ -f "$STATE/protected-keys" ]; then
        blob=$(printf '%s' "$line" | key_blob)
        [ -n "$blob" ] && grep -qxF -- "$blob" "$STATE/protected-keys" && { rm -f "$src" "$out"; die "that is the admin certificate or emergency key line; refusing"; }
      else
        case $line in
          *wundervault-admin-ca*|*wundervault-emergency*) rm -f "$src" "$out"; die "that is the admin certificate or emergency key line; refusing";;
        esac
      fi
      found=$((found + 1)); continue
    fi
    printf '%s\n' "$line" >> "$out"
  done < "$src"
  [ "$found" -gt 0 ] || { rm -f "$src" "$out"; die "no key with that fingerprint (already removed?)"; }
  ak_unchanged "$user" "$file" "$src" || { rm -f "$src" "$out"; exit 2; }
  ak_write "$user" "$file" < "$out" || { rm -f "$src" "$out"; die "could not write $file as $user"; }
  rm -f "$src" "$out"
  ok "removed $found key line(s) from $user"
  ;;
accept)
  [ -x "$LIB/wv-check" ] || die "change check not installed; run setup first"
  "$LIB/wv-check" baseline >/dev/null
  ok "the server as it is now is the new normal"
  ;;
allow-jobs)
  everyday=${1:-}; ca=${2:-}; fp=${3:-}
  user_ok "$everyday" && key_ok "$ca" && fp_ok "$fp" || die "arguments"
  everyday_ok "$everyday"
  allow_jobs "$everyday" "$ca" "$fp"
  report_then_baseline
  ;;
jobs-here)
  everyday=${1:-}; ca=${2:-}; fp=${3:-}
  user_ok "$everyday" && key_ok "$ca" && fp_ok "$fp" || die "arguments"
  [ "$everyday" = root ] && die "jobs never run as root"
  command -v sshd >/dev/null 2>&1 || [ -x /usr/sbin/sshd ] || die "this device has no SSH server; jobs here need one"
  sshd_bin=$(command -v sshd 2>/dev/null || echo /usr/sbin/sshd)
  port=$("$sshd_bin" -T 2>/dev/null | awk '$1 == "port" { print $2; exit }')
  printf '%s' "$port" | grep -Eq '^[1-9][0-9]{0,4}$' && [ "$port" -le 65535 ] || die "could not read the SSH server's port"
  # Installed is not enough: an SSH server must answer on that port at 127.0.0.1, where jobs log in
  # (review d18 r1 F2), or nothing is changed. Asked over the wire, so a socket-started sshd counts.
  command -v ssh-keyscan >/dev/null 2>&1 || die "this device has no ssh-keyscan (OpenSSH client) to check its SSH server"
  ssh-keyscan -T 5 -p "$port" 127.0.0.1 2>/dev/null | grep -q . || die "the SSH server is not running (nothing answers on port $port)"
  # The jobs account is checked (and made) before the everyday account: if it is refused, the device
  # gets no new account at all (§1).
  jobs_account
  if getent passwd "$everyday" >/dev/null; then
    # Checked BEFORE anything is changed, and an existing account is otherwise left as it is
    # (review d18 r1 F1): its password, keys and groups are the owner's business.
    everyday_ok "$everyday"
  else
    # New: no password at all (useradd leaves it locked), no admin groups.
    useradd -m -s /bin/sh -c "Wundervault everyday access" "$everyday" || die "could not make the account $everyday"
    ok "made the account $everyday"
    everyday_ok "$everyday"
  fi
  allow_jobs "$everyday" "$ca" "$fp"
  # In /etc, readable by the helper's own account (it reports it); writable by root only.
  safe_ancestors /etc/wundervault || die "/etc/wundervault can be changed by someone other than root; refusing"
  install -d -o root -g root -m 755 /etc/wundervault
  w=$(mktemp /etc/wundervault/.jobs-here.XXXXXX); printf 'account=%s\nport=%s\n' "$everyday" "$port" > "$w"; chmod 644 "$w"
  mv -f "$w" /etc/wundervault/jobs-here
  ok "this device runs your jobs as $everyday"
  report_then_baseline
  ;;
jobs-here-off)
  everyday=${1:-}; fp=${2:-}
  user_ok "$everyday" && fp_ok "$fp" || die "arguments"
  rm -f /etc/wundervault/jobs-here
  stop_jobs "$everyday" "$fp"
  ok "this device no longer runs your jobs"
  report_then_baseline
  ;;
swap-jobs)
  everyday=${1:-}; ca=${2:-}; newfp=${3:-}; oldfp=${4:-}
  user_ok "$everyday" && key_ok "$ca" && fp_ok "$newfp" && fp_ok "$oldfp" || die "arguments"
  [ "$newfp" != "$oldfp" ] || die "a computer can't replace itself"
  everyday_ok "$everyday"
  swap_jobs "$everyday" "$ca" "$newfp" "$oldfp"
  report_then_baseline
  ;;
stop-jobs)
  everyday=${1:-}; fp=${2:-}
  user_ok "$everyday" && fp_ok "$fp" || die "arguments"
  # The everyday account may be gone (review s1 r1 F4): the line on wv-jobs is still taken off.
  stop_jobs "$everyday" "$fp"
  if [ "$gone" -gt 0 ]; then ok "jobs from computer $fp stopped on $everyday"; else ok "jobs from computer $fp were not allowed on $everyday"; fi
  report_then_baseline
  ;;
add-step)
  kind=${1:-}; name=${2:-}
  step_name_ok "$name" || die "arguments"
  steps_ready
  case $kind in
    export) [ $# -ge 3 ] && [ $# -le 4 ] || die "arguments"; add_export "$name" "$3" "${4:-}";;
    task)
      [ $# -ge 4 ] || die "arguments"
      t_sum=$3; t_b64=$4; shift 4; t_code=; t_pins=; t_writes=; seen=
      while [ $# -gt 0 ]; do
        case $1 in
          code) case $seen in *c*) die "arguments";; esac; seen="${seen}c"
            [ $# -ge 2 ] && printf '%s' "$2" | grep -Eqx '[0-9a-f]{64}' || die "arguments"; t_code=$2; shift 2;;
          writes) case $seen in *w*) die "arguments";; esac; seen="${seen}w"
            [ $# -ge 2 ] || die "arguments"; t_writes=$2; shift 2;;
          python) case $seen in *p*) die "arguments";; esac; seen="${seen}p"; shift; n=0
            while [ $# -gt 0 ] && [ "$1" != code ] && [ "$1" != writes ]; do
              pin_ok "$1" || die "a Python package must be pinned exactly (name==version)"; t_pins="$t_pins $1"; n=$((n + 1)); shift
            done
            [ "$n" -ge 1 ] && [ "$n" -le 20 ] || die "between 1 and 20 Python packages";;
          *) die "arguments";;
        esac
      done
      t_pins=$(printf '%s\n' $t_pins | sort | tr '\n' ' '); t_pins=${t_pins% }
      add_task "$name" "$t_sum" "$t_b64" "$t_code" "$t_pins" "$t_writes";;
    *) die "arguments";;
  esac
  report_then_baseline
  ;;
remove-step)
  kind=${1:-}; name=${2:-}
  case $kind in task|export) ;; *) die "arguments";; esac
  [ $# -eq 2 ] && step_name_ok "$name" || die "arguments"
  remove_step "$kind" "$name"
  report_then_baseline
  ;;
*) die "unknown step (prepare | finalize | status | remove-key | accept | allow-jobs | swap-jobs | stop-jobs | jobs-here | jobs-here-off | add-step | remove-step)";;
esac
