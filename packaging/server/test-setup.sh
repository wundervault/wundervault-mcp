#!/bin/bash
# Drive guided setup, the server cut-off and the change check against a throwaway sshd
# container (podman). Never points at a real server.
#   packaging/server/test-setup.sh            # builds localhost/wv-admin-test:1 if missing
#   WV_TEST_OS=ol9 packaging/server/test-setup.sh   # the same on Oracle Linux 9 (port 2399, wheel,
#                                                   # /var/spool/cron); its PAM account step is
#                                                   # bypassed (pam_unix refuses in rootless podman)
#   WV_TEST_NO_RUNUSER=1 ...                        # hide runuser: drives the setpriv path
# Leaves the container running on 127.0.0.1:2299 for test/admin-cert-sshd.test.ts;
# remove it with: podman rm -f wv-admin-test
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
FAILS=0
pass() { echo "PASS $*"; }
fail() { echo "FAIL $*"; FAILS=$((FAILS + 1)); }
expect() { if eval "$2"; then pass "$1"; else fail "$1"; printf '%s\n' "${out:-}" | tail -12 | sed 's/^/   | /'; fi; }

sh "$HERE/bundle.sh" >/dev/null
B=$HERE/wv-setup.bundled.sh
if [ "${WV_TEST_OS:-debian}" = ol9 ]; then
  IMG=localhost/wv-admin-test-ol9:1 CT=wv-admin-test-ol9 PORT=2399 ADMG=wheel CRONF=/var/spool/cron/opc
else
  IMG=localhost/wv-admin-test:1 CT=wv-admin-test PORT=2299 ADMG=sudo CRONF=crontabs/opc
fi
PORT=${WV_TEST_PORT:-$PORT}
if ! podman image exists "$IMG"; then
  if [ "$CT" = wv-admin-test-ol9 ]; then
    cat > "$W/Containerfile" <<'EOF'
FROM docker.io/library/oraclelinux:9
RUN dnf -y -q install openssh-server sudo procps-ng cronie util-linux shadow-utils >/dev/null && dnf clean all >/dev/null && ssh-keygen -A \
 && sed -i "s/^account *required *pam_unix.so/account sufficient pam_permit.so\naccount required pam_unix.so/" /etc/pam.d/password-auth /etc/pam.d/system-auth \
 && useradd -m -s /bin/bash opc && echo 'opc ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/opc && chmod 440 /etc/sudoers.d/opc \
 && sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config
CMD ["/usr/sbin/sshd","-D","-e"]
EOF
  else
    cat > "$W/Containerfile" <<'EOF'
FROM docker.io/library/debian:stable-slim
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-server sudo procps cron >/dev/null && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /run/sshd && useradd -m -s /bin/bash opc && echo 'opc ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/opc && chmod 440 /etc/sudoers.d/opc \
 && sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config
CMD ["/usr/sbin/sshd","-D","-e"]
EOF
  fi
  podman build -q -t "$IMG" -f "$W/Containerfile" "$W" >/dev/null
fi
podman rm -f "$CT" >/dev/null 2>&1
podman run -d --name "$CT" -p 127.0.0.1:$PORT:22 "$IMG" >/dev/null; sleep 1
# WV_TEST_NO_RUNUSER=1: hide runuser so the scripts take their setpriv path (fixtures keep a copy).
RU=runuser
if [ "${WV_TEST_NO_RUNUSER:-}" = 1 ]; then
  podman exec "$CT" sh -c 'mv "$(command -v runuser)" /root/runuser-hidden'; RU=/root/runuser-hidden
fi
for k in admin daily emerg sneaky; do ssh-keygen -q -t ed25519 -N '' -C "$k" -f "$W/$k"; done
cp "$W/admin" "${WV_ADMIN_KEY_OUT:-/dev/null}" 2>/dev/null || true
podman exec "$CT" sh -c 'install -d -o opc -g opc -m 700 /home/opc/.ssh; echo secret=1 > /home/opc/.env; chown opc /home/opc/.env; chmod 755 /home/opc'
cp "$W/admin.pub" "$W/ak"; podman cp "$W/ak" "$CT":/home/opc/.ssh/authorized_keys
podman exec "$CT" sh -c 'chown opc:opc /home/opc/.ssh/authorized_keys; chmod 600 /home/opc/.ssh/authorized_keys'
CA=$(cut -d' ' -f1,2 "$W/admin.pub"); D=$(cut -d' ' -f1,2 "$W/daily.pub"); E=$(cut -d' ' -f1,2 "$W/emerg.pub")
O=(-F /dev/null -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no -o LogLevel=ERROR -o IdentitiesOnly=yes -o BatchMode=yes -p "$PORT")
cert() { end=$(( $(date +%s) + $1 )); ssh-keygen -q -s "$W/admin" -I t -n wv-admin -V "-1m:$(date -u -d @$end +%Y%m%d%H%M%S)Z" \
  -O clear -O permit-pty -O force-command="/usr/local/lib/wundervault/wv-admin-session $end" "$W/admin.pub"; }
plain() { ssh "${O[@]}" -i "$W/admin" -o CertificateFile=/dev/null opc@127.0.0.1 "$@"; }
admin() { ssh "${O[@]}" -i "$W/admin" -o CertificateFile="$W/admin-cert.pub" opc@127.0.0.1 "$@"; }
daily() { ssh "${O[@]}" -i "$W/daily" wv-agent@127.0.0.1 "$@"; }

out=$(plain "sudo sh -s -- prepare opc wv-agent '$CA' '$D' '$E' logs" < "$B")
expect "prepare" '[[ $out == *"PASS prepared"* ]]'
out=$(plain "sudo sh -s -- status opc wv-agent" < "$B"); expect "status all PASS" '[[ $out != *FAIL* && $(grep -c PASS <<<"$out") == 5 ]]'
expect "plain admin key still works after prepare (nothing removed yet)" '[[ $(plain "echo ok") == ok ]]'
expect "everyday key signs in" '[[ $(daily "id -un") == wv-agent ]]'
expect "everyday cannot read the admin .env" '! daily "cat /home/opc/.env" >/dev/null 2>&1'
expect "everyday has no sudo" '! daily "sudo -n true" >/dev/null 2>&1'
expect "everyday may run the health check" '[[ $(daily "sudo -n /usr/local/lib/wundervault/wv-check health") == *disk* ]]'
expect "everyday cannot rewrite the baseline" '! daily "sudo -n /usr/local/lib/wundervault/wv-check baseline" >/dev/null 2>&1'
cert 300
expect "certificate login works before finalize" '[[ $(admin "echo ok") == ok ]]'
out=$(admin "sudo sh -s -- finalize opc '$CA'" < "$B"); expect "finalize" '[[ $out == *"PASS finalized"* ]]'
expect "plain admin key refused after finalize" '! plain "true" >/dev/null 2>&1'
expect "certificate login works after finalize" '[[ $(admin "echo ok") == ok ]]'
expect "emergency key works" '[[ $(ssh "${O[@]}" -i "$W/emerg" opc@127.0.0.1 "echo ok") == ok ]]'
out=$(admin "sudo sh -s -- prepare opc wv-agent '$CA' '$D' '$E' logs && sudo sh -s -- finalize opc '$CA'" < "$B" 2>&1)
expect "setup again is safe (idempotent)" '[[ $out != *FAIL* ]] && [[ $(admin "echo ok") == ok ]] && [[ $(podman exec "$CT" grep -c . /home/opc/.ssh/authorized_keys) == 2 ]]'
for _ in 1 2 3; do admin true; done; sleep 2
expect "finished sessions leave no timer behind" '[[ -z $(podman exec "$CT" ps -u opc -o comm= | grep -v sshd) ]]'
expect "nothing changed -> empty report" '[[ $(daily "sudo -n /usr/local/lib/wundervault/wv-check report") == END ]]'
admin "echo '$(cat "$W/sneaky.pub")' >> ~/.ssh/authorized_keys; sudo useradd -m helper2; sudo usermod -aG $ADMG helper2; echo '* * * * * true' | crontab -; setsid nohup sleep 900 >/dev/null 2>&1 </dev/null & true"
sleep 2; rep=$(daily "sudo -n /usr/local/lib/wundervault/wv-check report")
expect "report: new key with its comment" '[[ $rep == *"NEW	key	opc	"*"sneaky"* ]]'
expect "report: new sudo member" '[[ $rep == *"NEW	group	$ADMG	helper2"* ]]'
expect "report: new cron job" '[[ $rep == *"$CRONF"* ]]'
expect "report: process left running" '[[ $rep == *"NEW	process	opc	sleep"* ]]'
expect "report: /etc/passwd changed" '[[ $rep == *"NEW	file	/etc/passwd"* ]]'
expect "report never prints a whole key" '[[ $rep != *AAAAC3Nza* ]]'
keys=$(daily "sudo -n /usr/local/lib/wundervault/wv-check keys")
expect "everyday may list keys; list ends with END" '[[ $(tail -n1 <<<"$keys") == END ]]'
expect "keys lists all four sign-in lines across both accounts" '[[ $(grep -c "^KEY	" <<<"$keys") == 4 && $keys == *"KEY	wv-agent	"*"wundervault-everyday	no"* ]]'
expect "keys never prints a whole key" '[[ $keys != *AAAAC3Nza* ]]'
expect "admin CA and emergency keys are protected" '[[ $keys == *"wundervault-admin-ca	yes"* && $keys == *"wundervault-emergency	yes"* && $(grep -c "	yes$" <<<"$keys") == 2 ]]'
fp=$(awk -F '\t' '$1 == "KEY" && $2 == "opc" && $4 == "sneaky" && $5 == "no" { print $3 }' <<<"$keys")
report_fp=$(awk -F '\t' '$1 == "NEW" && $2 == "key" && $3 == "opc" && $5 == "sneaky" { print $4 }' <<<"$rep")
line=$(cat "$W/sneaky.pub"); want=$(printf '%s' "$line" | sha256sum | cut -c1-16)
expect "keys fingerprint equals the change-check and remove-key hash" '[[ -n $fp && $fp == "$report_fp" && $fp == "$want" ]]'
for comment in wundervault-admin-ca wundervault-emergency; do
  protected_fp=$(awk -F '\t' -v comment="$comment" '$1 == "KEY" && $2 == "opc" && $4 == comment { print $3 }' <<<"$keys")
  out=$(admin "sudo sh -s -- remove-key opc '$protected_fp'" < "$B")
  expect "remove-key refuses $comment by its listed fingerprint" '[[ $out == *"emergency key line; refusing"* ]]'
done
out=$(admin "sudo sh -s -- remove-key opc '$fp'" < "$B")
expect "remove-key accepts the fingerprint printed by keys" '[[ $out == "PASS removed 1 key line(s) from opc" ]]'
keys=$(daily "sudo -n /usr/local/lib/wundervault/wv-check keys")
expect "removed key is gone; everyday and protected keys remain" '[[ $keys != *sneaky* && $(grep -c "^KEY	" <<<"$keys") == 3 && $(grep -c "	yes$" <<<"$keys") == 2 && $keys == *"wundervault-everyday	no"* ]]'
expect "removed key is absent from authorized_keys" '! podman exec "$CT" grep -Fq -- "$(cut -d" " -f2 "$W/sneaky.pub")" /home/opc/.ssh/authorized_keys'
# Review r1 B2: an account that points its key file at /etc/shadow must not get pieces of it listed.
# r1 F1: a key line with no comment lists an empty comment, never part of the key body.
# r1 F3: an account name with a dot is listed.
podman exec "$CT" sh -c 'useradd -m snoop; install -d -o snoop -m 700 /home/snoop/.ssh; ln -s /etc/shadow /home/snoop/.ssh/authorized_keys' >/dev/null 2>&1
podman exec "$CT" sh -c "useradd -m al.ice; install -d -o al.ice -m 700 /home/al.ice/.ssh; echo '$(cut -d' ' -f1-2 "$W/sneaky.pub")' > /home/al.ice/.ssh/authorized_keys; chown al.ice /home/al.ice/.ssh/authorized_keys" >/dev/null 2>&1
keys=$(daily "sudo -n /usr/local/lib/wundervault/wv-check keys")
body=$(cut -d' ' -f2 "$W/sneaky.pub")
expect "a symlinked key file is skipped and named, not read" '[[ $keys == *"NOTE	skipped-link	snoop"* && $keys != *"KEY	snoop"* && $keys != *root* ]]'
expect "a comment-less key lists an empty comment, not its body (dotted account listed)" '[[ $keys == *"KEY	al.ice	"*"		no"* && $keys != *"${body:0:20}"* && $keys != *"${body:20:20}"* ]]'
rep=$(daily "sudo -n /usr/local/lib/wundervault/wv-check report")
expect "the change check skips the symlinked key file too" '[[ $rep != *"key	snoop"* && $rep != *root* ]]'
podman exec "$CT" sh -c 'userdel -r snoop; userdel -r al.ice; /usr/local/lib/wundervault/wv-check baseline' >/dev/null 2>&1
# Review r2 F1: key files are read AS THE ACCOUNT. A root-only file at the key-file path (what a
# swapped-in link would reach) is not readable by its account, so nothing from it is listed.
podman exec "$CT" sh -c "useradd -m snoop2; install -d -o snoop2 -m 700 /home/snoop2/.ssh; echo '$(cut -d' ' -f1-2 "$W/sneaky.pub") ROOTONLY' > /home/snoop2/.ssh/authorized_keys; chown root:root /home/snoop2/.ssh/authorized_keys; chmod 600 /home/snoop2/.ssh/authorized_keys" >/dev/null 2>&1
keys=$(daily "sudo -n /usr/local/lib/wundervault/wv-check keys")
rep=$(daily "sudo -n /usr/local/lib/wundervault/wv-check report")
expect "key files are read as their account: a root-only one lists nothing" '[[ $keys != *ROOTONLY* && $rep != *ROOTONLY* && $(tail -n1 <<<"$keys") == END ]]'
# Review r2 F2: a key-type word inside a quoted option is not taken for the key.
admin "echo 'command=\"echo ssh-ed25519 marker\" $(cut -d' ' -f1-2 "$W/sneaky.pub") quoted-owner' >> ~/.ssh/authorized_keys"
keys=$(daily "sudo -n /usr/local/lib/wundervault/wv-check keys")
expect "a key-type word in a quoted option: comment is the real one, no body" '[[ $keys == *"KEY	opc	"*"	quoted-owner	no"* && $keys != *"${body:0:20}"* ]]'
# Review r2 B1: a key that only CALLS itself the emergency key is not protected, and can be removed.
admin "echo '$(cut -d' ' -f1-2 "$W/sneaky.pub") wundervault-emergency' >> ~/.ssh/authorized_keys"
keys=$(daily "sudo -n /usr/local/lib/wundervault/wv-check keys")
fake=$(awk -F '\t' '$1 == "KEY" && $2 == "opc" && $4 == "wundervault-emergency" && $5 == "no" { print $3 }' <<<"$keys")
expect "a key named like the emergency key is not protected; the real two still are" '[[ -n $fake && $(grep -c "	yes$" <<<"$keys") == 2 ]]'
out=$(admin "sudo sh -s -- remove-key opc '$fake'" < "$B")
expect "remove-key removes the look-alike" '[[ $out == "PASS removed 1 key line(s) from opc" ]]'
qfp=$(awk -F '\t' '$1 == "KEY" && $2 == "opc" && $4 == "quoted-owner" { print $3 }' <<<"$keys")
admin "sudo sh -s -- remove-key opc '$qfp'" < "$B" >/dev/null
podman exec "$CT" sh -c 'userdel -r snoop2; /usr/local/lib/wundervault/wv-check baseline' >/dev/null 2>&1
# Review r3: the root-only file above is now NOTED as unreadable, never treated as an empty list (B1).
# (snoop2 is gone by now; make the case again for the note.)
podman exec "$CT" sh -c "useradd -m snoop3; install -d -o snoop3 -m 700 /home/snoop3/.ssh; echo x > /home/snoop3/.ssh/authorized_keys; chown root:root /home/snoop3/.ssh/authorized_keys; chmod 600 /home/snoop3/.ssh/authorized_keys" >/dev/null 2>&1
keys=$(daily "sudo -n /usr/local/lib/wundervault/wv-check keys")
expect "an unreadable key file is named, not listed as empty (r3 B1)" '[[ $keys == *"NOTE	unreadable	snoop3"* ]]'
# r3 F2: a FIFO at the key path cannot hang the list or the change check.
podman exec -e RU="$RU" "$CT" sh -c 'useradd -m fifo1; install -d -o fifo1 -m 700 /home/fifo1/.ssh; $RU -u fifo1 -- mkfifo /home/fifo1/.ssh/authorized_keys' >/dev/null 2>&1
t0=$SECONDS; keys=$(timeout 60 ssh "${O[@]}" -i "$W/daily" wv-agent@127.0.0.1 "sudo -n /usr/local/lib/wundervault/wv-check keys"); t1=$SECONDS
rep=$(timeout 60 ssh "${O[@]}" -i "$W/daily" wv-agent@127.0.0.1 "sudo -n /usr/local/lib/wundervault/wv-check report"); t2=$SECONDS
expect "a FIFO key file does not hang the list or the report (r3 F2)" '[[ $(tail -n1 <<<"$keys") == END && $(tail -n1 <<<"$rep") == END && $((t2 - t0)) -lt 50 ]]'
# r3 F3: the emergency line with a changed spacing and comment is STILL protected (by its key).
podman exec "$CT" sh -c "sed -i 's/ wundervault-emergency\$/   renamed-by-a-tool  /' /home/opc/.ssh/authorized_keys"
keys=$(daily "sudo -n /usr/local/lib/wundervault/wv-check keys")
efp=$(awk -F '\t' '$1 == "KEY" && $2 == "opc" && $4 == "renamed-by-a-tool" { print $3 "|" $5 }' <<<"$keys")
expect "an edited emergency line stays protected (r3 F3)" '[[ ${efp#*|} == yes ]]'
out=$(admin "sudo sh -s -- remove-key opc '${efp%|*}'" < "$B")
expect "...and remove-key still refuses it" '[[ $out == *"emergency key line; refusing"* ]]'
podman exec "$CT" sh -c "sed -i 's/   renamed-by-a-tool  \$/ wundervault-emergency/' /home/opc/.ssh/authorized_keys"
# r3 F1: key files are written by their account (owner stays the account; no root-made file left).
expect "key files are written as their account (r3 F1)" '[[ $(podman exec "$CT" stat -c %U /home/opc/.ssh/authorized_keys) == opc && -z $(podman exec "$CT" sh -c "ls -A /home/opc/.ssh | grep wv-ak") ]]'
podman exec "$CT" sh -c 'userdel -r snoop3; userdel -r fifo1; /usr/local/lib/wundervault/wv-check baseline' >/dev/null 2>&1
podman exec "$CT" sh -c 'useradd -m -s /bin/bash maint1; /usr/local/lib/wundervault/wv-check baseline >/dev/null; usermod -o -u 0 maint1' >/dev/null 2>&1
rep=$(daily "sudo -n /usr/local/lib/wundervault/wv-check report")
expect "report: an account moved to uid 0" '[[ $rep == *"NEW	account	maint1	0:"* ]]'
cert 8; t0=$(date +%s); admin "sleep 120" >/dev/null 2>&1; took=$(( $(date +%s) - t0 ))
expect "server ends a running admin command at the end ($took s for 8 s)" '[[ $took -le 10 ]]'
expect "certificate refused after its end" '! admin true >/dev/null 2>&1'
podman exec "$CT" sh -c 'groupadd -f docker; useradd -m -G docker wv-bad' >/dev/null 2>&1; cert 120
out=$(admin "sudo sh -s -- prepare opc wv-bad '$CA' '$D' '$E'" < "$B"); expect "refuses an everyday account in docker" '[[ $out == *"FAIL wv-bad is in group docker"* ]]'
out=$(admin "sudo sh -s -- prepare 'opc;id' wv-agent x y z" < "$B"); expect "refuses a bad name before using it" '[[ $out == "FAIL admin account name" ]]'
podman exec "$CT" sh -c "useradd -m adm2; install -d -o adm2 -m 700 /home/adm2/.ssh; echo 'cert-authority,principals=\"wv-admin\" $CA' > /home/adm2/.ssh/authorized_keys"
out=$(admin "sudo sh -s -- finalize adm2 '$CA'" < "$B"); expect "finalize refuses without the emergency key" '[[ $out == *"emergency key is missing"* ]]'
end=$(( $(date +%s) + 60 ))
out=$(podman exec -u opc -e TMPDIR=/nonexistent -e SSH_ORIGINAL_COMMAND="echo SHOULD-NOT" "$CT" sh /usr/local/lib/wundervault/wv-admin-session $end 2>&1)
expect "session check timer cannot start -> refused (fails closed)" '[[ $out != *SHOULD-NOT* && $out == *refused* ]]'
podman exec "$CT" mv /usr/local/lib/wundervault/wv-admin-session /tmp/x; cert 60
expect "session check missing -> admin refused (fails closed)" '! admin "echo SHOULD-NOT" 2>/dev/null | grep -q SHOULD-NOT'
expect "...while the everyday key still works" '[[ $(daily "id -un") == wv-agent ]]'
expect "...and the emergency key still works" '[[ $(ssh "${O[@]}" -i "$W/emerg" opc@127.0.0.1 "echo ok") == ok ]]'
podman exec "$CT" mv /tmp/x /usr/local/lib/wundervault/wv-admin-session
# From 2.5.1 (review r27/r28): re-running setup first SAYS and SAVES what changed since the last check;
# an oversized key file is reported; remove-key refuses a linked key file and leaves its target alone.
podman exec "$CT" sh -c 'useradd -m drift1' >/dev/null 2>&1
cert 300
out=$(admin "sudo sh -s -- prepare opc wv-agent '$CA' '$D' '$E' logs && sudo sh -s -- finalize opc '$CA'" < "$B" 2>&1)
expect "setup again lists changes since the last check before recording them" '[[ $out == *"change(s) since the last check"* && $out == *"NOTE changed: NEW account drift1"* && $out != *FAIL* ]]'
expect "the full list of changes before setup is kept on the server, root only" '[[ $(podman exec "$CT" sh -c "cat /var/lib/wundervault/changes-before-setup-*.txt") == *"NEW account drift1"* && $(podman exec "$CT" sh -c "stat -c %U%a /var/lib/wundervault/changes-before-setup-*.txt | sort -u") == root600 ]]'
podman exec -e RU="$RU" "$CT" sh -c 'useradd -m big1; install -d -o big1 -m 700 /home/big1/.ssh; $RU -u big1 -- sh -c "seq 1 3000 | sed s/^/x/ > /home/big1/.ssh/authorized_keys"' >/dev/null 2>&1
rep=$(daily "sudo -n /usr/local/lib/wundervault/wv-check report"); keys=$(daily "sudo -n /usr/local/lib/wundervault/wv-check keys")
expect "an oversized key file is reported as too large (report and key list)" '[[ $rep == *"key	big1	too-large"* && $keys == *"NOTE	too-large	big1"* && $(tail -n1 <<<"$rep") == END ]]'
podman exec "$CT" sh -c 'useradd -m linky; install -d -o linky -m 700 /home/linky/.ssh; ln -s /etc/passwd /home/linky/.ssh/authorized_keys' >/dev/null 2>&1
before=$(podman exec "$CT" sha256sum /etc/passwd)
out=$(admin "sudo sh -s -- remove-key linky 0123456789abcdef" < "$B")
expect "remove-key refuses a linked key file and leaves its target alone" '[[ $out == *"is a link; refusing"* && $(podman exec "$CT" sha256sum /etc/passwd) == "$before" && $(podman exec "$CT" stat -c %U /etc/passwd) == root ]]'
podman exec "$CT" sh -c 'userdel -r drift1; userdel -r big1; userdel -r linky' >/dev/null 2>&1
# ── SPEC-computer-jobs §4: allow-jobs, the dispatcher, stop-jobs ──────────────────────────────
# The refusals below are deliberate failed sign-ins; OpenSSH 9.8+ would then hold back our address.
podman exec "$CT" sh -c 'echo "PerSourcePenalties no" >> /etc/ssh/sshd_config; sshd -t && kill -HUP 1'; sleep 1
ssh-keygen -q -t ed25519 -N '' -C jobsca -f "$W/jobsca"; ssh-keygen -q -t ed25519 -N '' -C run -f "$W/run"
JCA=$(cut -d' ' -f1,2 "$W/jobsca.pub"); JFP=ABCD-EFGH-JKMN-PQRS
jcert() { # principal, minutes
  ssh-keygen -q -s "$W/jobsca" -I "wv-job test" -n "$1" -V "-1m:+${2:-5}m" -O clear "$W/run.pub"; }
job() { ssh "${O[@]}" -i "$W/run" -o CertificateFile="$W/run-cert.pub" wv-agent@127.0.0.1 "$@"; }
cert 600
out=$(admin "sudo sh -s -- allow-jobs wv-agent '$CA' $JFP" < "$B"); expect "allow-jobs refuses the admin key as a jobs key" '[[ $out == *"FAIL that is the admin or emergency key"* ]]'
out=$(admin "sudo sh -s -- allow-jobs opc '$JCA' $JFP" < "$B"); expect "allow-jobs refuses the admin account" '[[ $out == *"FAIL that is the admin account"* ]]'
out=$(admin "sudo sh -s -- allow-jobs wv-agent '$JCA' 'x;id'" < "$B"); expect "allow-jobs refuses a bad computer id" '[[ $out == "FAIL arguments" ]]'
out=$(admin "sudo sh -s -- allow-jobs wv-agent '$JCA' $JFP" < "$B" 2>&1)
expect "allow-jobs" '[[ $out == *"PASS jobs from computer $JFP allowed on wv-agent"* && $out != *FAIL* ]]'
out=$(admin "sudo sh -s -- allow-jobs wv-agent '$JCA' $JFP" < "$B" 2>&1)
expect "allow-jobs again: still exactly one line, with restrict and the dispatcher" '[[ $(podman exec "$CT" grep -c "wundervault-jobs-ca:$JFP" /home/wv-agent/.ssh/authorized_keys) == 1 && $(podman exec "$CT" grep "wundervault-jobs-ca" /home/wv-agent/.ssh/authorized_keys) == "cert-authority,principals=\"wv-job\",restrict,command=\"/usr/local/lib/wundervault/wv-job\" $JCA wundervault-jobs-ca:$JFP" ]]'
# The admin session's own cut-off timer leaves within a second of the session ending (it polls); a
# report taken in that second lists it. Wait for it, as a later real check would.
for _i in 1 2 3 4 5 6 7 8 9 10; do podman exec "$CT" sh -c 'ps -u opc -o args= | grep -q "end=\$1"' || break; sleep 1; done
out=$(daily "sudo -n /usr/local/lib/wundervault/wv-check report" 2>&1)
[[ $out == END ]] || out="$out
$(podman exec "$CT" ps -o pid,ppid,etimes,args -u opc 2>&1)"
expect "allow-jobs leaves nothing for the change check to report" '[[ $out == END ]]'
expect "the jobs key is not on the admin account" '! podman exec "$CT" grep -q wundervault-jobs-ca /home/opc/.ssh/authorized_keys'
jcert wv-job
out=$(job "fetch-file backups 60" 2>&1); rc=$?
expect "fetch-file with no folder: refused, exit 66" '[[ $rc == 66 && $out == *"no such folder"* ]]'
daily 'mkdir -p ~/wv-export/backups && echo old > ~/wv-export/backups/a.txt && sleep 1 && echo newest > ~/wv-export/backups/b.txt && sleep 1 && ln -s /etc/hostname ~/wv-export/backups/z-link'
expect "fetch-file brings back the newest plain file (a newer link is skipped)" '[[ $(job "fetch-file backups 60" 2>/dev/null) == newest ]]'
expect "the helper's quoted form works too" '[[ $(job "'"'"'fetch-file'"'"' '"'"'backups'"'"' '"'"'60'"'"'" 2>/dev/null) == newest ]]'
daily "cd ~/wv-export/backups && touch -d '2001-01-01' a.txt && printf 'decoy' > \"\$(printf 'decoy\\n9999999999 a.txt')\""
expect "a file name with a newline cannot pick an older file (r1 F1)" '[[ $(job "fetch-file backups 60" 2>/dev/null) == newest ]]'
daily 'mkdir -p /tmp/elsewhere && echo x > /tmp/elsewhere/f && ln -s /tmp/elsewhere ~/wv-export/linked'
out=$(job "fetch-file linked 60" 2>&1); expect "fetch-file refuses a linked folder" '[[ $out == *"no such folder"* ]]'
daily 'mkdir -p ~/wv-tasks && printf "#!/bin/sh\necho hello\npwd\nenv | sort\n" > ~/wv-tasks/hello && chmod 700 ~/wv-tasks/hello'
out=$(job "run-task hello 60" 2>/dev/null)
expect "run-task runs the task in its work folder with a clean environment" '[[ $out == hello*"/home/wv-agent/wv-tasks/hello.work"* && $out != *SSH_* && $out == *"LANG=C.UTF-8"* ]]'
for bad in "sh -c id" "id" "run-task ../hello 60" "run-task Hello 60" "run-task -hello 60" "run-task hello 0" "run-task hello 21601" \
           "run-task hello 60 extra" "run-task hello" "run-task hello 60;id" 'run-task hello $(id)' "fetch-file a/b 60" "shell hello 60" ""; do
  out=$(job "$bad" 2>&1); rc=$?
  expect "dispatcher refuses: '$bad'" '[[ $rc != 0 && $out != *uid=* && $out != *hello* ]]'
done
daily 'ln -s ~/wv-tasks/hello ~/wv-tasks/alias; printf "#!/bin/sh\necho no\n" > ~/wv-tasks/noexec'
out=$(job "run-task alias 60" 2>&1); expect "run-task refuses a linked task" '[[ $out == *"no such task"* ]]'
out=$(job "run-task noexec 60" 2>&1); expect "run-task refuses a task that is not executable" '[[ $out == *"no such task"* ]]'
podman exec "$CT" sh -c 'printf "#!/bin/sh\necho rootowned\n" > /home/wv-agent/wv-tasks/rooty; chmod 755 /home/wv-agent/wv-tasks/rooty'
out=$(job "run-task rooty 60" 2>&1); expect "run-task refuses a task the account does not own" '[[ $out == *"no such task"* ]]'
out=$(ssh "${O[@]}" -tt -i "$W/run" -o CertificateFile="$W/run-cert.pub" wv-agent@127.0.0.1 "run-task hello 60" 2>&1)
expect "a job pass gets no terminal" '[[ $out == *"PTY allocation request failed"* && $out != */dev/pts* ]]'
expect "a job pass cannot forward a connection" '! ssh "${O[@]}" -i "$W/run" -o CertificateFile="$W/run-cert.pub" -W 127.0.0.1:22 wv-agent@127.0.0.1 </dev/null 2>/dev/null | grep -q SSH-'
daily 'printf "#!/bin/sh\nsleep 120\n" > ~/wv-tasks/sleeper && chmod 700 ~/wv-tasks/sleeper'
t0=$(date +%s); job "run-task sleeper 3" >/dev/null 2>&1; rc=$?; took=$(( $(date +%s) - t0 ))
expect "the server ends a task at its time limit ($took s for 3 s, exit $rc)" '[[ $took -le 8 && $rc == 124 ]]'
expect "...and nothing of it is left running" '[[ -z $(podman exec "$CT" ps -u wv-agent -o comm= | grep sleep) ]]'
job "run-task sleeper 20" >/dev/null 2>&1 & bg=$!; sleep 2
out=$(job "run-task sleeper 20" 2>&1); rc=$?
expect "a second run of the same task waits its turn: exit 75" '[[ $rc == 75 && $out == *"already running"* ]]'
kill $bg 2>/dev/null; wait $bg 2>/dev/null; podman exec "$CT" pkill -u wv-agent sleep >/dev/null 2>&1; sleep 1
daily 'printf "#!/bin/sh\nsetsid sleep 30 >/dev/null 2>&1 </dev/null &\necho left\n" > ~/wv-tasks/leaver && chmod 700 ~/wv-tasks/leaver'
job "run-task leaver 60" >/dev/null 2>&1
out=$(job "run-task hello 60" 2>&1); out2=$(job "run-task leaver 60" 2>&1); rc=$?
expect "a task that leaves something running does not keep its lock (r1 B1)" '[[ $rc == 0 && $out2 == *left* ]]'
podman exec "$CT" pkill -u wv-agent sleep >/dev/null 2>&1
# --- stand-in keys (SPEC-stand-in-keys): run-task-keys reads ONE line from stdin -----------------------------
jcert wv-job
SK1=wvsk_$(printf 'A%.0s' $(seq 43)); SK2=wvsk_$(printf 'b%.0s' $(seq 42))-
out=$(printf 'WV1 lse 4567 %s\n' "$SK1" | job "run-task-keys hello 60" 2>/dev/null)
expect "run-task-keys: the task gets the stand-in address and key" '[[ $out == *"LSE_API_KEY=$SK1"* && $out == *"LSE_DATA_URL=http://127.0.0.1:4567"* && $out == *"LSE_VAULT_URL=http://127.0.0.1:4567/vault"* && $out == *"WV_STANDIN_URL=http://127.0.0.1:4567"* && $out != *LSE_API_KEY_2* ]]'
out=$(printf 'WV1 lse 4567 %s %s\n' "$SK1" "$SK2" | job "run-task-keys hello 60" 2>/dev/null)
expect "run-task-keys: a second stand-in is LSE_API_KEY_2" '[[ $out == *"LSE_API_KEY=$SK1"* && $out == *"LSE_API_KEY_2=$SK2"* ]]'
out=$(printf 'WV1 web 4567 %s %s\n' "$SK1" "$SK2" | job "run-task-keys hello 60" 2>/dev/null)
expect "G2: a web stand-in is WV_API_KEY (and _2), with no LSE names" '[[ $out == *"WV_API_KEY=$SK1"* && $out == *"WV_API_KEY_2=$SK2"* && $out == *"WV_STANDIN_URL=http://127.0.0.1:4567"* && $out != *LSE_* ]]'
daily 'printf "#!/bin/sh\nsleep 1\nps -eo args= > /tmp/wv-ps-\$\$\ngrep -c -F -- \"\$LSE_API_KEY\" /tmp/wv-ps-\$\$\nrm -f /tmp/wv-ps-\$\$\nhead -c 5 | wc -c\n" > ~/wv-tasks/pscheck && chmod 700 ~/wv-tasks/pscheck'
out=$(printf 'WV1 lse 4567 %s\n' "$SK1" | job "run-task-keys pscheck 60" 2>/dev/null)
expect "run-task-keys: the stand-in is in no process's arguments while the task runs; the task's stdin is empty" '[[ $(echo "$out" | sed -n 1p) == 0 && $(echo "$out" | sed -n 2p) == 0 ]]'
daily 'printf "#!/bin/sh\necho RAN\n" > ~/wv-tasks/marker && chmod 700 ~/wv-tasks/marker'
for badline in "" "WV1 lse 4567" "WV2 lse 4567 $SK1" "WV1 other 4567 $SK1" "WV1 lse 80 $SK1" "WV1 lse 99999 $SK1" \
    "WV1 lse 4567 wvsk_short" "WV1 lse 4567  $SK1" "WV1 lse 4567 $SK1 $SK1 $SK1 $SK1 $SK1" "WV1 lse 4567 $SK1;id" \
    "WV1 lse 4567 $SK1
WV1 lse 4567 $SK1"; do
  out=$(printf '%s\n' "$badline" | job "run-task-keys marker 60" 2>&1); rc=$?
  expect "run-task-keys refuses line '$(printf '%s' "$badline" | head -c 40 | tr '\n' '|')': exit 65, task not run" '[[ $rc == 65 && $out != *RAN* && $out == *"bad stand-in keys"* || $rc == 65 && $out == *"no stand-in keys"* && $out != *RAN* ]]'
done
out=$(job "run-task-keys marker 60" </dev/null 2>&1); rc=$?
expect "run-task-keys with nothing on stdin: exit 65, task not run" '[[ $rc == 65 && $out != *RAN* ]]'
out=$(printf 'WV1 lse 4567 %s\n' "$SK1" | job "run-task hello 60" 2>/dev/null)
expect "plain run-task ignores stdin and gets no stand-in variables" '[[ $out == hello* && $out != *LSE_* && $out != *WV_STANDIN* ]]'
jcert wv-admin
expect "a jobs-key certificate for wv-admin is refused on the everyday account" '! job "run-task hello 60" >/dev/null 2>&1'
expect "...and on the admin account" '! ssh "${O[@]}" -i "$W/run" -o CertificateFile="$W/run-cert.pub" opc@127.0.0.1 true >/dev/null 2>&1'
jcert wv-job
expect "a wv-job certificate cannot sign in to the admin account" '! ssh "${O[@]}" -i "$W/run" -o CertificateFile="$W/run-cert.pub" opc@127.0.0.1 true >/dev/null 2>&1'
expect "the jobs key itself (no certificate) cannot sign in" '! ssh "${O[@]}" -i "$W/jobsca" -o CertificateFile=/dev/null wv-agent@127.0.0.1 true >/dev/null 2>&1'
ssh-keygen -q -s "$W/jobsca" -I old -n wv-job -V "-10m:-5m" -O clear "$W/run.pub"
expect "an expired job pass is refused" '! job "run-task hello 60" >/dev/null 2>&1'
# ── §1 (SPEC-s1-jobs-account): the jobs account wv-jobs ─────────────────────────────────────────
jobw() { ssh "${O[@]}" -i "$W/run" -o CertificateFile="$W/run-cert.pub" wv-jobs@127.0.0.1 "$@"; }
jcert wv-job
expect "check 1: wv-jobs made: /bin/sh, password locked, no other groups, home 700" '[[ $(podman exec "$CT" getent passwd wv-jobs | cut -d: -f7) == /bin/sh && $(podman exec "$CT" passwd -S wv-jobs | cut -d" " -f2) =~ ^(L|LK)$ && $(podman exec "$CT" id -nG wv-jobs) == wv-jobs && $(podman exec "$CT" stat -c %U%a /home/wv-jobs) == wv-jobs700 ]]'
expect "check 1: its folders 700, no ~/wv-tasks; tasks folder root 755" '[[ $(podman exec "$CT" stat -c %U%a /home/wv-jobs/wv-export /home/wv-jobs/wv-import /home/wv-jobs/wv-work | sort -u) == wv-jobs700 && $(podman exec "$CT" stat -c %U%a /etc/wundervault/tasks/wv-jobs) == root755 ]] && ! podman exec "$CT" test -e /home/wv-jobs/wv-tasks'
expect "check 2: exactly one jobs line on wv-jobs, the same as the everyday one" '[[ $(podman exec "$CT" grep -c . /home/wv-jobs/.ssh/authorized_keys) == 1 && $(podman exec "$CT" cat /home/wv-jobs/.ssh/authorized_keys) == $(podman exec "$CT" grep wundervault-jobs-ca /home/wv-agent/.ssh/authorized_keys) ]]'
podman exec "$CT" sh -c 'printf "#!/bin/sh\nid -un\npwd\n" > /etc/wundervault/tasks/wv-jobs/whoami; chmod 755 /etc/wundervault/tasks/wv-jobs/whoami'
out=$(jobw "run-task whoami 60" 2>/dev/null)
expect "check 5: a root-installed task runs as wv-jobs in ~/wv-work/NAME" '[[ $out == $'"'"'wv-jobs\n/home/wv-jobs/wv-work/whoami'"'"' ]]'
podman exec "$CT" sh -c 'mkdir -p /home/wv-jobs/wv-tasks && printf "#!/bin/sh\necho ownhome\n" > /home/wv-jobs/wv-tasks/own && chmod 700 /home/wv-jobs/wv-tasks/own && chown -R wv-jobs /home/wv-jobs/wv-tasks'
out=$(jobw "run-task own 60" 2>&1); expect "check 5: a task in wv-jobs's own home is never run" '[[ $out == *"no such task"* && $out != *ownhome* ]]'
podman exec "$CT" sh -c 'cd /etc/wundervault/tasks/wv-jobs && ln -s whoami linked && cp whoami gw && chmod 775 gw && cp whoami mine && chown wv-jobs mine && cp whoami ow && chmod 757 ow'
for t in linked gw mine ow; do
  out=$(jobw "run-task $t 60" 2>&1); expect "check 5: refuses task '$t' (link / group-writable / not root-owned / others-writable)" '[[ $out == *"no such task"* && $out != *wv-jobs* ]]'
done
# --- SPEC-s4 check 9: export-file runs export-NAME as wv-jobs, stdout streamed back --------------------------
podman exec "$CT" sh -c 'printf "#!/bin/sh\nprintf \"backup-of-%%s-in-%%s\" \"\$(id -un)\" \"\$(pwd)\"\n" > /etc/wundervault/tasks/wv-jobs/export-site; chmod 755 /etc/wundervault/tasks/wv-jobs/export-site'
out=$(jobw "export-file site 60" 2>/dev/null)
expect "s4 check 9: export-file streams export-NAME's output, as wv-jobs in ~/wv-work/export-NAME" '[[ $out == "backup-of-wv-jobs-in-/home/wv-jobs/wv-work/export-site" ]]'
out=$(jobw "export-file nothere 60" 2>&1); rc=$?
expect "s4 check 9: a missing export task: exit 66" '[[ $rc == 66 && $out == *"no such task"* ]]'
podman exec "$CT" sh -c 'cp /etc/wundervault/tasks/wv-jobs/export-site /etc/wundervault/tasks/wv-jobs/export-gw && chmod 775 /etc/wundervault/tasks/wv-jobs/export-gw'
out=$(jobw "export-file gw 60" 2>&1); expect "s4 check 9: a group-writable export task is refused" '[[ $out == *"no such task"* && $out != *backup-of* ]]'
out=$(job "export-file site 60" 2>&1); expect "s4 check 9: export-file is refused on the everyday account" '[[ $out == *"only as the jobs account"* && $out != *backup-of* ]]'
podman exec "$CT" sh -c 'mkdir -p /home/wv-jobs/wv-export/mt && printf x > /home/wv-jobs/wv-export/mt/f && touch -d @1700000000 /home/wv-jobs/wv-export/mt/f && chown -R wv-jobs /home/wv-jobs/wv-export/mt'
err=$(jobw "fetch-file mt 60" 2>&1 >/dev/null)
expect "s4: fetch-file reports the file's age to the helper" '[[ $err == *"wv-job: file-mtime 1700000000"* ]]'
podman exec "$CT" chmod 777 /etc/wundervault/tasks/wv-jobs
out=$(jobw "run-task whoami 60" 2>&1); expect "check 5: refuses when the tasks folder is writable by others" '[[ $out == *"no such task"* ]]'
podman exec "$CT" chmod 755 /etc/wundervault/tasks/wv-jobs
podman exec "$CT" sh -c 'mv /etc/wundervault/tasks/wv-jobs /etc/wundervault/tasks/real && ln -s real /etc/wundervault/tasks/wv-jobs'
out=$(jobw "run-task whoami 60" 2>&1); expect "check 5: refuses when the tasks folder is a link" '[[ $out == *"no such task"* ]]'
podman exec "$CT" sh -c 'rm /etc/wundervault/tasks/wv-jobs && mv /etc/wundervault/tasks/real /etc/wundervault/tasks/wv-jobs'
podman exec "$CT" sh -c 'mkdir -p /home/wv-jobs/wv-export/site && echo secret-copy > /home/wv-jobs/wv-export/site/c1 && chown -R wv-jobs /home/wv-jobs/wv-export/site'
expect "check 6: fetch-file brings back from wv-jobs's own ~/wv-export" '[[ $(jobw "fetch-file site 60" 2>/dev/null) == secret-copy ]]'
expect "check 4: a job pass as wv-jobs runs nothing but the dispatcher" '[[ $(jobw "id" 2>&1) != *uid=* ]] && ! jobw "sh -c id" 2>/dev/null | grep -q uid='
expect "check 4: the everyday key cannot sign in as wv-jobs" '! ssh "${O[@]}" -i "$W/daily" wv-jobs@127.0.0.1 true >/dev/null 2>&1'
podman exec "$CT" sh -c 'mv /etc/wundervault/tasks/wv-jobs /etc/wundervault/tasks/real && chmod 700 /etc/wundervault/tasks/real && ln -s real /etc/wundervault/tasks/wv-jobs'
out=$(admin "sudo sh -s -- allow-jobs wv-agent '$JCA' $JFP" < "$B" 2>&1)
expect "r1 F3 / r2 F1: allow-jobs refuses a linked tasks folder, and leaves what it points to alone" '[[ $out == *"/etc/wundervault/tasks/wv-jobs is a link"* && $(podman exec "$CT" stat -c %a /etc/wundervault/tasks/real) == 700 ]]'
podman exec "$CT" chmod 755 /etc/wundervault/tasks/real
podman exec "$CT" sh -c 'rm /etc/wundervault/tasks/wv-jobs && mv /etc/wundervault/tasks/real /etc/wundervault/tasks/wv-jobs'
JFP2=WXYZ-EFGH-JKMN-PQRS
podman exec "$CT" useradd -m -s /bin/sh ev2 >/dev/null
out=$(admin "sudo sh -s -- allow-jobs ev2 '$JCA' $JFP2" < "$B" 2>&1)
podman exec "$CT" sh -c 'cd /home/ev2/.ssh && mv authorized_keys real && ln -s real authorized_keys'
out=$(admin "sudo sh -s -- stop-jobs ev2 $JFP2" < "$B" 2>&1)
expect "r2 F2: a linked everyday key file still lets stop-jobs take the line off wv-jobs" '[[ $out == *"is a link; refusing"* ]] && ! podman exec "$CT" grep -q "wundervault-jobs-ca:$JFP2" /home/wv-jobs/.ssh/authorized_keys'
podman exec "$CT" sh -c 'rm -f /home/ev2/.ssh/authorized_keys; mv /home/ev2/.ssh/real /home/ev2/.ssh/authorized_keys'
out=$(admin "sudo sh -s -- allow-jobs ev2 '$JCA' $JFP2" < "$B" 2>&1)
podman exec "$CT" userdel -r ev2 >/dev/null 2>&1
out=$(admin "sudo sh -s -- stop-jobs ev2 $JFP2" < "$B" 2>&1)
expect "r1 F4: stop-jobs still takes the line off wv-jobs when the everyday account is gone" '[[ $out != *FAIL* ]] && ! podman exec "$CT" grep -q "wundervault-jobs-ca:$JFP2" /home/wv-jobs/.ssh/authorized_keys && podman exec "$CT" grep -q "wundervault-jobs-ca:$JFP" /home/wv-jobs/.ssh/authorized_keys'
# ── SPEC-1.20 C: add-step / remove-step (the step a job runs, installed from the vault) ────────────
# No systemd in this container: the refusal is checked first, then a stand-in systemctl and a root loop
# that does what the path unit does, so the request -> root -> copy -> task protocol runs for real.
cert 900; jcert wv-job 30
out=$(admin "sudo sh -s -- add-step export bk folder /srv/data" < "$B" 2>&1)
expect "C2: without systemd, add-step export refuses and installs nothing" '[[ $out == *"doesn'"'"'t run systemd"* ]] && ! podman exec "$CT" test -e /etc/wundervault/tasks/wv-jobs/export-bk && ! podman exec "$CT" test -e /var/lib/wundervault-exports/bk'
podman exec "$CT" sh -c 'mkdir -p /run/systemd/system /srv/data && printf "#!/bin/sh\nexit 0\n" > /usr/local/bin/systemctl && chmod 755 /usr/local/bin/systemctl && echo root-only > /srv/data/secret && chmod 600 /srv/data/secret && chmod 700 /srv/data'
for bad in "export bk folder relative" "export bk folder /srv/../etc" "export bk folder /" "export bk folder /." "export bk folder //" "export bk folder /srv/./data" "export bk folder /nope" "export bk other" "export Bad folder /srv/data" "export bk folder '/srv/data;id'" "export ../x folder /srv/data"; do
  out=$(admin "sudo sh -s -- add-step $bad" < "$B" 2>&1)
  expect "C2: add-step refuses '$bad'" '[[ $out == *FAIL* && $out != *PASS\ backup\ step* ]]'
done
out=$(admin "sudo sh -s -- add-step export site site-wundervault" < "$B" 2>&1)
expect "C2: site-wundervault needs the site backup program" '[[ $out == *"has no Wundervault site backup"* ]]'
out=$(admin "sudo sh -s -- add-step export bk folder /srv/data" < "$B" 2>&1)
expect "C2: add-step export (folder) installs" '[[ $out == *"PASS backup step bk installed"* && $out != *FAIL* ]]'
expect "C2: producer, runner, task root 755; ask/ root:wv-jobs 1770; out/ root:wv-jobs 750; units 644" '[[ $(podman exec "$CT" stat -c "%U:%G %a" /usr/local/lib/wundervault/exports/bk /usr/local/lib/wundervault/wv-export-run /etc/wundervault/tasks/wv-jobs/export-bk | sort -u) == "root:root 755" && $(podman exec "$CT" stat -c "%U:%G %a" /var/lib/wundervault-exports/bk/ask) == "root:wv-jobs 1770" && $(podman exec "$CT" stat -c "%U:%G %a" /var/lib/wundervault-exports/bk/out) == "root:wv-jobs 750" && $(podman exec "$CT" stat -c %a /etc/systemd/system/wv-export@.path /etc/systemd/system/wv-export@.service | sort -u) == 644 ]]'
expect "C2: the jobs account still has no sudo at all" '! podman exec "$CT" sudo -n -l -U wv-jobs 2>/dev/null | grep -qi "may run"'
expect "C2: the jobs account cannot change the copy folder or the producer" '! podman exec -u wv-jobs "$CT" sh -c "touch /var/lib/wundervault-exports/bk/out/x" 2>/dev/null && ! podman exec -u wv-jobs "$CT" sh -c "echo id >> /usr/local/lib/wundervault/exports/bk" 2>/dev/null'
# What the .path unit does: when a request appears, root runs wv-export-run.
podman exec -d "$CT" sh -c 'while :; do { [ -e /var/lib/wundervault-exports/bk/ask/request ] || [ -e /var/lib/wundervault-exports/bk/ask/done ]; } && /usr/local/lib/wundervault/wv-export-run bk; sleep 1; done'
out=$(jobw "export-file bk 60" 2>/dev/null | tar -xzOf - ./secret 2>/dev/null)
expect "C2: export-file through the step brings back a root-only file, made by root on request" '[[ $out == root-only ]]'
sleep 3
expect "r1 B2: once collected, root deletes the copy (nothing left waiting on the server)" '! podman exec "$CT" test -e /var/lib/wundervault-exports/bk/ask/request && ! podman exec "$CT" test -e /var/lib/wundervault-exports/bk/out/backup'
out=$(admin "sudo sh -s -- add-step export bk folder /srv/data" < "$B" 2>&1)
expect "r1 F6: the same backup step again is fine" '[[ $out == *"PASS backup step bk installed"* && $out != *FAIL* ]]'
podman exec "$CT" mkdir -p /srv/other
out=$(admin "sudo sh -s -- add-step export bk folder /srv/other" < "$B" 2>&1)
expect "r1 F6: a different backup step of the same name is refused, the first left as it was" '[[ $out == *"a different backup step named bk"* ]] && podman exec "$CT" grep -q "/srv/data" /usr/local/lib/wundervault/exports/bk'
podman exec "$CT" sh -c 'printf "#!/bin/sh\nexit 3\n" > /usr/local/lib/wundervault/exports/bk'
out=$(jobw "export-file bk 60" 2>&1); rc=$?
expect "C2: a failed backup is a failed job (exit 70), never the old copy" '[[ $rc == 70 && $out == *"backup failed on the server (code 3)"* && $out != *root-only* ]]'
podman exec "$CT" sh -c 'pkill -f "wundervault-exports/bk/ask/request" || true'
# C3: task steps
TS=$(printf '#!/bin/sh\necho step-ran-as-$(id -un)\n'); TB=$(printf '%s\n' "$TS" | base64 -w0); TH=$(printf '%s\n' "$TS" | sha256sum | cut -d' ' -f1)
out=$(admin "sudo sh -s -- add-step task lse-flow 0000000000000000000000000000000000000000000000000000000000000000 $TB" < "$B" 2>&1)
expect "C3: a script that isn't the approved one (fingerprint differs) is refused" '[[ $out == *"isn'"'"'t the one you approved"* ]] && ! podman exec "$CT" test -e /etc/wundervault/tasks/wv-jobs/lse-flow'
NB=$(printf 'echo no-shebang\n' | base64 -w0); NH=$(printf 'echo no-shebang\n' | sha256sum | cut -d' ' -f1)
out=$(admin "sudo sh -s -- add-step task lse-flow $NH $NB" < "$B" 2>&1); expect "C3: a script without #! is refused" '[[ $out == *"must start with #!"* ]]'
out=$(admin "sudo sh -s -- add-step task export-bk $TH $TB" < "$B" 2>&1); expect "r2 F4: a task can't take a backup's task name" '[[ $out == *"can'"'"'t start with export-"* ]]'
out=$(admin "sudo sh -s -- remove-step task export-bk" < "$B" 2>&1); expect "r2 F4: remove-step task export-NAME is refused" '[[ $out == "FAIL arguments" ]]'
out=$(admin "sudo sh -s -- add-step task lse-flow $TH $TB" < "$B" 2>&1)
expect "C3: add-step task installs the approved script, root 755" '[[ $out == *"PASS task step lse-flow installed"* && $(podman exec "$CT" stat -c "%U %a" /etc/wundervault/tasks/wv-jobs/lse-flow) == "root 755" ]]'
expect "C3: it runs as wv-jobs through the dispatcher" '[[ $(jobw "run-task lse-flow 60" 2>/dev/null) == step-ran-as-wv-jobs ]]'
out=$(admin "sudo sh -s -- add-step task lse-flow $TH $TB" < "$B" 2>&1); expect "r1 F6: the same script again is fine" '[[ $out == *"already installed"* && $out != *FAIL* ]]'
T2=$(printf '#!/bin/sh\necho other\n'); T2B=$(printf '%s\n' "$T2" | base64 -w0); T2H=$(printf '%s\n' "$T2" | sha256sum | cut -d' ' -f1)
out=$(admin "sudo sh -s -- add-step task lse-flow $T2H $T2B" < "$B" 2>&1)
expect "r1 F6: a different script under a name in use is refused; the first keeps running" '[[ $out == *"a different task named lse-flow"* && $(jobw "run-task lse-flow 60" 2>/dev/null) == step-ran-as-wv-jobs ]]'
out=$(admin "sudo sh -s -- add-step task bk $TH $TB" < "$B" 2>&1)
out=$(admin "sudo sh -s -- allow-jobs wv-agent '$JCA' $JFP" < "$B" 2>&1)
expect "C: allow-jobs still passes after steps are added (the jobs account has no sudo)" '[[ $out != *FAIL* ]]'
# ── SPEC-1.20 G: a task brings its code, its Python packages, a folder it writes ─────────────────
# The helper sends the code bundle ahead of the script exactly like this (src/server-setup.ts codePrelude).
withcode() { printf 'WV_CODE=$(mktemp /tmp/.wv-code.XXXXXX) || exit 2\ntrap '"'"'rm -f "$WV_CODE"'"'"' EXIT\nbase64 -d > "$WV_CODE" <<'"'"'WVCODEB64'"'"'\n'; base64 -w76 "$1"; printf 'WVCODEB64\n'; cat "$B"; }
mkdir -p "$W/code/sub"; printf 'hello-from-code\n' > "$W/code/sub/msg.txt"; printf '#!/bin/sh\necho run\n' > "$W/code/run.sh"; chmod 700 "$W/code/run.sh"; chmod 600 "$W/code/sub/msg.txt"
tar -C "$W/code" -czf "$W/code.tgz" .; CH=$(sha256sum "$W/code.tgz" | cut -d' ' -f1)
GS=$(printf '#!/bin/sh\ncat /usr/local/lib/wundervault/code/gtask/sub/msg.txt\n'); GB=$(printf '%s\n' "$GS" | base64 -w0); GH=$(printf '%s\n' "$GS" | sha256sum | cut -d' ' -f1)
gone() { ! podman exec "$CT" test -e /etc/wundervault/tasks/wv-jobs/gtask && ! podman exec "$CT" test -e /usr/local/lib/wundervault/code/gtask; }
out=$(admin "sudo sh -s -- add-step task gtask $GH $GB code $CH" < "$B" 2>&1)
expect "G1: code named but not sent: refused, nothing installed" '[[ $out == *"code bundle didn'"'"'t arrive"* ]] && gone'
out=$(withcode "$W/code.tgz" | admin "sudo sh -s -- add-step task gtask $GH $GB code $(printf %064d 0)" 2>&1)
expect "G1: a bundle that isn't the approved one is refused, nothing installed" '[[ $out == *"code bundle isn'"'"'t the one you approved"* ]] && gone'
mkdir -p "$W/codel"; ln -s /etc/shadow "$W/codel/x"; tar -C "$W/codel" -czf "$W/codel.tgz" .; LH=$(sha256sum "$W/codel.tgz" | cut -d' ' -f1)
out=$(withcode "$W/codel.tgz" | admin "sudo sh -s -- add-step task gtask $GH $GB code $LH" 2>&1)
expect "G1: a bundle with a link is refused, nothing installed" '[[ $out == *"link"* && $out == *FAIL* ]] && gone'
printf 'x\n' > "$W/evil"; tar -C "$W" -czf "$W/codeu.tgz" --transform 's,^evil,../evil,' evil; UH=$(sha256sum "$W/codeu.tgz" | cut -d' ' -f1)
out=$(withcode "$W/codeu.tgz" | admin "sudo sh -s -- add-step task gtask $GH $GB code $UH" 2>&1)
expect "G1: a bundle with a ../ name is refused, nothing installed" '[[ $out == *"plain relative path"* ]] && gone && ! podman exec "$CT" test -e /usr/local/lib/wundervault/evil'
out=$(withcode "$W/code.tgz" | admin "sudo sh -s -- add-step task gtask $GH $GB code $CH" 2>&1)
expect "G1: the approved bundle installs root-owned, read-only to the jobs account, task last" '[[ $out == *"PASS code gtask installed"* && $out == *"PASS task step gtask installed"* && $(podman exec "$CT" stat -c "%U %a" /usr/local/lib/wundervault/code/gtask/sub/msg.txt /usr/local/lib/wundervault/code/gtask/run.sh | tr "\n" " ") == "root 644 root 755 " ]]'
expect "G1: the task reads its code as wv-jobs" '[[ $(jobw "run-task gtask 60" 2>/dev/null) == hello-from-code ]] && ! podman exec "$CT" runuser -u wv-jobs -- touch /usr/local/lib/wundervault/code/gtask/x 2>/dev/null'
out=$(withcode "$W/code.tgz" | admin "sudo sh -s -- add-step task gtask $GH $GB code $CH" 2>&1)
expect "G1: the same bundle again is fine" '[[ $out == *"already installed (the same bundle)"* && $out != *FAIL* ]]'
printf 'changed\n' > "$W/code/sub/msg.txt"; tar -C "$W/code" -czf "$W/code2.tgz" .; C2H=$(sha256sum "$W/code2.tgz" | cut -d' ' -f1)
out=$(withcode "$W/code2.tgz" | admin "sudo sh -s -- add-step task gtask $GH $GB code $C2H" 2>&1)
expect "G1: different code under a name in use is refused; the old keeps running" '[[ $out == *"different code named gtask"* && $(jobw "run-task gtask 60" 2>/dev/null) == hello-from-code ]]'
expect "G1: no temp copy of the bundle is left behind" '[[ -z $(podman exec "$CT" sh -c "ls /tmp/.wv-code.* 2>/dev/null") ]]'
# G8: a folder the jobs account may write
for bad in /etc/wv-x /home/opc/x /var/lib/x /srv /usr/local/x '/srv/a/../b' /srv//a; do
  out=$(admin "sudo sh -s -- add-step task wtask $TH $TB writes '$bad'" < "$B" 2>&1)
  expect "G8: refuses to let jobs write $bad" '[[ $out == *FAIL* ]] && ! podman exec "$CT" test -e /etc/wundervault/tasks/wv-jobs/wtask'
done
podman exec "$CT" sh -c 'install -d -o opc -m 755 /srv/opcown'
out=$(admin "sudo sh -s -- add-step task wtask $TH $TB writes /srv/opcown/data" < "$B" 2>&1)
expect "G8: refuses a folder under one another account can change" '[[ $out == *"can be changed by someone other than root"* ]] && ! podman exec "$CT" test -e /srv/opcown/data'
out=$(admin "sudo sh -s -- add-step task wtask $TH $TB writes /srv/jobdata/lse" < "$B" 2>&1)
expect "G8: a new folder is made and the jobs account can write there" '[[ $out == *"PASS wv-jobs can write in /srv/jobdata/lse"* && $out == *"PASS task step wtask installed"* ]] && podman exec "$CT" runuser -u wv-jobs -- sh -c "echo d > /srv/jobdata/lse/f"'
out=$(admin "sudo sh -s -- add-step task wtask $TH $TB writes /srv/jobdata/other" < "$B" 2>&1)
expect "G8: the same step can't switch to another folder" '[[ $out == *"already writes to another folder"* ]]'
out=$(admin "sudo sh -s -- remove-step task wtask" < "$B" 2>&1)
expect "G8: taking the step out ends the writing, keeps the files" '[[ $out == *"can no longer write in /srv/jobdata/lse"* ]] && ! podman exec "$CT" runuser -u wv-jobs -- sh -c "echo d > /srv/jobdata/lse/g" 2>/dev/null && podman exec "$CT" test -f /srv/jobdata/lse/f'
expect "G r1 F7: a file the jobs account made there can't be changed by it any more" '! podman exec "$CT" runuser -u wv-jobs -- sh -c "echo x >> /srv/jobdata/lse/f" 2>/dev/null && [[ $(podman exec "$CT" stat -c %U /srv/jobdata/lse/f) == root ]]'
# G7: Python packages (wheels only, exact pins)
podman exec "$CT" sh -c 'mv /usr/bin/python3 /root/py3-hidden 2>/dev/null; true'
out=$(admin "sudo sh -s -- add-step task ptask $TH $TB python six==1.16.0" < "$B" 2>&1)
expect "G7: no python3: refused, nothing installed" '[[ $out == *"no python3"* ]] && ! podman exec "$CT" test -e /etc/wundervault/tasks/wv-jobs/ptask'
podman exec "$CT" sh -c 'mv /root/py3-hidden /usr/bin/python3 2>/dev/null; true'
for bad in six 'six>=1' 'six==1;id' '--index-url=http://x'; do
  out=$(admin "sudo sh -s -- add-step task ptask $TH $TB python '$bad'" < "$B" 2>&1)
  expect "G7: refuses the pin '$bad'" '[[ $out == *FAIL* ]] && ! podman exec "$CT" test -e /usr/local/lib/wundervault/venv/ptask'
done
if [ "$CT" = wv-admin-test-ol9 ]; then podman exec "$CT" sh -c 'dnf -y -q install python3 acl >/dev/null 2>&1'
else podman exec "$CT" sh -c 'apt-get update -qq >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3-venv acl >/dev/null 2>&1'; fi
out=$(admin "sudo sh -s -- add-step task ptask $TH $TB python six==1.16.0" < "$B" 2>&1)
expect "G7: exact pins install as wheels; the jobs account can use them, not change them" '[[ $out == *"PASS Python packages for ptask installed: six==1.16.0"* ]] && podman exec "$CT" runuser -u wv-jobs -- /usr/local/lib/wundervault/venv/ptask/bin/python -c "import six" && ! podman exec "$CT" runuser -u wv-jobs -- touch /usr/local/lib/wundervault/venv/ptask/x 2>/dev/null'
out=$(admin "sudo sh -s -- add-step task dtask $TH $TB python requests==2.32.3" < "$B" 2>&1)
expect "G r1 B3: a package whose dependencies aren't all listed is refused, nothing installed" '[[ $out == *"didn'"'"'t install"* ]] && ! podman exec "$CT" test -e /usr/local/lib/wundervault/venv/dtask && ! podman exec "$CT" test -e /etc/wundervault/tasks/wv-jobs/dtask'
out=$(admin "sudo sh -s -- add-step task ptask $TH $TB python six==1.15.0" < "$B" 2>&1)
expect "G7: other packages under a name in use are refused" '[[ $out == *"different Python packages named ptask"* ]]'
out=$(admin "sudo sh -s -- add-step task atask $TH $TB writes /srv/jobdata/acl" < "$B" 2>&1)
expect "G8: with ACLs the jobs account writes there and new files stay writable to it" '[[ $out == *"PASS wv-jobs can write"* ]] && podman exec "$CT" sh -c "mkdir /srv/jobdata/acl/sub" && podman exec "$CT" runuser -u wv-jobs -- sh -c "echo x > /srv/jobdata/acl/sub/f"'
out=$(admin "sudo sh -s -- add-step task btask $TH $TB writes /srv/jobdata/acl" < "$B" 2>&1)
out=$(admin "sudo sh -s -- remove-step task atask" < "$B" 2>&1)
expect "G r1 B1: a folder another step writes stays writable when one step is taken out" '[[ $out == *"stays writable: step btask"* ]] && podman exec "$CT" runuser -u wv-jobs -- sh -c "echo y > /srv/jobdata/acl/sub/g"'
out=$(admin "sudo sh -s -- add-step task ctask $TH $TB writes /srv/jobdata/acl/inner" < "$B" 2>&1)
expect "G r2: a folder inside one the jobs account can write is refused (it could swap it)" '[[ $out == *"can be changed by someone other than root"* ]] && ! podman exec "$CT" test -e /srv/jobdata/acl/inner'
admin "sudo sh -s -- remove-step task btask" < "$B" >/dev/null 2>&1
out=$(admin "sudo sh -s -- add-step task ctask $TH $TB writes /srv/jobdata/nest/inner" < "$B" 2>&1)
out=$(admin "sudo sh -s -- add-step task etask $TH $TB writes /srv/jobdata/nest" < "$B" 2>&1)
out=$(admin "sudo sh -s -- remove-step task etask" < "$B" 2>&1)
expect "G r2 B3: a folder with another step's folder inside it stays writable" '[[ $out == *"stays writable: step ctask"* ]] && podman exec "$CT" runuser -u wv-jobs -- sh -c "echo z > /srv/jobdata/nest/inner/h"'
out=$(admin "sudo sh -s -- add-step task ftask $TH $TB writes /srv/jobdata/par/kid" < "$B" 2>&1)
out=$(admin "sudo sh -s -- add-step task htask $TH $TB writes /srv/jobdata/par" < "$B" 2>&1)
out=$(admin "sudo sh -s -- remove-step task htask" < "$B" 2>&1)
expect "G r3 F1: the outer folder is held while a step inside it remains" '[[ $out == *"stays writable: step ftask"* ]]'
out=$(admin "sudo sh -s -- remove-step task ftask" < "$B" 2>&1)
expect "G r3 F1: ...and taken back with the last step, both folders" '[[ $out == *"can no longer write in /srv/jobdata/par"* ]] && ! podman exec "$CT" runuser -u wv-jobs -- sh -c "echo q > /srv/jobdata/par/x" 2>/dev/null && ! podman exec "$CT" runuser -u wv-jobs -- sh -c "echo q > /srv/jobdata/par/kid/x" 2>/dev/null'
podman exec "$CT" sh -c 'mv "$(command -v setfacl)" /root/setfacl-hidden'
out=$(admin "sudo sh -s -- remove-step task ctask" < "$B" 2>&1)
expect "G r2 F6: a take-back that can't be done fails and keeps the record" '[[ $out == *"could not take back"* ]] && podman exec "$CT" sh -c "ls /var/lib/wundervault*/writes/.held-ctask"'
podman exec "$CT" sh -c 'mv /root/setfacl-hidden /usr/bin/setfacl'
out=$(admin "sudo sh -s -- remove-step task ctask" < "$B" 2>&1)
expect "G r2 F6: ...and the next try takes it back" '[[ $out == *"can no longer write in /srv/jobdata/nest/inner"* ]] && ! podman exec "$CT" runuser -u wv-jobs -- sh -c "echo z > /srv/jobdata/nest/inner/k" 2>/dev/null'
out=$(admin "sudo sh -s -- remove-step task ptask" < "$B" 2>&1); admin "sudo sh -s -- remove-step task gtask" < "$B" >/dev/null 2>&1
expect "G: remove-step task takes out its code and Python packages too" '! podman exec "$CT" test -e /usr/local/lib/wundervault/venv/ptask && ! podman exec "$CT" test -e /usr/local/lib/wundervault/code/gtask && ! podman exec "$CT" test -e /usr/local/lib/wundervault/code/.gtask.sha256'
# C6
out=$(admin "sudo sh -s -- remove-step export bk" < "$B" 2>&1)
expect "r1 F7: removing the backup bk leaves the task bk" 'podman exec "$CT" test -e /etc/wundervault/tasks/wv-jobs/bk'
admin "sudo sh -s -- remove-step task lse-flow" < "$B" >/dev/null 2>&1; admin "sudo sh -s -- remove-step task bk" < "$B" >/dev/null 2>&1
expect "C6: remove-step takes out the task, producer and spool, and nothing else" '[[ $out == *"PASS backup step bk removed"* ]] && ! podman exec "$CT" test -e /etc/wundervault/tasks/wv-jobs/export-bk && ! podman exec "$CT" test -e /usr/local/lib/wundervault/exports/bk && ! podman exec "$CT" test -e /var/lib/wundervault-exports/bk && ! podman exec "$CT" test -e /etc/wundervault/tasks/wv-jobs/lse-flow && podman exec "$CT" test -e /etc/wundervault/tasks/wv-jobs/whoami'
out=$(admin "sudo sh -s -- remove-step task '../whoami'" < "$B" 2>&1); expect "C6: remove-step refuses a path" '[[ $out == "FAIL arguments" ]] && podman exec "$CT" test -e /etc/wundervault/tasks/wv-jobs/whoami'
podman exec "$CT" sh -c 'rm -f /usr/local/bin/systemctl; rmdir /run/systemd/system 2>/dev/null || true'

# ── SPEC-replace-a-computer: swap-jobs moves one computer's jobs line to another ─────────────
ssh-keygen -q -t ed25519 -N '' -C jobsca3 -f "$W/jobsca3"; JCA3=$(cut -d' ' -f1,2 "$W/jobsca3.pub"); JFP3=NEWC-EFGH-JKMN-PQRS
jcert3() { ssh-keygen -q -s "$W/jobsca3" -I "wv-job test" -n wv-job -V "-1m:+5m" -O clear "$W/run.pub"; }
hasl() { podman exec "$CT" grep -q "wundervault-jobs-ca:$2" "/home/$1/.ssh/authorized_keys"; }
out=$(admin "sudo sh -s -- swap-jobs wv-agent '$JCA3' $JFP $JFP" < "$B" 2>&1)
expect "swap-jobs refuses a computer replacing itself" '[[ $out == *"can'"'"'t replace itself"* ]] && hasl wv-agent $JFP'
out=$(admin "sudo sh -s -- swap-jobs wv-agent '$CA' $JFP3 $JFP" < "$B" 2>&1)
expect "swap-jobs refuses the admin key as the new jobs key; old line kept" '[[ $out == *"FAIL that is the admin or emergency key"* ]] && hasl wv-agent $JFP && hasl wv-jobs $JFP && ! hasl wv-agent $JFP3'
out=$(admin "sudo sh -s -- swap-jobs opc '$JCA3' $JFP3 $JFP" < "$B" 2>&1)
expect "swap-jobs refuses the admin account" '[[ $out == *"FAIL that is the admin account"* ]] && hasl wv-jobs $JFP'
out=$(admin "sudo sh -s -- swap-jobs wv-agent '$JCA3' $JFP3 'x;id'" < "$B" 2>&1)
expect "swap-jobs refuses a bad old computer id" '[[ $out == "FAIL arguments" ]]'
podman exec "$CT" sh -c 'mv /etc/wundervault/tasks/wv-jobs /etc/wundervault/tasks/real && ln -s real /etc/wundervault/tasks/wv-jobs'
out=$(admin "sudo sh -s -- swap-jobs wv-agent '$JCA3' $JFP3 $JFP" < "$B" 2>&1)
expect "swap-jobs: when the new line can't go in, the old one is not taken off" '[[ $out == *FAIL* ]] && hasl wv-agent $JFP && hasl wv-jobs $JFP && ! hasl wv-jobs $JFP3'
podman exec "$CT" sh -c 'rm /etc/wundervault/tasks/wv-jobs && mv /etc/wundervault/tasks/real /etc/wundervault/tasks/wv-jobs'
# Mutation check: a script that adds the new line but never takes the old one off must FAIL.
grep -v '^  stop_jobs "\$everyday" "\$oldfp"$' "$B" > "$W/mutant.sh"
expect "mutant really lacks the drop" '[[ $(grep -c "stop_jobs \"\$everyday\" \"\$oldfp\"" "$W/mutant.sh") == 0 && $(grep -c "stop_jobs \"\$everyday\" \"\$oldfp\"" "$B") == 1 ]]'
out=$(admin "sudo sh -s -- swap-jobs wv-agent '$JCA3' $JFP3 $JFP" < "$W/mutant.sh" 2>&1)
expect "an appending swap is caught by the read-back: FAIL, not PASS" '[[ $out == *"FAIL computer $JFP is still allowed on wv-jobs"* && $out != *"moved to computer"* ]]'
out=$(admin "sudo sh -s -- swap-jobs wv-agent '$JCA3' $JFP3 $JFP" < "$B" 2>&1)
expect "swap-jobs" '[[ $out == *"PASS jobs from computer $JFP moved to computer $JFP3 on wv-agent and wv-jobs"* && $out != *FAIL* ]]'
expect "after swap-jobs: exactly one new line on each account, no old line anywhere" '[[ $(podman exec "$CT" grep -c "wundervault-jobs-ca:$JFP3" /home/wv-agent/.ssh/authorized_keys) == 1 && $(podman exec "$CT" grep -c "wundervault-jobs-ca:$JFP3" /home/wv-jobs/.ssh/authorized_keys) == 1 ]] && ! hasl wv-agent $JFP && ! hasl wv-jobs $JFP'
jcert wv-job
expect "after swap-jobs the old computer's job pass is refused" '! job "run-task hello 60" >/dev/null 2>&1 && ! jobw "run-task whoami 60" >/dev/null 2>&1'
jcert3
expect "...and the new computer's job pass gets in" '[[ $(job "run-task hello 60" 2>/dev/null) == hello* && $(jobw "run-task whoami 60" 2>/dev/null) == wv-jobs* ]]'
expect "...the everyday key still works and its line is untouched" '[[ $(daily "id -un") == wv-agent && $(podman exec "$CT" grep -c wundervault-everyday /home/wv-agent/.ssh/authorized_keys) == 1 ]]'
out=$(admin "sudo sh -s -- swap-jobs wv-agent '$JCA' $JFP $JFP3" < "$B" 2>&1)
expect "swap-jobs back (for the stop-jobs checks below)" '[[ $out != *FAIL* ]] && hasl wv-agent $JFP && ! hasl wv-agent $JFP3 && ! hasl wv-jobs $JFP3'
jcert wv-job
out=$(admin "sudo sh -s -- stop-jobs wv-agent $JFP" < "$B" 2>&1)
expect "stop-jobs" '[[ $out == *"PASS jobs from computer $JFP stopped on wv-agent"* && $out != *FAIL* ]]'
expect "after stop-jobs a fresh job pass is refused" '! job "run-task hello 60" >/dev/null 2>&1'
expect "check 7: after stop-jobs no job pass gets in as wv-jobs either" '! jobw "run-task whoami 60" >/dev/null 2>&1 && ! podman exec "$CT" grep -q wundervault-jobs-ca /home/wv-jobs/.ssh/authorized_keys'
expect "...the everyday key still works and its line is untouched" '[[ $(daily "id -un") == wv-agent && $(podman exec "$CT" grep -c wundervault-everyday /home/wv-agent/.ssh/authorized_keys) == 1 ]]'
out=$(admin "sudo sh -s -- stop-jobs wv-agent $JFP" < "$B" 2>&1)
expect "stop-jobs again says so, changes nothing" '[[ $out == *"were not allowed"* ]]'

# ── SPEC-d18: jobs-here, run by the helper as root on a device with NO admin setup ──────────────
# A second, fresh container. The helper app already owns /var/lib/wundervault here (as installed by
# install-daemon.sh): the setup must leave that folder to it and keep its own state elsewhere.
CT2=$CT-d18; PORT2=$((PORT + 1))
podman rm -f "$CT2" >/dev/null 2>&1
podman run -d --name "$CT2" -p 127.0.0.1:$PORT2:22 "$IMG" >/dev/null; sleep 1
podman exec "$CT2" sh -c 'echo "PerSourcePenalties no" >> /etc/ssh/sshd_config; sshd -t && kill -HUP 1
  useradd --system --no-create-home --home-dir /var/lib/wundervault wundervault
  install -d -o wundervault -g wundervault -m 700 /var/lib/wundervault
  echo key > /var/lib/wundervault/broker-key.pem; chown wundervault /var/lib/wundervault/broker-key.pem; chmod 600 /var/lib/wundervault/broker-key.pem'
sleep 1
here() { podman exec -i "$CT2" sh -s -- "$@" < "$B" 2>&1; }
job2() { ssh "${O[@]/$PORT/$PORT2}" -i "$W/run" -o CertificateFile="$W/run-cert.pub" "$1"@127.0.0.1 "${@:2}"; }
out=$(here jobs-here root "$JCA" $JFP); expect "jobs-here refuses root" '[[ $out == *"FAIL jobs never run as root"* ]]'
out=$(here jobs-here wv-agent "$JCA" 'x;id'); expect "jobs-here refuses a bad device id" '[[ $out == "FAIL arguments" ]]'
out=$(here jobs-here 'Bad!' "$JCA" $JFP); expect "jobs-here refuses a bad account name" '[[ $out == "FAIL arguments" ]]'
out=$(here jobs-here wv-agent 'ssh-rsa AAAA' $JFP); expect "jobs-here refuses a key that is not ed25519" '[[ $out == "FAIL arguments" ]]'
podman exec "$CT2" sh -c 'mkdir -p /etc/skel/.ssh && echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl skel" > /etc/skel/.ssh/authorized_keys'
podman exec "$CT2" sh -c 'useradd -m -s /bin/sh -G '"$ADMG"' sudoer1 && echo sudoer1:pw1234567 | chpasswd' >/dev/null
shadow_before=$(podman exec "$CT2" grep '^sudoer1:' /etc/shadow)
out=$(here jobs-here sudoer1 "$JCA" $JFP); expect "jobs-here refuses an existing account with admin rights (check 4)" '[[ $out == *"in group $ADMG"* ]] && ! podman exec "$CT2" grep -qs wundervault-jobs-ca /home/sudoer1/.ssh/authorized_keys'
expect "...and leaves that account's password exactly as it was (r1 F1)" '[[ $(podman exec "$CT2" grep "^sudoer1:" /etc/shadow) == "$shadow_before" ]]'
expect "...and leaves no record" '! podman exec "$CT2" test -e /etc/wundervault/jobs-here'
expect "r1 F1: a new wv-jobs gets nothing from /etc/skel (no inherited key)" '! podman exec "$CT2" grep -qs skel /home/wv-jobs/.ssh/authorized_keys'
podman exec "$CT2" rm -rf /etc/skel/.ssh
# (wv-jobs may exist already: the refusals above run jobs-here, which makes it first.)
podman exec "$CT2" sh -c '{ id wv-jobs || useradd -m -s /bin/sh wv-jobs; } && mkdir -p /home/wv-jobs/.ssh && echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl planted" > /home/wv-jobs/.ssh/authorized_keys && chown -R wv-jobs /home/wv-jobs/.ssh' >/dev/null
out=$(here jobs-here wv-agent "$JCA" $JFP)
expect "check 3: an existing wv-jobs with another key is refused, nothing changed" '[[ $out == *"sign-in keys that are not Wundervault job lines"* ]] && [[ $(podman exec "$CT2" grep -c . /home/wv-jobs/.ssh/authorized_keys) == 1 ]] && ! podman exec "$CT2" test -e /etc/wundervault/jobs-here && ! podman exec "$CT2" id wv-agent >/dev/null 2>&1'
podman exec "$CT2" sh -c ': > /home/wv-jobs/.ssh/authorized_keys; echo wv-jobs:pw1234567 | chpasswd'
out=$(here jobs-here wv-agent "$JCA" $JFP); expect "check 3: an existing wv-jobs with a password is refused" '[[ $out == *"has a password"* ]]'
podman exec "$CT2" sh -c 'passwd -l wv-jobs >/dev/null; usermod -aG '"$ADMG"' wv-jobs'
out=$(here jobs-here wv-agent "$JCA" $JFP); expect "check 3: an existing wv-jobs with admin rights is refused" '[[ $out == *"wv-jobs is in group $ADMG"* ]]'
podman exec "$CT2" sh -c 'userdel -r wv-jobs' >/dev/null 2>&1
podman exec "$CT2" sh -c 'useradd -m -o -u "$(id -u sudoer1)" -s /bin/sh wv-jobs' >/dev/null 2>&1
out=$(here jobs-here wv-agent "$JCA" $JFP); expect "r1 B2: a wv-jobs sharing another account's user id is refused" '[[ $out == *"same user id as wv-jobs"* ]]'
podman exec "$CT2" sh -c 'userdel -r wv-jobs; useradd -m -s /bin/sh wv-jobs; echo "wv-jobs ALL=(ALL) NOPASSWD: /bin/true" > /etc/sudoers.d/wvj; chmod 440 /etc/sudoers.d/wvj' >/dev/null 2>&1
out=$(here jobs-here wv-agent "$JCA" $JFP); expect "r2 B1: a wv-jobs with its own sudo rule is refused" '[[ $out == *"may run commands with sudo"* ]]'
podman exec "$CT2" sh -c 'rm -f /etc/sudoers.d/wvj; mkdir -p /home/wv-jobs/.ssh && echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl k2" > /home/wv-jobs/.ssh/authorized_keys2 && chown -R wv-jobs /home/wv-jobs/.ssh' >/dev/null 2>&1
out=$(here jobs-here wv-agent "$JCA" $JFP); expect "r2: a wv-jobs with an authorized_keys2 file is refused" '[[ $out == *"has an authorized_keys2 file"* ]]'
podman exec "$CT2" sh -c 'userdel -r wv-jobs; useradd -m -s /usr/sbin/nologin wv-jobs' >/dev/null 2>&1
out=$(here jobs-here wv-agent "$JCA" $JFP); expect "r1 B1: a wv-jobs whose shell can't run jobs is refused" '[[ $out == *"can'"'"'t run jobs; it needs /bin/sh"* ]]'
podman exec "$CT2" sh -c 'userdel -r wv-jobs' >/dev/null 2>&1
podman exec "$CT2" sh -c 'cp /etc/ssh/sshd_config /root/sshd_config.allow; echo "AllowUsers wv-agent opc" >> /etc/ssh/sshd_config; kill -HUP 1'; sleep 1
out=$(here jobs-here wv-agent "$JCA" $JFP)
expect "check 9: AllowUsers without wv-jobs: FAIL naming it, nothing reported done" '[[ $out == *"keep wv-jobs out"* && $out != *"runs your jobs"* ]] && ! podman exec "$CT2" test -e /etc/wundervault/jobs-here'
podman exec "$CT2" sh -c 'cp /root/sshd_config.allow /etc/ssh/sshd_config; kill -HUP 1'; sleep 1
podman exec "$CT2" sh -c 'echo "AllowUsers wv-agent opc wv-jobs@10.0.0.*" >> /etc/ssh/sshd_config; kill -HUP 1'; sleep 1
out=$(here jobs-here wv-agent "$JCA" $JFP)
expect "r1 F2: a rule naming wv-jobs with an address is said (NOTE), not judged" '[[ $out == *"NOTE the SSH server lets wv-jobs in only from certain addresses"* && $out != *"keep wv-jobs out"* ]]'
here jobs-here-off wv-agent $JFP >/dev/null
podman exec "$CT2" sh -c 'cp /root/sshd_config.allow /etc/ssh/sshd_config; kill -HUP 1; userdel -r wv-agent' >/dev/null 2>&1; sleep 1
out=$(here jobs-here wv-agent "$JCA" $JFP)
expect "jobs-here on a fresh device (check 1)" '[[ $out == *"PASS made the account wv-agent"* && $out == *"PASS this device runs your jobs as wv-agent"* && $out != *FAIL* ]]'
expect "...the account: password locked, no admin groups" '[[ $(podman exec "$CT2" passwd -S wv-agent | cut -d" " -f2) =~ ^(L|LK)$ && $(podman exec "$CT2" id -nG wv-agent) == wv-agent ]]'
expect "...the record: root, 0644, account and port" '[[ $(podman exec "$CT2" stat -c %U%a /etc/wundervault/jobs-here) == root644 && $(podman exec "$CT2" cat /etc/wundervault/jobs-here) == $'"'"'account=wv-agent\nport=22'"'"' ]]'
expect "...the helper's folder is still the helper's, its key untouched" '[[ $(podman exec "$CT2" stat -c %U%a /var/lib/wundervault) == wundervault700 && $(podman exec "$CT2" stat -c %U /var/lib/wundervault/broker-key.pem) == wundervault ]]'
expect "...server state went to its own root-only folder" '[[ $(podman exec "$CT2" stat -c %U%a /var/lib/wundervault-server) == root700 ]] && ! podman exec "$CT2" sh -c "ls /var/lib/wundervault/.ak.* 2>/dev/null | grep -q ."'
out=$(job2 wv-agent "run-task wv-selftest-abcd1234 30" 2>&1); rc=$?
expect "the self-test answer: a job pass reaches the dispatcher's 'no such task', exit 66" '[[ $rc == 66 && $out == *"wv-job: no such task"* ]]'
here jobs-here wv-agent "$JCA" $JFP >/dev/null
expect "jobs-here twice: still exactly one jobs line (check 5)" '[[ $(podman exec "$CT2" grep -c "wundervault-jobs-ca:$JFP" /home/wv-agent/.ssh/authorized_keys) == 1 ]]'
podman exec "$CT2" sh -c 'mkdir -p /home/wv-agent/wv-tasks && printf "#!/bin/sh\nid -un\n" > /home/wv-agent/wv-tasks/who && chown -R wv-agent /home/wv-agent/wv-tasks && chmod 700 /home/wv-agent/wv-tasks/who'
expect "check 8: jobs-here also makes wv-jobs and trusts the line there" '[[ $(podman exec "$CT2" grep -c "wundervault-jobs-ca:$JFP" /home/wv-jobs/.ssh/authorized_keys) == 1 ]]'
expect "a real task runs as wv-agent through the dispatcher (check 11, script half)" '[[ $(job2 wv-agent "run-task who 60" 2>/dev/null) == wv-agent ]]'
out=$(here jobs-here-off wv-agent $JFP)
expect "jobs-here-off (check 5)" '[[ $out == *"PASS this device no longer runs your jobs"* ]] && ! podman exec "$CT2" test -e /etc/wundervault/jobs-here && podman exec "$CT2" id wv-agent >/dev/null'
expect "...and a job pass no longer gets in" '! job2 wv-agent "run-task who 60" >/dev/null 2>&1'
expect "check 8: jobs-here-off takes the line off wv-jobs too" '! job2 wv-jobs "run-task x 60" >/dev/null 2>&1 && ! podman exec "$CT2" grep -qs wundervault-jobs-ca /home/wv-jobs/.ssh/authorized_keys'
podman exec "$CT2" sh -c 'cp /etc/ssh/sshd_config /root/sshd_config.keep; echo "Port 2222" >> /etc/ssh/sshd_config'
podman exec "$CT2" sh -c 'useradd -m -s /bin/sh fresh1' >/dev/null
out=$(here jobs-here fresh1 "$JCA" $JFP)
expect "SSH server installed but not listening on its port: refused, nothing changed (r1 F2)" '[[ $out == *"is not running"* ]] && ! podman exec "$CT2" test -e /home/fresh1/.ssh/authorized_keys && ! podman exec "$CT2" test -e /etc/wundervault/jobs-here'
podman exec "$CT2" sh -c 'cp /root/sshd_config.keep /etc/ssh/sshd_config'
podman exec "$CT2" sh -c 'rm -f /usr/sbin/sshd /usr/bin/sshd'
out=$(here jobs-here wv-agent "$JCA" $JFP); expect "jobs-here with no SSH server says so (check 3)" '[[ $out == *"has no SSH server"* ]]'
podman rm -f "$CT2" >/dev/null 2>&1

echo; [ "$FAILS" = 0 ] && echo "ALL PASS" || echo "$FAILS FAILED"
exit "$FAILS"
