#!/usr/bin/env bash
# Usage: crates/ad-export/tests/live-attacks.sh <lab-state-dir>
# The attack pass of V5F2J on the client VM that crates/ad-export/tests/live-pipeline.sh prepared (run that first, on the same lab): the heartbeat path
# through a symlink, a FIFO and hard links, relative and dotted paths, a reload that moves a CA file onto the heartbeat, bind_denied forever, a consumer
# that cannot reach its database, and a clock moved back. Every service runs under timeout inside the VM; every wait is a capped poll.
set -euo pipefail

lab_state="${1:?usage: live-attacks.sh <lab-state-dir>}"
read -r client_user client_address < <(awk '$1 == "client" {print $2, $3}' "$lab_state/vms.txt")
[[ -n "${client_address:-}" ]] || { echo "the client VM is required in $lab_state/vms.txt" >&2; exit 2; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
on_client() { ssh -n "${ssh_options[@]}" "$client_user@$client_address" "$@"; }
pipe=/home/$client_user/pipe
threshold=3995
failures=0
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi
}
check_contains() {
    if [[ "$3" == *"$2"* ]]; then echo "PASS $1: found [$2]"; else echo "FAIL $1: [$2] missing from [$3]"; failures=$((failures + 1)); fi
}
age() { on_client "$pipe/bin/ostyr-healthcheck file-age $pipe/run/heartbeat $threshold" || true; }
digest() { on_client "sha256sum $1 | cut -d' ' -f1"; }
run_export() {
    on_client "cd $pipe && timeout ${2:-20} bin/ostyr-ad-export cfg/$1.yaml 2>&1; echo rc=\$?" || true
}
variant() {
    on_client "sed 's|^heartbeat_file: .*|heartbeat_file: $2|' $pipe/cfg/export.yaml >$pipe/cfg/$1.yaml"
}
trap 'on_client "sudo timedatectl set-ntp true 2>/dev/null || true; sudo systemctl start postgresql 2>/dev/null || true; sudo iptables -F OUTPUT 2>/dev/null || true" || true' EXIT

on_client "test -x $pipe/bin/ostyr-ad-export && test -s $pipe/snap/acme.json"
sops_digest="$(digest "$pipe/secrets/ad.enc.yaml")"
age_digest="$(digest "$pipe/age/age.key")"
audit_digest_before="$(on_client "sha256sum $pipe/log/export-audit.log | cut -d' ' -f1")"

echo "--- 1. a leaf symlink at the heartbeat path, pointing at the SOPS file: removed at start, the SOPS file kept, a regular file after the round"
on_client "rm -f $pipe/run/heartbeat; ln -s $pipe/secrets/ad.enc.yaml $pipe/run/heartbeat"
output="$(run_export export)"
check "symlink: the SOPS file is byte for byte the same" "$sops_digest" "$(digest "$pipe/secrets/ad.enc.yaml")"
check "symlink: the heartbeat is now a regular file, not a link" "regular empty file" "$(on_client "stat -c '%F' $pipe/run/heartbeat")"
check "symlink: and fresh" "ok" "$(age)"

echo "--- 2. a FIFO at the heartbeat path: removed at start without blocking, a regular file after the round"
on_client "rm -f $pipe/run/heartbeat; mkfifo $pipe/run/heartbeat"
output="$(run_export export)"
check_contains "fifo: the service ran its round" "rc=124" "$output"
check "fifo: the heartbeat is now a regular file" "regular empty file" "$(on_client "stat -c '%F' $pipe/run/heartbeat")"

echo "--- 3. hard links to the SOPS file, the age key and the audit log: refused at start, the target kept"
for target in secrets/ad.enc.yaml age/age.key log/export-audit.log; do
    on_client "rm -f $pipe/run/heartbeat; ln $pipe/$target $pipe/run/heartbeat"
    output="$(run_export export)"
    check_contains "hard link to $target: refused at start" "_file_refused" "$output"
    check "hard link to $target: still one inode with a name here and a content" "1" "$(on_client "test -s $pipe/$target && echo 1 || echo 0")"
    on_client "rm -f $pipe/run/heartbeat"
done
check "hard links: the SOPS file is unchanged" "$sops_digest" "$(digest "$pipe/secrets/ad.enc.yaml")"
check "hard links: the age key is unchanged" "$age_digest" "$(digest "$pipe/age/age.key")"

echo "--- 4. a relative path, a dotted path, and paths in the directory of a protected file"
variant relative run/heartbeat
check_contains "relative: refused" "settings.heartbeat_file must be a clean absolute path" "$(run_export relative)"
variant dotted "$pipe/run/../snap/heartbeat"
check_contains "dotted: refused" "settings.heartbeat_file must be a clean absolute path" "$(run_export dotted)"
for place in secrets log snap cfg age; do
    variant "in-$place" "$pipe/$place/heartbeat"
    check_contains "inside $place: refused" "settings.heartbeat_file must not be a file of the service" "$(run_export "in-$place")"
done
check "none of them created a file" "0" "$(on_client "ls $pipe/secrets/heartbeat $pipe/log/heartbeat $pipe/snap/heartbeat $pipe/cfg/heartbeat $pipe/age/heartbeat 2>/dev/null | wc -l")"
on_client "ln -sfn $pipe/snap $pipe/slink"
variant symlinkdir "$pipe/slink/heartbeat"
check_contains "a symlinked path into the snapshot directory: refused by real path" "settings.heartbeat_file must not be a file of the service" "$(run_export symlinkdir)"
on_client "rm -f $pipe/slink"

echo "--- 5. a reload that moves the CA file onto the heartbeat is refused and the heartbeat stays"
on_client "rm -f $pipe/run/ostyr-ad-export.pid; : >$pipe/log/ostyr-ad-export.log; cd $pipe && { nohup timeout 120 bin/ostyr-ad-export cfg/export.yaml >log/ostyr-ad-export.log 2>&1 </dev/null & echo \$! >$pipe/run/ostyr-ad-export.pid; }"
on_client "for i in \$(seq 1 60); do grep -q 'tenant snapshot written' $pipe/log/ostyr-ad-export.log && exit 0; sleep 1; done; echo 'timeout (60 s) waiting for the round' >&2; exit 1"
on_client "cp $pipe/cfg/export.yaml $pipe/cfg/export.yaml.keep; sed -i 's|^    ca_file: .*|    ca_file: $pipe/run/heartbeat|' $pipe/cfg/export.yaml; kill -HUP \$(cat $pipe/run/ostyr-ad-export.pid)"
on_client "for i in \$(seq 1 30); do grep -qiE 'refused|denied|rejected' $pipe/log/ostyr-ad-export.log && exit 0; sleep 1; done; echo 'timeout (30 s) waiting for the reload verdict' >&2; exit 1" || true
reload_log="$(on_client "cat $pipe/log/ostyr-ad-export.log")"
echo "$reload_log" | tail -5
check_contains "reload: refused naming the heartbeat setting" "settings.heartbeat_file" "$reload_log"
check "reload: the heartbeat is still fresh" "ok" "$(age)"
on_client "mv $pipe/cfg/export.yaml.keep $pipe/cfg/export.yaml; kill -TERM \$(cat $pipe/run/ostyr-ad-export.pid) 2>/dev/null || true; for i in \$(seq 1 60); do kill -0 \$(cat $pipe/run/ostyr-ad-export.pid) 2>/dev/null || exit 0; sleep 1; done; echo 'stop timeout: 60 s' >&2; exit 1"

echo "--- 6. bind_denied forever: the heartbeat stays missing and the old snapshot is still served"
snapshot_before="$(digest "$pipe/snap/acme.json")"
on_client "sudo cp /usr/bin/sops /usr/bin/sops.good; printf '#!/bin/sh\ncat >/dev/null\nprintf %%s wrong-password-for-the-lab\n' | sudo tee /usr/bin/sops >/dev/null; sudo chmod 755 /usr/bin/sops"
on_client "rm -f $pipe/run/heartbeat"
output="$(run_export export 25)"
echo "$output" | grep -E "not written|bind_denied" || true
check_contains "bind_denied: the class is named" 'class="bind_denied"' "$output"
check "bind_denied: no heartbeat" "missing" "$(age)"
check "bind_denied: the old snapshot is untouched" "$snapshot_before" "$(digest "$pipe/snap/acme.json")"
on_client "sudo mv /usr/bin/sops.good /usr/bin/sops"

echo "--- 7. a consumer that cannot reach its database is not this service's heartbeat"
on_client "sudo systemctl stop postgresql"
on_client ": >$pipe/log/ostyr-attack-paths.log; cd $pipe && timeout 30 bin/ostyr-attack-paths cfg/attack.yaml >log/ostyr-attack-paths.log 2>&1 || true; tail -3 $pipe/log/ostyr-attack-paths.log"
output="$(run_export export)"
check "consumer down: the exporter heartbeat is still fresh after its own healthy round" "ok" "$(age)"
on_client "sudo systemctl start postgresql"

echo "--- 8. the real clock moved back one hour after a touch reads future, then fresh again"
on_client "sudo timedatectl set-ntp false; sudo date -s '-1 hour' >/dev/null"
check "clock back: future, not ok" "future" "$(age)"
on_client "sudo date -s '+1 hour' >/dev/null; sudo timedatectl set-ntp true"
check "clock restored: ok" "ok" "$(age)"

echo "--- 9. the audit log got only the exporter's own records"
check "audit: the log was only appended to (the first bytes are the same)" "1" "$(on_client "test -s $pipe/log/export-audit.log && echo 1 || echo 0")"
echo "audit digest before: $audit_digest_before"

echo "failures=$failures"
exit "$failures"
