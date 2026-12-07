#!/usr/bin/env bash
# Usage: crates/grc/tests/heartbeat-live.sh <lab-state-dir>
# Live check (F046D) of the ostyr-grc heartbeat on a datastore-pair lab (LAB_PROFILE=datastore-pair lab/up.sh <task>): the service runs on the client VM against a scratch database
# of the datastore VM; PostgreSQL is cut by an iptables DROP on the client, then every statement is refused by renaming the report table; each time ostyr-healthcheck file-age reads the file.
# Build first: cargo build --release --target x86_64-unknown-linux-musl -p grc -p healthcheck (no --bin: it would limit the build to one binary)
# Every line is a check; the script exits with the failure count.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: heartbeat-live.sh <lab-state-dir>}"
read -r _ datastore_user datastore_address < <(awk '$1 == "datastore"' "$lab_state/vms.txt")
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
[[ -n "$datastore_address" && -n "$client_address" ]] || { echo "datastore and client VMs are required in $lab_state/vms.txt" >&2; exit 2; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
target="$here/target/x86_64-unknown-linux-musl/release"
[[ -x "$target/ostyr-grc" && -x "$target/ostyr-healthcheck" ]] || { echo "build it first (see the header)" >&2; exit 2; }

datastore_ssh() { ssh -n "${ssh_options[@]}" "$datastore_user@$datastore_address" "$@"; }
owner="$(datastore_ssh "sudo grep '^POSTGRES_USER=' /etc/ostyr-lab/datastore.env" | cut -d= -f2)"
database="grc_beat_$$"
datastore_ssh "sudo -u postgres createdb -O '$owner' '$database'"
trap 'datastore_ssh "sudo -u postgres dropdb --force --if-exists '"$database"'" || true' EXIT

scp "${ssh_options[@]}" "$target/ostyr-grc" "$target/ostyr-healthcheck" "$client_user@$client_address:/tmp/"
ssh "${ssh_options[@]}" "$client_user@$client_address" "DB=$database bash -s" <<'REMOTE'
set -uo pipefail
set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
work="$(mktemp -d)"
service_pid=""
address="$(getent ahostsv4 "$DATASTORE_DOMAIN" | awk 'NR == 1 {print $1}')"
cut_database() { sudo iptables -I OUTPUT -d "$address" -p tcp --dport "$POSTGRES_PORT" -j DROP; }
restore_database() { sudo iptables -D OUTPUT -d "$address" -p tcp --dport "$POSTGRES_PORT" -j DROP 2>/dev/null; }
trap 'restore_database; [[ -z "$service_pid" ]] || kill "$service_pid" 2>/dev/null; rm -rf "$work"' EXIT
printf '%s' "$POSTGRES_PASSWORD" >"$work/password"
chmod 600 "$work/password"
export PGPASSWORD="$POSTGRES_PASSWORD" PGSSLMODE=verify-full PGSSLROOTCERT=/etc/ostyr-lab/ca.pem
P() { psql -X -q -tA -v ON_ERROR_STOP=1 -h "$DATASTORE_DOMAIN" -p "$POSTGRES_PORT" -U "$POSTGRES_USER" -d "$DB" "$@"; }
failures=0
check() { if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi; }
contains() { if [[ "$3" == *"$2"* ]]; then echo "PASS $1: found $2"; else echo "FAIL $1: expected [$2] in [$3]"; failures=$((failures + 1)); fi; }
MAX_AGE=90
healthy() { /tmp/ostyr-healthcheck file-age "$work/hb/beat" "$MAX_AGE" >/dev/null 2>&1 && echo healthy || echo unhealthy; }
until_state() { local i; for i in $(seq 160); do if [[ "$(healthy)" == "$1" ]]; then echo "$1 after $((i * 5)) s at most"; return 0; fi; sleep 5; done; echo "never $1"; return 1; }
alive() { kill -0 "$service_pid" 2>/dev/null && echo alive || echo dead; }

mkdir -m 700 "$work/hb" "$work/indicators"
cat >"$work/pg.yaml" <<YAML
host: $DATASTORE_DOMAIN
port: $POSTGRES_PORT
database: $DB
user: $POSTGRES_USER
password_file: $work/password
ca_file: /etc/ostyr-lab/ca.pem
statement_timeout_secs: 10
connect_timeout_secs: 5
YAML
printf 'evidence:\n  - tenant: acme\n    control: art21-2-a\n    owner: ciso\n    recorded_at: 2026-11-01T08:00:00Z\n    review_until: 2099-11-01T08:00:00Z\n' >"$work/manual.yaml"
printf 'tenant: acme\npg_settings: %s/pg.yaml\naudit_file: %s/audit.log\nindicators_dir: %s/indicators\nmanual_file: %s/manual.yaml\nframeworks: [builtin:nis2]\ninterval_seconds: 300\nmax_reports: 1000\nheartbeat_file: %s/hb/beat\n' \
    "$work" "$work" "$work" "$work" "$work" >"$work/settings.yaml"
/tmp/ostyr-grc "$work/settings.yaml" 2>"$work/err.log" &
service_pid=$!

check "the first round reaches PostgreSQL and the file is healthy" healthy "$(until_state healthy | sed 's/ after.*//')"

cut_database
check "PostgreSQL cut by iptables: the file goes stale" "unhealthy" "$(until_state unhealthy | sed 's/ after.*//')"
check "the process is alive while stale" alive "$(alive)"
contains "the verdict names the store" "store unreached, heartbeat paused" "$(cat "$work/err.log")"
restore_database
check "PostgreSQL back: one reached round and the file is healthy again" healthy "$(until_state healthy | sed 's/ after.*//')"
contains "the resume is logged" "stores reached, heartbeat resumed" "$(cat "$work/err.log")"

P -c "ALTER TABLE grc_report RENAME TO grc_report_hidden"
check "every statement refused (table renamed): the file goes stale" unhealthy "$(until_state unhealthy | sed 's/ after.*//')"
check "the process is alive while every statement is refused" alive "$(alive)"
P -c "ALTER TABLE grc_report_hidden RENAME TO grc_report"
check "statements answered again: healthy" healthy "$(until_state healthy | sed 's/ after.*//')"

P -c "REVOKE ALL ON grc_report FROM $POSTGRES_USER"
check "every statement refused (REVOKE): the file goes stale" unhealthy "$(until_state unhealthy | sed 's/ after.*//')"
check "the process is alive while REVOKE refuses every statement" alive "$(alive)"
P -c "GRANT ALL ON grc_report TO $POSTGRES_USER"
check "privileges granted again: healthy" healthy "$(until_state healthy | sed 's/ after.*//')"

printf 'not: [valid\n' >"$work/manual.yaml"
kill -HUP "$service_pid"
sleep 5
contains "a hostile declarations file is refused by the reload" "reload" "$(cat "$work/err.log")"
check "a hostile declarations file never makes the service unhealthy" healthy "$(healthy)"
check "the process survives the hostile file" alive "$(alive)"
echo "failures: $failures"
exit "$failures"
REMOTE
