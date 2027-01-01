#!/usr/bin/env bash
# Usage: crates/stream-correlation/tests/pack-live.sh <lab-state-dir> <pack-dir>
# Live check of the rule pack gate on a datastore-pair lab (LAB_PROFILE=datastore-pair lab/up.sh <task>): the musl release binaries run on the client
# VM, the compiled SQL of every base rule runs in the real events table of the datastore VM's ClickHouse and is compared with the in-memory matches,
# and a broken pack reloaded by SIGHUP in the correlate example is refused and audited.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: pack-live.sh <lab-state-dir> <pack-dir>}"
pack_dir="${2:?usage: pack-live.sh <lab-state-dir> <pack-dir>}"
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt")
[[ -n "$client_address" ]] || { echo "a client VM is required in $lab_state/vms.txt" >&2; exit 2; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
release="$here/target/x86_64-unknown-linux-musl/release"
for program in ostyr-rules examples/correlate examples/pack_parity; do
    [[ -x "$release/$program" ]] || { echo "build it first: cargo build --release --target x86_64-unknown-linux-musl -p stream-correlation --bin ostyr-rules --examples" >&2; exit 2; }
done
scp "${ssh_options[@]}" "$release/ostyr-rules" "$release/examples/correlate" "$release/examples/pack_parity" "$client_user@$client_address:/tmp/" >/dev/null
mkdir -p "$here/target/pack-live"
cargo run -q --manifest-path "$here/Cargo.toml" -p siem-schema --example print_compose_schema | awk 'BEGIN{RS=";\n"} NR==1{print; exit}' >"$here/target/pack-live/events-ddl.sql"
scp "${ssh_options[@]}" "$here/target/pack-live/events-ddl.sql" "$client_user@$client_address:/tmp/events-ddl.sql" >/dev/null
ssh "${ssh_options[@]}" "$client_user@$client_address" 'rm -rf /tmp/pack-src && mkdir -m 700 /tmp/pack-src'
scp "${ssh_options[@]}" "$pack_dir"/* "$client_user@$client_address:/tmp/pack-src/" >/dev/null

ssh "${ssh_options[@]}" "$client_user@$client_address" bash -s <<'REMOTE'
set -euo pipefail
set -a
source <(sudo cat /etc/ostyr-lab/datastore.env)
set +a
work="$(mktemp -d)"
trap 'rm -rf "$work"; pkill -x correlate || true' EXIT
cd "$work"
chmod 700 .
cp -r /tmp/pack-src pack
failures=0
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi
}

echo "--- ostyr-rules check: a passing pack, then an expected count edited"
out="$(/tmp/ostyr-rules check "$work/pack")"
echo "$out"
check "exit 0 and one line per case" 1 "$(echo "$out" | grep -c '^case .* ok events')"
cp pack/pack.yaml pack.yaml.orig
sed -i 's/count: 1/count: 7/' pack/pack.yaml
set +e
/tmp/ostyr-rules check "$work/pack" >check.out 2>check.err
status=$?
set -e
cat check.err
check "failing pack exit code" 1 "$status"
check "failing pack stdout empty" 0 "$(wc -c <check.out)"
check "failing pack one fixed line" 1 "$(wc -l <check.err)"
cp pack.yaml.orig pack/pack.yaml
echo "--- relative argument is joined to the current directory"
check "relative pack" 1 "$(cd "$work" && /tmp/ostyr-rules check pack | grep -c '^case ')"

echo "--- SQL parity: every base rule compiled by sigma-sql runs in the real events table"
/tmp/pack_parity "$work/pack" "$work/parity"
url="https://$DATASTORE_DOMAIN:$CLICKHOUSE_HTTPS_PORT"
ch() {
    local reply
    reply="$(curl -sS --fail-with-body --cacert /etc/ostyr-lab/ca.pem -u "$CLICKHOUSE_USER:$CLICKHOUSE_PASSWORD" "$url/" --data-binary "$1")" || { echo "ch failed: ${reply:0:300}" >&2; return 1; }
    printf '%s\n' "$reply"
}
ch "CREATE DATABASE IF NOT EXISTS ostyr" >/dev/null
ch "DROP TABLE IF EXISTS ostyr.events" >/dev/null
ch "$(sed 's/`events`/ostyr.events/' /tmp/events-ddl.sql)" >/dev/null
curl -sS --fail-with-body --cacert /etc/ostyr-lab/ca.pem -u "$CLICKHOUSE_USER:$CLICKHOUSE_PASSWORD" \
    "$url/?query=INSERT%20INTO%20ostyr.events%20FORMAT%20JSONEachRow&date_time_input_format=best_effort&input_format_skip_unknown_fields=1" \
    --data-binary @parity/events.jsonl
rows="$(wc -l <parity/events.jsonl)"
check "rows inserted" "$rows" "$(ch 'SELECT count() FROM ostyr.events')"
matching_bases=0
for sql_file in parity/base-*.sql; do
    position="${sql_file#parity/base-}"
    position="${position%.sql}"
    statement="$(sed 's/FROM `events`/FROM ostyr.events/' "$sql_file")"
    sql_ids="$(ch "$statement ORDER BY \`event.id\`" | sort)"
    memory_ids="$(sort "parity/base-$position.ids")"
    check "base $position: ClickHouse ids equal in-memory ids" "$memory_ids" "$sql_ids"
    [[ -n "$memory_ids" ]] && matching_bases=$((matching_bases + 1))
done
check "at least three base rules matched something (the parity is not vacuous)" 1 "$([[ $matching_bases -ge 3 ]] && echo 1 || echo 0)"

echo "--- correlate --pack: SIGHUP with a broken pack is refused and audited, the old rules stay; a valid edit applies"
(umask 077; : >audit.jsonl)
(sleep 40) | timeout 45 /tmp/correlate --pack "$work/pack" "$work/checkpoint.json" "$work/audit.jsonl" >correlate.out 2>correlate.err &
sleep 3
cat correlate.err
pid="$(pgrep -x correlate | head -1 || true)"
check "correlate is running" 1 "$([[ -n "$pid" ]] && echo 1 || echo 0)"
sed -i 's/count: 1/count: 7/' pack/pack.yaml
kill -HUP "$pid"
sleep 3
check "refused reload audited as denied" 1 "$([[ "$(grep -c '"outcome":"denied"' audit.jsonl)" -ge 1 ]] && echo 1 || echo 0)"
check "the audit names the case" 1 "$([[ "$(grep -c 'case attacks' audit.jsonl)" -ge 1 ]] && echo 1 || echo 0)"
check "correlate still running with the old rules" 1 "$(kill -0 "$pid" 2>/dev/null && echo 1 || echo 0)"
cp pack.yaml.orig pack/pack.yaml
printf '%s\n' '{"@timestamp":"2026-11-04T10:00:20.000Z","event":{"id":"h","category":["process"]},"host":{"name":"h4","os":{"type":"linux"}},"process":{"executable":"/bin/ls","command_line":"ls"}}' >>pack/ev.jsonl
kill -HUP "$pid"
sleep 3
check "valid edit applied and audited" 1 "$([[ "$(grep -c '"outcome":"success"' audit.jsonl)" -ge 1 ]] && echo 1 || echo 0)"
check "applied entry lists the corpus digest key" 1 "$([[ "$(grep -c 'corpus.attacks' audit.jsonl)" -ge 1 ]] && echo 1 || echo 0)"
echo "failures=$failures"
exit "$failures"
REMOTE
