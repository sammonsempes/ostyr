#!/usr/bin/env bash
# Usage: cd compose && sudo bash -s -- <nats-box image> < spool-attack-proof.sh   (run by compose-lab.sh inside the VM, never on the host)
# Plays a compromised relay: a container with the relay's uid and the relay's spool volume writes hostile files at the spool name, one attack at a time, and
# reads back what the metrics service logged (relay_spool_dropped reasons) and what reached metric_samples. Prints one `key value` line per attack.
set -uo pipefail

IMAGE="${1:?usage: spool-attack-proof.sh <nats-box image>}"
SECRETS="$PWD/secrets"
readonly IMAGE SECRETS
readonly RELAY_UID=65531
readonly SETTLE_SECONDS=8
readonly SPOOL=/spool/samples.jsonl
readonly SPARSE_SIZE=1G
readonly BIG_BYTES=10000000
readonly WINDOW_WAIT_SECONDS=75

attacker() {
    docker run --rm --user "$RELAY_UID:$RELAY_UID" -v ostyr_relayspool:/spool "$IMAGE" "$@" 2>&1
}

reader_query() {
    docker run --rm --network ostyr_default -v "$SECRETS:/s:ro" "$IMAGE" sh -c \
        'curl -sS --max-time 20 --cacert /s/ca.crt -u "reader:$(cat /s/clickhouse_reader_password)" --data-binary "$1" "https://clickhouse:8443/?database=ostyr" 2>&1' _ "$1"
}

recent_reasons() {
    docker compose logs metrics --since "$1" 2>&1 | grep relay_spool_dropped | sed -n 's/.*reason=\\\{0,1\}"\{0,1\}\([a-z_]*\).*/\1/p' | sort | uniq -c | awk '{printf "%s=%s ", $2, $1}'
}

attack() {
    local label="$1" since
    shift
    since="$(date -u +%Y-%m-%dT%H:%M:%S)"
    attacker sh -c "$*" >/dev/null
    sleep "$SETTLE_SECONDS"
    printf 'attack_%s %s\n' "$label" "$(recent_reasons "$since")"
}

now_nanos() {
    printf '%s000000000' "$(( $(date +%s) / 60 * 60 ))"
}

row() {
    printf '{"@timestamp":%s,"name":"ostyr.relay.live","unit":"{connection}","kind":"gauge","value":%s,"labels":{"relay":"%s"}}\n' "$1" "$2" "$3"
}

marker_rows() {
    reader_query "SELECT count() FROM metric_samples WHERE tenant = 'default' AND metric = 'ostyr.relay.live' AND value = 7777" | tr -d '\n'
}

attack symlink_to_metrics_secret "rm -f $SPOOL; ln -s /run/secrets/clickhouse_metrics_password $SPOOL"
secret_text="$(cat "$SECRETS/clickhouse_metrics_password")"
printf 'attack_symlink_secret_in_logs %s\n' "$(docker compose logs metrics 2>&1 | grep -cF "$secret_text")"
attack fifo "rm -f $SPOOL; mkfifo $SPOOL"
attack dev_zero_symlink "rm -f $SPOOL; ln -s /dev/zero $SPOOL"
attack directory "rm -f $SPOOL; mkdir $SPOOL"
attack sparse_one_gib "rmdir $SPOOL; truncate -s $SPARSE_SIZE $SPOOL"
attack ten_megabyte_line "rm -f $SPOOL; head -c $BIG_BYTES /dev/zero | tr '\\0' a > $SPOOL; echo 'tmpfs_write_status' \$?"
printf 'attack_tmpfs_size_bytes %s\n' "$(attacker sh -c "stat -c %s $SPOOL")"
printf 'attack_tmpfs_df_total_kb %s\n' "$(attacker sh -c "df -k /spool | awk 'NR==2 {print \$2}'")"
stamp="$(now_nanos)"
later=$((stamp + 60000000000))
attack unknown_relay "rm -f $SPOOL; printf '%s\\n' '$(row "$later" 7777 intruder)' > $SPOOL"
attack duplicate_keys "rm -f $SPOOL; printf '%s\\n' '{\"@timestamp\":$later,\"name\":\"ostyr.relay.live\",\"unit\":\"{connection}\",\"kind\":\"gauge\",\"value\":7777,\"value\":1,\"labels\":{\"relay\":\"edge\"}}' > $SPOOL"
attack one_millisecond_apart "rm -f $SPOOL; printf '%s\\n' '$(row $((later + 1000000)) 7777 edge)' '$(row $((later + 2000000)) 7777 edge)' > $SPOOL"
printf 'attack_marker_rows_after_hostile_rows %s\n' "$(marker_rows)"
attack one_honest_row_far_future "rm -f $SPOOL; printf '%s\\n' '$(row $((later + 600000000000)) 7777 edge)' > $SPOOL"
printf 'attack_marker_rows_after_far_future %s\n' "$(marker_rows)"
attack replay_of_old_rows "rm -f $SPOOL; printf '%s\\n' '$(row $((stamp - 120000000000)) 7777 edge)' > $SPOOL"
printf 'attack_marker_rows_after_replay %s\n' "$(marker_rows)"
attack truncation_mid_read "rm -f $SPOOL; head -c 100 /dev/zero | tr '\\0' b > $SPOOL; : > $SPOOL; printf '%s\\n' '$(row "$(( $(now_nanos) + 60000000000 ))" 7777 edge)' > $SPOOL"
printf 'attack_marker_rows_after_truncation_then_valid_row %s\n' "$(marker_rows)"
attacker sh -c "rm -rf $SPOOL"
filler="$(attacker sh -c "dd if=/dev/zero of=/spool/fill bs=64k 2>&1 | tail -n 1")"
printf 'attack_tmpfs_full_dd %s\n' "$(tr '\n' ' ' <<<"$filler")"
full_since="$(date -u +%Y-%m-%dT%H:%M:%S)"
sleep "$WINDOW_WAIT_SECONDS"
printf 'attack_tmpfs_full_relay_logs %s\n' "$(docker compose logs relay --since "$full_since" 2>&1 | grep -c 'samples_failed')"
attacker sh -c "rm -f /spool/fill $SPOOL"
sleep "$WINDOW_WAIT_SECONDS"
printf 'attack_tmpfs_full_skipped_rows %s\n' "$(reader_query "SELECT count() FROM metric_samples WHERE tenant = 'default' AND metric = 'ostyr.relay.samples_skipped' AND value >= 1" | tr -d '\n')"
printf 'attack_metrics_still_running %s\n' "$(docker inspect --format '{{.State.Running}} {{.RestartCount}}' "$(docker compose ps -q metrics)")"
