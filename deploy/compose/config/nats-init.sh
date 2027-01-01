#!/bin/sh
set -eu
umask 077
export HOME=/tmp
readonly SERVER=tls://nats:4222
readonly CA_FILE=/run/secrets/pg_ca
readonly PASSWORD_FILE=/run/secrets/nats_init_password
readonly USER_NAME=admin
readonly READY_ATTEMPTS=60
readonly DUPE_WINDOW_NS=120000000000
readonly ACK_WAIT=30s
readonly ACK_WAIT_NS=30000000000
readonly EVENTS_MAX_BYTES=1073741824
readonly DEAD_MAX_MSGS=16000
readonly DEAD_MAX_BYTES=134217728
readonly DEAD_MAX_MSG_SIZE=8192
readonly DEAD_MAX_MSGS_PER_SUBJECT=1000
readonly ORDERS_MAX_MSGS=100000
readonly ORDERS_MAX_BYTES=536870912
readonly ORDERS_MAX_MSG_SIZE=65536
readonly ORDERS_MAX_MSGS_PER_SUBJECT=64
readonly ORDERS_MAX_AGE=330s
readonly ORDERS_MAX_AGE_NS=330000000000
readonly ORDERS_MAX_CONSUMERS=8
NATS_PASSWORD="$(cat "$PASSWORD_FILE")"
export NATS_PASSWORD

nats_cli() {
    nats --server "$SERVER" --tlsfirst --tlsca "$CA_FILE" --user "$USER_NAME" "$@"
}

die() {
    printf 'natsinit: %s\n' "$*" >&2
    exit 1
}

wait_for_nats() {
    ready=no
    for attempt in $(seq 1 "$READY_ATTEMPTS"); do
        if [ "$ready" = no ]; then
            if nats_cli account info >/dev/null 2>&1; then
                ready=yes
            else
                sleep 1
            fi
        fi
    done
    [ "$ready" = yes ] || die "NATS did not answer after $READY_ATTEMPTS attempts"
}

differing_fields() {
    printf '%s' "$1" | jq -r --argjson expected "$2" '
        (.config | del(.name)
            | (.metadata // {} | with_entries(select(.key | IN("_nats.ver", "_nats.level", "_nats.req.level") | not))) as $metadata
            | del(.metadata)
            | if $metadata == {} then . else . + {metadata: $metadata} end) as $actual
        | [($actual | keys) + ($expected | keys) | unique[] | select(($actual[.] | tojson) != ($expected[.] | tojson))] | join(" ")'
}

discard_flag() {
    if [ "$1" = true ]; then
        printf '%s' --discard-per-subject
    fi
}

check_config() {
    kind="$1" name="$2" expected="$3"
    stored="$(nats_cli request "\$JS.API.STREAM.INFO.$name" '' --raw)" || die "$kind $name cannot be read back"
    fields="$(differing_fields "$stored" "$expected")" || die "$kind $name cannot be compared"
    [ -z "$fields" ] || die "$kind $name differs from the expected configuration on: $fields (nothing was changed or deleted)"
    printf 'natsinit: %s %s ok\n' "$kind" "$name"
}

add_stream() {
    name="$1" subject="$2" max_msgs="$3" max_bytes="$4" max_msg_size="$5" per_subject="$6" max_age="$7" max_age_ns="$8" discard="$9"
    shift 9
    discard_per_subject="$1" max_consumers="$2"
    if ! nats_cli stream info "$name" >/dev/null 2>&1; then
        nats_cli stream add "$name" --subjects "$subject" --storage file --retention limits --discard "$discard" --max-msgs="$max_msgs" \
            --max-bytes="$max_bytes" --max-age="$max_age" --max-msg-size="$max_msg_size" --max-msgs-per-subject="$per_subject" \
            --max-consumers="$max_consumers" $(discard_flag "$discard_per_subject") \
            --dupe-window 2m --replicas 1 --no-allow-rollup --no-deny-delete --no-deny-purge >/dev/null
        printf 'natsinit: stream %s created\n' "$name"
    fi
    check_config stream "$name" "$(jq -n -c --arg subject "$subject" --argjson max_msgs "$max_msgs" --argjson max_bytes "$max_bytes" \
        --argjson max_msg_size "$max_msg_size" --argjson per_subject "$per_subject" --argjson window "$DUPE_WINDOW_NS" \
        --argjson max_age "$max_age_ns" --arg discard "$discard" --argjson discard_per_subject "$discard_per_subject" --argjson max_consumers "$max_consumers" \
        '{subjects: [$subject], retention: "limits", max_consumers: $max_consumers, max_msgs_per_subject: $per_subject, max_msgs: $max_msgs, max_bytes: $max_bytes,
          max_age: $max_age, max_msg_size: $max_msg_size, storage: "file", discard: $discard, num_replicas: 1, duplicate_window: $window, sealed: false,
          deny_delete: false, deny_purge: false, allow_rollup_hdrs: false, allow_direct: true, mirror_direct: false, consumer_limits: {},
          compression: "none", allow_msg_ttl: false} + (if $discard_per_subject then {discard_new_per_subject: true} else {} end)')"
}

add_durable() {
    name="$1"
    if ! nats_cli consumer info events "$name" >/dev/null 2>&1; then
        nats_cli consumer add events "$name" --pull --deliver all --ack explicit --filter 'events.>' --replay instant --max-deliver=-1 \
            --max-pending 1000 --no-headers-only --wait "$ACK_WAIT" --defaults >/dev/null
        printf 'natsinit: durable %s created\n' "$name"
    fi
    stored="$(nats_cli request "\$JS.API.CONSUMER.INFO.events.$name" '' --raw)" || die "durable $name cannot be read back"
    expected="$(jq -n -c --arg name "$name" --argjson ack_wait "$ACK_WAIT_NS" \
        '{durable_name: $name, deliver_policy: "all", ack_policy: "explicit", ack_wait: $ack_wait, max_deliver: -1, filter_subject: "events.>",
          replay_policy: "instant", max_waiting: 512, max_ack_pending: 1000, num_replicas: 0, pause_until: "0001-01-01T00:00:00Z"}')"
    fields="$(differing_fields "$stored" "$expected")" || die "durable $name cannot be compared"
    [ -z "$fields" ] || die "durable $name differs from the expected configuration on: $fields (nothing was changed or deleted)"
    printf 'natsinit: durable %s ok\n' "$name"
}

wait_for_nats
add_stream events 'events.>' -1 "$EVENTS_MAX_BYTES" -1 -1 -1 0 old false -1
add_stream dead 'dead.events.*' "$DEAD_MAX_MSGS" "$DEAD_MAX_BYTES" "$DEAD_MAX_MSG_SIZE" "$DEAD_MAX_MSGS_PER_SUBJECT" 0 0 old false -1
add_stream orders 'orders.*.*' "$ORDERS_MAX_MSGS" "$ORDERS_MAX_BYTES" "$ORDERS_MAX_MSG_SIZE" "$ORDERS_MAX_MSGS_PER_SUBJECT" "$ORDERS_MAX_AGE" \
    "$ORDERS_MAX_AGE_NS" new true "$ORDERS_MAX_CONSUMERS"
for durable in siem-ingest metrics-ingest detection; do
    add_durable "$durable"
done
printf 'natsinit: streams and durables ready\n'
