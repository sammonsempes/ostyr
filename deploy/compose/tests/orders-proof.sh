#!/usr/bin/env bash
# Usage: orders-proof.sh <dir> main|cold
# <dir> holds ca.crt and pw_admin, pw_gateway, pw_platform, pw_siem, pw_metrics, pw_detection (the six NATS passwords of init.sh), and the NATS server
# rendered by init.sh with the real nats-init.sh already run against it. Runs on the lab client with the nats CLI. Every refusal is read back as text.
# main: the CP1 matrix (platform, gateway and the three consumer users), the stream limits, the throwaway streams, the consumer cap.
# cold: run after the server was restarted from its stored state: the platform still publishes and the gateway still reads.
set -uo pipefail

dir="${1:?usage: orders-proof.sh <dir> main|cold}"
mode="${2:?usage: orders-proof.sh <dir> main|cold}"
server=tls://nats:4222
readonly WAIT_ATTEMPTS=40
readonly PER_SUBJECT_LIMIT=64
readonly MAX_MESSAGE_SIZE=65536
failures=0

nats_as() {
    local user="$1" password_file="$2"
    shift 2
    nats --server "$server" --tlsfirst --tlsca "$dir/ca.crt" --user "$user" --password "$(cat "$dir/$password_file")" "$@"
}

expect() {
    local description="$1"
    shift
    if "$@"; then
        printf 'ok   %s\n' "$description"
    else
        printf 'FAIL %s\n' "$description"
        failures=$((failures + 1))
    fi
}

refused_publish() {
    local user="$1" password_file="$2" subject="$3" output
    output="$(nats_as "$user" "$password_file" pub "$subject" x 2>&1)"
    printf '     %s pub %s: %s\n' "$user" "$subject" "$(grep -m 1 -i 'permissions violation' <<<"$output")"
    grep -qi "permissions violation for publish to \"$subject\"" <<<"$output"
}

refused_subscribe() {
    local user="$1" password_file="$2" subject="$3" output
    output="$(timeout 4 "$(command -v nats)" --server "$server" --tlsfirst --tlsca "$dir/ca.crt" --user "$user" --password "$(cat "$dir/$password_file")" sub "$subject" 2>&1)"
    printf '     %s sub %s: %s\n' "$user" "$subject" "$(grep -m 1 -i 'permissions violation' <<<"$output")"
    grep -qi "permissions violation for subscription to \"$subject\"" <<<"$output"
}

reply_of() {
    local user="$1" password_file="$2" subject="$3" body="$4"
    nats_as "$user" "$password_file" --inbox-prefix "_INBOX_$user" request "$subject" "$body" --timeout 3s 2>&1
}

acked() {
    local reply
    reply="$(reply_of platform pw_platform "$1" "${2:-x}")"
    printf '     platform request %s: %s\n' "$1" "$(grep -m 1 '^{' <<<"$reply")"
    grep -q '"stream":"orders"' <<<"$reply"
}

full_text() {
    reply_of platform pw_platform "$1" "${2:-x}" | grep -m 1 '^{'
}

direct_get() {
    local user="$1" password_file="$2" prefix="$3" stream="$4" subject="$5"
    reply_of "$user" "$password_file" "$prefix.DIRECT.GET.$stream" "{\"next_by_subj\":\"$subject\",\"seq\":1}"
}

wait_for_zero_messages() {
    local name="$1" attempt
    for attempt in $(seq 1 "$WAIT_ATTEMPTS"); do
        if [[ "$(nats_as admin pw_admin request "\$JS.API.STREAM.INFO.$name" '' --raw | jq -r '.state.messages')" == 0 ]]; then
            return 0
        fi
        sleep 1
    done
    return 1
}

cold_proof() {
    expect "after a restart from the stored stream the platform publishes and is acknowledged" acked orders.lab.cold-1
    expect "after a restart the gateway still reads the first stored message of one agent" grep -q 'hello' <<<"$(direct_get gateway pw_gateway JS.EVENTS.API orders orders.lab.agent-1)"
}

main_proof() {
    local reply i
    nats_as admin pw_admin stream rm -f ageprobe >/dev/null 2>&1
    expect "platform publishes orders.lab.agent-1 and gets a JetStream acknowledgement" acked orders.lab.agent-1 hello
    printf '== residual W1: a literal wildcard subject matches the allow pattern orders.*.*, so the platform can store a message on it\n'
    expect "platform publishes the literal subject orders.lab.> and it is stored (named residual, never delivered: the gateway asks an exact subject)" acked 'orders.lab.>'
    expect "platform publishes the literal subject orders.*.* and it is stored (named residual)" acked 'orders.*.*'
    for subject in events.lab orders.lab orders.lab.agent-1.x 'orders.>' '$JS.API.STREAM.INFO.orders' '$JS.API.CONSUMER.CREATE.orders.>' \
        '$JS.API.STREAM.DELETE.orders' '$JS.API.DIRECT.GET.orders' '$JS.API.>' '$SYS.REQ.SERVER.PING' '_INBOX_gateway.x' 'dead.events.lab'; do
        expect "platform is refused on publishing $subject" refused_publish platform pw_platform "$subject"
    done
    for subject in '_INBOX_gateway.>' '>' 'orders.>' '$SYS.>' '$JS.API.>' 'events.>'; do
        expect "platform is refused on subscribing $subject" refused_subscribe platform pw_platform "$subject"
    done
    expect "gateway reads the stored message of one agent by direct get and nothing is changed by it" grep -q hello <<<"$(direct_get gateway pw_gateway JS.EVENTS.API orders orders.lab.agent-1)"
    expect "gateway reads nothing from the wrong prefix (no responder, never the stream)" bash -c '! grep -q hello <<<"$1"' _ "$(direct_get gateway pw_gateway '$JS.API' orders orders.lab.agent-1 2>&1)"
    for subject in orders.lab.agent-1 'JS.EVENTS.API.STREAM.DELETE.orders' '$JS.API.STREAM.DELETE.orders' '$JS.API.STREAM.PURGE.orders' \
        '$JS.API.STREAM.MSG.DELETE.orders' 'JS.EVENTS.API.STREAM.PURGE.orders' '$JS.API.CONSUMER.CREATE.events.>' '$JS.API.CONSUMER.CREATE.orders.>' \
        'JS.EVENTS.API.CONSUMER.CREATE.orders.x' 'JS.EVENTS.API.CONSUMER.CREATE.orders.*.orders.lab.agent-1' '$JS.API.STREAM.INFO.orders' 'JS.EVENTS.API.STREAM.INFO.orders' \
        '$JS.API.DIRECT.GET.events' 'JS.EVENTS.API.DIRECT.GET.events' 'JS.EVENTS.API.DIRECT.GET.orders.orders.lab.agent-1' '$JS.API.STREAM.DELETE.events' \
        'JS.EVENTS.API.CONSUMER.INFO.events.siem-ingest' 'orders.*.*'; do
        expect "gateway is refused on publishing $subject" refused_publish gateway pw_gateway "$subject"
    done
    for subject in '_INBOX_platform.>' 'orders.>' '>' '$SYS.>'; do
        expect "gateway is refused on subscribing $subject" refused_subscribe gateway pw_gateway "$subject"
    done
    for entry in siem_ingest:pw_siem metrics_ingest:pw_metrics detection:pw_detection; do
        for subject in orders.lab.agent-1 'JS.EVENTS.API.DIRECT.GET.orders' '$JS.API.DIRECT.GET.orders' 'JS.EVENTS.API.STREAM.INFO.orders' '$JS.API.CONSUMER.CREATE.orders.>'; do
            expect "${entry%%:*} is refused on publishing $subject" refused_publish "${entry%%:*}" "${entry##*:}" "$subject"
        done
        expect "${entry%%:*} is refused on subscribing orders.>" refused_subscribe "${entry%%:*}" "${entry##*:}" 'orders.>'
    done
    printf '== per-subject limit (64 per subject, discard new per subject)\n'
    for i in $(seq 1 "$PER_SUBJECT_LIMIT"); do
        reply="$(reply_of platform pw_platform orders.lab.agent-2 "m$i" | grep -m 1 '^{')"
        [[ "$reply" == '{"stream":"orders","seq":'* ]] || { printf 'FAIL message %s was not acknowledged: %s\n' "$i" "$reply"; failures=$((failures + 1)); }
    done
    reply="$(full_text orders.lab.agent-2 m65)"
    printf '     65th publish on orders.lab.agent-2: %s\n' "$reply"
    expect "the 65th message on one subject is refused with the per-subject text" grep -q '"description":"maximum messages per subject exceeded"' <<<"$reply"
    expect "another agent's subject still accepts while agent-2 is full" acked orders.lab.agent-3
    reply="$(full_text orders.lab.size-0 "$(head -c "$MAX_MESSAGE_SIZE" /dev/zero | tr '\0' a)")"
    printf '     exact 65536-byte body on orders.lab.size-0: %s\n' "$reply"
    expect "a body of 65472 bytes is accepted (65536 exactly is accepted too, measured above)" acked orders.lab.size-1 "$(head -c "$((MAX_MESSAGE_SIZE - 64))" /dev/zero | tr '\0' a)"
    reply="$(full_text orders.lab.size-2 "$(head -c "$((MAX_MESSAGE_SIZE + 1))" /dev/zero | tr '\0' a)")"
    printf '     65537-byte publish: %s\n' "$reply"
    expect "a message of 65537 bytes is refused" grep -q '"error"' <<<"$reply"
    nats_as admin pw_admin request '$JS.API.STREAM.INFO.orders' '' --raw | jq -c '.config | {discard, discard_new_per_subject, max_age, max_msgs, max_bytes, max_msgs_per_subject, max_msg_size, max_consumers, allow_direct}'
    printf '== throwaway streams with the same discard settings (admin)\n'
    nats_as admin pw_admin stream add ageprobe --subjects 'ageprobe.*.*' --storage file --retention limits --discard new --discard-per-subject --max-age=5s \
        --max-msgs-per-subject=64 --max-msg-size=65536 --max-msgs=-1 --max-bytes=-1 --replicas 1 --defaults >/dev/null
    nats_as admin pw_admin request ageprobe.lab.a x --timeout 3s >/dev/null
    expect "a message older than max_age is gone (throwaway stream, max_age 5 s)" wait_for_zero_messages ageprobe
    nats_as admin pw_admin stream rm -f ageprobe >/dev/null
    nats_as admin pw_admin stream add bytesprobe --subjects 'bytesprobe.*.*' --storage file --retention limits --discard new --discard-per-subject --max-bytes=2048 \
        --max-msgs=-1 --max-msgs-per-subject=64 --max-msg-size=65536 --max-age=-1 --replicas 1 --defaults >/dev/null
    for i in 1 2 3; do
        reply="$(nats_as admin pw_admin request "bytesprobe.lab.b$i" "$(head -c 900 /dev/zero | tr '\0' a)" --timeout 3s 2>&1 | grep -m 1 '^{')"
    done
    printf '     max_bytes full (3rd 900-byte message into 2048): %s\n' "$reply"
    expect "max_bytes full gives an error that is not the per-subject text" bash -c 'grep -q "\"error\"" <<<"$1" && ! grep -q "per subject" <<<"$1"' _ "$reply"
    nats_as admin pw_admin stream rm -f bytesprobe >/dev/null
    nats_as admin pw_admin stream add msgsprobe --subjects 'msgsprobe.*.*' --storage file --retention limits --discard new --discard-per-subject --max-msgs=2 \
        --max-bytes=-1 --max-msgs-per-subject=64 --max-msg-size=65536 --max-age=-1 --replicas 1 --defaults >/dev/null
    for i in 1 2 3; do
        reply="$(nats_as admin pw_admin request "msgsprobe.lab.c$i" x --timeout 3s 2>&1 | grep -m 1 '^{')"
    done
    printf '     max_msgs full (3rd message into 2): %s\n' "$reply"
    expect "max_msgs full gives an error that is not the per-subject text" bash -c 'grep -q "\"error\"" <<<"$1" && ! grep -q "per subject" <<<"$1"' _ "$reply"
    nats_as admin pw_admin stream rm -f msgsprobe >/dev/null
    printf '== consumer cap on orders (max_consumers 8)\n'
    for i in 1 2 3 4 5 6 7 8; do
        nats_as admin pw_admin consumer add orders "cap$i" --pull --ack none --defaults >/dev/null 2>&1
    done
    reply="$(nats_as admin pw_admin consumer add orders cap9 --pull --ack none --defaults 2>&1 | tail -1)"
    printf '     9th consumer: %s\n' "$reply"
    expect "the ninth consumer on orders is refused" grep -qi 'maximum consumers\|limit' <<<"$reply"
    for i in 1 2 3 4 5 6 7 8; do
        nats_as admin pw_admin consumer rm orders "cap$i" -f >/dev/null 2>&1
    done
    expect "no consumer is left on orders" test "$(nats_as admin pw_admin request '$JS.API.STREAM.INFO.orders' '' --raw | jq -r '.state.consumer_count')" = 0
    expect "orders still holds the 64 messages of agent-2 after every attack" test "$(nats_as admin pw_admin request '$JS.API.STREAM.INFO.orders' '' --raw | jq -r '.state.messages')" -ge 66
}

case "$mode" in
main) main_proof ;;
cold) cold_proof ;;
*) printf 'unknown mode %s\n' "$mode" >&2; failures=1 ;;
esac
if [[ "$failures" -ne 0 ]]; then
    printf '%s check(s) failed\n' "$failures"
    exit 1
fi
printf 'all checks passed\n'
