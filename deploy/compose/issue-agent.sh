#!/bin/bash -p
# Usage: sudo deploy/compose/issue-agent.sh <tenant> <agent-id> <out-dir> <relay-ipv4>      (as root, on the compose host, after init.sh)
# Writes the agent bundle of backlog/V0.md into the new directory <out-dir> (created here, root 0700): agent.crt, agent.key, platform-ca.pem, enrol.yaml and
# command-keys.yaml (the six public keys of secrets/command-keys.yaml, read once, checked whole, and that checked text is written).
# The leaf is signed by secrets/agent_ca.key, which is read by openssl only and never copied. Prints the out-dir, the manifest digest the endpoint installer
# takes as its third argument, the leaf serial (lowercase hex, the form config/revoked.yaml lists) and the SHA-256 fingerprint of the leaf.
# One agent CA serves every tenant: root or a docker-group member on this host holds the key and can enrol an agent into any tenant (named residual).
set -euo pipefail
PATH=/usr/bin:/bin
export LC_ALL=C
umask 077
ulimit -c 0

COMPOSE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
readonly COMPOSE_DIR
readonly SECRETS_DIR="$COMPOSE_DIR/secrets"
readonly LEDGER="$SECRETS_DIR/issued-agents"
readonly OPENSSL=/usr/bin/openssl
readonly CURVE=prime256v1
readonly CERT_DAYS=825
readonly RELAY_PORT=7443
readonly SERVER_NAME=gateway
readonly SERIAL_RANDOM_BYTES=16
readonly LEDGER_WAIT_SECONDS=30
readonly ERROR_TEXT_BYTES=200
readonly NAME_RE='^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$'
readonly OCTET_RE='^(0|[1-9][0-9]{0,2})$'
readonly IPV4_RE='^([0-9]+)\.([0-9]+)\.([0-9]+)\.([0-9]+)$'
readonly OUT_RE='^/[A-Za-z0-9._/-]+$'
readonly MAX_OCTET=255
readonly BUNDLE_FILES=(agent.crt agent.key platform-ca.pem enrol.yaml command-keys.yaml)
readonly KEYS_NAME=command-keys.yaml
readonly MAX_KEYS_BYTES=2048
readonly KEY_IDS=(routine-1 update-1 policy-1 scan-1 deploy-1 shell-1)
readonly KEY_CLASSES=(routine sensitive sensitive sensitive sensitive sensitive)
readonly KEY_ACTIONS=('[ping, collect_status]' '[update]' '[change_policy]' '[av_scan]' '[deploy_package]' '[open_shell]')
readonly KEY_COUNT=6
readonly KEY_LINES=6
readonly KEYS_LINE_COUNT=37
readonly FIRST_KEYS_LINE_COUNT=19
readonly LEGACY_KEYS_LINE_COUNT=7
readonly KEYS_ALLOWED_BYTES='a-z0-9_ :,\n[]-'
readonly KEYS_PUBLIC_KEY_RE='^    public_key: [0-9a-f]{64}$'
readonly KEYS_NOT_BEFORE_RE='^    not_before: ([1-9][0-9]{0,18})$'
readonly KEYS_NOT_AFTER_RE='^    not_after: ([1-9][0-9]{0,18})$'
created=""
finished=0

fail() {
    echo "issue-agent: $1" >&2
    exit 1
}

cleanup() {
    if [ "$finished" -ne 1 ] && [ -n "$created" ]; then
        rm -rf -- "$created"
    fi
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP QUIT

[ $# -eq 4 ] || fail "usage: issue-agent.sh <tenant> <agent-id> <out-dir> <relay-ipv4>"
readonly TENANT="$1"
readonly AGENT_ID="$2"
readonly OUT_ARG="$3"
readonly RELAY_ADDRESS="$4"

[ "$(id -u)" -eq 0 ] || fail "run as root"

check_name() {
    [[ $2 =~ $NAME_RE ]] || fail "$1 must be 1 to 64 characters of letters, digits, '_' and '-', starting with a letter or digit"
}

check_name tenant "$TENANT"
check_name agent-id "$AGENT_ID"
case "${TENANT,,}" in
    all | platform) fail "tenant $TENANT is reserved" ;;
esac

check_relay() {
    local octet message="the relay address must be an IPv4 literal a.b.c.d (a host name is refused)"
    local -a octets
    [[ $RELAY_ADDRESS =~ $IPV4_RE ]] || fail "$message"
    octets=("${BASH_REMATCH[@]:1}")
    for octet in "${octets[@]}"; do
        [[ $octet =~ $OCTET_RE ]] && [ "$octet" -le "$MAX_OCTET" ] || fail "$message"
    done
    [ "$RELAY_ADDRESS" != 0.0.0.0 ] && [ "$RELAY_ADDRESS" != 255.255.255.255 ] || fail "$message"
}

check_relay

refuse_unsafe_ancestors() {
    local directory="$1" owner mode
    while :; do
        owner="$(stat -c %u "$directory")"
        mode="$(stat -c %a "$directory")"
        [ "$owner" -eq 0 ] && [ $((8#$mode & 8#022)) -eq 0 ] || fail "$directory is not owned by root or is group- or other-writable"
        [ "$directory" != / ] || break
        directory="$(dirname "$directory")"
    done
}

refuse_unsafe_file() {
    local path="$1" mode="$2"
    if [ -L "$path" ] || [ ! -f "$path" ] || [ "$(stat -c %u:%a:%h "$path")" != "0:$mode:1" ]; then
        fail "$path must be a regular file owned by root, mode $mode, with one link"
    fi
}

[[ $OUT_ARG =~ $OUT_RE ]] || fail "the out-dir must be an absolute path of letters, digits, '.', '_', '-' and '/'"
OUT_BASE="${OUT_ARG##*/}"
readonly OUT_BASE
[ -n "$OUT_BASE" ] && [ "$OUT_BASE" != . ] && [ "$OUT_BASE" != .. ] || fail "the out-dir must name a new directory"
OUT_PARENT="$(cd -P -- "${OUT_ARG%/*}/" 2>/dev/null && pwd -P)" || fail "the parent of the out-dir does not exist"
readonly OUT_PARENT
readonly OUT_DIR="${OUT_PARENT%/}/$OUT_BASE"

refuse_unsafe_ancestors "$COMPOSE_DIR"
refuse_unsafe_ancestors "$OUT_PARENT"
number_is_below() {
    [ "${#1}" -lt "${#2}" ] || { [ "${#1}" -eq "${#2}" ] && [[ $1 < $2 ]]; }
}

check_keys_text() {
    local text="$1" lf_only not_before not_after i j base
    local -a lines public_keys=()
    [ "${#text}" -le "$MAX_KEYS_BYTES" ] || fail "$KEYS_NAME is larger than $MAX_KEYS_BYTES bytes: rerun init.sh"
    [ -z "$(printf '%s' "$text" | tr -d "$KEYS_ALLOWED_BYTES")" ] || fail "$KEYS_NAME holds a byte outside the allowed set: rerun init.sh"
    lf_only="${text//[!$'\n']/}"
    [ "${#lf_only}" -ne "$LEGACY_KEYS_LINE_COUNT" ] && [ "${#lf_only}" -ne "$FIRST_KEYS_LINE_COUNT" ] ||
        fail "$KEYS_NAME is the file of an older version (${#lf_only} lines, $KEYS_LINE_COUNT now): run the block of \"Upgrade\" in deploy/compose/README.md (rerun init.sh), then issue again"
    [ "${#lf_only}" -eq "$KEYS_LINE_COUNT" ] && [ "${text%$'\n'}" != "$text" ] || fail "$KEYS_NAME is not exactly $KEYS_LINE_COUNT LF-terminated lines: rerun init.sh"
    mapfile -t lines < <(printf '%s' "$text")
    [ "${lines[0]}" = 'keys:' ] || fail "$KEYS_NAME line 1 is not 'keys:': rerun init.sh"
    for ((j = 0; j < KEY_COUNT; j++)); do
        base=$((1 + j * KEY_LINES))
        [ "${lines[base]}" = "  - id: ${KEY_IDS[j]}" ] || fail "$KEYS_NAME line $((base + 1)) is not the id ${KEY_IDS[j]}: rerun init.sh"
        [ "${lines[base + 1]}" = "    class: ${KEY_CLASSES[j]}" ] || fail "$KEYS_NAME line $((base + 2)) is not the class ${KEY_CLASSES[j]}: rerun init.sh"
        [[ ${lines[base + 2]} =~ $KEYS_PUBLIC_KEY_RE ]] || fail "$KEYS_NAME line $((base + 3)) is not a 64 hex digit public_key: rerun init.sh"
        public_keys[j]="${lines[base + 2]}"
        [[ ${lines[base + 3]} =~ $KEYS_NOT_BEFORE_RE ]] || fail "$KEYS_NAME line $((base + 4)) is not a not_before: rerun init.sh"
        not_before="${BASH_REMATCH[1]}"
        [[ ${lines[base + 4]} =~ $KEYS_NOT_AFTER_RE ]] || fail "$KEYS_NAME line $((base + 5)) is not a not_after: rerun init.sh"
        not_after="${BASH_REMATCH[1]}"
        [ "${lines[base + 5]}" = "    actions: ${KEY_ACTIONS[j]}" ] || fail "$KEYS_NAME line $((base + 6)) is not the scope ${KEY_ACTIONS[j]}: rerun init.sh"
        number_is_below "$not_before" "$not_after" || fail "$KEYS_NAME not_before is not before not_after for ${KEY_IDS[j]}: rerun init.sh"
    done
    for ((i = 0; i < KEY_COUNT; i++)); do
        for ((j = i + 1; j < KEY_COUNT; j++)); do
            [ "${public_keys[i]}" != "${public_keys[j]}" ] || fail "$KEYS_NAME names one public key twice (${KEY_IDS[i]} and ${KEY_IDS[j]}): rerun init.sh"
        done
    done
}

[ -d "$SECRETS_DIR" ] && [ ! -L "$SECRETS_DIR" ] && [ "$(stat -c %u:%a "$SECRETS_DIR")" = 0:700 ] || fail "$SECRETS_DIR must be a root-owned directory, mode 0700"
if [ ! -e "$SECRETS_DIR/agent_ca.key" ]; then
    fail "$SECRETS_DIR/agent_ca.key is missing: remove agent_ca.crt, agent.key and agent.crt from $SECRETS_DIR and rerun init.sh (agents already enrolled stop working)"
fi
refuse_unsafe_file "$SECRETS_DIR/agent_ca.key" 600
refuse_unsafe_file "$SECRETS_DIR/agent_ca.crt" 644
refuse_unsafe_file "$SECRETS_DIR/ca.crt" 644
[ -e "$SECRETS_DIR/$KEYS_NAME" ] || fail "$SECRETS_DIR/$KEYS_NAME is missing: rerun init.sh (CP5P1 makes it)"
refuse_unsafe_file "$SECRETS_DIR/$KEYS_NAME" 644
keys_text="$(head -c "$((MAX_KEYS_BYTES + 1))" -- "$SECRETS_DIR/$KEYS_NAME"; printf x)"
keys_text="${keys_text%x}"
check_keys_text "$keys_text"

mkdir -m 0700 -- "$OUT_DIR" || fail "$OUT_DIR exists or cannot be created"
created="$OUT_DIR"
work="$(mktemp -d "$OUT_DIR/.work.XXXXXX")"
readonly work

serial_hex="1$(head -c "$SERIAL_RANDOM_BYTES" /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c 2-)"
readonly serial_hex
printf 'subjectAltName=URI:urn:ostyr:agent:%s:%s\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=clientAuth\n' "$TENANT" "$AGENT_ID" >"$work/leaf.ext"
"$OPENSSL" genpkey -algorithm EC -pkeyopt "ec_paramgen_curve:$CURVE" -out "$OUT_DIR/agent.key"
"$OPENSSL" req -new -key "$OUT_DIR/agent.key" -subj "/CN=$AGENT_ID" -out "$work/agent.csr"
ca_public="$("$OPENSSL" x509 -in "$SECRETS_DIR/agent_ca.crt" -noout -pubkey 2>/dev/null)" || fail "the agent CA certificate cannot be read"
ca_key_public="$("$OPENSSL" pkey -in "$SECRETS_DIR/agent_ca.key" -passin pass: -pubout 2>/dev/null)" || fail "the agent CA key cannot be read"
[ "$ca_public" = "$ca_key_public" ] || fail "the agent CA certificate does not match its key"
"$OPENSSL" x509 -req -in "$work/agent.csr" -CA "$SECRETS_DIR/agent_ca.crt" -CAkey "$SECRETS_DIR/agent_ca.key" -set_serial "0x$serial_hex" \
    -days "$CERT_DAYS" -extfile "$work/leaf.ext" -out "$OUT_DIR/agent.crt" 2>"$work/sign.err" ||
    fail "signing the agent certificate failed: $(head -n 1 "$work/sign.err" | tr -cd '[:print:]' | head -c "$ERROR_TEXT_BYTES")"
rm -rf -- "$work"

"$OPENSSL" verify -CAfile "$SECRETS_DIR/agent_ca.crt" -purpose sslclient "$OUT_DIR/agent.crt" >/dev/null || fail "the new certificate does not verify against the agent CA"
[ "$("$OPENSSL" x509 -in "$OUT_DIR/agent.crt" -noout -pubkey)" = "$("$OPENSSL" pkey -in "$OUT_DIR/agent.key" -pubout)" ] || fail "the new key does not match the certificate"
serial="$("$OPENSSL" x509 -in "$OUT_DIR/agent.crt" -noout -serial)"
serial="${serial#serial=}"
serial="${serial,,}"
readonly serial
[ "$serial" = "$serial_hex" ] || fail "the certificate serial is not the one requested"
fingerprint="$("$OPENSSL" x509 -in "$OUT_DIR/agent.crt" -noout -fingerprint -sha256)"
fingerprint="${fingerprint#*=}"
fingerprint="${fingerprint//:/}"
fingerprint="${fingerprint,,}"
readonly fingerprint

cp -- "$SECRETS_DIR/ca.crt" "$OUT_DIR/platform-ca.pem"
printf 'server: %s:%s\nserver_name: %s\ntenant: %s\nagent_id: %s\n' "$RELAY_ADDRESS" "$RELAY_PORT" "$SERVER_NAME" "$TENANT" "$AGENT_ID" >"$OUT_DIR/enrol.yaml"
printf '%s' "$keys_text" >"$OUT_DIR/$KEYS_NAME"

digest="$(cd "$OUT_DIR" && sha256sum "${BUNDLE_FILES[@]}" | sha256sum | cut -d' ' -f1)"
readonly digest

if [ -e "$LEDGER" ] || [ -L "$LEDGER" ]; then
    refuse_unsafe_file "$LEDGER" 600
fi
exec {ledger_fd}>>"$LEDGER"
flock -w "$LEDGER_WAIT_SECONDS" "$ledger_fd" || fail "the issued-agents ledger is locked"
ca_fingerprint="$("$OPENSSL" x509 -in "$SECRETS_DIR/agent_ca.crt" -outform DER | sha256sum | cut -d' ' -f1)"
readonly ca_fingerprint
printf '%s %s %s %s %s\n' "$serial" "$TENANT" "$AGENT_ID" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$ca_fingerprint" >&"$ledger_fd"
exec {ledger_fd}>&-
finished=1
printf 'bundle: %s\nmanifest_digest: %s\nserial: %s\nfingerprint_sha256: %s\n' "$OUT_DIR" "$digest" "$serial" "$fingerprint"
