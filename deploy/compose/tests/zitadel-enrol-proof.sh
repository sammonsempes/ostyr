#!/usr/bin/env bash
# Usage: cd compose && sudo bash tests/zitadel-enrol-proof.sh   (run by compose-lab.sh inside the VM, never on the host)
# Prints one "key value" line per proof about the enrolment role and machine user; the caller compares the values. Needs the stack up, zitadelinit finished and the lab users made.
set -uo pipefail

IMAGE=ostyr-zitadel-init:local
SECRETS="$PWD/secrets"
WORK="$(mktemp -d "$PWD/.zitadel-enrol-proof.XXXXXX")"
readonly IMAGE SECRETS WORK
readonly TOKEN_FILE="$SECRETS/zitadel-passkey/enrol-client.pat"
readonly LOGIN_FILE="$SECRETS/zitadel-settings/zitadel-login.yaml"
readonly SETTLE_SECONDS=3
trap 'rm -rf "$WORK"' EXIT

in_container() {
    docker compose --profile passkey run --rm -T -v "$WORK/explore:/explore:ro" zitadelinit /bin/sh "$@" 2>&1 | grep -v '^ Container'
}

state_digest() {
    sha256sum "$SECRETS"/zitadel-settings/* "$TOKEN_FILE" | sha256sum | cut -c1-16
}

recorded() {
    sed -n "s/^$1: //p" "$LOGIN_FILE" | head -n 1
}

mkdir -p "$WORK/explore"
sed -n '/^validate_provisioning$/q;p' config/zitadel-init.sh >"$WORK/explore/lib.sh"
sed -n '/^readonly TOTP_STEP=/p;/^readonly TOTP_DIGITS_MODULUS=/p;/^readonly HMAC_BLOCK=/p;/^readonly HMAC_INNER_PAD=/p;/^readonly HMAC_OUTER_PAD=/p;/^base32_to_hex() {$/,/^}$/p;/^counter_bytes() {$/,/^}$/p;/^hex_to_binary() {$/,/^}$/p;/^xor_pad() {$/,/^}$/p;/^sha1_hex() {$/,/^}$/p;/^totp_code() {$/,/^}$/p' config/zitadel-admin.sh >>"$WORK/explore/lib.sh"
printf 'ISSUER=https://zitadel:8080\nBASE=$ISSUER\nDECOY_USER=ostyr-decoy\nfetch_token\n' >>"$WORK/explore/lib.sh"
cp tests/zitadel-enrol-inner.sh "$WORK/explore/inner.sh"
cp tests/zitadel-enrol-mutate.sh "$WORK/explore/mutate.sh"

printf 'enrol_token_mode %s\n' "$(stat -c '%a %u' "$TOKEN_FILE")"
printf 'enrol_token_in_the_settings_directory %s\n' "$(grep -rl -F -f "$TOKEN_FILE" "$SECRETS/zitadel-settings" | wc -l)"
printf 'enrol_token_staged_file_left %s\n' "$(find "$SECRETS/zitadel-out" "$SECRETS/zitadel-settings" "$SECRETS/zitadel-passkey" -name '.*.new' | wc -l)"
printf 'enrol_token_mounted_by_running_containers %s\n' "$(for container in $(docker ps -q); do docker inspect -f '{{range .Mounts}}{{.Source}} {{end}}' "$container"; done | grep -c -e 'zitadel-out ' -e 'enrol-client')"

user_id="$(recorded enrol_user_id)"
pat_id="$(recorded enrol_pat_id)"
token_digest="$(sha256sum "$TOKEN_FILE" | cut -c1-16)"
{
    cat "$TOKEN_FILE"
    printf '\n'
} >"$WORK/needles"
cat "$SECRETS/zitadel-out/login-client.pat" >>"$WORK/needles"
sed -i '/^$/d' "$WORK/needles"
printf 'enrol_needles %s\n' "$(wc -l <"$WORK/needles")"
strace -f -qq -s 65535 -e trace=execve -o "$WORK/exec.log" -p "$(pgrep -x containerd | head -n 1)" &
tracer=$!
sleep "$SETTLE_SECONDS"
docker compose --profile passkey run --rm -T zitadelinit >"$WORK/rerun.log" 2>&1
printf 'enrol_rerun_exit %s\n' "$?"
planted="planted-needle-$(head -c 96 /dev/urandom | od -An -tx1 | tr -d ' \n')"
docker compose --profile passkey run --rm -T zitadelinit curl --max-time 1 --silent "http://127.0.0.1/$planted" >/dev/null 2>&1
sleep "$SETTLE_SECONDS"
kill "$tracer" 2>/dev/null
wait "$tracer" 2>/dev/null
printf '%s\n' "$planted" >"$WORK/planted-needle"
printf 'enrol_strace_sees_curl %s\n' "$(grep -c 'curl' "$WORK/exec.log")"
printf 'enrol_strace_sees_planted_needle %s\n' "$(grep -c -F -f "$WORK/planted-needle" "$WORK/exec.log")"
printf 'enrol_token_in_argv %s\n' "$(grep -c -F -f "$WORK/needles" "$WORK/exec.log")"
docker ps -aq | xargs docker inspect >"$WORK/inspect.json"
printf 'enrol_token_in_inspect %s\n' "$(grep -c -F -f "$WORK/needles" "$WORK/inspect.json")"
docker compose --profile passkey logs >"$WORK/logs.txt" 2>&1
cat "$WORK/rerun.log" >>"$WORK/logs.txt"
printf 'enrol_token_in_logs %s\n' "$(grep -c -F -f "$WORK/needles" "$WORK/logs.txt")"
printf 'enrol_token_in_image_layers %s\n' "$(docker save "$IMAGE" | tar -xO 2>/dev/null | grep -a -c -F -f "$WORK/needles")"
printf 'enrol_rerun_idempotent %s\n' "$([[ "$(recorded enrol_user_id)/$(recorded enrol_pat_id)/$(sha256sum "$TOKEN_FILE" | cut -c1-16)" == "$user_id/$pat_id/$token_digest" ]] && echo yes || echo no)"
printf 'enrol_rerun_last_line %s\n' "$(tail -n 1 "$WORK/rerun.log" | cut -c1-30)"
printf 'enrol_rerun_removed_nothing %s\n' "$(grep -c 'removed' "$WORK/rerun.log")"

in_container /explore/inner.sh | sed 's/^/measure_/'
docker compose --profile passkey run --rm -T zitadelinit >"$WORK/cleanup.log" 2>&1
printf 'measure_cleanup_exit %s\n' "$?"
printf 'measure_cleanup_removed_line %s\n' "$(grep -c '^enrolment user: removed 2 other token(s), 1 key(s), 0 client secret(s)$' "$WORK/cleanup.log")"
user_id="$(recorded enrol_user_id)"
pat_id="$(recorded enrol_pat_id)"
token_digest="$(sha256sum "$TOKEN_FILE" | cut -c1-16)"

attack() {
    local name="$1" apply="$2" restore="$3" before after exit_code
    before="$(state_digest)"
    in_container /explore/mutate.sh "$apply" >/dev/null
    docker compose --profile passkey run --rm -T zitadelinit >"$WORK/attack.log" 2>&1
    exit_code=$?
    after="$(state_digest)"
    printf 'attack_%s_exit %s\n' "$name" "$exit_code"
    printf 'attack_%s_message %s\n' "$name" "$(grep -c -F -e "$4" "$WORK/attack.log")"
    printf 'attack_%s_files_unchanged %s\n' "$name" "$([[ "$before" == "$after" ]] && echo yes || echo no)"
    printf 'attack_%s_removed_line %s\n' "$name" "$(grep -c '^enrolment user: removed' "$WORK/attack.log")"
    printf 'attack_%s_token_leak %s\n' "$name" "$(grep -c -F -f "$WORK/needles" "$WORK/attack.log")"
    if [[ -n "$restore" ]]; then
        in_container /explore/mutate.sh "$restore" >/dev/null
    fi
}

attack grant_owner grant-owner restore-roles 'membership other than ORG_OSTYR_ENROL'
attack owner_only owner-only restore-roles 'membership other than ORG_OSTYR_ENROL'
attack renamed rename unrename 'is now another user'
attack second_holder second-holder remove-second 'more than one member of the tenant organisation holds ORG_OSTYR_ENROL'
printf 'attack_restored_rerun_exit %s\n' "$(docker compose --profile passkey run --rm -T zitadelinit >/dev/null 2>&1; echo $?)"
printf 'attack_restored_idempotent %s\n' "$([[ "$(recorded enrol_user_id)/$(recorded enrol_pat_id)/$(sha256sum "$TOKEN_FILE" | cut -c1-16)" == "$user_id/$pat_id/$token_digest" ]] && echo yes || echo no)"

in_container /explore/mutate.sh add-pat >/dev/null
docker compose --profile passkey run --rm -T zitadelinit >"$WORK/extra.log" 2>&1
printf 'attack_extra_pat_exit %s\n' "$?"
printf 'attack_extra_pat_rotated %s\n' "$([[ "$(recorded enrol_pat_id)" != "$pat_id" ]] && echo yes || echo no)"
printf 'attack_extra_pat_removed_line %s\n' "$(grep -c '^enrolment user: removed 2 other token(s), 0 key(s), 0 client secret(s)$' "$WORK/extra.log")"
in_container /explore/mutate.sh add-key >/dev/null
docker compose --profile passkey run --rm -T zitadelinit >"$WORK/extra.log" 2>&1
printf 'attack_extra_key_exit %s\n' "$?"
printf 'attack_extra_key_removed_line %s\n' "$(grep -c '^enrolment user: removed 1 other token(s), 1 key(s), 0 client secret(s)$' "$WORK/extra.log")"
pat_id="$(recorded enrol_pat_id)"
token_digest="$(sha256sum "$TOKEN_FILE" | cut -c1-16)"
rm -f "$TOKEN_FILE"
docker compose --profile passkey run --rm -T zitadelinit >"$WORK/rotate.log" 2>&1
printf 'attack_token_file_removed_exit %s\n' "$?"
printf 'attack_token_file_removed_rotated %s\n' "$([[ "$(recorded enrol_pat_id)" != "$pat_id" && "$(sha256sum "$TOKEN_FILE" | cut -c1-16)" != "$token_digest" ]] && echo yes || echo no)"
attack human_name human-name remove-human 'is already taken by a user that is not a machine user'
docker compose --profile passkey run --rm -T zitadelinit >/dev/null 2>&1
user_id="$(recorded enrol_user_id)"
in_container /explore/mutate.sh delete-user >/dev/null
docker compose --profile passkey run --rm -T zitadelinit >"$WORK/recreate.log" 2>&1
printf 'attack_user_deleted_exit %s\n' "$?"
printf 'attack_user_deleted_recreated %s\n' "$([[ -n "$(recorded enrol_user_id)" && "$(recorded enrol_user_id)" != "$user_id" ]] && echo yes || echo no)"
in_container /explore/inner.sh | grep '^enrol_get_tenant_human ' | sed 's/^/after_recreate_/'
