#!/bin/sh
# shellcheck shell=dash
# Usage (lab only): docker compose run --rm -T --no-deps -v <tests>/zitadel-decoy.sh:/etc/ostyr-zitadel-init/decoy.sh:ro zitadeladmin /bin/sh /etc/ostyr-zitadel-init/decoy.sh delete </dev/null
# delete: deletes every passkey of the decoy user with the instance machine key (the negative control of compose-lab.sh: a decoy with no passkey is the state the platform warns about, and
# install.sh rerun registers one again), prints "decoy passkeys deleted: <count>". tamper adds the OTP second factor to the tenant organisation login policy, restore removes it. It loads the helpers of the shipped admin.sh, cut before its mode dispatch.
set -eu
umask 077
readonly LIBRARY=/tmp/admin-library.sh
readonly ADMIN_SCRIPT=/etc/ostyr-zitadel-init/admin.sh
readonly DECOY_USER=ostyr-decoy

sed '/^case "\$MODE" in$/,$d' "$ADMIN_SCRIPT" >"$LIBRARY"
# shellcheck source=/dev/null
. "$LIBRARY"

load_settings
[ -f "$ADMIN_KEY" ] || fail 'the instance machine key is missing'
wait_ready
fetch_token
delete_decoy_passkeys() {
    local decoy_id passkey_id count=0 passkey_ids
    must POST /v2/users '' "$(jq -n --arg user "$DECOY_USER" --arg org "$ORG_ID" '{queries:[{userNameQuery:{userName:$user,method:"TEXT_QUERY_METHOD_EQUALS"}},{organizationIdQuery:{organizationId:$org}}]}')"
    decoy_id="$(jq -r '.result[0].userId // empty' "$WORK/response")"
    is_id "$decoy_id" || fail "the decoy user $DECOY_USER was not found"
    must POST "/v2/users/$decoy_id/passkeys/_search" '' '{}'
    passkey_ids="$(jq -r '.result[]?.id' "$WORK/response")"
    for passkey_id in $passkey_ids; do
        is_id "$passkey_id" || fail 'zitadel returned a passkey id of an unexpected form'
        must DELETE "/v2/users/$decoy_id/passkeys/$passkey_id"
        count=$((count + 1))
    done
    printf 'decoy passkeys deleted: %s\n' "$count"
}

case "${1:-}" in
delete) delete_decoy_passkeys ;;
tamper)
    must POST /management/v1/policies/login/second_factors "$ORG_ID" '{"type":"SECOND_FACTOR_TYPE_OTP"}'
    printf 'org second factor added\n'
    ;;
restore)
    must DELETE /management/v1/policies/login/second_factors/SECOND_FACTOR_TYPE_OTP "$ORG_ID"
    printf 'org second factor removed\n'
    ;;
*) fail 'usage: decoy.sh delete | tamper | restore' ;;
esac
