#!/bin/sh
# shellcheck shell=dash
# Usage (lab only): docker compose run --rm -T --no-deps -v <tests>/zitadel-users.sh:/etc/ostyr-zitadel-init/users.sh:ro zitadeladmin /bin/sh /etc/ostyr-zitadel-init/users.sh </dev/null
# Creates one test human per role in the tenant organisation through the instance machine key, with a password, the project role grant and a verified TOTP, and writes
# /run/admin-work/lab-users (one line per user: name, passphrase, TOTP secret). It loads the helpers of the shipped admin.sh, cut before its mode dispatch, so the
# bodies, the token and the TOTP code take the same paths as the administrator creation. Nothing secret reaches standard output or an argument.
set -eu
umask 077
readonly LIBRARY=/tmp/admin-library.sh
readonly ADMIN_SCRIPT=/etc/ostyr-zitadel-init/admin.sh
readonly USERS_FILE=/run/admin-work/lab-users
readonly USERS_STAGED=/run/admin-work/lab-users.new
readonly PASSPHRASE_PREFIX='Aa1!'
readonly PASSPHRASE_RANDOM_BYTES=24
readonly USERS='lab-analyst:analyst lab-auditor:auditor lab-responder:responder lab-reader:reader lab-web:analyst'

sed '/^case "\$MODE" in$/,$d' "$ADMIN_SCRIPT" >"$LIBRARY"
# shellcheck source=/dev/null
. "$LIBRARY"

create_lab_user() {
    local name="$1" role="$2" secret user_id
    printf '%s%s' "$PASSPHRASE_PREFIX" "$(openssl rand -hex "$PASSPHRASE_RANDOM_BYTES")" >"$WORK/password"
    must POST /v2/users/human '' "$(jq -n --arg user "$name" --arg org "$ORG_ID" --rawfile password "$WORK/password" '{
        username:$user,organization:{orgId:$org},profile:{givenName:"Lab",familyName:$user},
        email:{email:($user + "@lab.invalid"),isVerified:true},password:{password:$password,changeRequired:false}}')"
    user_id="$(jq -r .userId "$WORK/response")"
    is_id "$user_id" || fail 'zitadel returned a user id of an unexpected form'
    must POST "/management/v1/users/$user_id/grants" "$ORG_ID" "$(jq -n --arg project "$PROJECT_ID" --arg role "$role" '{projectId:$project,roleKeys:[$role]}')"
    must POST "/v2/users/$user_id/totp" '' '{}'
    secret="$(jq -r .secret "$WORK/response")"
    is_totp_secret "$secret" || fail 'zitadel returned a TOTP secret of an unexpected form'
    printf '%s' "$(totp_code "$(base32_to_hex "$secret")")" >"$WORK/code"
    must POST "/v2/users/$user_id/totp/verify" '' "$(jq -n --rawfile code "$WORK/code" '{code:$code}')"
    rm -f "$WORK/code"
    printf '%s %s %s\n' "$name" "$(cat "$WORK/password")" "$secret" >>"$USERS_STAGED"
    rm -f "$WORK/password"
}

rm -f "$USERS_STAGED"
[ ! -e "$USERS_FILE" ] || fail "$USERS_FILE exists: remove it and the users before a second run"
load_settings
[ -f "$ADMIN_KEY" ] || fail 'the instance machine key is missing'
wait_ready
fetch_token
count=0
for entry in $USERS; do
    create_lab_user "${entry%%:*}" "${entry#*:}"
    count=$((count + 1))
done
mv -f "$USERS_STAGED" "$USERS_FILE"
printf 'lab users created: %s\n' "$count"
