#!/bin/sh
# shellcheck shell=dash
# Usage (lab only): docker compose run --rm -T --no-deps -v <tests>/zitadel-users.sh:/etc/ostyr-zitadel-init/users.sh:ro zitadeladmin /bin/sh /etc/ostyr-zitadel-init/users.sh [deactivate] </dev/null
# Creates the test humans in the tenant organisation through the instance machine key, with the project role grant and NO password and no TOTP (the tenant login policy
# forbids both), and writes /run/admin-work/lab-users (one line per user: name, user id, role). lab-enrol.sh then enrols each through a passkey link. With "deactivate" it
# deactivates the user lab-inactive (after its passkey was enrolled). It loads the helpers of the shipped admin.sh, cut before its mode dispatch, so the bodies and the
# token take the same paths as the administrator creation. Nothing secret reaches standard output or an argument.
set -eu
umask 077
readonly LIBRARY=/tmp/admin-library.sh
readonly ADMIN_SCRIPT=/etc/ostyr-zitadel-init/admin.sh
readonly USERS_FILE=/run/admin-work/lab-users
readonly USERS_STAGED=/run/admin-work/lab-users.new
readonly INACTIVE_USER=lab-inactive
readonly USERS='lab-analyst:analyst lab-auditor:auditor lab-responder:responder lab-reader:reader lab-web:analyst lab-inactive:reader lab-nopasskey:reader'

sed '/^case "\$MODE" in$/,$d' "$ADMIN_SCRIPT" >"$LIBRARY"
# shellcheck source=/dev/null
. "$LIBRARY"

create_lab_user() {
    local name="$1" role="$2" user_id
    must POST /v2/users/human '' "$(jq -n --arg user "$name" --arg org "$ORG_ID" '{
        username:$user,organization:{orgId:$org},profile:{givenName:"Lab",familyName:$user},email:{email:($user + "@lab.invalid"),isVerified:true}}')"
    user_id="$(jq -r .userId "$WORK/response")"
    is_id "$user_id" || fail 'zitadel returned a user id of an unexpected form'
    must POST "/management/v1/users/$user_id/grants" "$ORG_ID" "$(jq -n --arg project "$PROJECT_ID" --arg role "$role" '{projectId:$project,roleKeys:[$role]}')"
    printf '%s %s %s\n' "$name" "$user_id" "$role" >>"$USERS_STAGED"
}

deactivate_user() {
    local user_id
    user_id="$(awk -v name="$INACTIVE_USER" '$1 == name { print $2 }' "$USERS_FILE")"
    is_id "$user_id" || fail "$INACTIVE_USER is not in $USERS_FILE"
    must POST "/v2/users/$user_id/deactivate" '' '{}'
    printf 'lab user deactivated: %s\n' "$INACTIVE_USER"
}

load_settings
[ -f "$ADMIN_KEY" ] || fail 'the instance machine key is missing'
wait_ready
fetch_token
if [ "${1:-create}" = deactivate ]; then
    deactivate_user
else
    rm -f "$USERS_STAGED"
    [ ! -e "$USERS_FILE" ] || fail "$USERS_FILE exists: remove it and the users before a second run"
    count=0
    for entry in $USERS; do
        create_lab_user "${entry%%:*}" "${entry#*:}"
        count=$((count + 1))
    done
    mv -f "$USERS_STAGED" "$USERS_FILE"
    printf 'lab users created: %s\n' "$count"
fi
