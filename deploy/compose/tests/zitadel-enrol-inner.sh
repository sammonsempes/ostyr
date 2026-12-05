#!/bin/sh
# shellcheck shell=dash
set -eu
. /explore/lib.sh
readonly ENROL_TOKEN=/run/zitadel-passkey/enrol-client.pat
readonly LOGIN_TOKEN=/run/zitadel-out/login-client.pat
readonly PROBE_HUMAN=enrol-proof-human
readonly PASSKEY_DOMAIN=lab.example
readonly PAT_EXPIRY=2030-01-01T00:00:00Z

as_enrol() {
    export CALL_TOKEN_FILE="$ENROL_TOKEN"
    call "$@"
    export CALL_TOKEN_FILE=''
}

as_login() {
    export CALL_TOKEN_FILE="$LOGIN_TOKEN"
    call "$@"
    export CALL_TOKEN_FILE=''
}

error_id() {
    jq -r '.message // empty' "$WORK/response" | sed -n 's/.*(\([A-Za-z0-9-]*\))[^()]*$/\1/p' | head -n 1
}

report() {
    printf '%s %s %s\n' "$1" "$STATUS" "$(error_id)"
}

user_id_of() {
    must POST /v2/users '' "$(jq -n --arg user "$1" '{queries:[{userNameQuery:{userName:$user,method:"TEXT_QUERY_METHOD_EQUALS"}}]}')"
    jq -r '.result[0].userId // empty' "$WORK/response"
}

delete_probe_human() {
    local id
    for id in $(jq -r '.result[]?.userId' "$WORK/response"); do
        must DELETE "/v2/users/$id"
    done
}

reader="$(user_id_of lab-reader)"
admin_user="$(user_id_of instance-admin)"
login_client="$(user_id_of login-client)"
enrol_client="$(user_id_of enrol-client)"
must POST /admin/v1/orgs/_search '' "$(jq -n '{queries:[{nameQuery:{name:"ostyr-default",method:"TEXT_QUERY_METHOD_EQUALS"}}]}')"
tenant_org="$(jq -r '.result[0].id' "$WORK/response")"
user_id_of "$PROBE_HUMAN" >/dev/null
delete_probe_human

as_enrol GET "/v2/users/$reader"
printf 'enrol_get_tenant_human %s %s\n' "$STATUS" "$(jq -r '.user.details.resourceOwner' "$WORK/response" | grep -c "^$tenant_org\$")"
as_enrol GET "/v2/users/$admin_user"
report enrol_get_instance_admin_user
as_enrol GET "/v2/users/$login_client"
report enrol_get_login_client
as_enrol POST /v2/users/human '' "$(jq -n --arg org "$tenant_org" '{username:"enrol-new",organization:{orgId:$org},profile:{givenName:"N",familyName:"N"},email:{email:"n@lab.invalid",isVerified:true}}')"
report enrol_create_human
as_login POST "/v2/users/$reader/passkeys" '' "$(jq -n --arg domain "$PASSKEY_DOMAIN" '{authenticator:"PASSKEY_AUTHENTICATOR_UNSPECIFIED",domain:$domain}')"
report login_client_register_passkey

must POST /v2/users/human '' "$(jq -n --arg user "$PROBE_HUMAN" --arg org "$tenant_org" '{username:$user,organization:{orgId:$org},profile:{givenName:"Probe",familyName:"Human"},email:{email:($user + "@probe.invalid"),isVerified:true}}')"
probe="$(jq -r .userId "$WORK/response")"
must POST "/v2/users/$probe/totp" '' '{}'
key_hex="$(base32_to_hex "$(jq -r .secret "$WORK/response")")"
printf '%s' "$(totp_code "$key_hex")" >"$WORK/probe-code"
must POST "/v2/users/$probe/totp/verify" '' "$(jq -n --rawfile code "$WORK/probe-code" '{code:$code}')"
rm -f "$WORK/probe-code"
as_enrol POST "/v2/users/$probe/passkeys" '' "$(jq -n --arg domain "$PASSKEY_DOMAIN" '{authenticator:"PASSKEY_AUTHENTICATOR_UNSPECIFIED",domain:$domain}')"
report enrol_register_passkey
passkey="$(jq -r '.passkeyId // empty' "$WORK/response")"
as_enrol DELETE "/v2/users/$probe/passkeys/$passkey"
report enrol_delete_passkey
must GET "/v2/users/$probe/authentication_methods"
printf 'probe_methods_before %s\n' "$(jq -r '[.authMethodTypes[]?] | sort | join(",")' "$WORK/response")"
as_enrol DELETE "/v2/users/$probe/totp"
report enrol_delete_totp
must GET "/v2/users/$probe/authentication_methods"
printf 'probe_methods_after %s\n' "$(jq -r '[.authMethodTypes[]?] | sort | join(",")' "$WORK/response")"
as_enrol POST "/v2/users/$probe/totp" '' '{}'
report enrol_add_totp
as_enrol POST "/v2/users/$probe/password" '' '{"newPassword":{"password":"Aa1!changed-by-enrol","changeRequired":false}}'
report enrol_set_password
as_enrol POST "/v2/users/$probe/passkeys/registration_link" '' '{"returnCode":{}}'
report enrol_registration_link
as_enrol DELETE "/v2/users/$probe"
report enrol_delete_human
as_enrol POST /v2/sessions/search '' '{"queries":[]}'
report enrol_list_sessions
printf 'enrol_list_sessions_returned %s sessions, keys of the first: %s\n' "$(jq -r '(.sessions // []) | length' "$WORK/response")" "$(jq -r '(.sessions // [])[0] // {} | keys | join(",")' "$WORK/response")"

oracle_probe() {
    local label="$1" caller="$2" body="$3"
    "$caller" POST /v2/sessions/search '' "$body"
    printf 'oracle_%s %s %s\n' "$label" "$STATUS" "$(jq -r 'if (.details // {}) | has("totalResult") then "present" else "absent" end' "$WORK/response")"
}

must POST /v2/sessions '' "$(jq -n --arg id "$reader" '{checks:{user:{userId:$id}}}')"
session="$(jq -r '.sessionId // empty' "$WORK/response")"
oracle_probe enrol_user_id as_enrol "$(jq -n --arg id "$reader" '{queries:[{userIdQuery:{id:$id}}]}')"
oracle_probe enrol_ids as_enrol "$(jq -n --arg id "$session" '{queries:[{idsQuery:{ids:[$id]}}]}')"
oracle_probe enrol_agent as_enrol '{"queries":[{"userAgentQuery":{"fingerprintId":"probe"}}]}'
oracle_probe login_user_id as_login "$(jq -n --arg id "$reader" '{queries:[{userIdQuery:{id:$id}}]}')"
oracle_probe login_ids as_login "$(jq -n --arg id "$session" '{queries:[{idsQuery:{ids:[$id]}}]}')"
oracle_probe login_agent as_login '{"queries":[{"userAgentQuery":{"fingerprintId":"probe"}}]}'
oracle_probe enrol_all as_enrol '{"queries":[]}'
oracle_probe login_all as_login '{"queries":[]}'
must DELETE "/v2/sessions/$session"
must GET /v2/features/instance
printf 'permission_check_v2 %s\n' "$(jq -r '.permissionCheckV2.enabled' "$WORK/response")"
must DELETE "/v2/users/$probe"

for kind in enrol_client login_client; do
    case "$kind" in
    enrol_client) target="$enrol_client" ;;
    *) target="$login_client" ;;
    esac
    as_enrol POST "/v2/users/$target/pats" '' "$(jq -n --arg expiry "$PAT_EXPIRY" '{expirationDate:$expiry}')"
    report "enrol_add_pat_to_$kind"
    as_enrol POST "/v2/users/$target/keys" '' "$(jq -n --arg expiry "$PAT_EXPIRY" '{expirationDate:$expiry}')"
    report "enrol_add_key_to_$kind"
    as_enrol PUT "/v2/users/$target/secret" '' '{}'
    report "enrol_add_secret_to_$kind"
    as_enrol POST "/management/v1/users/$target/pats" "$tenant_org" "$(jq -n --arg expiry "$PAT_EXPIRY" '{expirationDate:$expiry}')"
    report "enrol_management_add_pat_to_$kind"
    as_enrol POST "/management/v1/users/$target/keys" "$tenant_org" "$(jq -n --arg expiry "$PAT_EXPIRY" '{type:"KEY_TYPE_JSON",expirationDate:$expiry}')"
    report "enrol_management_add_key_to_$kind"
    as_enrol PUT "/management/v1/users/$target/secret" "$tenant_org" '{}'
    report "enrol_management_add_secret_to_$kind"
done
