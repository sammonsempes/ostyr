#!/bin/sh
set -eu
. /explore/lib.sh
readonly ACTION="${1:?usage: mutate.sh <action>}"
readonly ENROL_NAME=enrol-client
readonly SECOND_NAME=enrol-second
readonly RENAMED=enrol-renamed
readonly PAT_EXPIRY=2030-01-01T00:00:00Z
readonly SETTLE_SECONDS=5

user_id_of() {
    must POST /v2/users '' "$(jq -n --arg user "$1" '{queries:[{userNameQuery:{userName:$user,method:"TEXT_QUERY_METHOD_EQUALS"}}]}')"
    jq -r '.result[0].userId // empty' "$WORK/response"
}

tenant_org() {
    must POST /admin/v1/orgs/_search '' '{"queries":[{"nameQuery":{"name":"ostyr-default","method":"TEXT_QUERY_METHOD_EQUALS"}}]}'
    jq -r '.result[0].id' "$WORK/response"
}

set_roles() {
    must PUT "/management/v1/orgs/me/members/$1" "$(tenant_org)" "$(jq -n --arg roles "$2" '{roles:($roles | split(","))}')"
}

create_machine() {
    must POST /management/v1/users/machine "$1" "$(jq -n --arg user "$2" '{userName:$user,name:$user,accessTokenType:"ACCESS_TOKEN_TYPE_BEARER"}')"
}

case "$ACTION" in
delete-user) must DELETE "/v2/users/$(user_id_of "$ENROL_NAME")" ;;
grant-owner) set_roles "$(user_id_of "$ENROL_NAME")" ORG_OSTYR_ENROL,ORG_OWNER ;;
restore-roles) set_roles "$(user_id_of "$ENROL_NAME")" ORG_OSTYR_ENROL ;;
owner-only) set_roles "$(user_id_of "$ENROL_NAME")" ORG_OWNER ;;
rename) must PUT "/management/v1/users/$(user_id_of "$ENROL_NAME")/username" "$(tenant_org)" "$(jq -n --arg user "$RENAMED" '{userName:$user}')" ;;
unrename) must PUT "/management/v1/users/$(user_id_of "$RENAMED")/username" "$(tenant_org)" "$(jq -n --arg user "$ENROL_NAME" '{userName:$user}')" ;;
add-pat)
    must POST "/management/v1/users/$(user_id_of "$ENROL_NAME")/pats" "$(tenant_org)" "$(jq -n --arg expiry "$PAT_EXPIRY" '{expirationDate:$expiry}')"
    ;;
add-key)
    must POST "/management/v1/users/$(user_id_of "$ENROL_NAME")/keys" "$(tenant_org)" "$(jq -n --arg expiry "$PAT_EXPIRY" '{type:"KEY_TYPE_JSON",expirationDate:$expiry}')"
    ;;
second-holder)
    org="$(tenant_org)"
    create_machine "$org" "$SECOND_NAME"
    second="$(jq -r .userId "$WORK/response")"
    sleep "$SETTLE_SECONDS"
    must POST /management/v1/orgs/me/members "$org" "$(jq -n --arg id "$second" '{userId:$id,roles:["ORG_OSTYR_ENROL"]}')"
    ;;
remove-second) must DELETE "/v2/users/$(user_id_of "$SECOND_NAME")" ;;
human-name)
    must DELETE "/v2/users/$(user_id_of "$ENROL_NAME")"
    must POST /v2/users/human '' "$(jq -n --arg user "$ENROL_NAME" --arg org "$(tenant_org)" '{username:$user,organization:{orgId:$org},profile:{givenName:"H",familyName:"H"},email:{email:"h@lab.invalid",isVerified:true}}')"
    ;;
remove-human) must DELETE "/v2/users/$(user_id_of "$ENROL_NAME")" ;;
*) fail "unknown action $ACTION" ;;
esac
printf 'mutate %s done\n' "$ACTION"
