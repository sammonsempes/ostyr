#!/bin/sh
set -eu
. /explore/lib.sh
must POST /v2/users '' '{"queries":[{"typeQuery":{"type":"TYPE_HUMAN"}}]}'
printf 'humans %s\n' "$(jq -r '[.result[]?.username] | sort | join(",")' "$WORK/response")"
must POST /admin/v1/orgs/_search '' '{}'
printf 'organisations %s\n' "$(jq -r '[.result[].name] | sort | join(",")' "$WORK/response")"
tenant_org="$(jq -r '.result[] | select(.name == "ostyr-default") | .id' "$WORK/response")"
admin_org="$(jq -r '.result[] | select(.name == "ostyr-instance-admin") | .id' "$WORK/response")"
printf 'tenant_org %s\n' "$tenant_org"
printf 'admin_org %s\n' "$admin_org"
must POST /management/v1/projects/_search "$tenant_org" '{}'
project="$(jq -r '.result[0].id' "$WORK/response")"
printf 'project %s\n' "$project"
must POST "/management/v1/projects/$project/apps/_search" "$tenant_org" '{}'
printf 'client_id %s\n' "$(jq -r '.result[0].oidcConfig.clientId' "$WORK/response")"
printf 'app_login_base %s\n' "$(jq -r '.result[0].oidcConfig.loginVersion.loginV2.baseUri' "$WORK/response")"
must POST "/management/v1/projects/$project/roles/_search" "$tenant_org" '{}'
printf 'roles %s\n' "$(jq -r '[.result[].key] | sort | join(",")' "$WORK/response")"
must GET /admin/v1/policies/login
printf 'login_policy %s\n' "$(jq -r '.policy | "\(.forceMfa) \(.allowRegister // false) \(.allowExternalIdp // false) \(.ignoreUnknownUsernames) \(.disableLoginWithEmail) \(.disableLoginWithPhone) \(.secondFactors | join(","))"' "$WORK/response")"
must GET /management/v1/policies/login "$tenant_org"
printf 'org_login_policy %s\n' "$(jq -r '.policy | "\(.isDefault // false) \(.allowUsernamePassword // false) \(.allowRegister // false) \(.allowExternalIdp // false) \(.forceMfa // false) \(.passwordlessType) \(.ignoreUnknownUsernames // false) \((.secondFactors // []) | length) \((.multiFactors // []) | length)"' "$WORK/response")"
must GET "/v2/settings/login?ctx.orgId=$tenant_org"
printf 'org_login_settings %s\n' "$(jq -r '.settings | "\(.resourceOwnerType) \(.passkeysType) \(.allowUsernamePassword // false)"' "$WORK/response")"
must GET /admin/v1/policies/lockout
printf 'lockout %s\n' "$(jq -r '"\(.policy.maxPasswordAttempts // 0)/\(.policy.maxOtpAttempts // 0)"' "$WORK/response")"
must GET /admin/v1/policies/password/complexity
printf 'complexity %s\n' "$(jq -r '.policy | "\(.minLength) \(.hasUppercase) \(.hasLowercase) \(.hasNumber) \(.hasSymbol)"' "$WORK/response")"
must GET /v2/features/instance
printf 'feature_login_v2 %s\n' "$(jq -r '.loginV2 | "\(.required) \(.baseUri)"' "$WORK/response")"
must POST /v2/users '' '{"queries":[{"userNameQuery":{"userName":"ostyr-decoy","method":"TEXT_QUERY_METHOD_EQUALS"}}]}'
printf 'decoy_id %s\n' "$(jq -r '.result[0].userId' "$WORK/response")"
printf 'decoy_org %s\n' "$(jq -r '.result[0].details.resourceOwner' "$WORK/response")"
decoy="$(jq -r '.result[0].userId' "$WORK/response")"
must GET "/v2/users/$decoy/authentication_methods"
printf 'decoy_methods %s\n' "$(jq -r '[.authMethodTypes[]?] | sort | join(",")' "$WORK/response")"
