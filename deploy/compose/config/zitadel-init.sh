#!/bin/sh
set -eu
umask 077
readonly PROVISIONING=/etc/ostyr-zitadel-init/zitadel.yaml
readonly OUT_DIR=/run/zitadel-out
readonly ADMIN_KEY="$OUT_DIR/admin-key.json"
readonly SETTINGS_DIR=/run/zitadel-settings
readonly CA_FILE=/run/secrets/pg_ca
readonly WORK=/tmp/work
readonly ROLE_CLAIM=urn:zitadel:iam:org:project:roles
readonly ORG_SCOPE_PREFIX=urn:zitadel:iam:org:id
readonly RESOURCE_OWNER_SCOPE=urn:zitadel:iam:user:resourceowner
readonly ADMIN_SCOPE='openid urn:zitadel:iam:org:project:id:zitadel:aud'
readonly BUILT_IN_ROLES='reader analyst responder administrator auditor'
readonly VALUE_PATTERN='^[A-Za-z0-9._:/-]{1,128}$'
readonly READY_ATTEMPTS=60
readonly READY_PAUSE=2
readonly TOKEN_LIFETIME=300
readonly TOTP_STEP=30
readonly TOTP_DIGITS_MODULUS=1000000
readonly MIN_PASSWORD_LENGTH=8
readonly SETUP_HUMAN=setup-human@ostyr-instance-admin.zitadel

fail() {
    printf 'error: %s\n' "$1" >&2
    exit 1
}

trap 'rm -rf "$WORK"' EXIT
rm -rf "$WORK"
mkdir "$WORK"

provisioning_value() {
    sed -n "s/^$1: //p" "$PROVISIONING"
}

validate_provisioning() {
    local line key seen_roles=0 role_count=0 role value
    [ -f "$PROVISIONING" ] || fail "the provisioning file $PROVISIONING is missing"
    LC_ALL=C grep -q '[^A-Za-z0-9._:/ -]' "$PROVISIONING" && fail 'the provisioning file holds a byte outside its allowed set'
    while IFS= read -r line; do
        case "$line" in
        roles:) seen_roles=1 ;;
        '  - '*)
            [ "$seen_roles" = 1 ] || fail 'the provisioning file lists a role before the roles key'
            role="${line#  - }"
            case " $BUILT_IN_ROLES " in
            *" $role "*) role_count=$((role_count + 1)) ;;
            *) fail "the provisioning file names an unknown role key: $role" ;;
            esac
            ;;
        *)
            [ "$seen_roles" = 0 ] || fail 'the provisioning file has a key after the roles list'
            key="${line%%: *}"
            value="${line#*: }"
            case "$key" in
            tenant | organisation | project | application | redirect_url | login_base_uri | issuer | decoy_user) ;;
            *) fail "the provisioning file has an unknown key: $key" ;;
            esac
            printf '%s' "$value" | grep -Eq "$VALUE_PATTERN" || fail "the provisioning value of $key is not allowed"
            [ "$(grep -c "^$key: " "$PROVISIONING")" = 1 ] || fail "the provisioning key $key is repeated"
            ;;
        esac
    done <"$PROVISIONING"
    [ "$role_count" = 5 ] || fail 'the provisioning file must list exactly the five built-in roles'
    [ "$(grep '^  - ' "$PROVISIONING" | sort | uniq -d | wc -l)" = 0 ] || fail 'the provisioning file repeats a role'
    for key in tenant organisation project application redirect_url login_base_uri issuer decoy_user; do
        [ -n "$(provisioning_value "$key")" ] || fail "the provisioning file has no $key"
    done
}

b64url() {
    openssl base64 -A | tr '+/' '-_' | tr -d '='
}

fetch_token() {
    local user_id key_id now header claims signature
    user_id="$(jq -r .userId "$ADMIN_KEY")"
    key_id="$(jq -r .keyId "$ADMIN_KEY")"
    jq -r .key "$ADMIN_KEY" >"$WORK/key.pem"
    now="$(date +%s)"
    header="$(printf '{"alg":"RS256","kid":"%s"}' "$key_id" | b64url)"
    claims="$(printf '{"iss":"%s","sub":"%s","aud":"%s","iat":%s,"exp":%s}' "$user_id" "$user_id" "$ISSUER" "$now" "$((now + TOKEN_LIFETIME))" | b64url)"
    signature="$(printf '%s.%s' "$header" "$claims" | openssl dgst -sha256 -sign "$WORK/key.pem" | b64url)"
    rm -f "$WORK/key.pem"
    printf 'grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&scope=%s&assertion=%s' "$(printf '%s' "$ADMIN_SCOPE" | sed 's/ /%20/g')" "$header.$claims.$signature" >"$WORK/token-request"
    curl --silent --show-error --fail-with-body --cacert "$CA_FILE" --max-time 30 --request POST --header 'Content-Type: application/x-www-form-urlencoded' \
        --data-binary "@$WORK/token-request" "$BASE/oauth/v2/token" >"$WORK/token-response" || fail 'the instance machine key was refused by the token endpoint'
    rm -f "$WORK/token-request"
    jq -r .access_token "$WORK/token-response" >"$WORK/token"
    rm -f "$WORK/token-response"
}

call() {
    local method="$1" path="$2" org="${3:-}" body="${4:-}"
    printf 'Authorization: Bearer %s\n' "$(cat "$WORK/token")" >"$WORK/headers"
    if [ -n "$org" ]; then
        printf 'x-zitadel-orgid: %s\n' "$org" >>"$WORK/headers"
    fi
    printf '{}' >"$WORK/body"
    if [ -n "$body" ]; then
        printf '%s' "$body" >"$WORK/body"
    fi
    STATUS="$(curl --silent --show-error --output "$WORK/response" --write-out '%{http_code}' --cacert "$CA_FILE" --max-time 30 --request "$method" \
        --header "@$WORK/headers" --header 'Content-Type: application/json' --data-binary "@$WORK/body" "$BASE$path")"
    rm -f "$WORK/headers" "$WORK/body"
}

must() {
    call "$@"
    case "$STATUS" in
    2??) ;;
    400) jq -e '.message | test("has not been changed")' "$WORK/response" >/dev/null 2>&1 || fail "$1 $2 answered 400: $(jq -r '.message // empty' "$WORK/response" 2>/dev/null | cut -c1-200)" ;;
    *) fail "$1 $2 answered $STATUS: $(jq -r '.message // empty' "$WORK/response" 2>/dev/null | cut -c1-200)" ;;
    esac
}

wait_ready() {
    local attempt=0
    while [ "$attempt" -lt "$READY_ATTEMPTS" ]; do
        if curl --silent --fail --output /dev/null --cacert "$CA_FILE" --max-time 5 "$BASE/debug/ready"; then
            return 0
        fi
        attempt=$((attempt + 1))
        sleep "$READY_PAUSE"
    done
    fail 'zitadel did not answer /debug/ready'
}

delete_setup_humans() {
    local id
    must POST /v2/users '' "$(jq -n --arg user "$SETUP_HUMAN" '{queries:[{typeQuery:{type:"TYPE_HUMAN"}},{userNameQuery:{userName:$user,method:"TEXT_QUERY_METHOD_EQUALS"}}]}')"
    for id in $(jq -r '.result[]?.userId' "$WORK/response"); do
        must DELETE "/v2/users/$id"
    done
}

set_features() {
    must PUT /v2/features/instance '' "$(jq -n --arg uri "$LOGIN_BASE_URI" '{loginV2:{required:true,baseUri:$uri}}')"
}

set_policies() {
    must GET /admin/v1/policies/login
    must PUT /admin/v1/policies/login '' "$(jq -c '.policy | del(.details, .isDefault) | .forceMfa = true | .forceMfaLocalOnly = false | .allowRegister = false
        | .allowExternalIdp = false | .ignoreUnknownUsernames = true | .disableLoginWithEmail = true | .disableLoginWithPhone = true | .allowUsernamePassword = true
        | .passwordlessType = "PASSWORDLESS_TYPE_NOT_ALLOWED" | .mfaInitSkipLifetime = "0s"' "$WORK/response")"
    for factor in SECOND_FACTOR_TYPE_U2F SECOND_FACTOR_TYPE_OTP_EMAIL SECOND_FACTOR_TYPE_OTP_SMS; do
        call DELETE "/admin/v1/policies/login/second_factors/$factor"
    done
    call POST /admin/v1/policies/login/second_factors '' '{"type":"SECOND_FACTOR_TYPE_OTP"}'
    for factor in MULTI_FACTOR_TYPE_U2F_WITH_VERIFICATION; do
        call DELETE "/admin/v1/policies/login/multi_factors/$factor"
    done
    must GET /admin/v1/policies/lockout
    [ "$(jq -r '"\(.policy.maxPasswordAttempts // 0)/\(.policy.maxOtpAttempts // 0)"' "$WORK/response")" = 0/0 ] || fail 'the instance lockout policy is not 0/0: core-api limits the attempts'
    must PUT /admin/v1/policies/password/complexity '' "{\"minLength\":$MIN_PASSWORD_LENGTH,\"hasUppercase\":true,\"hasLowercase\":true,\"hasNumber\":true,\"hasSymbol\":true}"
}

check_live_state() {
    local live_org live_project live_roles expected_roles
    must GET /v2/features/instance
    [ -z "$(jq -r '.loginV2.baseUri // empty' "$WORK/response")" ] || [ "$(jq -r '.loginV2.baseUri' "$WORK/response")" = "$LOGIN_BASE_URI" ] \
        || fail 'the live login base disagrees with the provisioning file'
    must POST /admin/v1/orgs/_search '' "$(jq -n --arg name "$ORGANISATION" '{queries:[{nameQuery:{name:$name,method:"TEXT_QUERY_METHOD_EQUALS"}}]}')"
    live_org="$(jq -r '.result[0].id // empty' "$WORK/response")"
    [ -n "$live_org" ] || return 0
    must POST /management/v1/projects/_search "$live_org" "$(jq -n --arg name "$PROJECT" '{queries:[{nameQuery:{name:$name,method:"TEXT_QUERY_METHOD_EQUALS"}}]}')"
    live_project="$(jq -r '.result[0].id // empty' "$WORK/response")"
    [ -n "$live_project" ] || return 0
    must POST "/management/v1/projects/$live_project/roles/_search" "$live_org" '{}'
    live_roles="$(jq -r '[.result[]?.key] | sort | join(" ")' "$WORK/response")"
    expected_roles="$(printf '%s' "$BUILT_IN_ROLES" | tr ' ' '\n' | sort | tr '\n' ' ' | sed 's/ $//')"
    [ -z "$live_roles" ] || [ "$live_roles" = "$expected_roles" ] || fail 'the live project roles disagree with the provisioning file'
    must POST "/management/v1/projects/$live_project/apps/_search" "$live_org" "$(jq -n --arg name "$APPLICATION" '{queries:[{nameQuery:{name:$name,method:"TEXT_QUERY_METHOD_EQUALS"}}]}')"
    [ -z "$(jq -r '.result[0].id // empty' "$WORK/response")" ] || [ "$(jq -r '.result[0].oidcConfig.redirectUris | join(" ")' "$WORK/response")" = "$REDIRECT_URL" ] \
        || fail 'the live application redirect URL disagrees with the provisioning file'
    [ -z "$(jq -r '.result[0].id // empty' "$WORK/response")" ] || [ "$(jq -r '.result[0].oidcConfig.loginVersion.loginV2.baseUri // empty' "$WORK/response")" = "$LOGIN_BASE_URI" ] \
        || fail 'the live application login base disagrees with the provisioning file'
}

find_or_create_organisation() {
    must POST /admin/v1/orgs/_search '' "$(jq -n --arg name "$ORGANISATION" '{queries:[{nameQuery:{name:$name,method:"TEXT_QUERY_METHOD_EQUALS"}}]}')"
    ORG_ID="$(jq -r '.result[0].id // empty' "$WORK/response")"
    if [ -z "$ORG_ID" ]; then
        must POST /management/v1/orgs '' "$(jq -n --arg name "$ORGANISATION" '{name:$name}')"
        ORG_ID="$(jq -r .id "$WORK/response")"
    fi
    ORG_DOMAIN="$(call GET "/management/v1/orgs/me" "$ORG_ID" && jq -r '.org.primaryDomain' "$WORK/response")"
}

find_or_create_project() {
    local role
    must POST /management/v1/projects/_search "$ORG_ID" "$(jq -n --arg name "$PROJECT" '{queries:[{nameQuery:{name:$name,method:"TEXT_QUERY_METHOD_EQUALS"}}]}')"
    PROJECT_ID="$(jq -r '.result[0].id // empty' "$WORK/response")"
    if [ -z "$PROJECT_ID" ]; then
        must POST /management/v1/projects "$ORG_ID" "$(jq -n --arg name "$PROJECT" '{name:$name,projectRoleAssertion:true,projectRoleCheck:false}')"
        PROJECT_ID="$(jq -r .id "$WORK/response")"
    fi
    must POST "/management/v1/projects/$PROJECT_ID/roles/_search" "$ORG_ID" '{}'
    for role in $BUILT_IN_ROLES; do
        if ! jq -e --arg role "$role" '[.result[]?.key] | index($role)' "$WORK/response" >/dev/null; then
            must POST "/management/v1/projects/$PROJECT_ID/roles" "$ORG_ID" "$(jq -n --arg role "$role" '{roleKey:$role,displayName:$role}')"
        fi
    done
    must POST "/management/v1/projects/$PROJECT_ID/roles/_search" "$ORG_ID" '{}'
    [ "$(jq -r '[.result[]?.key] | sort | join(" ")' "$WORK/response")" = "$(printf '%s' "$BUILT_IN_ROLES" | tr ' ' '\n' | sort | tr '\n' ' ' | sed 's/ $//')" ] \
        || fail 'the live project roles disagree with the provisioning file'
}

find_or_create_application() {
    local secret_file="$SETTINGS_DIR/oidc-client-secret"
    must POST "/management/v1/projects/$PROJECT_ID/apps/_search" "$ORG_ID" "$(jq -n --arg name "$APPLICATION" '{queries:[{nameQuery:{name:$name,method:"TEXT_QUERY_METHOD_EQUALS"}}]}')"
    APP_ID="$(jq -r '.result[0].id // empty' "$WORK/response")"
    if [ -n "$APP_ID" ]; then
        CLIENT_ID="$(jq -r '.result[0].oidcConfig.clientId' "$WORK/response")"
        [ "$(jq -r '.result[0].oidcConfig.redirectUris | join(" ")' "$WORK/response")" = "$REDIRECT_URL" ] || fail 'the live application redirect URL disagrees with the provisioning file'
        [ "$(jq -r '.result[0].oidcConfig.loginVersion.loginV2.baseUri // empty' "$WORK/response")" = "$LOGIN_BASE_URI" ] \
            || fail 'the live application login base disagrees with the provisioning file'
        [ -s "$secret_file" ] || fail 'the application exists but its client secret file is empty: delete the application and rerun'
    else
        must POST "/management/v1/projects/$PROJECT_ID/apps/oidc" "$ORG_ID" "$(jq -n --arg name "$APPLICATION" --arg redirect "$REDIRECT_URL" --arg uri "$LOGIN_BASE_URI" '{
            name:$name,redirectUris:[$redirect],responseTypes:["OIDC_RESPONSE_TYPE_CODE"],grantTypes:["OIDC_GRANT_TYPE_AUTHORIZATION_CODE"],
            appType:"OIDC_APP_TYPE_WEB",authMethodType:"OIDC_AUTH_METHOD_TYPE_BASIC",accessTokenType:"OIDC_TOKEN_TYPE_BEARER",
            idTokenRoleAssertion:true,idTokenUserinfoAssertion:true,accessTokenRoleAssertion:true,loginVersion:{loginV2:{baseUri:$uri}}}')"
        CLIENT_ID="$(jq -r .clientId "$WORK/response")"
        jq -j .clientSecret "$WORK/response" >"$secret_file"
        chmod 0600 "$secret_file"
    fi
}

base32_to_hex() {
    printf '%s' "$1" | tr 'a-z' 'A-Z' | awk 'BEGIN { alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567" }
        { for (i = 1; i <= length($0); i++) { value = index(alphabet, substr($0, i, 1)) - 1; for (bit = 4; bit >= 0; bit--) { printf "%d", int(value / 2 ^ bit) % 2 } } }' \
        | awk '{ for (i = 1; i + 7 <= length($0); i += 8) { printf "%02x", strtonum_bits(substr($0, i, 8)) } }
        function strtonum_bits(bits,    n, j) { n = 0; for (j = 1; j <= 8; j++) { n = n * 2 + substr(bits, j, 1) } return n }'
}

counter_bytes() {
    local shift_bits
    for shift_bits in 56 48 40 32 24 16 8 0; do
        printf "\\$(printf '%03o' "$((($1 >> shift_bits) & 255))")"
    done
}

totp_code() {
    local key_hex="$1" hex_digest offset truncated
    hex_digest="$(counter_bytes "$(($(date +%s) / TOTP_STEP))" | openssl dgst -sha1 -mac HMAC -macopt "hexkey:$key_hex" -binary | od -An -tx1 | tr -d ' \n')"
    offset="$((0x$(printf '%s' "$hex_digest" | cut -c40)))"
    truncated="$((0x$(printf '%s' "$hex_digest" | cut -c$((offset * 2 + 1))-$((offset * 2 + 8))) & 0x7fffffff))"
    printf '%06d' "$((truncated % TOTP_DIGITS_MODULUS))"
}

ensure_decoy() {
    local password secret key_hex code
    must POST /v2/users '' "$(jq -n --arg user "$DECOY_USER" --arg org "$ORG_ID" '{queries:[{userNameQuery:{userName:$user,method:"TEXT_QUERY_METHOD_EQUALS"}},{organizationIdQuery:{organizationId:$org}}]}')"
    DECOY_ID="$(jq -r '.result[0].userId // empty' "$WORK/response")"
    if [ -z "$DECOY_ID" ]; then
        password="Aa1!$(openssl rand -base64 24)"
        must POST /v2/users/human '' "$(jq -n --arg user "$DECOY_USER" --arg org "$ORG_ID" --arg password "$password" '{
            username:$user,organization:{orgId:$org},profile:{givenName:"Decoy",familyName:"User"},
            email:{email:($user + "@decoy.invalid"),isVerified:true},password:{password:$password,changeRequired:false}}')"
        DECOY_ID="$(jq -r .userId "$WORK/response")"
        must POST "/v2/users/$DECOY_ID/totp" '' '{}'
        secret="$(jq -r .secret "$WORK/response")"
        key_hex="$(base32_to_hex "$secret")"
        code="$(totp_code "$key_hex")"
        must POST "/v2/users/$DECOY_ID/totp/verify" '' "$(jq -n --arg code "$code" '{code:$code}')"
    fi
}

write_settings() {
    umask 022
    printf 'issuer: %s\nclient_id: %s\nclient_secret: vault://zitadel/oidc-client-secret\nredirect_url: %s\ngroups_claim: %s\nscopes: [openid, %s, %s:%s, %s]\n' \
        "$ISSUER" "$CLIENT_ID" "$REDIRECT_URL" "$ROLE_CLAIM" "$ROLE_CLAIM" "$ORG_SCOPE_PREFIX" "$ORG_ID" "$RESOURCE_OWNER_SCOPE" >"$WORK/oidc.yaml"
    printf 'role_map:\n' >>"$WORK/oidc.yaml"
    for role in $BUILT_IN_ROLES; do
        printf '  %s: [%s]\n' "$role" "$role" >>"$WORK/oidc.yaml"
    done
    printf 'additional_audiences: [%s]\n' "$PROJECT_ID" >>"$WORK/oidc.yaml"
    printf 'base_url: %s\nlogin_client_token_file: /run/secrets/zitadel_login_token\nca_file: /run/secrets/pg_ca\ntenant: %s\norganisation_id: %s\norganisation_domain: %s\nproject_id: %s\nrole_claim: %s\ndecoy_user: %s\n' \
        "$ISSUER" "$TENANT" "$ORG_ID" "$ORG_DOMAIN" "$PROJECT_ID" "$ROLE_CLAIM" "$DECOY_USER" >"$WORK/zitadel-login.yaml"
    mv -f "$WORK/oidc.yaml" "$SETTINGS_DIR/oidc.yaml"
    mv -f "$WORK/zitadel-login.yaml" "$SETTINGS_DIR/zitadel-login.yaml"
}

validate_provisioning
TENANT="$(provisioning_value tenant)"
ORGANISATION="$(provisioning_value organisation)"
PROJECT="$(provisioning_value project)"
APPLICATION="$(provisioning_value application)"
REDIRECT_URL="$(provisioning_value redirect_url)"
LOGIN_BASE_URI="$(provisioning_value login_base_uri)"
ISSUER="$(provisioning_value issuer)"
DECOY_USER="$(provisioning_value decoy_user)"
BASE="$ISSUER"
chmod 0600 "$ADMIN_KEY"
wait_ready
fetch_token
check_live_state
find_or_create_organisation
delete_setup_humans
set_features
set_policies
find_or_create_project
find_or_create_application
ensure_decoy
write_settings
printf 'zitadel provisioning finished: organisation %s, project %s\n' "$ORG_ID" "$PROJECT_ID"
