#!/bin/sh
# shellcheck shell=dash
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
readonly MESSAGE_BYTES=200
readonly TOTP_STEP=30
readonly TOTP_DIGITS_MODULUS=1000000
readonly MIN_PASSWORD_LENGTH=8
readonly SETUP_HUMAN=setup-human@ostyr-instance-admin.zitadel
readonly HMAC_BLOCK=64
readonly HMAC_INNER_PAD=54
readonly HMAC_OUTER_PAD=92
readonly TENANT_PATTERN='^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$'
readonly RESERVED_TENANTS='all platform'
readonly RECOVERY='to reprovision, remove the directory secrets/zitadel-settings/ on the host and run docker compose run --rm zitadelinit'
readonly STAGED_SECRET="$SETTINGS_DIR/.oidc-client-secret.new"
readonly STAGED_OIDC="$SETTINGS_DIR/.oidc.yaml.new"
readonly STAGED_LOGIN="$SETTINGS_DIR/.zitadel-login.yaml.new"
readonly STAGED_PLATFORM="$SETTINGS_DIR/.zitadel-platform.yaml.new"

bounded() {
    local text total
    text="$(printf '%s' "$1" | LC_ALL=C tr -c ' -~' '?')"
    total="$(printf '%s' "$text" | wc -c)"
    if [ "$total" -gt "$MESSAGE_BYTES" ]; then
        printf '%s... (%s bytes omitted)' "$(printf '%s' "$text" | cut -c1-"$MESSAGE_BYTES")" "$((total - MESSAGE_BYTES))"
    else
        printf '%s' "$text"
    fi
}

fail() {
    printf 'error: %s\n' "$(bounded "$1")" >&2
    exit 1
}

trap 'rm -rf "$WORK"; rm -f "$STAGED_SECRET" "$STAGED_OIDC" "$STAGED_LOGIN" "$STAGED_PLATFORM"' EXIT
rm -f "$STAGED_SECRET" "$STAGED_OIDC" "$STAGED_LOGIN" "$STAGED_PLATFORM"
rm -rf "$WORK"
mkdir "$WORK"

provisioning_value() {
    sed -n "s/^$1: //p" "$PROVISIONING"
}

validate_provisioning() {
    local line key seen_roles=0 role_count=0 role value
    [ -f "$PROVISIONING" ] || fail "the provisioning file $PROVISIONING is missing"
    [ "$(tail -c 1 "$PROVISIONING" | od -An -tx1 | tr -d ' ')" = 0a ] || fail 'the provisioning file does not end with a newline'
    [ "$(LC_ALL=C tr -d 'A-Za-z0-9._:/ \n-' <"$PROVISIONING" | wc -c)" = 0 ] || fail 'the provisioning file holds a byte outside its allowed set'
    while IFS= read -r line; do
        case "$line" in
        roles:) seen_roles=1 ;;
        '  - '*)
            [ "$seen_roles" = 1 ] || fail 'the provisioning file lists a role before the roles key'
            role="${line#  - }"
            printf '%s' "$role" | grep -Eq '^[a-z]+$' || fail 'a provisioning role line must hold exactly one role word'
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
    value="$(provisioning_value tenant)"
    printf '%s' "$value" | grep -Eq "$TENANT_PATTERN" || fail 'the provisioning tenant does not follow the tenant grammar'
    case " $RESERVED_TENANTS " in
    *" $(printf '%s' "$value" | tr '[:upper:]' '[:lower:]') "*) fail 'the provisioning tenant is a reserved name' ;;
    esac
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
        --header "@$WORK/headers" --header 'Content-Type: application/json' --data-binary "@$WORK/body" "$BASE$path")" \
        || fail "$method $path got no answer from zitadel"
    rm -f "$WORK/headers" "$WORK/body"
}

must() {
    call "$@"
    case "$STATUS" in
    2??) ;;
    400) jq -e '.message | test("has not been changed")' "$WORK/response" >/dev/null 2>&1 || fail "$1 $2 answered 400: $(jq -r '.message // empty' "$WORK/response" 2>/dev/null | cut -c1-200)" ;;
    404) [ "$1" = DELETE ] && jq -e '.message | test("not existing")' "$WORK/response" >/dev/null 2>&1 || fail "$1 $2 answered 404: $(jq -r '.message // empty' "$WORK/response" 2>/dev/null | cut -c1-200)" ;;
    409) [ "$2" = /admin/v1/policies/login/second_factors ] && jq -e '.message | test("AlreadyExists")' "$WORK/response" >/dev/null 2>&1 || fail "$1 $2 answered 409: $(jq -r '.message // empty' "$WORK/response" 2>/dev/null | cut -c1-200)" ;;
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
        must DELETE "/admin/v1/policies/login/second_factors/$factor"
    done
    must POST /admin/v1/policies/login/second_factors '' '{"type":"SECOND_FACTOR_TYPE_OTP"}'
    must DELETE /admin/v1/policies/login/multi_factors/MULTI_FACTOR_TYPE_U2F_WITH_VERIFICATION
    must GET /admin/v1/policies/lockout
    [ "$(jq -r '"\(.policy.maxPasswordAttempts // 0)/\(.policy.maxOtpAttempts // 0)"' "$WORK/response")" = 0/0 ] || fail 'the instance lockout policy is not 0/0: core-api limits the attempts'
    must PUT /admin/v1/policies/password/complexity '' "{\"minLength\":$MIN_PASSWORD_LENGTH,\"hasUppercase\":true,\"hasLowercase\":true,\"hasNumber\":true,\"hasSymbol\":true}"
}

recorded_value() {
    sed -n "s/^$2: //p" "$1" 2>/dev/null | head -n 1
}

check_recorded_settings() {
    local recorded_tenant recorded_org
    recorded_tenant="$(recorded_value "$SETTINGS_DIR/zitadel-login.yaml" tenant)"
    recorded_org="$(recorded_value "$SETTINGS_DIR/zitadel-login.yaml" organisation_id)"
    [ -z "$recorded_tenant" ] || [ "$recorded_tenant" = "$TENANT" ] \
        || fail "the settings directory already records the tenant $recorded_tenant: V0 holds one tenant, and this file names $TENANT"
    [ -z "$recorded_org" ] || [ "$recorded_org" = "$1" ] \
        || fail 'the settings directory already records another organisation than the one this file names: V0 holds one tenant'
}

check_decoy_free() {
    local foreign
    must POST /v2/users '' "$(jq -n --arg user "$DECOY_USER" '{queries:[{userNameQuery:{userName:$user,method:"TEXT_QUERY_METHOD_EQUALS"}}]}')"
    foreign="$(jq -r --arg org "$1" '[.result[]? | select(.human == null or .details.resourceOwner != $org)] | length' "$WORK/response")"
    [ "$foreign" = 0 ] || fail 'the decoy user name is already taken by a user that is not a human of the tenant organisation'
    LIVE_DECOY_ID="$(jq -r --arg org "$1" '[.result[]? | select(.details.resourceOwner == $org)][0].userId // empty' "$WORK/response")"
}

pin_recorded_id() {
    local kind="$1" recorded_id="$2" recorded_name="$3" expected_name="$4" live_id="$5"
    [ -z "$recorded_name" ] || [ "$recorded_name" = "$expected_name" ] \
        || fail "the settings directory records the $kind $recorded_name and this file names $expected_name: a renamed $kind is refused"
    [ -z "$recorded_id" ] || [ -z "$live_id" ] || [ "$recorded_id" = "$live_id" ] \
        || fail "the live $kind is not the one the settings directory records: refused before any write ($RECOVERY)"
    [ -z "$recorded_id" ] || [ -n "$live_id" ] || [ -n "$recorded_name" ] \
        || fail "the $kind the settings directory records no longer resolves: refused before any write ($RECOVERY)"
}

check_recorded_ids() {
    local login="$SETTINGS_DIR/zitadel-login.yaml"
    pin_recorded_id project "$(recorded_value "$login" project_id)" "$(recorded_value "$login" project)" "$PROJECT" "$1"
    pin_recorded_id application "$(recorded_value "$SETTINGS_DIR/oidc.yaml" client_id)" "$(recorded_value "$login" application)" "$APPLICATION" "$2"
    pin_recorded_id decoy "$(recorded_value "$login" decoy_user_id)" "$(recorded_value "$login" decoy_user)" "$DECOY_USER" "$LIVE_DECOY_ID"
}

check_live_project() {
    local live_roles expected_roles
    must POST "/management/v1/projects/$LIVE_PROJECT_ID/roles/_search" "$1" '{}'
    live_roles="$(jq -r '[.result[]?.key] | sort | join(" ")' "$WORK/response")"
    expected_roles="$(printf '%s' "$BUILT_IN_ROLES" | tr ' ' '\n' | sort | tr '\n' ' ' | sed 's/ $//')"
    [ -z "$live_roles" ] || [ "$live_roles" = "$expected_roles" ] || fail 'the live project roles disagree with the provisioning file'
    must POST "/management/v1/projects/$LIVE_PROJECT_ID/apps/_search" "$1" "$(jq -n --arg name "$APPLICATION" '{queries:[{nameQuery:{name:$name,method:"TEXT_QUERY_METHOD_EQUALS"}}]}')"
    LIVE_CLIENT_ID="$(jq -r '.result[0].oidcConfig.clientId // empty' "$WORK/response")"
    [ -z "$(jq -r '.result[0].id // empty' "$WORK/response")" ] || [ "$(jq -r '.result[0].oidcConfig.redirectUris | join(" ")' "$WORK/response")" = "$REDIRECT_URL" ] \
        || fail 'the live application redirect URL disagrees with the provisioning file'
    [ -z "$(jq -r '.result[0].id // empty' "$WORK/response")" ] || [ "$(jq -r '.result[0].oidcConfig.loginVersion.loginV2.baseUri // empty' "$WORK/response")" = "$LOGIN_BASE_URI" ] \
        || fail 'the live application login base disagrees with the provisioning file'
}

check_live_state() {
    local live_org admin_org admin_name
    LIVE_PROJECT_ID=''
    LIVE_CLIENT_ID=''
    must GET /v2/features/instance
    [ -z "$(jq -r '.loginV2.baseUri // empty' "$WORK/response")" ] || [ "$(jq -r '.loginV2.baseUri' "$WORK/response")" = "$LOGIN_BASE_URI" ] \
        || fail 'the live login base disagrees with the provisioning file'
    must GET /management/v1/orgs/me
    admin_org="$(jq -r '.org.id' "$WORK/response")"
    admin_name="$(jq -r '.org.name' "$WORK/response")"
    [ "$ORGANISATION" != "$admin_name" ] || fail 'the provisioning file names the instance-admin organisation'
    must POST /admin/v1/orgs/_search '' "$(jq -n --arg name "$ORGANISATION" '{queries:[{nameQuery:{name:$name,method:"TEXT_QUERY_METHOD_EQUALS"}}]}')"
    live_org="$(jq -r '.result[0].id // empty' "$WORK/response")"
    [ "$live_org" != "$admin_org" ] || fail 'the provisioning file names the instance-admin organisation'
    check_recorded_settings "$live_org"
    check_decoy_free "$live_org"
    if [ -n "$live_org" ]; then
        must POST /management/v1/projects/_search "$live_org" "$(jq -n --arg name "$PROJECT" '{queries:[{nameQuery:{name:$name,method:"TEXT_QUERY_METHOD_EQUALS"}}]}')"
        LIVE_PROJECT_ID="$(jq -r '.result[0].id // empty' "$WORK/response")"
    fi
    if [ -n "$LIVE_PROJECT_ID" ]; then
        check_live_project "$live_org"
    fi
    check_recorded_ids "$LIVE_PROJECT_ID" "$LIVE_CLIENT_ID"
}

find_or_create_organisation() {
    must POST /admin/v1/orgs/_search '' "$(jq -n --arg name "$ORGANISATION" '{queries:[{nameQuery:{name:$name,method:"TEXT_QUERY_METHOD_EQUALS"}}]}')"
    ORG_ID="$(jq -r '.result[0].id // empty' "$WORK/response")"
    if [ -z "$ORG_ID" ]; then
        must POST /management/v1/orgs '' "$(jq -n --arg name "$ORGANISATION" '{name:$name}')"
        ORG_ID="$(jq -r .id "$WORK/response")"
    fi
    must GET /management/v1/orgs/me "$ORG_ID"
    ORG_DOMAIN="$(jq -r '.org.primaryDomain' "$WORK/response")"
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
        if [ ! -s "$secret_file" ] || [ "$(recorded_value "$SETTINGS_DIR/zitadel-login.yaml" client_secret_client_id)" != "$CLIENT_ID" ]; then
            must POST "/management/v1/projects/$PROJECT_ID/apps/$APP_ID/oidc_config/_generate_client_secret" "$ORG_ID"
            jq -j .clientSecret "$WORK/response" >"$STAGED_SECRET"
        fi
    else
        must POST "/management/v1/projects/$PROJECT_ID/apps/oidc" "$ORG_ID" "$(jq -n --arg name "$APPLICATION" --arg redirect "$REDIRECT_URL" --arg uri "$LOGIN_BASE_URI" '{
            name:$name,redirectUris:[$redirect],responseTypes:["OIDC_RESPONSE_TYPE_CODE"],grantTypes:["OIDC_GRANT_TYPE_AUTHORIZATION_CODE"],
            appType:"OIDC_APP_TYPE_WEB",authMethodType:"OIDC_AUTH_METHOD_TYPE_BASIC",accessTokenType:"OIDC_TOKEN_TYPE_BEARER",
            idTokenRoleAssertion:true,idTokenUserinfoAssertion:true,accessTokenRoleAssertion:true,loginVersion:{loginV2:{baseUri:$uri}}}')"
        CLIENT_ID="$(jq -r .clientId "$WORK/response")"
        jq -j .clientSecret "$WORK/response" >"$STAGED_SECRET"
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

hex_to_binary() {
    local rest="$1" pair
    while [ -n "$rest" ]; do
        pair="${rest%"${rest#??}"}"
        rest="${rest#??}"
        printf "\\$(printf '%03o' "$((0x$pair))")"
    done
}

xor_pad() {
    printf '%s' "$1" | awk -v pad="$2" -v block="$HMAC_BLOCK" 'function xor8(a, b,    result, bit, weight) {
            result = 0
            for (bit = 0; bit < 8; bit++) { weight = 2 ^ bit; if ((int(a / weight) % 2) != (int(b / weight) % 2)) { result += weight } }
            return result
        }
        { digits = "0123456789abcdef"; used = length($0) / 2; if (used > block) { exit 1 }
          for (i = 0; i < block; i++) {
              key_byte = 0
              if (i < used) { key_byte = (index(digits, substr($0, 2 * i + 1, 1)) - 1) * 16 + index(digits, substr($0, 2 * i + 2, 1)) - 1 }
              mixed = xor8(key_byte, pad); printf "%s%s", substr(digits, int(mixed / 16) + 1, 1), substr(digits, mixed % 16 + 1, 1)
          } }'
}

sha1_hex() {
    openssl dgst -sha1 -binary | od -An -tx1 | tr -d ' \n'
}

totp_code() {
    local key_hex="$1" inner_pad outer_pad inner_digest hex_digest offset truncated
    inner_pad="$(xor_pad "$key_hex" "$HMAC_INNER_PAD")" || fail 'the TOTP key is longer than one HMAC block'
    outer_pad="$(xor_pad "$key_hex" "$HMAC_OUTER_PAD")" || fail 'the TOTP key is longer than one HMAC block'
    inner_digest="$({ hex_to_binary "$inner_pad"; counter_bytes "$(($(date +%s) / TOTP_STEP))"; } | sha1_hex)"
    hex_digest="$({ hex_to_binary "$outer_pad"; hex_to_binary "$inner_digest"; } | sha1_hex)"
    offset="$((0x$(printf '%s' "$hex_digest" | cut -c40)))"
    truncated="$((0x$(printf '%s' "$hex_digest" | cut -c$((offset * 2 + 1))-$((offset * 2 + 8))) & 0x7fffffff))"
    printf '%06d' "$((truncated % TOTP_DIGITS_MODULUS))"
}

ensure_decoy() {
    local secret key_hex
    must POST /v2/users '' "$(jq -n --arg user "$DECOY_USER" --arg org "$ORG_ID" '{queries:[{userNameQuery:{userName:$user,method:"TEXT_QUERY_METHOD_EQUALS"}},{organizationIdQuery:{organizationId:$org}}]}')"
    DECOY_ID="$(jq -r '.result[0].userId // empty' "$WORK/response")"
    if [ -z "$DECOY_ID" ]; then
        printf 'Aa1!%s' "$(openssl rand -base64 24)" >"$WORK/decoy-password"
        must POST /v2/users/human '' "$(jq -n --arg user "$DECOY_USER" --arg org "$ORG_ID" --rawfile password "$WORK/decoy-password" '{
            username:$user,organization:{orgId:$org},profile:{givenName:"Decoy",familyName:"User"},
            email:{email:($user + "@decoy.invalid"),isVerified:true},password:{password:$password,changeRequired:false}}')"
        rm -f "$WORK/decoy-password"
        DECOY_ID="$(jq -r .userId "$WORK/response")"
        must POST "/v2/users/$DECOY_ID/totp" '' '{}'
        secret="$(jq -r .secret "$WORK/response")"
        key_hex="$(base32_to_hex "$secret")"
        printf '%s' "$(totp_code "$key_hex")" >"$WORK/decoy-code"
        must POST "/v2/users/$DECOY_ID/totp/verify" '' "$(jq -n --rawfile code "$WORK/decoy-code" '{code:$code}')"
        rm -f "$WORK/decoy-code"
    fi
}

write_settings() {
    umask 022
    printf 'issuer: %s\nclient_id: %s\nclient_secret: vault://zitadel/oidc-client-secret\nredirect_url: %s\ngroups_claim: %s\nscopes: [openid, %s, %s:%s, %s]\n' \
        "$ISSUER" "$CLIENT_ID" "$REDIRECT_URL" "$ROLE_CLAIM" "$ROLE_CLAIM" "$ORG_SCOPE_PREFIX" "$ORG_ID" "$RESOURCE_OWNER_SCOPE" >"$STAGED_OIDC"
    printf 'role_map:\n' >>"$STAGED_OIDC"
    for role in $BUILT_IN_ROLES; do
        printf '  %s: [%s]\n' "$role" "$role" >>"$STAGED_OIDC"
    done
    printf 'additional_audiences: [%s]\norganisation_id: %s\nmfa_amr: [pwd, otp]\n' "$PROJECT_ID" "$ORG_ID" >>"$STAGED_OIDC"
    printf 'base_url: %s\nlogin_client_token_file: /run/secrets/zitadel_login_token\nca_file: /run/secrets/pg_ca\ntenant: %s\norganisation_id: %s\norganisation_domain: %s\nproject_id: %s\nrole_claim: %s\ndecoy_user: %s\n' \
        "$ISSUER" "$TENANT" "$ORG_ID" "$ORG_DOMAIN" "$PROJECT_ID" "$ROLE_CLAIM" "$DECOY_USER" >"$STAGED_LOGIN"
    printf 'project: %s\napplication: %s\ndecoy_user_id: %s\nclient_secret_client_id: %s\n' "$PROJECT" "$APPLICATION" "$DECOY_ID" "$CLIENT_ID" >>"$STAGED_LOGIN"
    printf 'base_url: %s\nlogin_base_uri: %s\norganisation_id: %s\ntenant: %s\ndecoy_user: %s\nlogin_client_token_file: /run/secrets/zitadel_login_token\nca_file: /run/secrets/pg_ca\n' \
        "$ISSUER" "$LOGIN_BASE_URI" "$ORG_ID" "$TENANT" "$DECOY_USER" >"$STAGED_PLATFORM"
    if [ -e "$STAGED_SECRET" ]; then
        mv -f "$STAGED_SECRET" "$SETTINGS_DIR/oidc-client-secret"
    fi
    mv -f "$STAGED_OIDC" "$SETTINGS_DIR/oidc.yaml"
    mv -f "$STAGED_LOGIN" "$SETTINGS_DIR/zitadel-login.yaml"
    mv -f "$STAGED_PLATFORM" "$SETTINGS_DIR/zitadel-platform.yaml"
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
