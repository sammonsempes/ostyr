#!/bin/sh
# shellcheck shell=dash
set -eu
umask 077
readonly MODE="${1:-create}"
readonly SETTINGS_DIR=/run/zitadel-settings
readonly ADMIN_KEY=/run/zitadel-out/admin-key.json
readonly WORK_DIR=/run/admin-work
readonly WORK_FILE="$WORK_DIR/credentials"
readonly STAGED_FILE="$WORK_DIR/credentials.new"
readonly CA_FILE=/run/secrets/pg_ca
readonly WORK=/tmp/work
readonly ADMIN_USER=admin
readonly ADMIN_ROLE=administrator
readonly ADMIN_SCOPE='openid urn:zitadel:iam:org:project:id:zitadel:aud'
readonly PASSPHRASE_PREFIX='Aa1!'
readonly PASSPHRASE_RANDOM_BYTES=24
readonly READY_ATTEMPTS=60
readonly READY_PAUSE=2
readonly TOKEN_LIFETIME=300
readonly MAX_RESPONSE_BYTES=1048576
readonly TOTP_STEP=30
readonly TOTP_DIGITS_MODULUS=1000000
readonly HMAC_BLOCK=64
readonly HMAC_INNER_PAD=54
readonly HMAC_OUTER_PAD=92
readonly MESSAGE_BYTES=200
readonly BASE_PATTERN='^https://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?$'
readonly ID_MAX_LENGTH=32
readonly SECRET_LENGTH=32
readonly RECOVERY='see the README section Administrator recovery'

bounded() {
    local text total
    text="$(printf '%s' "$1" | LC_ALL=C tr -c 'A-Za-z0-9._:/ ,-' '?')"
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

is_id() {
    case "$1" in
    '' | *[!0-9]*) return 1 ;;
    esac
    [ "${#1}" -le "$ID_MAX_LENGTH" ]
}

is_totp_secret() {
    case "$1" in
    '' | *[!A-Z2-7]*) return 1 ;;
    esac
    [ "${#1}" -eq "$SECRET_LENGTH" ]
}

trap 'rm -rf "$WORK"; rm -f "$STAGED_FILE"' EXIT
rm -f "$STAGED_FILE"
rm -rf "$WORK"
mkdir "$WORK"

recorded_value() {
    sed -n "s/^$2: //p" "$1" 2>/dev/null | head -n 1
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
    printf 'Authorization: Bearer %s\n' "$(cat "${CALL_TOKEN_FILE:-$WORK/token}")" >"$WORK/headers"
    if [ -n "$org" ]; then
        printf 'x-zitadel-orgid: %s\n' "$org" >>"$WORK/headers"
    fi
    printf '{}' >"$WORK/body"
    if [ -n "$body" ]; then
        printf '%s' "$body" >"$WORK/body"
    fi
    STATUS="$(curl --silent --show-error --output "$WORK/response" --write-out '%{http_code}' --cacert "$CA_FILE" --max-time 30 --max-filesize "$MAX_RESPONSE_BYTES" --request "$method" \
        --header "@$WORK/headers" --header 'Content-Type: application/json' --data-binary "@$WORK/body" "$BASE$path")" \
        || fail "$method $path got no answer from zitadel"
    rm -f "$WORK/headers" "$WORK/body"
}

must() {
    local reply
    call "$@"
    case "$STATUS" in
    2??) ;;
    *)
        reply="$(jq -r '.message // empty' "$WORK/response" 2>/dev/null || true)"
        fail "$1 $2 answered $STATUS: $reply"
        ;;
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


load_settings() {
    local login="$SETTINGS_DIR/zitadel-login.yaml"
    [ -f "$login" ] || fail "the settings file $login is missing: zitadelinit has not run"
    BASE="$(recorded_value "$login" base_url)"
    ISSUER="$BASE"
    ORG_ID="$(recorded_value "$login" organisation_id)"
    PROJECT_ID="$(recorded_value "$login" project_id)"
    printf '%s' "$BASE" | grep -Eq "$BASE_PATTERN" || fail 'the settings file holds no usable base_url'
    is_id "$ORG_ID" || fail 'the settings file holds no usable organisation_id'
    is_id "$PROJECT_ID" || fail 'the settings file holds no usable project_id'
}

find_admin() {
    must POST /v2/users '' "$(jq -n --arg user "$ADMIN_USER" --arg org "$ORG_ID" '{queries:[{userNameQuery:{userName:$user,method:"TEXT_QUERY_METHOD_EQUALS"}},{organizationIdQuery:{organizationId:$org}}]}')"
    ADMIN_ID="$(jq -r '.result[0].userId // empty' "$WORK/response")"
    [ -z "$ADMIN_ID" ] || is_id "$ADMIN_ID" || fail 'zitadel returned a user id of an unexpected form'
}

check_policies() {
    must GET /management/v1/policies/lockout "$ORG_ID"
    [ "$(jq -r '"\(.policy.maxPasswordAttempts // 0)/\(.policy.maxOtpAttempts // 0)"' "$WORK/response")" = 0/0 ] \
        || fail 'the lockout policy of the tenant organisation is not 0/0: a locked login decoy would reopen the account-existence oracle'
    must GET /management/v1/policies/password/complexity "$ORG_ID"
    POLICY_LENGTH="$(jq -r '.policy.minLength // 0' "$WORK/response")"
    printf '%s' "$POLICY_LENGTH" | grep -Eq '^[0-9]{1,4}$' || fail 'the password policy has no usable minimum length'
    [ "$POLICY_LENGTH" -le "$((${#PASSPHRASE_PREFIX} + 2 * PASSPHRASE_RANDOM_BYTES))" ] || fail 'the password policy asks for more characters than the generated passphrase holds'
}

write_credentials() {
    {
        printf 'state: %s\nuser: %s\npassphrase: %s\n' "$1" "$ADMIN_USER" "$PASSPHRASE"
        if [ -n "${2:-}" ]; then
            printf 'secret %s\n' "$2"
        fi
    } >"$STAGED_FILE"
    mv -f "$STAGED_FILE" "$WORK_FILE"
}

create_admin() {
    local secret key_hex
    printf '%s%s' "$PASSPHRASE_PREFIX" "$(openssl rand -hex "$PASSPHRASE_RANDOM_BYTES")" >"$WORK/password"
    PASSPHRASE="$(cat "$WORK/password")"
    write_credentials pending
    must POST /v2/users/human '' "$(jq -n --arg user "$ADMIN_USER" --arg org "$ORG_ID" --rawfile password "$WORK/password" '{
        username:$user,organization:{orgId:$org},profile:{givenName:"Ostyr",familyName:"Administrator"},
        email:{email:($user + "@admin.invalid"),isVerified:true},password:{password:$password,changeRequired:false}}')"
    rm -f "$WORK/password"
    ADMIN_ID="$(jq -r .userId "$WORK/response")"
    is_id "$ADMIN_ID" || fail 'zitadel returned a user id of an unexpected form'
    must POST "/management/v1/users/$ADMIN_ID/grants" "$ORG_ID" "$(jq -n --arg project "$PROJECT_ID" --arg role "$ADMIN_ROLE" '{projectId:$project,roleKeys:[$role]}')"
    must POST "/v2/users/$ADMIN_ID/totp" '' '{}'
    secret="$(jq -r .secret "$WORK/response")"
    is_totp_secret "$secret" || fail 'zitadel returned a TOTP secret of an unexpected form'
    write_credentials pending "$secret"
    key_hex="$(base32_to_hex "$secret")"
    printf '%s' "$(totp_code "$key_hex")" >"$WORK/code"
    must POST "/v2/users/$ADMIN_ID/totp/verify" '' "$(jq -n --rawfile code "$WORK/code" '{code:$code}')"
    rm -f "$WORK/code"
    write_credentials finished "$secret"
}

check_grant() {
    must POST /management/v1/users/grants/_search "$ORG_ID" "$(jq -n --arg user "$ADMIN_ID" '{queries:[{userIdQuery:{userId:$user}}]}')"
    jq -e --arg role "$ADMIN_ROLE" --arg project "$PROJECT_ID" '[.result[]? | select(.projectId == $project) | .roleKeys[]?] | index($role)' "$WORK/response" >/dev/null \
        || fail 'the administrator holds no administrator grant after the run'
}

run_create() {
    if [ -e "$WORK_FILE" ] || [ -L "$WORK_FILE" ]; then
        fail "$WORK_FILE exists: a previous run did not finish, $RECOVERY"
    fi
    find_admin
    [ -z "$ADMIN_ID" ] || fail "the user $ADMIN_USER already exists in the tenant organisation but the credentials were not kept, $RECOVERY"
    check_policies
    create_admin
    check_grant
    printf 'admin: created %s in the tenant organisation, with the %s grant and a verified TOTP\n' "$ADMIN_USER" "$ADMIN_ROLE"
}

run_delete() {
    find_admin
    if [ -n "$ADMIN_ID" ]; then
        must DELETE "/v2/users/$ADMIN_ID"
        printf 'admin: deleted %s\n' "$ADMIN_USER"
    else
        printf 'admin: no user %s in the tenant organisation\n' "$ADMIN_USER"
    fi
    rm -f "$WORK_FILE"
}

run_policies() {
    must GET /management/v1/policies/lockout "$ORG_ID"
    printf 'lockout %s/%s\n' "$(jq -r '.policy.maxPasswordAttempts // 0' "$WORK/response")" "$(jq -r '.policy.maxOtpAttempts // 0' "$WORK/response")"
    must GET /management/v1/policies/password/complexity "$ORG_ID"
    printf 'complexity %s\n' "$(jq -r '.policy | "\(.minLength // 0) \(.hasUppercase // false) \(.hasLowercase // false) \(.hasNumber // false) \(.hasSymbol // false)"' "$WORK/response")"
}

case "$MODE" in
create | delete | policies) ;;
*) fail 'usage: admin.sh create, delete or policies' ;;
esac
load_settings
[ -f "$ADMIN_KEY" ] || fail 'the instance machine key is missing'
wait_ready
fetch_token
"run_$MODE"
