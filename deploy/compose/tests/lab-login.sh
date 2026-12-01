#!/usr/bin/env bash
# Sourced by module-proof.sh, web-proof.sh and login-proof.sh (as root, in the compose directory, inside the lab VM).
# lab_user_field <name> <2|3> prints the passphrase (2) or the TOTP secret (3) of a test user from secrets/admin-work/lab-users (made by zitadel-users.sh).
# lab_totp_code <name> prints the current TOTP code. lab_login_body <name> <file> writes the JSON body of POST /auth/login to <file>.
# Nothing here puts a passphrase, a TOTP secret or a token in an argument: they go through files and `curl --data-binary @file` or `-H @file`.
readonly LAB_USERS_FILE=secrets/admin-work/lab-users
readonly LAB_TESTS_DIR="${BASH_SOURCE[0]%/*}"

lab_user_field() {
    awk -v name="$1" -v field="$2" '$1 == name { print $field }' "$LAB_USERS_FILE"
}

lab_totp_code() {
    local secret_file
    secret_file="$(mktemp)"
    lab_user_field "$1" 3 >"$secret_file"
    python3 -I "$LAB_TESTS_DIR/totp-code.py" "$secret_file"
    rm -f "$secret_file"
}

lab_login_body() {
    printf '{"username":"%s","password":"%s","totp_code":"%s"}' "$1" "$(lab_user_field "$1" 2)" "$(lab_totp_code "$1")" >"$2"
}

lab_login_header() {
    local body token_reply
    body="$(mktemp)"
    lab_login_body "$1" "$body"
    token_reply="$(curl --silent --fail --cacert "$2" -H 'Content-Type: application/json' --data-binary "@$body" "$3/auth/login")" || token_reply=""
    rm -f "$body"
    printf 'Authorization: Bearer %s\n' "$(printf '%s' "$token_reply" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')" >"$4"
}
