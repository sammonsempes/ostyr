#!/usr/bin/env bash
# Sourced by module-proof.sh, web-proof.sh, login-proof.sh, certs-proof.sh and passkey-proofs (as root, in the compose directory, inside the lab VM).
# The lab users have no password: lab-enrol.sh enrolled each of them with a software passkey whose state (the private key) sits in secrets/admin-work/keys/<name>.json.
# lab_user_field <name> <2|3> prints the user id (2) or the role (3) of a test user from secrets/admin-work/lab-users (made by zitadel-users.sh).
# lab_signed_finish <name> <start-reply-file> <out-file> [wrong] writes the body of POST /auth/passkey/finish (or /login/passkey/finish) signed by the user's key, or by a fresh key
# under the same ids with "wrong". lab_login_header <name> <ca> <base> <header-file> signs in through core-api /auth/passkey/start and /finish and writes the Authorization header.
# Nothing here puts a token in an argument: they go through files and `curl --data-binary @file` or `-H @file`.
readonly LAB_USERS_FILE=secrets/admin-work/lab-users
readonly LAB_KEYS_DIR=secrets/admin-work/keys
readonly LAB_ORIGIN=https://lab.example:9443
readonly LAB_TESTS_DIR="${BASH_SOURCE[0]%/*}"

lab_user_field() {
    awk -v name="$1" -v field="$2" '$1 == name { print $field }' "$LAB_USERS_FILE"
}

lab_signed_finish() {
    local mode=sign
    [[ "${4:-}" == wrong ]] && mode=sign-wrong
    python3 -I "$LAB_TESTS_DIR/lab-passkey.py" "$mode" "$LAB_KEYS_DIR/$1.json" "$LAB_ORIGIN" <"$2" >"$3"
}

lab_login_header() {
    local work token_reply token=""
    work="$(mktemp -d)"
    printf '{"username":"%s"}' "$1" >"$work/start-body"
    curl --silent --fail --cacert "$2" -H 'Content-Type: application/json' --data-binary "@$work/start-body" "$3/auth/passkey/start" >"$work/started" || : >"$work/started"
    if lab_signed_finish "$1" "$work/started" "$work/finish-body"; then
        token_reply="$(curl --silent --fail --cacert "$2" -H 'Content-Type: application/json' --data-binary "@$work/finish-body" "$3/auth/passkey/finish")" || token_reply=""
        token="$(printf '%s' "$token_reply" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')"
    fi
    rm -rf "$work"
    printf 'Authorization: Bearer %s\n' "$token" >"$4"
}
