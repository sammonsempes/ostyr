#!/usr/bin/env bash
# Usage: login-proof.sh <ca-file> <user>   (as root in the compose directory inside the lab VM, after zitadel-users.sh made the test users)
# Signs in through core-api /auth/login (Zitadel checks the password and the TOTP code) and prints "name value" lines: whether a session token came back, and the HTTP code of
# four module routes with it. A second run needs a later 30-second TOTP step than the first.
set -euo pipefail
umask 077

readonly CA_FILE="${1:?usage: login-proof.sh <ca-file> <user>}"
readonly USER_NAME="${2:?usage: login-proof.sh <ca-file> <user>}"
readonly BASE=https://localhost:8443
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
# shellcheck source=lab-login.sh
. "${BASH_SOURCE[0]%/*}/lab-login.sh"

lab_login_header "$USER_NAME" "$CA_FILE" "$BASE" "$scratch/header"
printf 'token %s\n' "$(grep -c 'Bearer .' "$scratch/header" || true)"
for route in /alerts /cases /assets /risk/entities; do
    printf 'route%s %s\n' "$route" "$(curl --silent --output /dev/null --write-out '%{http_code}' --cacert "$CA_FILE" -H "@$scratch/header" "$BASE$route")"
done
