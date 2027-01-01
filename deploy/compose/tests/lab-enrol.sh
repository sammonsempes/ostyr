#!/usr/bin/env bash
# Usage: lab-enrol.sh <rp-host>   (as root in the compose directory inside the lab VM, after zitadel-users.sh made the test users)
# Enrols every test user except lab-nopasskey and the administrator: ostyr-passkey-enrol issues a single-use link inside the passkeyenrol container, lab-passkey.py redeems it
# on port 9445 with a software authenticator and keeps the key in secrets/admin-work/keys/<name>.json (root 0600 files in a root 0700 directory, removed by compose-lab.sh).
# The link goes through a pipe, never a file or an argument. Prints "enrolled <count>".
set -euo pipefail
umask 077

readonly RP_HOST="${1:?usage: lab-enrol.sh <rp-host>}"
readonly MODULE=/etc/ostyr/passkey-enrol-module.yaml
readonly SETTINGS=/run/ostyr-passkey/passkey-enrol.yaml
readonly TENANT=default
readonly SKIPPED=lab-nopasskey
# shellcheck source=lab-login.sh
. "${BASH_SOURCE[0]%/*}/lab-login.sh"

install -d -m 0700 "$LAB_KEYS_DIR"
count=0
while read -r name user_id _role; do
    if [[ "$name" != "$SKIPPED" ]]; then
        docker compose --profile passkey exec -T passkeyenrol /usr/local/bin/ostyr-passkey-enrol issue "$MODULE" "$SETTINGS" "$TENANT" "$user_id" </dev/null \
            | python3 -I "$LAB_TESTS_DIR/lab-passkey.py" enrol "$RP_HOST" 127.0.0.1 secrets/ca.crt "$LAB_KEYS_DIR/$name.json" >/dev/null
        count=$((count + 1))
    fi
done <"$LAB_USERS_FILE"
printf 'enrolled %s\n' "$count"
