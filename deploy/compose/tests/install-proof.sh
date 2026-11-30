#!/usr/bin/env bash
# Usage: install-proof.sh <public-host>   (as root in the compose directory, after install.sh, inside the lab VM)
# Signs in to the web service like a browser would (login page, CSRF token, password and TOTP code from secrets/admin-credentials), lists the alerts through the UI,
# and checks that the passphrase and the TOTP secret are in no container's inspect output. Prints "name value" lines.
set -euo pipefail
if [ "${OSTYR_PROOF_CLEAN:-}" != 1 ]; then
    exec /usr/bin/env -i PATH=/usr/bin:/bin HOME=/root LC_ALL=C OSTYR_PROOF_CLEAN=1 /bin/bash -p "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)/${BASH_SOURCE[0]##*/}" "$@"
fi
PATH=/usr/bin:/bin

readonly PUBLIC_HOST="${1:?usage: install-proof.sh <public-host>}"
readonly CREDENTIALS=secrets/admin-credentials
readonly CA_FILE=secrets/ca.crt
readonly BASE="https://$PUBLIC_HOST:9443"
readonly STORE_ARGS=(/var/lib/ostyr/accounts.json /var/lib/ostyr/audit-cli.log /run/secrets/store_key /etc/ostyr/compromised.txt)
scratch="$(mktemp -d)"
jar="$scratch/jar"
trap 'rm -rf "$scratch"' EXIT

passphrase="$(sed -n 's/^passphrase: //p' "$CREDENTIALS")"
secret="$(sed -n 's/^secret //p' "$CREDENTIALS")"
[ -n "$passphrase" ] && [ -n "$secret" ] || { echo "install-proof: the credentials file holds no passphrase or no secret" >&2; exit 1; }
printf 'credentials_mode %s\n' "$(stat -c %u:%a "$CREDENTIALS")"
code="$(printf 'totp %s\n' "$secret" | docker compose run --rm -T --no-deps platform /usr/local/bin/ostyr-auth "${STORE_ARGS[@]}")"
[ -n "$code" ] || { echo "install-proof: no TOTP code was computed" >&2; exit 1; }
printf '%s\n' "$passphrase" >"$scratch/password_pattern"
printf '%s\n' "$secret" >"$scratch/secret_pattern"
printf '%s' "$passphrase" >"$scratch/password"
printf 'wrong-%s' "$passphrase" >"$scratch/wrong_password"
printf '%s' "$code" >"$scratch/totp_code"
page="$(curl -q --noproxy '*' --silent --fail --cacert "$CA_FILE" --cookie-jar "$jar" "$BASE/login")"
csrf="$(printf '%s' "$page" | sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p')"
[ -n "$csrf" ] || { echo "install-proof: no CSRF token on the login page" >&2; exit 1; }
printf 'login_page %s\n' "$(printf '%s' "$page" | grep -c 'action="/login"')"
status="$(curl -q --noproxy '*' --silent --output /dev/null --write-out '%{http_code}' --cacert "$CA_FILE" --cookie "$jar" --cookie-jar "$jar" \
    --data-urlencode "csrf=$csrf" --data-urlencode username=admin --data-urlencode "password@$scratch/password" --data-urlencode "totp_code@$scratch/totp_code" "$BASE/login")"
printf 'login_status %s\n' "$status"
printf 'alerts_status %s\n' "$(curl -q --noproxy '*' --silent --output /dev/null --write-out '%{http_code}' --cacert "$CA_FILE" --cookie "$jar" "$BASE/alerts")"
printf 'wrong_password_status %s\n' "$(curl -q --noproxy '*' --silent --output /dev/null --write-out '%{http_code}' --cacert "$CA_FILE" --cookie "$jar" \
    --data-urlencode "csrf=$csrf" --data-urlencode username=admin --data-urlencode "password@$scratch/wrong_password" --data-urlencode "totp_code@$scratch/totp_code" "$BASE/login")"
mapfile -t containers < <(docker ps -aq)
inspect="$(docker inspect "${containers[@]}")"
printf 'passphrase_in_inspect %s\n' "$(grep -cF -f "$scratch/password_pattern" <<<"$inspect" || true)"
printf 'totp_secret_in_inspect %s\n' "$(grep -cF -f "$scratch/secret_pattern" <<<"$inspect" || true)"
