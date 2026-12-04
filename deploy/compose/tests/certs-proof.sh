#!/usr/bin/env bash
# Usage: certs-proof.sh <ca-file> <container>   (as root in the compose directory inside the lab VM, after zitadel-users.sh made the test users)
# Reads the certificate inventory back through the API as lab-analyst and prints, per platform certificate, "cert <file> <listed 1|0> <expiry matches 1|0>",
# then the mounts of the certs container: "mounts <count of files under /srv/certs>" and "key_mounts <count of key, conf or user-file mounts>".
set -uo pipefail
umask 077

readonly CA="${1:?usage: certs-proof.sh <ca-file> <container>}"
readonly CONTAINER="${2:?usage: certs-proof.sh <ca-file> <container>}"
readonly BASE=https://localhost:8443
readonly TOTP_STEP_PAUSE_SECONDS=31
readonly PAGE_LIMIT=100
readonly CERT_FILES=(api_tls.crt gateway_tls.crt nats_server.crt clickhouse_server.crt pg_server.crt zitadel_server.crt ca.crt agent_ca.crt)
WORK_DIR="$(mktemp -d)"
readonly WORK_DIR
trap 'rm -rf "$WORK_DIR"' EXIT
# shellcheck source=lab-login.sh
. "${BASH_SOURCE[0]%/*}/lab-login.sh"

sleep "$TOTP_STEP_PAUSE_SECONDS"
lab_login_header lab-analyst "$CA" "$BASE" "$WORK_DIR/header"
curl --silent --cacert "$CA" -H "@$WORK_DIR/header" "$BASE/certificates?limit=$PAGE_LIMIT" >"$WORK_DIR/list.json"
printf 'listed_items %s\n' "$(jq '.items | length' "$WORK_DIR/list.json")"
for file in "${CERT_FILES[@]}"; do
    fingerprint="$(openssl x509 -in "secrets/$file" -outform DER | sha256sum | cut -d' ' -f1)"
    expected_epoch="$(date -u -d "$(openssl x509 -in "secrets/$file" -noout -enddate | cut -d= -f2)" +%s)"
    listed="$(jq --arg fp "$fingerprint" '[.items[] | select((.fingerprint | ascii_downcase | gsub("[^0-9a-f]"; "")) == $fp)] | length' "$WORK_DIR/list.json")"
    listed_epoch="$(jq -r --arg fp "$fingerprint" '[.items[] | select((.fingerprint | ascii_downcase | gsub("[^0-9a-f]"; "")) == $fp)][0].not_after // ""' "$WORK_DIR/list.json" \
        | { read -r value; date -u -d "$value" +%s 2>/dev/null || true; })"
    if [[ "$listed" == 1 ]]; then listed_flag=1; else listed_flag=0; fi
    if [[ -n "$listed_epoch" && "$listed_epoch" == "$expected_epoch" ]]; then expiry_flag=1; else expiry_flag=0; fi
    printf 'cert %s %s %s\n' "$file" "$listed_flag" "$expiry_flag"
done
docker inspect --format '{{range .Mounts}}{{.Destination}} {{.Source}}{{"\n"}}{{end}}' "$CONTAINER" >"$WORK_DIR/mounts"
printf 'mounts %s\n' "$(grep -c '^/srv/certs/[a-z_]*\.crt ' "$WORK_DIR/mounts")"
printf 'key_mounts %s\n' "$(grep -c -E '\.key|nats\.conf|clickhouse_users' "$WORK_DIR/mounts" | tr -d '\n')"
printf 'password_mounts %s\n' "$(grep -c -E 'password' "$WORK_DIR/mounts")"
