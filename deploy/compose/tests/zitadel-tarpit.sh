#!/usr/bin/env bash
# Usage: cd compose && sudo bash tests/zitadel-tarpit.sh   (inside the VM)
# Makes 25 failed password checks on the decoy with the login client token and prints the cost of each, the first and last five averages and
# whether a user check still passes afterwards (no lockout).
set -uo pipefail

IMAGE=ostyr-zitadel-init:local
SECRETS="$PWD/secrets"
readonly TARPIT_ATTEMPTS=25
readonly TARPIT_WINDOW=5
docker run --rm --network ostyr_zitadel_net -v "$SECRETS/zitadel-out/login-client.pat:/token:ro" -v "$SECRETS/ca.crt:/ca.crt:ro" "$IMAGE" /bin/bash -c '
base=https://zitadel:8080
printf "Authorization: Bearer %s\n" "$(cat /token)" >/tmp/h
total_first=0
total_last=0
for attempt in $(seq 1 '"$TARPIT_ATTEMPTS"'); do
    start=$(date +%s%N)
    status=$(curl -s --cacert /ca.crt --max-time 60 -o /tmp/r -w "%{http_code}" -H @/tmp/h -H "Content-Type: application/json" -X POST -d "{\"checks\":{\"user\":{\"loginName\":\"ostyr-decoy\"},\"password\":{\"password\":\"Wrong-Password-1!\"}}}" $base/v2/sessions)
    elapsed=$(( ($(date +%s%N) - start) / 1000000 ))
    if [ "$attempt" -le '"$TARPIT_WINDOW"' ]; then total_first=$((total_first + elapsed)); fi
    if [ "$attempt" -gt $(( '"$TARPIT_ATTEMPTS"' - '"$TARPIT_WINDOW"' )) ]; then total_last=$((total_last + elapsed)); fi
    echo "tarpit_attempt_$attempt $status ${elapsed}ms"
done
echo "tarpit_first_avg_ms $((total_first / '"$TARPIT_WINDOW"'))"
echo "tarpit_last_avg_ms $((total_last / '"$TARPIT_WINDOW"'))"
echo "after_failures_user_check $(curl -s --cacert /ca.crt -o /tmp/r -w "%{http_code}" -H @/tmp/h -H "Content-Type: application/json" -X POST -d "{\"checks\":{\"user\":{\"loginName\":\"ostyr-decoy\"}}}" $base/v2/sessions)"
' 2>&1 | grep -v '^ Container'
