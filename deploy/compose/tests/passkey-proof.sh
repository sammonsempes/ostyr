#!/usr/bin/env bash
# Usage: cd compose && sudo bash tests/passkey-proof.sh <rp-host> [ceremony]   (run by compose-lab.sh inside the VM, after zitadel-users.sh made the lab users)
# Issues an enrolment link with the CLI, enrols lab-reader through the published port with a software authenticator, checks the credential signs a login at Zitadel, then scans
# for the enrolment token. With "ceremony" only the first part runs. Prints one "name value" line per proof; the caller compares the values.
set -uo pipefail
umask 077

readonly RP_HOST="${1:?usage: passkey-proof.sh <rp-host> [ceremony]}"
readonly MODE="${2:-full}"
readonly SECRETS="$PWD/secrets"
readonly TOKEN_FILE="$SECRETS/zitadel-passkey/enrol-client.pat"
readonly USER_NAME=lab-reader
readonly MODULE=/etc/ostyr/passkey-enrol-module.yaml
readonly SETTINGS=/run/ostyr-passkey/passkey-enrol.yaml
readonly COMPOSE_PASSKEY=(docker compose --profile passkey)
work="$(mktemp -d "$PWD/.passkey-proof.XXXXXX")"
readonly work
trap 'rm -rf "$work"' EXIT

container_address() {
    docker inspect -f "{{(index .NetworkSettings.Networks \"$2\").IPAddress}}" "$("${COMPOSE_PASSKEY[@]}" ps -q "$1")"
}

readonly enrol_address=127.0.0.1
zitadel_address="$(container_address zitadel ostyr_zitadel_net)"
readonly WAIT_ATTEMPTS=60
readonly WAIT_PAUSE_SECONDS=3
readonly BAD_CODE=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
open_status() {
    curl --noproxy '*' --silent --output /dev/null --write-out '%{http_code}' --cacert "$SECRETS/ca.crt" --resolve "$RP_HOST:9445:127.0.0.1" \
        -H 'Content-Type: application/json' --data '{"tenant":"default","code":"'"$BAD_CODE"'"}' "https://$RP_HOST:9445/enrol/start"
}
opened=no
for _attempt in $(seq 1 "$WAIT_ATTEMPTS"); do
    if [[ "$opened" == no && "$(open_status)" == 400 ]]; then
        opened=yes
    fi
    [[ "$opened" == yes ]] || sleep "$WAIT_PAUSE_SECONDS"
done
printf 'starts_open_without_restart %s\n' "$opened"
{
    printf 'Authorization: Bearer '
    cat "$TOKEN_FILE"
    printf '\n'
} >"$work/enrol-header"
user_id="$(curl --noproxy '*' --silent --cacert "$SECRETS/ca.crt" --resolve "zitadel:8080:$zitadel_address" -H "@$work/enrol-header" -H 'Content-Type: application/json' \
    --data '{"queries":[{"userNameQuery":{"userName":"'"$USER_NAME"'","method":"TEXT_QUERY_METHOD_EQUALS"}}]}' https://zitadel:8080/v2/users | jq -r '.result[0].userId')"
printf 'service_state %s\n' "$("${COMPOSE_PASSKEY[@]}" ps --format '{{.State}}' passkeyenrol)"
"${COMPOSE_PASSKEY[@]}" exec -T passkeyenrol /usr/local/bin/ostyr-passkey-enrol issue "$MODULE" "$SETTINGS" default "$user_id" >"$work/link" 2>"$work/issue.err"
printf 'link_shape %s\n' "$(sed -E 's/[A-Za-z0-9_-]{43}$/<code>/' "$work/link" | tr -d '\n')"
python3 -I tests/passkey-client.py "$RP_HOST" "$enrol_address" "$zitadel_address" "$SECRETS" "$SECRETS/ca.crt" "$USER_NAME" <"$work/link"
if [[ "$MODE" == ceremony ]]; then
    exit 0
fi
{
    cat "$TOKEN_FILE"
    printf '\n'
} >"$work/needles"
printf 'token_mounted_by %s\n' "$(for container in $(docker ps -q); do
    if docker inspect -f '{{range .Mounts}}{{.Source}} {{end}}' "$container" | grep -q 'secrets/zitadel-passkey '; then docker inspect -f '{{.Name}}' "$container"; fi
done | tr '\n' ' ')"
docker ps -aq | xargs docker inspect >"$work/inspect.json"
printf 'token_in_inspect %s\n' "$(grep -c -F -f "$work/needles" "$work/inspect.json")"
docker compose --profile '*' logs >"$work/logs.txt" 2>&1
printf 'token_in_logs %s\n' "$(grep -c -F -f "$work/needles" "$work/logs.txt")"
printf 'token_in_image_layers %s\n' "$(docker save ostyr-platform:local | tar -xO 2>/dev/null | grep -a -c -F -f "$work/needles")"
printf 'service_cap_drop %s\n' "$(docker inspect -f '{{.HostConfig.CapDrop}} {{.HostConfig.ReadonlyRootfs}} {{.Config.User}} {{.HostConfig.SecurityOpt}}' "$("${COMPOSE_PASSKEY[@]}" ps -q passkeyenrol)")"
printf 'service_ports %s\n' "$(docker inspect -f '{{range $p, $b := .NetworkSettings.Ports}}{{$p}}={{range $b}}{{.HostIp}}:{{.HostPort}}{{end}} {{end}}' "$("${COMPOSE_PASSKEY[@]}" ps -q passkeyenrol)")"
printf 'service_networks %s\n' "$(docker inspect -f '{{range $n, $v := .NetworkSettings.Networks}}{{$n}} {{end}}' "$("${COMPOSE_PASSKEY[@]}" ps -q passkeyenrol)" | tr ' ' '\n' | grep . | sort | tr '\n' ' ')"
