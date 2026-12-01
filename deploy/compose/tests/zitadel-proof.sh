#!/usr/bin/env bash
# Usage: cd compose && sudo bash tests/zitadel-proof.sh <lan-address>   (run by compose-lab.sh inside the VM, never on the host)
# Prints one "key value" line per proof about the Zitadel slice; the caller compares the values. Needs the stack up and zitadelinit finished.
set -uo pipefail

LAN_ADDRESS="${1:?usage: zitadel-proof.sh <lan-address>}"
IMAGE=ostyr-zitadel-init:local
SECRETS="$PWD/secrets"
WORK="$(mktemp -d "$PWD/.zitadel-proof.XXXXXX")"
readonly LAN_ADDRESS IMAGE SECRETS WORK
readonly PROBE_SERVICES=(web gateway relay siem metrics metricalerts detection playbooks natsinit chschema nats clickhouse postgres zitadelschema zitadelsetup)
trap 'rm -rf "$WORK"' EXIT

container_of() {
    docker compose ps -a -q "$1" | head -n 1
}

zitadel_address() {
    docker inspect -f '{{(index .NetworkSettings.Networks "ostyr_zitadel_net").IPAddress}}' "$(container_of zitadel)"
}

networks_of() {
    docker inspect -f '{{range $name, $_ := .NetworkSettings.Networks}}{{$name}} {{end}}' "$1"
}

probe_from() {
    local service="$1" target="$2" container networks first
    container="$(container_of "$service")"
    if [[ "$(docker inspect -f '{{.State.Running}}' "$container")" == true ]]; then
        docker run --rm --network "container:$container" "$IMAGE" curl -sk --max-time 4 -o /dev/null "https://$target:8080/debug/ready" >/dev/null 2>&1
        printf '%s' "$?"
    else
        networks="$(networks_of "$container")"
        first="${networks%% *}"
        docker run --rm --network "$first" "$IMAGE" curl -sk --max-time 4 -o /dev/null "https://$target:8080/debug/ready" >/dev/null 2>&1
        printf '%s' "$?"
    fi
}

printf 'zitadel_health %s\n' "$(docker inspect -f '{{.State.Health.Status}}' "$(container_of zitadel)")"
printf 'zitadelinit_exit %s\n' "$(docker inspect -f '{{.State.ExitCode}}' "$(container_of zitadelinit)")"
printf 'zitadel_port_output [%s]\n' "$(docker compose port zitadel 8080 2>&1 | tr -d '\n')"
printf 'zitadel_published [%s]\n' "$(docker ps -a --filter name=zitadel --format '{{.Names}} {{.Ports}}' | grep -c '0\.0\.0\.0')"
address="$(zitadel_address)"
printf 'zitadel_address_in_zitadel_net %s\n' "$([[ "$address" == 172.29.66.* ]] && echo yes || echo no)"
printf 'control_platform_by_name %s\n' "$(probe_from platform zitadel)"
printf 'control_zitadelinit_by_ip %s\n' "$(probe_from zitadelinit "$address")"
for service in "${PROBE_SERVICES[@]}"; do
    printf 'reach_name_%s %s\n' "$service" "$(probe_from "$service" zitadel)"
    printf 'reach_ip_%s %s\n' "$service" "$(probe_from "$service" "$address")"
done
curl -sk --max-time 4 -o /dev/null "https://$LAN_ADDRESS:8080/debug/ready" >/dev/null 2>&1
printf 'reach_lan_address %s\n' "$?"
curl -sk --max-time 4 -o /dev/null "https://localhost:8080/debug/ready" >/dev/null 2>&1
printf 'reach_localhost %s\n' "$?"

printf 'mode_instance_key %s %s\n' "$(stat -c '%a %u' "$SECRETS/zitadel-out/admin-key.json")" "$(stat -c %h "$SECRETS/zitadel-out/admin-key.json")"
printf 'mode_login_token %s\n' "$(stat -c '%a %u' "$SECRETS/zitadel-out/login-client.pat")"
printf 'mode_masterkey %s\n' "$(stat -c '%a %u' "$SECRETS/zitadel_masterkey")"
printf 'mode_client_secret %s\n' "$(stat -c '%a %u' "$SECRETS/zitadel-settings/oidc-client-secret")"
mounted_key=0
for container in $(docker ps -q); do
    if docker inspect -f '{{range .Mounts}}{{.Source}} {{end}}' "$container" | grep -q -e "zitadel-out " -e 'zitadel-out/admin-key'; then
        mounted_key=$((mounted_key + 1))
    fi
done
printf 'running_containers_mounting_key_directory %s\n' "$mounted_key"

jq -r '.key' "$SECRETS/zitadel-out/admin-key.json" | sed -n '2p' >"$WORK/needles"
{
    cat "$SECRETS/zitadel_masterkey"
    printf '\n'
    cat "$SECRETS/zitadel_db_password"
    printf '\n'
    cat "$SECRETS/zitadel-out/login-client.pat"
    printf '\n'
    cat "$SECRETS/zitadel-settings/oidc-client-secret"
    printf '\n'
} >>"$WORK/needles"
sed -i '/^$/d' "$WORK/needles"
printf 'needles %s\n' "$(wc -l <"$WORK/needles")"

strace -f -qq -s 65535 -e trace=execve -o "$WORK/exec.log" -p "$(pgrep -x containerd | head -n 1)" &
tracer=$!
sleep 2
docker compose run --rm -T zitadelinit >"$WORK/rerun.log" 2>&1
printf 'rerun_exit %s\n' "$?"
planted="planted-needle-$(head -c 96 /dev/urandom | od -An -tx1 | tr -d ' \n')"
docker compose run --rm -T zitadelinit curl --max-time 1 --silent "http://127.0.0.1/$planted" >/dev/null 2>&1
sleep 1
kill "$tracer" 2>/dev/null
wait "$tracer" 2>/dev/null
printf 'strace_execve_lines %s\n' "$(grep -c execve "$WORK/exec.log")"
printf 'strace_has_curl %s\n' "$(grep -c 'curl' "$WORK/exec.log")"
printf 'jwt_or_bearer_in_argv %s\n' "$(grep -c -e 'eyJ' -e 'Bearer' -e 'assertion=' "$WORK/exec.log")"
printf '%s\n' "$planted" >"$WORK/planted-needle"
printf 'strace_planted_long_needle_seen %s\n' "$(grep -c -F -f "$WORK/planted-needle" "$WORK/exec.log")"
printf 'secret_in_argv %s\n' "$(grep -c -F -f "$WORK/needles" "$WORK/exec.log")"
docker ps -aq | xargs docker inspect >"$WORK/inspect.json"
printf 'secret_in_inspect %s\n' "$(grep -c -F -f "$WORK/needles" "$WORK/inspect.json")"
docker compose logs >"$WORK/logs.txt" 2>&1
cat "$WORK/rerun.log" >>"$WORK/logs.txt"
printf 'secret_in_logs %s\n' "$(grep -c -F -f "$WORK/needles" "$WORK/logs.txt")"
printf 'secret_in_image_layers %s\n' "$(docker save ostyr-zitadel-init:local | tar -xO 2>/dev/null | grep -a -c -F -f "$WORK/needles")"
printf 'rerun_last_line %s\n' "$(tail -n 1 "$WORK/rerun.log" | cut -c1-30)"

mkdir -p "$WORK/explore"
sed -n '/^validate_provisioning$/q;p' config/zitadel-init.sh >"$WORK/explore/lib.sh"
{
    printf 'ISSUER=https://zitadel:8080\nBASE=$ISSUER\nDECOY_USER=ostyr-decoy\nfetch_token\n'
} >>"$WORK/explore/lib.sh"
cp tests/zitadel-readback.sh "$WORK/explore/readback.sh"
docker compose run --rm -T -v "$WORK/explore:/explore:ro" zitadelinit /bin/sh /explore/readback.sh 2>&1 | grep -v '^ Container' >"$WORK/readback.txt"
sed 's/^/readback_/' "$WORK/readback.txt"
tenant_org="$(sed -n 's/^tenant_org //p' "$WORK/readback.txt")"
project_id="$(sed -n 's/^project //p' "$WORK/readback.txt")"
client_id="$(sed -n 's/^client_id //p' "$WORK/readback.txt")"
settings="$SECRETS/zitadel-settings"
printf 'settings_client_id_matches %s\n' "$([[ "$(sed -n 's/^client_id: //p' "$settings/oidc.yaml")" == "$client_id" ]] && echo yes || echo no)"
printf 'settings_audience_matches %s\n' "$([[ "$(sed -n 's/^additional_audiences: \[\(.*\)\]$/\1/p' "$settings/oidc.yaml")" == "$project_id" ]] && echo yes || echo no)"
printf 'settings_org_scope_matches %s\n' "$(grep -c "urn:zitadel:iam:org:id:$tenant_org" "$settings/oidc.yaml")"
printf 'settings_org_matches %s\n' "$([[ "$(sed -n 's/^organisation_id: //p' "$settings/zitadel-login.yaml")" == "$tenant_org" ]] && echo yes || echo no)"
printf 'settings_project_matches %s\n' "$([[ "$(sed -n 's/^project_id: //p' "$settings/zitadel-login.yaml")" == "$project_id" ]] && echo yes || echo no)"
printf 'settings_role_claim %s\n' "$(sed -n 's/^groups_claim: //p' "$settings/oidc.yaml")"
printf 'settings_role_map %s\n' "$(sed -n '/^role_map:$/,/^additional_audiences/p' "$settings/oidc.yaml" | grep -c '^  [a-z]*: \[[a-z]*\]$')"

docker run --rm --network ostyr_zitadel_net -v "$SECRETS/zitadel-out/login-client.pat:/token:ro" -v "$SECRETS/ca.crt:/ca.crt:ro" "$IMAGE" /bin/bash -c '
base=https://zitadel:8080
printf "Authorization: Bearer %s\n" "$(cat /token)" >/tmp/h
decoy="'"$(sed -n 's/^decoy_id //p' "$WORK/readback.txt")"'"
admin_org="'"$(sed -n 's/^admin_org //p' "$WORK/readback.txt")"'"
code() { curl -s --cacert /ca.crt --max-time 20 -o /tmp/r -w "%{http_code}" -H @/tmp/h -H "Content-Type: application/json" "$@"; }
echo "login_client_list_users_v2 $(code -X POST -d "{}" $base/v2/users) users $(jq -r "[.result[]?.username] | join(\",\")" /tmp/r)"
echo "login_client_list_users_management $(code -X POST -d "{}" $base/management/v1/users/_search)"
echo "login_client_set_password $(code -X POST -d "{\"newPassword\":{\"password\":\"Aa1!aaaaaaaa\"}}" $base/v2/users/$decoy/password)"
echo "login_client_register_totp $(code -X POST -d "{}" $base/v2/users/$decoy/totp)"
echo "login_client_create_user $(code -X POST -d "{\"username\":\"x\",\"profile\":{\"givenName\":\"a\",\"familyName\":\"b\"},\"email\":{\"email\":\"a@b.c\"}}" $base/v2/users/human)"
echo "login_client_add_instance_member $(code -X POST -d "{\"userId\":\"$decoy\",\"roles\":[\"IAM_OWNER\"]}" $base/admin/v1/members)"
echo "login_client_get_admin_org $(code -H "x-zitadel-orgid: $admin_org" $base/management/v1/orgs/me)"
echo "login_client_list_orgs $(code -X POST -d "{}" $base/admin/v1/orgs/_search)"
echo "login_client_get_decoy $(code $base/v2/users/$decoy)"
echo "login_client_session_create $(code -X POST -d "{}" $base/v2/sessions)"
sid="$(jq -r .sessionId /tmp/r)"
echo "login_client_session_delete $(code -X DELETE $base/v2/sessions/$sid)"
' 2>&1 | grep -v '^ Container'

cat >"$WORK/explore/delete-decoy.sh" <<'EOF'
#!/bin/sh
set -eu
. /explore/lib.sh
must POST /v2/users '' '{"queries":[{"userNameQuery":{"userName":"ostyr-decoy","method":"TEXT_QUERY_METHOD_EQUALS"}}]}'
for id in $(jq -r '.result[]?.userId' "$WORK/response"); do must DELETE "/v2/users/$id"; done
EOF
docker compose run --rm -T -v "$WORK/explore:/explore:ro" zitadelinit /bin/sh /explore/delete-decoy.sh >/dev/null 2>&1
strace -f -qq -s 65535 -e trace=execve -o "$WORK/exec2.log" -p "$(pgrep -x containerd | head -n 1)" &
tracer=$!
sleep 2
docker compose run --rm -T zitadelinit >"$WORK/recreate.log" 2>&1
printf 'recreate_exit %s\n' "$?"
sleep 1
kill "$tracer" 2>/dev/null
wait "$tracer" 2>/dev/null
printf 'decoy_recreate_saw_openssl %s\n' "$(grep -c 'openssl' "$WORK/exec2.log")"
printf 'decoy_create_argv_leaks %s\n' "$(grep -c -e 'Aa1!' -e hexkey "$WORK/exec2.log")"
docker compose run --rm -T -v "$WORK/explore:/explore:ro" zitadelinit /bin/sh /explore/readback.sh 2>&1 | grep -v '^ Container' >"$WORK/readback2.txt"
printf 'decoy_recreated %s\n' "$(grep -q '^decoy_methods AUTHENTICATION_METHOD_TYPE_PASSWORD,AUTHENTICATION_METHOD_TYPE_TOTP$' "$WORK/readback2.txt" && echo yes || echo no)"

bash tests/zitadel-tarpit.sh
