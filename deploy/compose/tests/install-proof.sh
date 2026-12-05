#!/bin/bash -p
# Usage: install-proof.sh <public-host> <enrolment-link-file>   (as root in the compose directory, after install.sh, inside the lab VM; the link file is the lab's own copy of the line install.sh printed)
# Reads back the administrator in Zitadel (active, no authentication method before the enrolment), enrols a software passkey through the printed link, reads the user back (exactly one
# passkey), checks the link is spent, issues a new link with install.sh --new-admin-link and checks the older code is refused, checks the code is in no file of the compose directory, no
# Docker volume, no container's inspect output and no container log, and reads back the tenant organisation's lockout policy. Prints "name value" lines.
set -euo pipefail
if [ "${OSTYR_PROOF_CLEAN:-}" != 1 ]; then
    exec /usr/bin/env -i PATH=/usr/bin:/bin HOME=/root LC_ALL=C OSTYR_PROOF_CLEAN=1 /bin/bash -p "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)/${BASH_SOURCE[0]##*/}" "$@"
fi
PATH=/usr/bin:/bin

readonly PUBLIC_HOST="${1:?usage: install-proof.sh <public-host> <enrolment-link-file>}"
readonly LINK_FILE="${2:?usage: install-proof.sh <public-host> <enrolment-link-file>}"
readonly ADMIN_USER_FILE=secrets/admin-user
readonly OLD_CREDENTIALS=secrets/admin-credentials
readonly CA_FILE=secrets/ca.crt
readonly TESTS_DIR="${BASH_SOURCE[0]%/*}"
readonly CONTAINER_LOGS=/var/lib/docker/containers
readonly DOCKER_VOLUMES=/var/lib/docker/volumes
readonly ENROL_PORT=9445
readonly TENANT=default
readonly EXPECTED_STATE=USER_STATE_ACTIVE
readonly EXPECTED_PASSKEY=AUTHENTICATION_METHOD_TYPE_PASSKEY
readonly EXPECTED_FINISH_STATUS=200
readonly EXPECTED_SPENT_STATUS=400
readonly EXPECTED_START_STATUS=200
readonly EXPECTED_LOCKOUT='lockout 0/0'
readonly ADMIN_SERVICE=zitadeladmin
readonly ADMIN_SCRIPT=/etc/ostyr-zitadel-init/admin.sh
readonly PROBE_SCRIPT=/etc/ostyr-zitadel-init/probe.sh
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT

link="$(cat "$LINK_FILE")"
[[ "$link" =~ ^https://$PUBLIC_HOST:$ENROL_PORT/enrol#$TENANT\.[A-Za-z0-9_-]{43}$ ]] || { echo "install-proof: the link file holds no enrolment link of this host" >&2; exit 1; }
printf '%s\n' "${link##*.}" >"$scratch/code_pattern"
printf '%s' "${link##*.}" >"$scratch/first_code"
printf '%s\n' "$link" >"$scratch/link"
printf 'admin_user_file_mode %s\n' "$(stat -c %u:%a:%h "$ADMIN_USER_FILE")"
printf 'old_credentials_file %s\n' "$(if [ -e "$OLD_CREDENTIALS" ]; then echo present; else echo absent; fi)"
user_id="$(sed -n 's/^user_id: //p' "$ADMIN_USER_FILE")"
[[ "$user_id" =~ ^[0-9]{1,32}$ ]] || { echo "install-proof: the admin-user file holds no user id" >&2; exit 1; }

probe() {
    docker compose --profile passkey run --rm -T --no-deps -v "$TESTS_DIR/install-proof-probe.sh:$PROBE_SCRIPT:ro" "$ADMIN_SERVICE" /bin/sh "$PROBE_SCRIPT" </dev/null
}

before="$(probe)"
printf '%s\n' "$before" | sed 's/^/before_/'
zitadel_address="$(docker inspect -f '{{(index .NetworkSettings.Networks "ostyr_zitadel_net").IPAddress}}' "$(docker compose --profile passkey ps -q zitadel)")"
enrol_output="$(python3 -I "$TESTS_DIR/passkey-client.py" "$PUBLIC_HOST" 127.0.0.1 "$zitadel_address" "$PWD/secrets" "$CA_FILE" admin <"$scratch/link")"
printf '%s\n' "$enrol_output" | sed 's/^/enrol_/'
after="$(probe)"
printf '%s\n' "$after" | sed 's/^/after_/'

start_status() {
    printf '{"tenant":"%s","code":"%s"}' "$1" "$(cat "$2")" >"$scratch/start_body"
    curl -q --noproxy '*' --silent --output /dev/null --write-out '%{http_code}' --cacert "$CA_FILE" --resolve "$PUBLIC_HOST:$ENROL_PORT:127.0.0.1" \
        -H 'Content-Type: application/json' --data "@$scratch/start_body" "https://$PUBLIC_HOST:$ENROL_PORT/enrol/start"
}

spent_status="$(start_status "$TENANT" "$scratch/first_code")"
printf 'first_link_after_use_status %s\n' "$spent_status"
./install.sh "$PUBLIC_HOST" --new-admin-link >"$scratch/new_link_output"
second_link="$(sed -n 's/^admin_enrolment_link: //p' "$scratch/new_link_output")"
[[ "$second_link" =~ ^https://$PUBLIC_HOST:$ENROL_PORT/enrol#$TENANT\.[A-Za-z0-9_-]{43}$ ]] || { echo "install-proof: --new-admin-link printed no link" >&2; exit 1; }
printf '%s' "${second_link##*.}" >"$scratch/second_code"
printf '%s\n' "${second_link##*.}" >>"$scratch/code_pattern"
./install.sh "$PUBLIC_HOST" --new-admin-link >"$scratch/third_link_output"
third_link="$(sed -n 's/^admin_enrolment_link: //p' "$scratch/third_link_output")"
[[ "$third_link" =~ ^https://$PUBLIC_HOST:$ENROL_PORT/enrol#$TENANT\.[A-Za-z0-9_-]{43}$ ]] || { echo "install-proof: the second --new-admin-link printed no link" >&2; exit 1; }
printf '%s' "${third_link##*.}" >"$scratch/third_code"
printf '%s\n' "${third_link##*.}" >>"$scratch/code_pattern"
superseded_status="$(start_status "$TENANT" "$scratch/second_code")"
printf 'superseded_link_status %s\n' "$superseded_status"
other_tenant_status="$(start_status other "$scratch/third_code")"
printf 'other_tenant_status %s\n' "$other_tenant_status"
fresh_status="$(start_status "$TENANT" "$scratch/third_code")"
printf 'newest_link_status %s\n' "$fresh_status"

log_files_holding() {
    local status=0 files
    files="$(grep -rlF -f "$1" "$CONTAINER_LOGS")" || status=$?
    [ "$status" -le 1 ] || { echo "install-proof: FAIL the container log scan failed with status $status" >&2; exit 1; }
    printf '%s' "$files" | grep -c . || true
}

files_holding() {
    local status=0 files
    files="$(grep -rlaF -f "$1" "$2")" || status=$?
    [ "$status" -le 1 ] || { echo "install-proof: FAIL the file scan of $2 failed with status $status" >&2; exit 1; }
    printf '%s' "$files" | grep -c . || true
}

mapfile -t containers < <(docker ps -aq)
inspect="$(docker inspect "${containers[@]}")"
printf 'ostyr-platform' >"$scratch/control_pattern"
inspect_control="$(grep -cF -f "$scratch/control_pattern" <<<"$inspect" || true)"
code_in_inspect="$(grep -cF -f "$scratch/code_pattern" <<<"$inspect" || true)"
log_files="$(find "$CONTAINER_LOGS" -type f | wc -l)"
code_in_logs="$(log_files_holding "$scratch/code_pattern")"
volume_files="$(find "$DOCKER_VOLUMES" -type f | wc -l)"
code_in_volumes="$(files_holding "$scratch/code_pattern" "$DOCKER_VOLUMES")"
code_in_compose_dir="$(files_holding "$scratch/code_pattern" "$PWD")"
printf 'inspect_control %s\n' "$inspect_control"
printf 'code_in_inspect %s\n' "$code_in_inspect"
printf 'container_log_files %s\n' "$log_files"
printf 'code_in_container_logs %s\n' "$code_in_logs"
printf 'docker_volume_files %s\n' "$volume_files"
printf 'code_in_docker_volumes %s\n' "$code_in_volumes"
printf 'code_in_compose_dir %s\n' "$code_in_compose_dir"
policy="$(docker compose --profile passkey run --rm -T --no-deps "$ADMIN_SERVICE" /bin/sh "$ADMIN_SCRIPT" policies </dev/null)"
printf '%s\n' "$policy" | sed 's/^/policy_/'
grep -qxF "state $EXPECTED_STATE" <<<"$before" || { echo "install-proof: FAIL the administrator is not $EXPECTED_STATE before the enrolment" >&2; exit 1; }
grep -qxF 'authentication_methods none' <<<"$before" || { echo "install-proof: FAIL the administrator has an authentication method before the enrolment" >&2; exit 1; }
grep -qxF "finish_status $EXPECTED_FINISH_STATUS" <<<"$enrol_output" || { echo "install-proof: FAIL the enrolment did not finish with $EXPECTED_FINISH_STATUS" >&2; exit 1; }
grep -qxF "state $EXPECTED_STATE" <<<"$after" || { echo "install-proof: FAIL the administrator is not $EXPECTED_STATE after the enrolment" >&2; exit 1; }
grep -qxF "authentication_methods $EXPECTED_PASSKEY" <<<"$after" || { echo "install-proof: FAIL the administrator does not hold exactly one passkey after the enrolment" >&2; exit 1; }
[ "$spent_status" = "$EXPECTED_SPENT_STATUS" ] || { echo "install-proof: FAIL the used link gave $spent_status, expected $EXPECTED_SPENT_STATUS" >&2; exit 1; }
[ "$superseded_status" = "$EXPECTED_SPENT_STATUS" ] || { echo "install-proof: FAIL the superseded link gave $superseded_status, expected $EXPECTED_SPENT_STATUS" >&2; exit 1; }
[ "$other_tenant_status" = "$EXPECTED_SPENT_STATUS" ] || { echo "install-proof: FAIL the link for another tenant gave $other_tenant_status, expected $EXPECTED_SPENT_STATUS" >&2; exit 1; }
[ "$fresh_status" = "$EXPECTED_START_STATUS" ] || { echo "install-proof: FAIL the newest link gave $fresh_status, expected $EXPECTED_START_STATUS" >&2; exit 1; }
[ "$inspect_control" -gt 0 ] || { echo "install-proof: FAIL the inspect scan found no known text, so it cannot see a leak" >&2; exit 1; }
[ "$code_in_inspect" = 0 ] || { echo "install-proof: FAIL an enrolment code is in docker inspect" >&2; exit 1; }
[ "$log_files" -gt 0 ] || { echo "install-proof: FAIL no container log file was scanned" >&2; exit 1; }
[ "$code_in_logs" = 0 ] || { echo "install-proof: FAIL an enrolment code is in a container log" >&2; exit 1; }
[ "$volume_files" -gt 0 ] || { echo "install-proof: FAIL no Docker volume file was scanned" >&2; exit 1; }
[ "$code_in_volumes" = 0 ] || { echo "install-proof: FAIL an enrolment code is in a Docker volume" >&2; exit 1; }
[ "$code_in_compose_dir" = 0 ] || { echo "install-proof: FAIL an enrolment code is in a file of the compose directory" >&2; exit 1; }
grep -qxF "$EXPECTED_LOCKOUT" <<<"$policy" || { echo "install-proof: FAIL the lockout policy is not $EXPECTED_LOCKOUT" >&2; exit 1; }
