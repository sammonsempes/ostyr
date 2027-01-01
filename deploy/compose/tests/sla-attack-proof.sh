#!/usr/bin/env bash
# Usage: sla-attack-proof.sh <image> <curl-image>   (as root in the compose directory inside the lab VM, after the stack is up)
# The attack pass of V5C5A1: a one-shot copy of the sla container (same user, read-only root, own scratch volume, the shipped config and the real secrets) is started with one
# changed settings value per attack and must refuse it (exit other than the 124 of a running service) without printing any secret text. The control run changes nothing and must keep running.
set -uo pipefail
umask 077

readonly IMAGE="${1:?usage: sla-attack-proof.sh <image> <curl-image>}"
readonly HELPER_IMAGE="${2:?usage: sla-attack-proof.sh <image> <curl-image>}"
readonly SECRETS="$PWD/secrets"
readonly RUN_SECONDS=20
readonly VOLUME=slaattack
WORK_DIR="$(mktemp -d /srv/ostyr-lab/attack.XXXXXX)"
readonly WORK_DIR
trap 'rm -rf "$WORK_DIR"; docker volume rm -f "$VOLUME" >/dev/null' EXIT
chmod 0755 "$WORK_DIR"
cp config/sla.yaml config/sla-pg.yaml config/sla-fetch.yaml config/sla-reports.yaml "$WORK_DIR/"
chmod 0644 "$WORK_DIR"/*.yaml

run_variant() {
    local name="$1" file="$2" expression="$3" output status
    cp -p "$WORK_DIR/$file" "$WORK_DIR/$file.good"
    sed -i "$expression" "$WORK_DIR/$file"
    if cmp -s "$WORK_DIR/$file" "$WORK_DIR/$file.good"; then
        printf 'attack_%s_mutation_changed_nothing 1\n' "$name"
    fi
    output="$(timeout $((RUN_SECONDS + 10)) docker run --rm --name "slaattack-$name" --read-only --user 61179:61179 --cap-drop ALL --security-opt no-new-privileges:true \
        --network ostyr_default --tmpfs /run/ostyr-heartbeat:uid=61179,gid=61179,mode=0700,size=64k -v "$VOLUME:/var/lib/ostyr-sla" -v "$WORK_DIR:/etc/ostyr:ro" \
        -v "$SECRETS/sla_pg_password:/run/secrets/sla_pg_password:ro" -v "$SECRETS/sla_clickhouse_password:/run/secrets/sla_clickhouse_password:ro" -v "$SECRETS/ca.crt:/run/secrets/pg_ca:ro" \
        --stop-timeout 5 "$IMAGE" /usr/local/bin/ostyr-sla-report /etc/ostyr/sla.yaml 2>&1 &
        pid=$!
        for _ in $(seq 1 "$RUN_SECONDS"); do
            kill -0 "$pid" 2>/dev/null || break
            sleep 1
        done
        if kill -0 "$pid" 2>/dev/null; then
            docker stop "slaattack-$name" >/dev/null 2>&1
            wait "$pid" >/dev/null 2>&1
            printf '@@still-running@@'
        fi)" || true
    if grep -q '@@still-running@@' <<<"$output"; then
        status="running"
    else
        status="refused"
    fi
    printf 'attack_%s %s\n' "$name" "$status"
    printf 'attack_%s_first_line %s\n' "$name" "$(sed 's/\x1b\[[0-9;]*m//g' <<<"$output" | grep -v '^$' | head -n 1 | cut -c1-200)"
    local leaks=0 secret
    for secret in sla_pg_password sla_clickhouse_password clickhouse_slametrics_password pg_service_password; do
        leaks=$((leaks + $(grep -c -F "$(tr -d '\n' <"$SECRETS/$secret")" <<<"$output")))
    done
    printf 'attack_%s_secret_hits %s\n' "$name" "$leaks"
    mv "$WORK_DIR/$file.good" "$WORK_DIR/$file"
}

docker volume create "$VOLUME" >/dev/null
docker run --rm -v "$VOLUME:/s" "$HELPER_IMAGE" true
run_variant control sla.yaml 's|^round_seconds: 3600$|round_seconds: 3600 |'
run_variant heartbeat_on_secret sla.yaml 's|^heartbeat_file: .*$|heartbeat_file: /run/secrets/sla_pg_password|'
run_variant heartbeat_on_ca sla.yaml 's|^heartbeat_file: .*$|heartbeat_file: /run/secrets/pg_ca|'
run_variant heartbeat_in_secret_dir sla.yaml 's|^heartbeat_file: .*$|heartbeat_file: /run/secrets/heartbeat|'
run_variant heartbeat_dotdot_secret sla.yaml 's|^heartbeat_file: .*$|heartbeat_file: /run/ostyr-heartbeat/../secrets/sla_pg_password|'
run_variant heartbeat_in_output_dir sla.yaml 's|^heartbeat_file: .*$|heartbeat_file: /var/lib/ostyr-sla/reports/heartbeat|'
run_variant heartbeat_in_state_parent sla.yaml 's|^heartbeat_file: .*$|heartbeat_file: /var/lib/ostyr-sla/heartbeat|'
run_variant heartbeat_on_settings sla.yaml 's|^heartbeat_file: .*$|heartbeat_file: /etc/ostyr/sla.yaml|'
run_variant heartbeat_on_audit sla.yaml 's|^heartbeat_file: .*$|heartbeat_file: /var/lib/ostyr-sla/audit.log|'
run_variant reports_file_dotdot_secret sla.yaml 's|^reports_file: .*$|reports_file: /etc/ostyr/../run/secrets/sla_pg_password|'
run_variant reports_file_relative sla.yaml 's|^reports_file: .*$|reports_file: sla-reports.yaml|'
run_variant pg_settings_aimed_at_secret sla.yaml 's|^pg_settings: .*$|pg_settings: /run/secrets/sla_pg_password|'
run_variant fetch_settings_aimed_at_secret sla.yaml 's|^fetch_settings: .*$|fetch_settings: /run/secrets/sla_clickhouse_password|'
run_variant output_dir_dotdot sla.yaml 's|^output_dir: .*$|output_dir: /var/lib/ostyr-sla/../../etc|'
run_variant tenant_other sla.yaml 's|^tenant: default$|tenant: other|'
run_variant fetch_password_is_pg_copy sla-fetch.yaml 's|/run/secrets/sla_clickhouse_password|/run/secrets/sla_pg_password|'
