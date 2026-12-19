#!/usr/bin/env bash
# Usage: vuln-attack-proof.sh <image> <curl-image>   (as root in the compose directory inside the lab VM, after the stack is up and vuln-proof.sh ran)
# The attack pass of V5C5A2: a one-shot copy of the vuln container (same user, read-only root, own scratch volume, the shipped config, the real feeds directory read-only and the
# real secrets) is started with one changed settings value per attack. Each prints `attack_<name> refused|running`, the first log line and the count of secret texts in the output
# (always 0 expected). The control run changes nothing and must keep running. "Feed path aimed at another tenant's files": osv_archive, kev_file and epss_file are aimed at a
# secret, at another service's state and through `..`; the pinned digest then fails or the file is absent, and no feed is read.
set -uo pipefail
umask 077

readonly IMAGE="${1:?usage: vuln-attack-proof.sh <image> <curl-image>}"
readonly HELPER_IMAGE="${2:?usage: vuln-attack-proof.sh <image> <curl-image>}"
readonly SECRETS="$PWD/secrets"
readonly FEEDS="$PWD/feeds"
readonly RUN_SECONDS=25
readonly VOLUME=vulnattack
WORK_DIR="$(mktemp -d /srv/ostyr-lab/attack.XXXXXX)"
readonly WORK_DIR
trap 'rm -rf "$WORK_DIR"; docker volume rm -f "$VOLUME" >/dev/null' EXIT
chmod 0755 "$WORK_DIR"
cp config/vuln.yaml config/vuln-pg.yaml config/vuln-ch.yaml "$WORK_DIR/"
chmod 0644 "$WORK_DIR"/*.yaml

run_variant() {
    local name="$1" file="$2" expression="$3" output status leaks=0 secret
    cp -p "$WORK_DIR/$file" "$WORK_DIR/$file.good"
    sed -i "$expression" "$WORK_DIR/$file"
    if cmp -s "$WORK_DIR/$file" "$WORK_DIR/$file.good"; then
        printf 'attack_%s_mutation_changed_nothing 1\n' "$name"
    fi
    output="$(timeout $((RUN_SECONDS + 10)) docker run --rm --name "vulnattack-$name" --read-only --user 61178:61178 --cap-drop ALL --security-opt no-new-privileges:true \
        --network ostyr_default --tmpfs /run/ostyr-heartbeat:uid=61178,gid=61178,mode=0700,size=64k -v "$VOLUME:/var/lib/ostyr-vuln" -v "$WORK_DIR:/etc/ostyr:ro" \
        -v "$FEEDS:/var/lib/ostyr-vuln-feeds:ro" -v "$SECRETS/vuln_pg_password:/run/secrets/vuln_pg_password:ro" \
        -v "$SECRETS/vuln_clickhouse_password:/run/secrets/vuln_clickhouse_password:ro" -v "$SECRETS/ca.crt:/run/secrets/pg_ca:ro" \
        --stop-timeout 5 "$IMAGE" /usr/local/bin/ostyr-vuln /etc/ostyr/vuln.yaml 2>&1 &
        pid=$!
        for _ in $(seq 1 "$RUN_SECONDS"); do
            kill -0 "$pid" 2>/dev/null || break
            sleep 1
        done
        if kill -0 "$pid" 2>/dev/null; then
            docker stop "vulnattack-$name" >/dev/null 2>&1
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
    printf 'attack_%s_findings_logged %s\n' "$name" "$(sed 's/\x1b\[[0-9;]*m//g' <<<"$output" | grep -c 'OSV archive read')"
    printf 'attack_%s_feed_not_loaded %s\n' "$name" "$(sed 's/\x1b\[[0-9;]*m//g' <<<"$output" | grep -c 'feed not loaded')"
    printf 'attack_%s_feed_error_line %s\n' "$name" "$(sed 's/\x1b\[[0-9;]*m//g' <<<"$output" | grep 'feed not loaded' | head -n 1 | sed 's/^[^ ]* //' | cut -c1-260)"
    for secret in vuln_pg_password vuln_clickhouse_password clickhouse_events_password pg_service_password; do
        leaks=$((leaks + $(grep -c -F "$(tr -d '\n' <"$SECRETS/$secret")" <<<"$output")))
    done
    printf 'attack_%s_secret_hits %s\n' "$name" "$leaks"
    mv "$WORK_DIR/$file.good" "$WORK_DIR/$file"
}

docker volume create "$VOLUME" >/dev/null
docker run --rm -v "$VOLUME:/s" "$HELPER_IMAGE" true
run_variant control vuln.yaml 's|^round_seconds: 3600$|round_seconds: 3600 |'
run_variant heartbeat_on_secret vuln.yaml 's|^heartbeat_file: .*$|heartbeat_file: /run/secrets/vuln_pg_password|'
run_variant heartbeat_on_ca vuln.yaml 's|^heartbeat_file: .*$|heartbeat_file: /run/secrets/pg_ca|'
run_variant heartbeat_in_secret_dir vuln.yaml 's|^heartbeat_file: .*$|heartbeat_file: /run/secrets/heartbeat|'
run_variant heartbeat_dotdot_secret vuln.yaml 's|^heartbeat_file: .*$|heartbeat_file: /run/ostyr-heartbeat/../secrets/vuln_pg_password|'
run_variant heartbeat_in_feeds_dir vuln.yaml 's|^heartbeat_file: .*$|heartbeat_file: /var/lib/ostyr-vuln-feeds/heartbeat|'
run_variant heartbeat_on_feed_file vuln.yaml 's|^heartbeat_file: .*$|heartbeat_file: /var/lib/ostyr-vuln-feeds/osv.zip|'
run_variant heartbeat_on_feeds_dir vuln.yaml 's|^heartbeat_file: .*$|heartbeat_file: /var/lib/ostyr-vuln-feeds|'
run_variant heartbeat_in_inventory_dir vuln.yaml 's|^heartbeat_file: .*$|heartbeat_file: /var/lib/ostyr-vuln/inventory/heartbeat|'
run_variant heartbeat_in_state_parent vuln.yaml 's|^heartbeat_file: .*$|heartbeat_file: /var/lib/ostyr-vuln/heartbeat|'
run_variant heartbeat_on_settings vuln.yaml 's|^heartbeat_file: .*$|heartbeat_file: /etc/ostyr/vuln.yaml|'
run_variant heartbeat_on_audit vuln.yaml 's|^heartbeat_file: .*$|heartbeat_file: /var/lib/ostyr-vuln/audit.log|'
run_variant inventory_source_aimed_at_secret vuln.yaml 's|^inventory_source: .*$|inventory_source: clickhouse:/run/secrets/vuln_pg_password|'
run_variant inventory_source_aimed_at_ch_secret vuln.yaml 's|^inventory_source: .*$|inventory_source: clickhouse:/run/secrets/vuln_clickhouse_password|'
run_variant inventory_source_dotdot vuln.yaml 's|^inventory_source: .*$|inventory_source: clickhouse:/etc/ostyr/../ostyr/vuln-ch.yaml|'
run_variant inventory_source_relative vuln.yaml 's|^inventory_source: .*$|inventory_source: clickhouse:vuln-ch.yaml|'
run_variant inventory_source_dir_feeds vuln.yaml 's|^inventory_source: .*$|inventory_source: dir:/var/lib/ostyr-vuln-feeds|'
run_variant osv_archive_aimed_at_secret vuln.yaml 's|^  - osv_archive: .*$|  - osv_archive: /run/secrets/vuln_pg_password|'
run_variant osv_archive_aimed_at_other_state vuln.yaml 's|^  - osv_archive: .*$|  - osv_archive: /var/lib/ostyr-sla/state.json|'
run_variant osv_archive_dotdot_state vuln.yaml 's|^  - osv_archive: .*$|  - osv_archive: /var/lib/ostyr-vuln-feeds/../ostyr-vuln/audit.log|'
run_variant kev_aimed_at_secret vuln.yaml 's|^kev_file: .*$|kev_file: /run/secrets/vuln_clickhouse_password|'
run_variant epss_aimed_at_pg_settings vuln.yaml 's|^epss_file: .*$|epss_file: /etc/ostyr/vuln-pg.yaml|'
run_variant pg_settings_aimed_at_secret vuln.yaml 's|^pg_settings: .*$|pg_settings: /run/secrets/vuln_pg_password|'
run_variant tenant_other vuln.yaml 's|^tenant: default$|tenant: other|'
run_variant ch_password_is_pg_copy vuln-ch.yaml 's|/run/secrets/vuln_clickhouse_password|/run/secrets/vuln_pg_password|'
run_variant ch_user_is_reader vuln-ch.yaml 's|^user: events$|user: reader|'
