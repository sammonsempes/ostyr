#!/usr/bin/env bash
# Usage: deploy/compose/tests/static-test.sh
# Static checks of the compose files on the host: docker compose config when Docker is installed, shellcheck when installed, and greps for
# the hardening the deployment promises. Builds and runs nothing.
set -euo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_DIR="$(dirname "$TESTS_DIR")"
readonly TESTS_DIR COMPOSE_DIR
readonly COMPOSE_FILE="${STATIC_TEST_COMPOSE_FILE:-$COMPOSE_DIR/compose.yaml}"
readonly CH_INIT_FILE="${STATIC_TEST_INIT_FILE:-$COMPOSE_DIR/init.sh}"
readonly ISSUE_FILE="${STATIC_TEST_ISSUE_FILE:-$COMPOSE_DIR/issue-agent.sh}"
readonly WINDOWS_INSTALL_FILE="${STATIC_TEST_WINDOWS_INSTALL_FILE:-$COMPOSE_DIR/../agent-windows/install.ps1}"
readonly PROOF_FILE="${STATIC_TEST_PROOF_FILE:-$COMPOSE_DIR/tests/install-proof.sh}"
readonly MARK_FILE="${STATIC_TEST_MARK_FILE:-$TESTS_DIR/mark-nats-passwords.sh}"
readonly CH_CONFIG_FILE="${STATIC_TEST_CH_CONFIG_FILE:-$COMPOSE_DIR/config/clickhouse-config.xml}"
readonly CH_SCHEMA_FILE="${STATIC_TEST_CH_SCHEMA_FILE:-$COMPOSE_DIR/config/clickhouse-schema.sql}"
readonly CH_APPLY_FILE="${STATIC_TEST_CH_APPLY_FILE:-$COMPOSE_DIR/config/clickhouse-apply.sh}"
readonly DOCKERFILE="${STATIC_TEST_DOCKERFILE:-$COMPOSE_DIR/image/Dockerfile}"
readonly BUILD_FILE="${STATIC_TEST_BUILD_FILE:-$COMPOSE_DIR/build.sh}"
readonly RBAC_SOURCE="${STATIC_TEST_RBAC_SOURCE:-$COMPOSE_DIR/../../crates/core-auth/src/rbac.rs}"
readonly MAPPING_SOURCE="${STATIC_TEST_MAPPING_SOURCE:-$COMPOSE_DIR/../../crates/sigma-sql/mappings/ecs.yaml}"
readonly CONFIG_DIR="${STATIC_TEST_CONFIG_DIR:-$COMPOSE_DIR/config}"
readonly TAKE_FILE="${STATIC_TEST_TAKE_FILE:-$COMPOSE_DIR/take-images.sh}"
readonly UPGRADE_FILE="${STATIC_TEST_UPGRADE_FILE:-$COMPOSE_DIR/upgrade.sh}"
readonly DIGESTS_FILE="${STATIC_TEST_DIGESTS_FILE:-$COMPOSE_DIR/images.digests}"
readonly INSTALL_FILE="${STATIC_TEST_INSTALL_FILE:-$COMPOSE_DIR/install.sh}"
readonly PROJECT_DIR="${STATIC_TEST_PROJECT_DIR:-$COMPOSE_DIR}"
readonly ALLOWED_KEYS="name services postgres platform web image restart read_only cap_drop cap_add security_opt environment POSTGRES_PASSWORD_FILE entrypoint command secrets volumes tmpfs healthcheck test interval timeout retries pull_policy depends_on condition networks default ipv4_address ports ipam config subnet ip_range sysctls internal relay_edge relay_net pgdata state webstate playbooks playbooksstate user file pg_password pg_service_password pg_server_key pg_server_cert pg_ca playbooks_pg_password api_tls_key api_tls_cert store_key nats gateway relay natsdata gatewaystate relaystate relayspool gateway_tls_key gateway_tls_cert nats_server_key nats_server_cert nats_conf agent_ca nats_gateway_password nats_platform_password command_update_seed command_policy_seed command_routine_seed command_keys RUST_LOG clickhouse chschema chdata clickhouse_server_key clickhouse_server_cert clickhouse_users clickhouse_schema_password CLICKHOUSE_WATCHDOG_ENABLE siem metrics metricalerts siemstate metricsstate alertsstate clickhouse_ingest_password clickhouse_metrics_password clickhouse_events_password clickhouse_metricsread_password synthetic_pg_password statuspage_pg_password clickhouse_synthetic_password clickhouse_statuspage_password nats_siem_password nats_metrics_password metrics_pg_password metricalerts_pg_password metricalerts_clickhouse_password detection detectionstate detection_pg_password nats_detection_password natsinit nats_init_password zitadel zitadelschema zitadelsetup zitadelinit zitadeladmin profiles admin zitadel_net zitadel_pg zitadel_db_password zitadel_db zitadel_masterkey zitadel_tls_key zitadel_tls_cert zitadel_login_token certs certsstate certs_pg_password grc grcstate attackpaths attackpathsstate grc_pg_password attack_paths_pg_password hunt huntstate oncall oncallstate hunt_pg_password hunt_clickhouse_password oncall_pg_password oncall_discord_webhook stop_grace_period start_period start_interval passkeyenrol passkeystate passkey passkey_edge passkey_pg enrol_store_key source target waf wafapply waflogkeep wafownlogkeep wafadmin wafstate waflog wafownlog crowdsecownkey group_add logging options driver driver_opts device o max-size max-file nocopy waf_edge waf_api waf_web waf_passkey waf_ctl crowdsec crowdsecinit crowdsecstate waf_cs waf_status synthetic statuspage syntheticstate statusstate synthetic_pg_password statuspage_pg_password clickhouse_synthetic_password clickhouse_statuspage_password sla slastate sla_pg_password sla_clickhouse_password vuln vulnstate vuln_pg_password vuln_clickhouse_password mem_limit intel intelstate intel_pg_password clickhouse_intelload_password clickhouse_intelread_password network_mode type volume subpath XDG_DATA_HOME XDG_CONFIG_HOME ${STATIC_TEST_EXTRA_KEYS:-}"
readonly README_FILE="${STATIC_TEST_README_FILE:-$COMPOSE_DIR/README.md}"
readonly DOCKERIGNORE_FILE="${STATIC_TEST_DOCKERIGNORE_FILE:-$COMPOSE_DIR/image/.dockerignore}"
readonly CRATES_DIR="${STATIC_TEST_CRATES_DIR:-$COMPOSE_DIR/../../crates}"
readonly FLOW_KEYS="cap_drop cap_add security_opt secrets command test profiles group_add"
readonly BLOCK_KEYS="ports volumes services networks sysctls"
failures=0

expect() {
    local description="$1"
    shift
    if "$@"; then
        printf 'ok   %s\n' "$description"
    else
        printf 'FAIL %s\n' "$description"
        failures=$((failures + 1))
    fi
}

proof_keeps_secrets_off_argv() {
    local allowed='(printf '"'"'[^'"'"']*'"'"' "\$\{?(link|second_link|third_link)(##\*\.)?\}?" >>?"\$scratch/[a-z_]+"|\[\[ "\$(link|second_link|third_link)" =~ .* \]\] \|\| \{ echo "install-proof: [^"$]*" >&2; exit 1; \})$'
    local offending
    offending="$(LC_ALL=C grep -nE '\$\{?(link|second_link|third_link)([^A-Za-z0-9_]|$)' "$PROOF_FILE" | grep -vE "^[0-9]+:$allowed" || true)"
    [[ -z "$offending" ]] && grep -qF 'grep -cF -f' "$PROOF_FILE" && grep -qF 'grep -rlF -f' "$PROOF_FILE" && grep -qF 'grep -rlaF -f' "$PROOF_FILE"
}

proof_reads_the_administrator_back() {
    local before enrol after
    before="$(grep -n -F 'before="$(probe)"' "$PROOF_FILE" | head -n 1 | cut -d: -f1)"
    enrol="$(grep -n -F 'passkey-client.py' "$PROOF_FILE" | head -n 1 | cut -d: -f1)"
    after="$(grep -n -F 'after="$(probe)"' "$PROOF_FILE" | head -n 1 | cut -d: -f1)"
    [[ -n "$before" && -n "$enrol" && -n "$after" && "$before" -lt "$enrol" && "$enrol" -lt "$after" ]] \
        && grep -qF -- 'readonly EXPECTED_STATE=USER_STATE_ACTIVE' "$PROOF_FILE" && grep -qF -- 'readonly EXPECTED_PASSKEY=AUTHENTICATION_METHOD_TYPE_PASSKEY' "$PROOF_FILE" \
        && grep -qF -- 'grep -qxF "state $EXPECTED_STATE" <<<"$before" || {' "$PROOF_FILE" && grep -qF -- "grep -qxF 'authentication_methods none' <<<\"\$before\" || {" "$PROOF_FILE" \
        && grep -qF -- 'grep -qxF "state $EXPECTED_STATE" <<<"$after" || {' "$PROOF_FILE" && grep -qF -- 'grep -qxF "authentication_methods $EXPECTED_PASSKEY" <<<"$after" || {' "$PROOF_FILE" \
        && grep -qF -- 'grep -qxF "finish_status $EXPECTED_FINISH_STATUS" <<<"$enrol_output" || {' "$PROOF_FILE"
}

proof_asserts_leaks_and_policy() {
    grep -qF -- "readonly EXPECTED_LOCKOUT='lockout 0/0'" "$PROOF_FILE" \
        && grep -qF -- '[ "$inspect_control" -gt 0 ] || {' "$PROOF_FILE" && grep -qF -- '[ "$code_in_inspect" = 0 ] || {' "$PROOF_FILE" \
        && grep -qF -- '[ "$log_files" -gt 0 ] || {' "$PROOF_FILE" && grep -qF -- '[ "$code_in_logs" = 0 ] || {' "$PROOF_FILE" \
        && grep -qF -- '[ "$volume_files" -gt 0 ] || {' "$PROOF_FILE" && grep -qF -- '[ "$code_in_volumes" = 0 ] || {' "$PROOF_FILE" \
        && grep -qF -- '[ "$code_in_compose_dir" = 0 ] || {' "$PROOF_FILE" \
        && grep -qF -- 'grep -qxF "$EXPECTED_LOCKOUT" <<<"$policy" || {' "$PROOF_FILE"
}

proof_asserts_statuses() {
    grep -qF -- 'readonly EXPECTED_SPENT_STATUS=400' "$PROOF_FILE" && grep -qF -- 'readonly EXPECTED_START_STATUS=200' "$PROOF_FILE" && grep -qF -- 'readonly EXPECTED_FINISH_STATUS=200' "$PROOF_FILE" \
        && grep -qF -- '[ "$spent_status" = "$EXPECTED_SPENT_STATUS" ] || {' "$PROOF_FILE" && grep -qF -- '[ "$superseded_status" = "$EXPECTED_SPENT_STATUS" ] || {' "$PROOF_FILE" \
        && grep -qF -- '[ "$other_tenant_status" = "$EXPECTED_SPENT_STATUS" ] || {' "$PROOF_FILE" && grep -qF -- '[ "$fresh_status" = "$EXPECTED_START_STATUS" ] || {' "$PROOF_FILE"
}

absent() {
    ! "$@"
}

count_lines() {
    grep -c -- "$1" "$COMPOSE_FILE" || true
}

service_address() {
    service_networks "$1" | awk -v network="      $2:" '$0 == network {found = 1; next} found {sub(/^        ipv4_address: /, ""); print; found = 0}'
}

waf_has() {
    named_service waf | grep -q -- "$1"
}

wafapply_has() {
    named_service wafapply | grep -q -- "$1"
}

waf_is_hardened() {
    waf_has '^    image: ostyr-waf:local$' && waf_has '^    restart: unless-stopped$' && waf_has '^    read_only: true$' && waf_has '^    user: 61183:61183$' \
        && waf_has '^    cap_drop: \[ALL\]$' && waf_has '^    security_opt: \["no-new-privileges:true"\]$' \
        && waf_has '^    command: \["/usr/bin/caddy", "run", "--config", "/etc/ostyr-waf/bootstrap.json"\]$' \
        && [[ "$(service_items waf sysctls)" == '      - net.ipv4.ip_forward=0' && "$(service_items waf volumes)" == $'      - wafadmin:/var/lib/ostyr-waf-admin\n      - type: volume' \
            && "$(service_items waf tmpfs)" == '      - /run/ostyr-waf-xdg:uid=61183,mode=0700' ]] \
        && waf_has '^      XDG_DATA_HOME: /run/ostyr-waf-xdg/data$' && waf_has '^      XDG_CONFIG_HOME: /run/ostyr-waf-xdg/config$' \
        && ! waf_has 'cap_add' && ! waf_has '^    secrets:' && ! waf_has 'network_mode' && ! waf_has 'extra_hosts' && ! waf_has 'privileged' && ! waf_has 'wafstate' && ! waf_has 'secrets/waf'
}

wafapply_is_hardened() {
    wafapply_has '^    image: ostyr-waf:local$' && wafapply_has '^    restart: unless-stopped$' && wafapply_has '^    stop_grace_period: 150s$' && wafapply_has '^    read_only: true$' \
        && wafapply_has '^    user: 61183:61183$' && wafapply_has '^    cap_drop: \[ALL\]$' && wafapply_has '^    security_opt: \["no-new-privileges:true"\]$' \
        && wafapply_has '^    command: \["/usr/local/bin/ostyr-waf", "/etc/ostyr-waf/routes/settings.yaml"\]$' \
        && [[ "$(service_items wafapply sysctls)" == '      - net.ipv4.ip_forward=0' && "$(service_items wafapply depends_on)" == '      - waf' ]] \
        && [[ "$(service_items wafapply volumes)" == $'      - ./secrets/waf:/etc/ostyr-waf/routes:ro\n      - ./config/waf-key-stand-in:/etc/ostyr-waf/crowdsec/bouncer.key:ro\n      - wafadmin:/var/lib/ostyr-waf-admin\n      - wafstate:/var/lib/ostyr-waf' ]] \
        && ! wafapply_has 'cap_add' && ! wafapply_has '^    secrets:' && ! wafapply_has '^    ports:' && ! wafapply_has 'network_mode' && ! wafapply_has 'extra_hosts' && ! wafapply_has 'privileged' \
        && [[ "$(service_items wafapply tmpfs)" == '      - /var/log/caddy:uid=61183,mode=0700,size=1m' ]] && ! wafapply_has 'waflog'
}

waf_networks_are_isolated() {
    local name members
    [[ "$(service_networks waf)" == $'      waf_edge: {}\n      waf_api:\n        ipv4_address: 172.29.71.10\n      waf_web:\n        ipv4_address: 172.29.72.10\n      waf_passkey:\n        ipv4_address: 172.29.73.10\n      waf_cs:\n        ipv4_address: 172.29.75.10\n      waf_status:\n        ipv4_address: 172.29.76.10' ]] \
        && [[ "$(service_networks wafapply)" == '      waf_ctl: {}' ]] && [[ "$(service_networks passkeyenrol)" == $'      passkey_pg: {}\n      zitadel_net: {}\n      waf_passkey:\n        ipv4_address: 172.29.73.11' ]] \
        && [[ "$(service_networks web)" == $'      default:\n        ipv4_address: 172.29.63.10\n      waf_web:\n        ipv4_address: 172.29.72.11' ]] \
        || return 1
    for network in waf_edge waf_api waf_web waf_passkey waf_ctl waf_cs waf_status; do
        members=""
        for name in $(compose_service_names); do
            if service_networks "$name" | grep -qx "      $network:.*"; then
                members+="$name "
            fi
        done
        case "$network" in
        waf_edge) [[ "$members" == 'waf ' ]] || return 1 ;;
        waf_api) [[ "$members" == 'platform waf ' ]] || return 1 ;;
        waf_web) [[ "$members" == 'waf web ' ]] || return 1 ;;
        waf_passkey) [[ "$members" == 'passkeyenrol waf ' ]] || return 1 ;;
        waf_cs) [[ "$members" == 'crowdsec waf ' ]] || return 1 ;;
        waf_status) [[ "$members" == 'statuspage waf ' ]] || return 1 ;;
        *) [[ "$members" == 'wafapply ' ]] || return 1 ;;
        esac
    done
    [[ "$(sed -n '/^  waf_edge:$/,/^volumes:$/{/^volumes:$/!p}' "$COMPOSE_FILE")" == "$(printf '%s\n' '  waf_edge:' '    ipam:' '      config:' '        - subnet: 172.29.70.0/24' \
        '  waf_api:' '    internal: true' '    ipam:' '      config:' '        - subnet: 172.29.71.0/24' '  waf_web:' '    internal: true' '    ipam:' '      config:' '        - subnet: 172.29.72.0/24' \
        '  waf_passkey:' '    internal: true' '    ipam:' '      config:' '        - subnet: 172.29.73.0/24' '  waf_ctl:' '    internal: true' '    ipam:' '      config:' '        - subnet: 172.29.74.0/24' '  waf_cs:' '    internal: true' '    ipam:' '      config:' '        - subnet: 172.29.75.0/24' '  waf_status:' '    internal: true' '    ipam:' '      config:' '        - subnet: 172.29.76.0/24')" ]] \
        && [[ "$(grep -c 'net.ipv4.ip_forward=0' <<<"$(named_service waf)$(named_service wafapply)$(named_service web)$(named_service platform)")" -eq 4 ]] \
        && ! named_service waf | grep -q '^      default:'
}

forwarders_agree_with_addresses() {
    local web_default waf_api waf_web waf_passkey
    web_default="$(service_address web default)"
    waf_api="$(service_address waf waf_api)"
    waf_web="$(service_address waf waf_web)"
    waf_passkey="$(service_address waf waf_passkey)"
    [[ "$web_default" =~ ^172\.29\.63\.[0-9]+$ && "$waf_api" =~ ^172\.29\.71\.[0-9]+$ && "$waf_web" =~ ^172\.29\.72\.[0-9]+$ && "$waf_passkey" =~ ^172\.29\.73\.[0-9]+$ ]] \
        && [[ "$(grep -c '^  trusted_forwarders:' "$CONFIG_DIR/passkey-enrol-module.yaml")" -eq 1 ]] && grep -qx "  trusted_forwarders: $waf_passkey" "$CONFIG_DIR/passkey-enrol-module.yaml" \
        && [[ "$(grep -c '^  trusted_forwarders:' "$CONFIG_DIR/module.yaml")" -eq 1 && "$(grep -c '^trusted_forwarders:' "$CONFIG_DIR/web-ui.yaml")" -eq 1 ]] \
        && grep -qx "  trusted_forwarders: $web_default, $waf_api" "$CONFIG_DIR/module.yaml" && grep -qx "trusted_forwarders: $waf_web" "$CONFIG_DIR/web-ui.yaml"
}

request_limits_are_the_platforms_only() {
    [[ "$(grep 'rate_' "$CONFIG_DIR/module.yaml")" == $'  rate_max_requests: 600\n  rate_max_anonymous_requests: 30' ]] && ! grep -q 'rate_' "$CONFIG_DIR/passkey-enrol-module.yaml"
}

all_services_hardened() {
    local services
    services="$(grep -c '^    image:' "$COMPOSE_FILE")"
    [[ "$(count_lines '^    read_only: true$')" -eq "$services" && "$(count_lines '^    cap_drop: \[ALL\]$')" -eq "$services" \
        && "$(count_lines 'no-new-privileges:true')" -eq "$services" ]]
}

images_are_pinned() {
    ! grep '^    image:' "$COMPOSE_FILE" | grep -v -e '@sha256:[0-9a-f]\{64\}$' -e 'image: ostyr-platform:local$' -e 'image: ostyr-zitadel-init:local$' -e 'image: ostyr-waf:local$' -e 'image: ostyr-crowdsec:local$'
}

web_service() {
    awk '/^  web:$/ {inside = 1; print; next} /^  [^ ]/ || /^[^ ]/ {inside = 0} inside' "$COMPOSE_FILE"
}

playbooks_service() {
    awk '/^  playbooks:$/ {inside = 1; print; next} /^  [^ ]/ || /^[^ ]/ {inside = 0} inside' "$COMPOSE_FILE"
}

nats_service() {
    awk '/^  nats:$/ {inside = 1; print; next} /^  [^ ]/ || /^[^ ]/ {inside = 0} inside' "$COMPOSE_FILE"
}

gateway_service() {
    awk '/^  gateway:$/ {inside = 1; print; next} /^  [^ ]/ || /^[^ ]/ {inside = 0} inside' "$COMPOSE_FILE"
}

relay_service() {
    awk '/^  relay:$/ {inside = 1; print; next} /^  [^ ]/ || /^[^ ]/ {inside = 0} inside' "$COMPOSE_FILE"
}

clickhouse_service() {
    awk '/^  clickhouse:$/ {inside = 1; print; next} /^  [^ ]/ || /^[^ ]/ {inside = 0} inside' "$COMPOSE_FILE"
}

chschema_service() {
    awk '/^  chschema:$/ {inside = 1; print; next} /^  [^ ]/ || /^[^ ]/ {inside = 0} inside' "$COMPOSE_FILE"
}

named_service() {
    awk -v name="  $1:" '$0 == name {inside = 1; print; next} /^  [^ ]/ || /^[^ ]/ {inside = 0} inside' "$COMPOSE_FILE"
}

consumer_is_hardened() {
    local name="$1" uid="$2" secrets="$3" command="$4" state="$5" extra="${6:-}" block volumes
    block="$(named_service "$name")"
    volumes="      - ./config:/etc/ostyr:ro"$'\n'"      - $state"
    if [[ -n "$extra" ]]; then
        volumes+=$'\n'"      - $extra"
    fi
    grep -qx '    read_only: true' <<<"$block" && grep -qx '    cap_drop: \[ALL\]' <<<"$block" && grep -qF 'no-new-privileges:true' <<<"$block" \
        && grep -qx "    user: $uid:$uid" <<<"$block" && { [[ -z "$secrets" ]] || grep -qxF "    secrets: [$secrets]" <<<"$block"; } \
        && grep -qxF "    command: [$command]" <<<"$block" && grep -qx '    image: ostyr-platform:local' <<<"$block" \
        && [[ "$(service_items "$name" volumes)" == "$volumes" ]] \
        && ! grep -q -e '^    ports:' -e 'cap_add' -e 'network_mode' -e 'store_key' -e 'api_tls' -e 'gateway_tls' -e 'nats_conf' -e 'nats_admin' -e 'nats_gateway' <<<"$block"
}

siem_is_hardened() {
    consumer_is_hardened siem 65529 'pg_ca, clickhouse_ingest_password, nats_siem_password' '"/usr/local/bin/ostyr-siem-ingest", "/etc/ostyr/siem-ingest.yaml"' siemstate:/var/lib/ostyr-siem \
        && ! named_service siem | grep -q -e clickhouse_metrics -e nats_metrics -e metricalerts -e pg_service_password -e clickhouse_users -e clickhouse_schema
}

metrics_is_hardened() {
    consumer_is_hardened metrics 65528 'pg_ca, clickhouse_metrics_password, nats_metrics_password, metrics_pg_password' '"/usr/local/bin/ostyr-metrics-ingest", "/etc/ostyr/metrics-ingest.yaml"' \
        metricsstate:/var/lib/ostyr-metrics relayspool:/var/lib/ostyr-relay-spool:ro \
        && ! named_service metrics | grep -q -e clickhouse_ingest -e nats_siem -e metricalerts -e pg_service_password -e clickhouse_users -e clickhouse_schema
}

metricalerts_is_hardened() {
    consumer_is_hardened metricalerts 65527 'pg_ca, metricalerts_pg_password, metricalerts_clickhouse_password' \
        '"/usr/local/bin/ostyr-metric-alerts", "/etc/ostyr/metric-alerts.yaml"' alertsstate:/var/lib/ostyr-metric-alerts \
        && ! named_service metricalerts | grep -q -e clickhouse_ingest -e clickhouse_metrics -e nats_ -e pg_service_password -e clickhouse_users -e clickhouse_schema
}

detection_is_hardened() {
    consumer_is_hardened detection 65526 'pg_ca, detection_pg_password, nats_detection_password' '"/usr/local/bin/ostyr-detect", "/etc/ostyr/detection.yaml"' \
        detectionstate:/var/lib/ostyr-detection \
        && ! named_service detection | grep -q -e clickhouse_ -e nats_siem -e nats_metrics -e metricalerts -e playbooks -e pg_service_password -e '[ []pg_password'
}

grc_is_hardened() {
    consumer_is_hardened grc 65523 'pg_ca, grc_pg_password' '"/usr/local/bin/ostyr-grc", "/etc/ostyr/grc.yaml"' grcstate:/var/lib/ostyr-grc \
        && named_service grc | grep -qx '      postgres:' && [[ "$(named_service grc | grep -A1 -x '      postgres:' | tail -n 1)" == '        condition: service_healthy' ]] \
        && ! named_service grc | grep -q -e '_key' -e clickhouse_ -e nats_ -e certs_ -e attack_paths -e metricalerts -e detection_ -e playbooks_ -e pg_service_password -e '[ []pg_password'
}

attackpaths_is_hardened() {
    consumer_is_hardened attackpaths 65522 'pg_ca, attack_paths_pg_password' '"/usr/local/bin/ostyr-attack-paths", "/etc/ostyr/attack-paths.yaml"' \
        attackpathsstate:/var/lib/ostyr-attack-paths \
        && named_service attackpaths | grep -qx '      postgres:' && [[ "$(named_service attackpaths | grep -A1 -x '      postgres:' | tail -n 1)" == '        condition: service_healthy' ]] \
        && ! named_service attackpaths | grep -q -e '_key' -e clickhouse_ -e nats_ -e certs_ -e grc_ -e metricalerts -e detection_ -e playbooks_ -e pg_service_password -e '[ []pg_password'
}

setting_number() {
    local value
    value="$(sed -n "s/^$2: //p" "$1")"
    [[ "$value" =~ ^[0-9]+$ ]] && printf '%s' "$value"
}

stop_grace_seconds() {
    named_service "$1" | sed -n 's/^    stop_grace_period: \([0-9]*\)s$/\1/p'
}

readonly STOP_MARGIN_SECONDS=30
readonly GRC_STATEMENTS_PER_ROUND=24
readonly STATEMENT_MARGIN_SECONDS=5

grc_stop_grace_is_the_round_bound() {
    local connect statement expected
    connect="$(setting_number "$CONFIG_DIR/grc-pg.yaml" connect_timeout_secs)" && statement="$(setting_number "$CONFIG_DIR/grc-pg.yaml" statement_timeout_secs)" || return 1
    ! grep -q '^produce_indicators:' "$CONFIG_DIR/grc.yaml" || return 1
    expected=$((connect + GRC_STATEMENTS_PER_ROUND * 2 * (statement + STATEMENT_MARGIN_SECONDS) + STOP_MARGIN_SECONDS))
    [[ "$(stop_grace_seconds grc)" == "$expected" ]]
}

attackpaths_stop_grace_is_the_round_bound() {
    local connect deadline tenants expected
    connect="$(setting_number "$CONFIG_DIR/attack-paths-pg.yaml" connect_timeout_secs)" && deadline="$(setting_number "$CONFIG_DIR/attack-paths.yaml" deadline_seconds)" || return 1
    tenants="$(grep -c '^  - tenant: ' "$CONFIG_DIR/attack-paths.yaml")"
    expected=$((tenants * (2 * deadline + STATEMENT_MARGIN_SECONDS) + connect + STOP_MARGIN_SECONDS))
    [[ "$tenants" -ge 1 && "$(stop_grace_seconds attackpaths)" == "$expected" ]]
}

compose_uids() {
    awk 'function flush() { if (name != "") print name, image, user }
        /^services:$/ {inside = 1; next}
        /^[a-z]/ {inside = 0}
        inside && /^  [A-Za-z_][A-Za-z0-9_]*:$/ {flush(); name = $1; sub(/:$/, "", name); image = "-"; user = "-"; next}
        inside && /^    image: / {image = $2}
        inside && /^    user: / {user = $2}
        END {flush()}' "$COMPOSE_FILE"
}

readonly GROUP_65532="platform web passkeyenrol zitadelschema zitadelsetup zitadel zitadelinit zitadeladmin"
readonly UID_FLOOR=65520
readonly UID_CEILING=65534
readonly WAF_UID_FLOOR=60706
readonly WAF_UID_CEILING=61183
readonly GROUP_WAF="waf wafapply waflogkeep wafownlogkeep"
readonly GROUP_CROWDSEC="crowdsec crowdsecinit"
readonly CROWDSEC_UID=61182
readonly WAF_UID=61183
readonly NEW_BLOCK_FLOOR=61150
readonly NEW_BLOCK_CEILING=61181
readonly NEW_BLOCK_UIDS="sla=61179 statuspage=61180 synthetic=61181 vuln=61178 intel=61170"

uid_lines_are_valid() {
    local table="${1-$NEW_BLOCK_UIDS}"
    awk -v table=" $table " -v blockFloor="$NEW_BLOCK_FLOOR" -v blockCeiling="$NEW_BLOCK_CEILING" -v group=" $GROUP_65532 " -v wafgroup=" $GROUP_WAF " -v csgroup=" $GROUP_CROWDSEC " -v csUid="$CROWDSEC_UID" -v floor="$UID_FLOOR" -v ceiling="$UID_CEILING" -v wafFloor="$WAF_UID_FLOOR" -v wafCeiling="$WAF_UID_CEILING" '
        {
            if ($3 == "-") {
                if ($2 == "ostyr-platform:local" && $1 != "platform" && $1 != "web") bad = 1
                next
            }
            split($3, parts, ":")
            uid = parts[1] + 0
            if (parts[1] !~ /^[0-9]+$/ || parts[1] != parts[2]) bad = 1
            if (uid >= blockFloor && uid <= blockCeiling) {
                if (index(table, " " $1 "=" uid " ") == 0) bad = 1
                if (uid in seen) bad = 1
                seen[uid] = 1
            } else if (uid >= wafFloor && uid <= wafCeiling) {
                if (!((uid == wafCeiling && index(wafgroup, " " $1 " ") > 0) || (uid == csUid && index(csgroup, " " $1 " ") > 0))) bad = 1
            } else if (uid == 65532) {
                if (index(group, " " $1 " ") == 0) bad = 1
            } else {
                if (uid != 101 && (uid < floor || uid > ceiling)) bad = 1
                if (uid in seen) bad = 1
                seen[uid] = 1
            }
            count++
        }
        END {exit (bad || count == 0)}'
}

compose_uids_are_unique_and_in_range() {
    compose_uids | uid_lines_are_valid
}

uid_pin_handles_the_waf_range() {
    local good=$'waf ostyr-waf:local 61183:61183\nwafapply ostyr-waf:local 61183:61183\nweb ostyr-platform:local 65532:65532'
    uid_lines_are_valid <<<"$good" && uid_lines_are_valid <<<$'waf x 61183:61183' \
        && ! uid_lines_are_valid <<<$'other x 61183:61183' && ! uid_lines_are_valid <<<$'waf x 60706:60706' && ! uid_lines_are_valid <<<$'waf x 61000:61000' \
        && ! uid_lines_are_valid <<<$'waf x 61184:61184' && ! uid_lines_are_valid <<<$'waf x 61183:61182'
}

uid_pin_handles_the_new_block() {
    local table="alpha=61181 beta=61180"
    uid_lines_are_valid "$table" <<<$'alpha x 61181:61181\nbeta x 61180:61180\nweb x 65532:65532' \
        && ! uid_lines_are_valid "" <<<$'alpha x 61181:61181' && ! uid_lines_are_valid "$table" <<<$'gamma x 61181:61181' \
        && ! uid_lines_are_valid "$table" <<<$'alpha x 61180:61180' && ! uid_lines_are_valid "$table" <<<$'alpha x 61181:61181\nbeta x 61181:61181' \
        && ! uid_lines_are_valid "$table" <<<$'alpha x 61181:61181\nbeta x 61181:61181\nweb x 65532:65532' \
        && ! uid_lines_are_valid "$table" <<<$'alpha x 61180:61180\nbeta x 61181:61181' && ! uid_lines_are_valid "$table" <<<$'alpha x 61181:61181\nalpha2 x 61181:61181' \
        && ! uid_lines_are_valid "$table" <<<$'alpha x 61149:61149' && ! uid_lines_are_valid "$table" <<<$'alpha x 61182:61182' \
        && ! uid_lines_are_valid "$table" <<<$'hunt x 61181:61181' && ! uid_lines_are_valid "$table" <<<$'alpha x 61181:61180' \
        && ! uid_lines_are_valid "$table" <<<$'alpha x 61500:61500' && ! uid_lines_are_valid "$table" <<<$'alpha x 60705:60705'
}

readonly CROWDSEC_DOCKERFILE="${STATIC_TEST_CROWDSEC_DOCKERFILE:-$COMPOSE_DIR/image/crowdsec.Dockerfile}"
readonly CROWDSEC_CONFIG_DIR="$CONFIG_DIR/crowdsec"
readonly CROWDSEC_BASELINE_FILE="${STATIC_TEST_CROWDSEC_BASELINE_FILE:-$CROWDSEC_CONFIG_DIR/hub-baseline.raw}"
readonly LAB_DATA_MANIFEST="$COMPOSE_DIR/../../lab/images/waf-crowdsec/data-files.sha256"
readonly WHITELIST_DATA_FILES='cloudflare_ip6s\.txt|cloudflare_ips\.txt|google_special_crawlers_ipv4\.txt|google_special_crawlers_ipv6\.txt|ip_seo_bots\.txt|rdns_seo_bots\.regex|rdns_seo_bots\.txt'
readonly STRIPPED_DATA_FILE=sensitive_data.txt
readonly CROWDSEC_DEB_DIGEST=d534ad21e6eed3d82a8fd748fa19f34970e95bfccd99735c0ebebcbad1e6366e
readonly CROWDSEC_HUB_INDEX_DIGEST=abc4bde160ca96f202587b80c4d85ca915804660aa0717013379bbcfca68e5ce
readonly CROWDSEC_HUB_TREE_DIGEST=5c1160c656454c03a1c61152de5e8313af76bacb009c37d8e72203c1da6b660a
readonly CROWDSEC_HUB_TREE_FILE="${STATIC_TEST_CROWDSEC_HUB_TREE:-$CROWDSEC_CONFIG_DIR/hub-tree.tar}"
readonly CROWDSEC_DOCKERFILE_DIGEST=8bb1b8fe1c08faf25bf7e5651c40db82dc89ae313af30735bf665c6e0152c19c
readonly CROWDSEC_CONFIG_DIGEST=090e082956cda7334c2e3885b6052672a1c126fdb2de509a33a8019ab2bc00b2
readonly CROWDSEC_PROFILES_DIGEST=90c74b8445487a51c5fedb5a79394a5db8385441182d1e3f7f90e6a5718a5cfc
readonly CROWDSEC_CONSOLE_DIGEST=579db4ec8d0ef669bb11c6f88a198952cf8c356a09aab799c271c22f39dfadae
readonly CROWDSEC_APPSEC_DIGEST=8b6faaab9fb56f2f3683318541262d4bca93b5db30bda084e8c376020bc68841

crowdsec_uid_pinned() {
    local ids
    ids="$(grep -oE '\b6[0-9]{4}\b' "$CROWDSEC_DOCKERFILE" | sort -u | tr '\n' ' ')"
    [[ "$ids" == "$CROWDSEC_UID $WAF_UID " ]] && grep -qxF "USER $CROWDSEC_UID:$CROWDSEC_UID" "$CROWDSEC_DOCKERFILE" && grep -qF -- "--uid $CROWDSEC_UID --gid $CROWDSEC_UID" "$CROWDSEC_DOCKERFILE" \
        && uid_lines_are_valid <<<$'crowdsec ostyr-crowdsec:local 61182:61182\ncrowdsecinit ostyr-crowdsec:local 61182:61182\nwaflogkeep ostyr-crowdsec:local 61183:61183\nwaf x 61183:61183' \
        && ! uid_lines_are_valid <<<$'crowdsecinit x 61183:61183' && ! uid_lines_are_valid <<<$'waflogkeep x 61182:61182' && ! uid_lines_are_valid <<<$'waf x 61182:61182' && ! uid_lines_are_valid <<<$'crowdsec x 61183:61183' && ! uid_lines_are_valid <<<$'other x 61182:61182' \
        && ! uid_lines_are_valid <<<$'crowdsec x 61181:61181' && ! uid_lines_are_valid <<<$'crowdsec x 61182:61183'
}

crowdsec_image_is_pinned() {
    local fetch
    fetch="$(sed -n '/^fetch_crowdsec_deb() {/,/^}/p' "$BUILD_FILE")"
    [[ "$(sha256sum <"$CROWDSEC_DOCKERFILE" | cut -d' ' -f1)" == "$CROWDSEC_DOCKERFILE_DIGEST" ]] \
        && [[ "$(awk -F'\t' '$1 == "waf-crowdsec-deb" {print $2}' "$PINS_FILE")" == "$CROWDSEC_DEB_DIGEST" ]] \
        && [[ "$(sha256sum <"$CROWDSEC_HUB_TREE_FILE" | cut -d" " -f1)" == "$CROWDSEC_HUB_TREE_DIGEST" ]] \
        && grep -qF "echo \"$CROWDSEC_HUB_TREE_DIGEST  /tmp/hub-tree.tar\" | sha256sum --check -" "$CROWDSEC_DOCKERFILE" \
        && grep -qxF 'readonly CROWDSEC_HUB_TREE_SHA256='"$CROWDSEC_HUB_TREE_DIGEST" "$BUILD_FILE" \
        && [[ "$(awk -F'\t' '$1 == "ubuntu-index" {print $2}' "$PINS_FILE")" == "$UBUNTU_INDEX_DIGEST" ]] \
        && grep -qxF "FROM ubuntu:24.04@sha256:$UBUNTU_INDEX_DIGEST" "$CROWDSEC_DOCKERFILE" \
        && grep -qF "echo \"$CROWDSEC_DEB_DIGEST  /tmp/crowdsec.deb\" | sha256sum --check -" "$CROWDSEC_DOCKERFILE" \
        && grep -qF "echo \"$CROWDSEC_HUB_INDEX_DIGEST  /etc/crowdsec/hub/.index.json\" | sha256sum --check -" "$CROWDSEC_DOCKERFILE" \
        && grep -qxF 'RUN cscli hub list -o raw | diff -u /tmp/hub-baseline.raw - && rm /tmp/hub-baseline.raw' "$CROWDSEC_DOCKERFILE" \
        && [[ "$(grep -c 'dpkg-deb -x /tmp/crowdsec.deb /tmp/deb &&' "$CROWDSEC_DOCKERFILE")" -eq 1 && -z "$(grep -E 'dpkg-deb -x [^ ]+ /( |$)|cp -a /tmp/deb/ /|cp -a /tmp/deb/lib' "$CROWDSEC_DOCKERFILE" || true)" ]] \
        && [[ -z "$(grep -iE 'packagecloud|apt-get|apt |sources.list|gpg|curl|wget|VOLUME|console enroll|capi register|hub upgrade|hub update' "$CROWDSEC_DOCKERFILE" || true)" ]] \
        && [[ "$(grep -c '^CMD ' "$CROWDSEC_DOCKERFILE")" -eq 1 ]] && grep -qxF 'CMD ["/usr/bin/crowdsec", "-c", "/etc/crowdsec/config.yaml"]' "$CROWDSEC_DOCKERFILE" \
        && grep -qxF '    sha256="$(pin_field "$CROWDSEC_DEB_PIN_ROW" 2)"' <<<"$fetch" && grep -qxF '    if [[ "$(digest_of "$private")" != "$sha256" ]]; then' <<<"$fetch" \
        && grep -qxF '    docker build -t ostyr-crowdsec:local "$OUT_DIR/crowdsec"' "$BUILD_FILE" && grep -qxF 'readonly CROWDSEC_DEB_PIN_ROW=waf-crowdsec-deb' "$BUILD_FILE" \
        && [[ "$(diff <(grep -v -e GeoLite2 -e "/$STRIPPED_DATA_FILE\$" -E -e "/($WHITELIST_DATA_FILES)\$" "$LAB_DATA_MANIFEST") <(grep -v -e "/$STRIPPED_DATA_FILE\$" "$CROWDSEC_CONFIG_DIR/data-files.sha256") | wc -l)" -eq 0 ]] \
        && [[ "$(wc -l <"$CROWDSEC_BASELINE_FILE")" -gt 1 && "$(head -n 1 "$CROWDSEC_BASELINE_FILE")" == 'name,status,version,description,type' ]]
}



crowdsec_copies_have_a_mode() {
    local chmod_line last_copy chmod_at name
    chmod_line="$(grep -E '^RUN chmod 0644 ' "$CROWDSEC_DOCKERFILE")"
    last_copy="$(grep -n '^COPY .*/etc/crowdsec/' "$CROWDSEC_DOCKERFILE" | tail -n 1 | cut -d: -f1)"
    chmod_at="$(grep -n '^RUN chmod 0644 ' "$CROWDSEC_DOCKERFILE" | cut -d: -f1)"
    [[ "$(grep -c '^RUN chmod 0644 ' "$CROWDSEC_DOCKERFILE")" -eq 1 && "$(grep -c '^COPY .*/etc/crowdsec/' "$CROWDSEC_DOCKERFILE")" -eq 3 && "$chmod_at" -gt "$last_copy" ]] \
        && for name in /etc/crowdsec/config.yaml /etc/crowdsec/profiles.yaml /etc/crowdsec/console.yaml /etc/crowdsec/acquis.d/appsec.yaml /etc/crowdsec/acquis.d/caddy.yaml /etc/crowdsec/acquis.d/caddy-own.yaml /etc/crowdsec/parsers/s00-raw/non-syslog.yaml; do
            [[ " $chmod_line " == *" $name "* ]] || return 1
        done
}

waf_conncap_is_pinned() {
    local file="$CONFIG_DIR/waf-conncap.nft" published edge before_installed_branch
    published="$(sed -n '/^  waf:$/,/^  wafapply:$/p' "$COMPOSE_FILE" | grep -oE '^      - "0\.0\.0\.0:[0-9]+:[0-9]+"$' | grep -oE '0\.0\.0\.0:[0-9]+' | cut -d: -f2 | sort -n | paste -sd, -)"
    edge="$(sed -n '/^  waf_edge:$/,/^  waf_api:$/ s/^ *- subnet: //p' "$COMPOSE_FILE")"
    [[ "$published" == "8443,9443,9445,9446" && "$edge" == "172.29.70.0/24" ]] \
        && [[ "$(grep -c '^table inet ostyr_waf_conncap {$' "$file")" -eq 1 && "$(grep -c '^delete table inet ostyr_waf_conncap$' "$file")" -eq 1 ]] \
        && [[ "$(grep -c 'hook ' "$file")" -eq 1 ]] && grep -qxF '        type filter hook forward priority -10; policy accept;' "$file" \
        && grep -qxF 'define WAF_EDGE_SUBNET = 172.29.70.0/24' "$file" \
        && [[ "$(grep -c 'ct count over' "$file")" -eq 2 && "$(grep -c 'ct count over 8 }' "$file")" -eq 2 ]] \
        && [[ "$(grep -c 'tcp dport { 8443, 9443, 9445, 9446 } ct state new add @source_v' "$file")" -eq 2 ]] \
        && grep -qxF '        ip daddr $WAF_EDGE_SUBNET tcp dport { 8443, 9443, 9445, 9446 } ct state new add @source_v4 { ip saddr ct count over 8 } jump refuse' "$file" \
        && grep -qF 'add @source_v6 { ip6 saddr & ffff:ffff:ffff:ffff:: ct count over 8 } jump refuse' "$file" \
        && grep -qxF '        limit rate 1/second burst 1 packets log prefix "ostyr-waf-conncap " level warn' "$file" \
        && grep -qxF '        reject with tcp reset' "$file" \
        && before_installed_branch="$(sed -n '1,/^if \[ "\$installed" -eq 1 \]; then$/p' "$INSTALL_FILE")" \
        && [[ "$before_installed_branch" == *$'\nrun_conncap\n'* ]] && grep -qxF '    "$NFT" -c -f "$staged_conncap" || {' "$INSTALL_FILE" \
        && grep -qxF 'readonly CONNCAP_CAP_TEXT="ct count over 8 }"' "$INSTALL_FILE" && waf_conncap_is_bound_to_docker
}

waf_conncap_is_bound_to_docker() {
    local dropin
    dropin="$(sed -n "/<<'DROPIN'/,/^DROPIN\$/p" "$INSTALL_FILE")"
    [[ "$dropin" == *$'\n[Service]\nExecStartPre=/usr/sbin/nft -f /etc/ostyr/waf-conncap.nft\nDROPIN' && "$(grep -c "<<'DROPIN'" "$INSTALL_FILE")" -eq 1 ]] \
        && grep -qxF 'readonly DROPIN_EXEC_TEXT="argv[]=/usr/sbin/nft -f /etc/ostyr/waf-conncap.nft ;"' "$INSTALL_FILE" \
        && grep -qxF 'readonly DROPIN_FAILURE_TEXT="ignore_errors=no"' "$INSTALL_FILE" \
        && grep -qxF 'readonly CONNCAP_INSTALLED=/etc/ostyr/waf-conncap.nft' "$INSTALL_FILE" \
        && grep -qxF 'readonly DROPIN_FILE=/etc/systemd/system/docker.service.d/ostyr-waf-conncap.conf' "$INSTALL_FILE" \
        && grep -qxF 'readonly SYSTEMCTL=/usr/bin/systemctl' "$INSTALL_FILE" \
        && grep -qxF '    "$NFT" -f "$CONNCAP_INSTALLED" && read_back_table || return 1' "$INSTALL_FILE" \
        && grep -qxF '    clean "$SYSTEMCTL" daemon-reload && read_back_dropin || return 1' "$INSTALL_FILE" \
        && grep -qxF '    mv -T "$staged_conncap" "$CONNCAP_INSTALLED" && mv -T "$staged_dropin" "$DROPIN_FILE" || {' "$INSTALL_FILE" \
        && grep -qxF '    install -o root -g root -m 0644 "$CONNCAP_FILE" "$staged_path" && chmod 0644 "$staged_path"' "$INSTALL_FILE" \
        && ! grep -qE 'ExecStartPre=-|Wants=|Requires=' "$INSTALL_FILE"
}

crowdsec_offline() {
    local dir="$CROWDSEC_CONFIG_DIR"
    [[ "$(sha256sum <"$dir/config.yaml" | cut -d' ' -f1)" == "$CROWDSEC_CONFIG_DIGEST" && "$(sha256sum <"$dir/profiles.yaml" | cut -d' ' -f1)" == "$CROWDSEC_PROFILES_DIGEST" \
        && "$(sha256sum <"$dir/console.yaml" | cut -d' ' -f1)" == "$CROWDSEC_CONSOLE_DIGEST" && "$(sha256sum <"$dir/appsec.yaml" | cut -d' ' -f1)" == "$CROWDSEC_APPSEC_DIGEST" ]] \
        && [[ -z "$(find "$dir" -mindepth 1 ! -name config.yaml ! -name profiles.yaml ! -name console.yaml ! -name appsec.yaml ! -name caddy.yaml ! -name caddy-own.yaml ! -name non-syslog.yaml ! -name hub-baseline.raw ! -name data-files.sha256 ! -name hub-tree.tar ! -path "$dir/LICENSES" ! -path "$dir/LICENSES/CrowdSec-hub-MIT.txt" ! -path "$dir/LICENSES/OWASP-CRS-Apache-2.0.txt" -print)" ]] \
        && [[ -z "$(grep -rE --exclude-dir=LICENSES 'online_client|enroll|capi|forwarded_for_headers: true|0\.0\.0\.0|(^| )decisions:|duration:|enabled: true|share_[a-z_]*: true|log_media: file' "$dir" || true)" ]] \
        && grep -qxF '  log_media: stdout' "$dir/config.yaml" && grep -qxF '    use_forwarded_for_headers: false' "$dir/config.yaml" && grep -qxF '    listen_uri: 172.29.75.11:8081' "$dir/config.yaml" \
        && grep -qxF 'listen_addr: 172.29.75.11:7422' "$dir/appsec.yaml" && grep -qxF 'routines: 2' "$dir/appsec.yaml" && [[ "$(grep -c '^routines:' "$dir/appsec.yaml")" -eq 1 ]] \
        && grep -qF 'AppSec runs 2 routines and needs at least 2 vCPUs' "$COMPOSE_DIR/README.md" \
        && grep -qxF '  enabled: false' "$dir/config.yaml" && grep -qxF '    max_items: 5000' "$dir/config.yaml" \
        && grep -qxF '    max_age: 7d' "$dir/config.yaml" && grep -qxF '  db_path: /var/lib/ostyr-crowdsec-state/db/crowdsec.db' "$dir/config.yaml"
}

readonly CROWDSEC_INIT_FILE="${STATIC_TEST_CROWDSEC_INIT_FILE:-$CONFIG_DIR/crowdsec-init.sh}"
readonly CROWDSEC_HEALTH_FILE="${STATIC_TEST_CROWDSEC_HEALTH_FILE:-$CONFIG_DIR/crowdsec-health.sh}"
readonly KEY_STAND_IN_FILE="${STATIC_TEST_KEY_STAND_IN_FILE:-$CONFIG_DIR/waf-key-stand-in}"
readonly KEY_STAND_IN_TEXT=ostyr-waf-validate-only
readonly CROWDSEC_MODE_FILE="${STATIC_TEST_CROWDSEC_MODE_FILE:-$CONFIG_DIR/crowdsec-mode.yaml}"
readonly CROWDSEC_MODE_BLOCK_FILE="${STATIC_TEST_CROWDSEC_MODE_BLOCK_FILE:-$CONFIG_DIR/crowdsec-mode-block.yaml}"
readonly WAFLOG_KEEP_FILE="${STATIC_TEST_WAFLOG_KEEP_FILE:-$CONFIG_DIR/waflog-keep.sh}"
readonly WAF_LIMITS_FILE="${STATIC_TEST_WAF_LIMITS_FILE:-$COMPOSE_DIR/../../crates/waf/src/limits.rs}"
readonly WAFLOG_KEEP_SUM=f7847c0ad799e4ed18bb781123bc908eb9410f7ce99c97025211c6970b8cc8e0
readonly CROWDSEC_CADDY_OWN_DIGEST=c62001ffb1b2478522be99729e1c961e4bd3b9550898961c71a10b9d7fb99c53
readonly CROWDSEC_CADDY_DIGEST=c301ed1b22e6e9cfca451b331bc6de29a82142cc0b483a061f066ab21021ae43
readonly CROWDSEC_NON_SYSLOG_DIGEST=c4c621846d51818b463cac9d2f6f6cc25fd64506d7b3aa45e4cf286f395425de
readonly CROWDSEC_INIT_SUM=9d5127d935f5b75edefacac7346de85953277ec7aa1b01e311b0fa4354768ce6
readonly CROWDSEC_HEALTH_SUM=1319d4d1679ade4c02d4dd7eb89307933e1651b7503f402c5327fb13579538b1

crowdsec_has() {
    named_service crowdsec | grep -q -- "$1"
}

crowdsecinit_has() {
    named_service crowdsecinit | grep -q -- "$1"
}

crowdsec_is_hardened() {
    crowdsec_has '^    image: ostyr-crowdsec:local$' && crowdsec_has '^    pull_policy: never$' && crowdsec_has '^    restart: unless-stopped$' && crowdsec_has '^    read_only: true$' \
        && crowdsec_has '^    user: 61182:61182$' && crowdsec_has '^    cap_drop: \[ALL\]$' && crowdsec_has '^    security_opt: \["no-new-privileges:true"\]$' \
        && [[ "$(named_service crowdsec | sed -n '/^    depends_on:$/,/^    sysctls:$/p')" == $'    depends_on:\n      crowdsecinit:\n        condition: service_completed_successfully\n      waflogkeep:\n        condition: service_healthy\n      wafownlogkeep:\n        condition: service_healthy\n    group_add: ["61183"]\n    logging:\n      driver: json-file\n      options:\n        max-size: 10m\n        max-file: 3\n    sysctls:' ]] \
        && [[ "$(service_items crowdsec sysctls)" == '      - net.ipv4.ip_forward=0' && "$(service_items crowdsec tmpfs)" == '      - /tmp' ]] \
        && [[ "$(named_service crowdsec | sed -n '/^    volumes:$/,/^    tmpfs:$/p')" == $'    volumes:\n      - ./config/crowdsec-health.sh:/etc/ostyr-crowdsec/health.sh:ro\n      - ./config/crowdsec-mode.yaml:/etc/crowdsec/appsec-configs/ostyr-mode.yaml:ro\n      - type: volume\n        source: crowdsecstate\n        target: /var/lib/ostyr-crowdsec-state/db\n        volume:\n          subpath: db\n      - type: volume\n        source: waflog\n        target: /var/log/caddy\n        read_only: true\n        volume:\n          nocopy: true\n      - type: volume\n        source: wafownlog\n        target: /var/log/caddy-own\n        read_only: true\n        volume:\n          nocopy: true\n    tmpfs:' ]] \
        && [[ "$(named_service crowdsec | sed -n '/^    healthcheck:$/,$p')" == $'    healthcheck:\n      test: ["CMD", "/usr/bin/timeout", "-k", "1", "7", "/etc/ostyr-crowdsec/health.sh"]\n      interval: 30s\n      timeout: 10s\n      retries: 3\n      start_period: 300s\n      start_interval: 5s' ]] \
        && ! crowdsec_has 'cap_add' && ! crowdsec_has '^    secrets:' && ! crowdsec_has '^    ports:' && ! crowdsec_has 'network_mode' && ! crowdsec_has 'extra_hosts' && ! crowdsec_has 'privileged' \
        && ! crowdsec_has 'environment' && ! crowdsec_has 'profiles' && ! crowdsec_has 'command' && ! crowdsec_has '^      default:'
}

crowdsecinit_is_hardened() {
    crowdsecinit_has '^    image: ostyr-crowdsec:local$' && crowdsecinit_has '^    pull_policy: never$' && crowdsecinit_has '^    read_only: true$' && crowdsecinit_has '^    user: 61182:61182$' \
        && crowdsecinit_has '^    cap_drop: \[ALL\]$' && crowdsecinit_has '^    security_opt: \["no-new-privileges:true"\]$' && crowdsecinit_has '^    network_mode: none$' \
        && crowdsecinit_has '^    command: \["/bin/sh", "/etc/ostyr-crowdsec/init.sh"\]$' \
        && [[ "$(service_items crowdsecinit volumes)" == $'      - ./config/crowdsec-init.sh:/etc/ostyr-crowdsec/init.sh:ro\n      - crowdsecstate:/var/lib/ostyr-crowdsec-state\n      - crowdsecownkey:/var/lib/ostyr-crowdsec-state/bouncer-own' && "$(service_items crowdsecinit tmpfs)" == '      - /tmp' ]] \
        && [[ "$(grep -c 'network_mode' "$COMPOSE_FILE")" -eq 3 ]] && [[ -z "$(service_networks crowdsecinit)" ]] \
        && ! crowdsecinit_has 'restart' && ! crowdsecinit_has 'cap_add' && ! crowdsecinit_has '^    secrets:' && ! crowdsecinit_has '^    ports:' && ! crowdsecinit_has '^    networks:' \
        && ! crowdsecinit_has 'environment' && ! crowdsecinit_has 'extra_hosts' && ! crowdsecinit_has 'privileged' && ! crowdsecinit_has 'depends_on' && ! crowdsecinit_has 'profiles'
}

crowdsec_network_is_isolated() {
    [[ "$(service_networks crowdsec)" == $'      waf_cs:\n        ipv4_address: 172.29.75.11' ]] && [[ -z "$(service_networks crowdsecinit)" ]] \
        && [[ "$(sed -n '/^  waf_cs:$/,/^volumes:$/{/^volumes:$/!p}' "$COMPOSE_FILE")" == $'  waf_cs:\n    internal: true\n    ipam:\n      config:\n        - subnet: 172.29.75.0/24\n  waf_status:\n    internal: true\n    ipam:\n      config:\n        - subnet: 172.29.76.0/24' ]] \
        && [[ "$(grep -c 'waf_cs' "$COMPOSE_FILE")" -eq 3 ]] && ! service_has_key crowdsec ports && ! service_has_key crowdsecinit ports \
        && [[ "$(grep -c '172\.29\.75\.' "$COMPOSE_FILE")" -eq 3 ]]
}

bouncer_key_mounts() {
    local waf_mount=$'    volumes:\n      - wafadmin:/var/lib/ostyr-waf-admin\n      - type: volume\n        source: crowdsecstate\n        target: /etc/ostyr-waf/crowdsec\n        read_only: true\n        volume:\n          subpath: bouncer\n      - type: volume\n        source: waflog\n        target: /var/log/caddy\n        volume:\n          nocopy: true\n    tmpfs:'
    [[ "$(named_service waf | sed -n '/^    volumes:$/,/^    tmpfs:$/p')" == "$waf_mount" ]] \
        && [[ "$(grep -c 'crowdsecstate' "$COMPOSE_FILE")" -eq 4 && "$(grep -c 'subpath: bouncer' "$COMPOSE_FILE")" -eq 1 && "$(grep -c 'bouncer' "$COMPOSE_FILE")" -eq 3 ]] \
        && [[ "$(grep -c 'crowdsecownkey' "$COMPOSE_FILE")" -eq 2 && "$(grep -c '^      - crowdsecownkey:/var/lib/ostyr-crowdsec-state/bouncer-own$' "$COMPOSE_FILE")" -eq 1 && "$(grep -c '^  crowdsecownkey: {}$' "$COMPOSE_FILE")" -eq 1 ]] \
        && ! named_service wafapply | grep -q 'crowdsecstate' && grep -qxF '      - ./config/waf-key-stand-in:/etc/ostyr-waf/crowdsec/bouncer.key:ro' <<<"$(named_service wafapply)" \
        && [[ "$(cat "$KEY_STAND_IN_FILE")" == "$KEY_STAND_IN_TEXT" && "$(stat -c %s "$KEY_STAND_IN_FILE")" -eq "${#KEY_STAND_IN_TEXT}" ]] \
        && ! grep -qi -e 'api_key' -e 'CROWDSEC_' "$COMPOSE_FILE" && ! grep -q 'bouncer.key' <<<"$(named_service waf)$(named_service crowdsec)" \
        && [[ "$(named_service waf | sed -n '/^    depends_on:$/,/^    environment:$/p')" == $'    depends_on:\n      crowdsecinit:\n        condition: service_completed_successfully\n      waflogkeep:\n        condition: service_healthy\n    environment:' ]]
}

crowdsec_mode_files_are_pinned() {
    [[ "$(cat "$CROWDSEC_MODE_FILE")" == $'name: ostyr/mode\ndefault_remediation: allow' && "$(cat "$CROWDSEC_MODE_BLOCK_FILE")" == $'name: ostyr/mode\ndefault_remediation: ban' ]] \
        && grep -qxF '  - ostyr/mode' "$CROWDSEC_CONFIG_DIR/appsec.yaml" && [[ "$(tail -n 3 "$CROWDSEC_CONFIG_DIR/appsec.yaml" | head -n 1)" == '  - ostyr/mode' ]] \
        && [[ "$(grep -c 'crowdsec-mode' "$COMPOSE_FILE")" -eq 1 ]]
}

crowdsec_probe_is_pinned() {
    local health="$1" timeout_seconds
    timeout_seconds="$(named_service crowdsec | sed -n 's/^      timeout: \([0-9]*\)s$/\1/p')"
    grep -qxF 'readonly APPSEC_ADDRESS=172.29.75.11' <<<"$health" && grep -qxF 'readonly APPSEC_PORT=7422' <<<"$health" \
        && grep -qxF 'readonly PROBE_SECONDS=4' <<<"$health" && grep -qxF 'readonly PROBE_MAX_BYTES=64' <<<"$health" \
        && grep -qxF "readonly PROBE_REQUEST=\$'GET / HTTP/1.1\\r\\nHost: 172.29.75.11\\r\\nConnection: close\\r\\n\\r\\n'" <<<"$health" \
        && grep -qxF "readonly PROBE_ANSWER=\$'HTTP/1.1 401 Unauthorized\\r'" <<<"$health" \
        && grep -qxF 'exec 3<>"/dev/tcp/$APPSEC_ADDRESS/$APPSEC_PORT"' <<<"$health" && grep -qxF 'echo -n "$PROBE_REQUEST" >&3' <<<"$health" \
        && grep -qxF 'IFS= read -r -t "$PROBE_SECONDS" -n "$PROBE_MAX_BYTES" answer <&3' <<<"$health" && grep -qxF '[ "$answer" = "$PROBE_ANSWER" ]' <<<"$health" \
        && [[ "$(grep -c '/dev/tcp' <<<"$health")" -eq 1 && "$(grep -c 'read ' <<<"$health")" -eq 1 && "$(grep -c 'API-Key\|X-Crowdsec' <<<"$health")" -eq 0 ]] \
        && [[ "$timeout_seconds" -gt 8 ]]
}

crowdsec_scripts_are_pinned() {
    local init health
    init="$(cat "$CROWDSEC_INIT_FILE")"
    health="$(cat "$CROWDSEC_HEALTH_FILE")"
    [[ "$(sha256sum <"$CROWDSEC_INIT_FILE" | cut -d' ' -f1)" == "$CROWDSEC_INIT_SUM" && "$(sha256sum <"$CROWDSEC_HEALTH_FILE" | cut -d' ' -f1)" == "$CROWDSEC_HEALTH_SUM" ]] \
        && grep -qxF 'umask 0277' <<<"$init" && grep -qxF '        cscli bouncers add "$1" -o raw >"$2.new"' <<<"$init" && grep -qxF '        chmod 0440 "$2.new"' <<<"$init" \
        && [[ "$(grep '^ensure_bouncer ' <<<"$init")" == $'ensure_bouncer caddy "$STATE/bouncer/bouncer.key" "remove the volume crowdsecstate to start again"\nensure_bouncer caddy-own "$STATE/bouncer-own/bouncer.key" "remove the volumes crowdsecstate and crowdsecownkey to start again"' ]] \
        && [[ "$(grep -c 'bouncer-own' <<<"$init")" -eq 1 && "$(grep -c 'bouncer/bouncer.key' <<<"$init")" -eq 1 ]] \
        && [[ "$(grep -c 'cscli bouncers add' <<<"$init")" -eq 1 && "$(grep -c 'machines add --auto 2>&1 >/dev/null' <<<"$init")" -eq 1 ]] \
        && grep -qF 'refusing to register it again' <<<"$init" && ! grep -q -e 'echo.*KEY' -e 'cat "\$KEY' -e '--key' -e 'printf' -e 'set -x' <<<"$init" \
        && [[ "$(sed -n '2p' "$CROWDSEC_HEALTH_FILE")" == 'exec >/dev/null 2>&1' ]] && ! grep -q -e 'bouncer.key' -e 'bouncers add' -e 'cat ' -e 'set -x' <<<"$health" \
        && grep -qxF '[ "$age" -le "$MAX_PULL_AGE_SECONDS" ]' <<<"$health" && grep -qxF 'readonly MAX_PULL_AGE_SECONDS=120' <<<"$health" \
        && crowdsec_probe_is_pinned "$health"
}

waflogkeep_has() {
    named_service waflogkeep | grep -q -- "$1"
}

waflogkeep_is_hardened() {
    waflogkeep_has '^    image: ostyr-crowdsec:local$' && waflogkeep_has '^    pull_policy: never$' && waflogkeep_has '^    restart: unless-stopped$' && waflogkeep_has '^    read_only: true$' && waflogkeep_has '^    user: 61183:61183$' \
        && waflogkeep_has '^    cap_drop: \[ALL\]$' && waflogkeep_has '^    security_opt: \["no-new-privileges:true"\]$' && waflogkeep_has '^    network_mode: none$' \
        && waflogkeep_has '^    command: \["/bin/sh", "/etc/ostyr-waf/log-keep.sh"\]$' \
        && [[ "$(named_service waflogkeep | sed -n '/^    volumes:$/,$p')" == $'    volumes:\n      - ./config/waflog-keep.sh:/etc/ostyr-waf/log-keep.sh:ro\n      - type: volume\n        source: waflog\n        target: /var/log/caddy\n        volume:\n          nocopy: true\n    healthcheck:\n      test: ["CMD", "/usr/bin/test", "-f", "/var/log/caddy/access.log"]\n      interval: 30s\n      timeout: 3s\n      retries: 3\n      start_period: 300s\n      start_interval: 5s' ]] \
        && [[ -z "$(service_networks waflogkeep)" ]] && [[ "$(sha256sum <"$WAFLOG_KEEP_FILE" | cut -d' ' -f1)" == "$WAFLOG_KEEP_SUM" ]] \
        && [[ "$(cat "$WAFLOG_KEEP_FILE")" == $'#!/bin/sh\nset -eu\numask 0137\nreadonly LOG=/var/log/caddy/access.log\n: >>"$LOG"\ntrap \'exit 0\' TERM INT\nwhile :; do\n    sleep 3600 &\n    wait "$!"\ndone' ]] \
        && ! waflogkeep_has 'cap_add' && ! waflogkeep_has '^    secrets:' && ! waflogkeep_has '^    ports:' && ! waflogkeep_has '^    networks:' \
        && ! waflogkeep_has 'environment' && ! waflogkeep_has 'extra_hosts' && ! waflogkeep_has 'privileged' && ! waflogkeep_has 'depends_on' && ! waflogkeep_has 'profiles' && ! waflogkeep_has 'tmpfs'
}

wafownlogkeep_is_hardened() {
    [[ "$(named_service wafownlogkeep)" == "$(named_service waflogkeep | sed -e 's/waflogkeep/wafownlogkeep/g' -e 's/^        source: waflog$/        source: wafownlog/')" ]] \
        && [[ "$(named_service wafownlogkeep | grep -c '^        source: wafownlog$')" -eq 1 ]] && [[ "$(named_service wafownlogkeep | grep -c 'waflog$')" -eq 0 ]] \
        && ! named_service wafownlogkeep | grep -q -e 'profiles' -e 'ports' -e 'networks'
}

waflog_is_pinned() {
    local members="" name logging=$'    logging:\n      driver: json-file\n      options:\n        max-size: 10m\n        max-file: 3\n    ports:'
    for name in $(compose_service_names); do
        if named_service "$name" | grep -q 'waflog'; then
            members+="$name "
        fi
    done
    [[ "$members" == 'crowdsec waf waflogkeep wafownlogkeep ' && "$(grep -c '^        source: waflog$' "$COMPOSE_FILE")" -eq 3 && "$(grep -c '^  waflog:$' "$COMPOSE_FILE")" -eq 1 ]] \
        && [[ "$(named_service waf | sed -n '/^    logging:$/,/^    ports:$/p')" == "$logging" ]] \
        && [[ "$(named_service crowdsec | sed -n '/^    logging:$/,/^    sysctls:$/p')" == $'    logging:\n      driver: json-file\n      options:\n        max-size: 10m\n        max-file: 3\n    sysctls:' ]] \
        && [[ "$(grep -c 'group_add' "$COMPOSE_FILE")" -eq 1 && "$(grep -c '^    group_add: \["61183"\]$' "$COMPOSE_FILE")" -eq 1 ]] \
        && [[ "$(grep -c 'waflog-keep' "$COMPOSE_FILE")" -eq 2 && "$(grep -c '/var/log/caddy' "$COMPOSE_FILE")" -eq 8 ]] && wafownlog_is_pinned
}

wafownlog_is_pinned() {
    local members="" name
    for name in $(compose_service_names); do
        if named_service "$name" | grep -q 'wafownlog'; then
            members+="$name "
        fi
    done
    [[ "$members" == 'crowdsec wafownlogkeep ' && "$(grep -c '^        source: wafownlog$' "$COMPOSE_FILE")" -eq 2 && "$(grep -c '^  wafownlog:$' "$COMPOSE_FILE")" -eq 1 ]] \
        && [[ "$(sed -n '/^  wafownlog:$/,/^secrets:$/p' "$COMPOSE_FILE" | head -n 7)" == $'  wafownlog:\n    driver: local\n    driver_opts:\n      type: tmpfs\n      device: tmpfs\n      o: size=40m,uid=61183,gid=61183,mode=0750\nsecrets:' ]] \
        && [[ "$(named_service crowdsec | grep -c 'source: wafownlog$')" -eq 1 && "$(named_service crowdsec | grep -c 'target: /var/log/caddy-own$')" -eq 1 ]] \
        && [[ "$(named_service crowdsec | sed -n '/source: wafownlog$/,/nocopy: true$/p')" == $'        source: wafownlog\n        target: /var/log/caddy-own\n        read_only: true\n        volume:\n          nocopy: true' ]] \
        && wafownlogkeep_is_hardened
}

crowdsec_reads_the_access_log() {
    local dir="$CROWDSEC_CONFIG_DIR" logged_path
    logged_path="$(sed -n 's/^pub const ACCESS_LOG_FILE: &str = "\(.*\)";$/\1/p' "$WAF_LIMITS_FILE")"
    [[ -n "$logged_path" && "$(cat "$dir/caddy.yaml")" == $'source: file\nfilenames:\n  - '"$logged_path"$'\nlabels:\n  type: caddy' ]] \
        && [[ "$(cat "$dir/caddy-own.yaml")" == $'source: file\nfilenames:\n  - /var/log/caddy-own/access.log\nlabels:\n  type: caddy-own' && "$(dirname "$logged_path")-own/$(basename "$logged_path")" == /var/log/caddy-own/access.log ]] \
        && [[ "$(sha256sum <"$dir/caddy-own.yaml" | cut -d' ' -f1)" == "$CROWDSEC_CADDY_OWN_DIGEST" ]] \
        && [[ "$(sha256sum <"$dir/caddy.yaml" | cut -d' ' -f1)" == "$CROWDSEC_CADDY_DIGEST" && "$(sha256sum <"$dir/non-syslog.yaml" | cut -d' ' -f1)" == "$CROWDSEC_NON_SYSLOG_DIGEST" ]] \
        && [[ "$(cat "$dir/non-syslog.yaml")" == $'filter: "evt.Line.Labels.type in [\'caddy\', \'caddy-own\']"\nonsuccess: next_stage\nname: ostyr/non-syslog\ndescription: "Set the program of a Caddy access line from the acquisition label"\nstatics:\n  - parsed: message\n    expression: evt.Line.Raw\n  - parsed: program\n    expression: evt.Line.Labels.type' ]] \
        && grep -qxF 'COPY --chown=0:0 config/appsec.yaml config/caddy.yaml config/caddy-own.yaml /etc/crowdsec/acquis.d/' "$CROWDSEC_DOCKERFILE" \
        && grep -qF 'install -d -m 0750 -o 61182 -g 61183 /var/lib/ostyr-crowdsec-state/bouncer-own && chmod 2750 /var/lib/ostyr-crowdsec-state/bouncer-own' "$CROWDSEC_DOCKERFILE" \
        && grep -qxF 'COPY --chown=0:0 config/non-syslog.yaml /etc/crowdsec/parsers/s00-raw/non-syslog.yaml' "$CROWDSEC_DOCKERFILE" \
        && [[ "$(grep -c 'crowdsecurity/caddy$' "$CROWDSEC_DOCKERFILE")" -eq 1 ]] && ! grep -qi 'whitelist' "$CROWDSEC_DOCKERFILE" && ! grep -qi 'whitelist' "$CROWDSEC_BASELINE_FILE" \
        && grep -qxF 'crowdsecurity/caddy-logs,enabled,1.1,Parse caddy logs,parsers' "$CROWDSEC_BASELINE_FILE" && grep -qxF 'crowdsecurity/http-dos,enabled,0.3,,collections' "$CROWDSEC_BASELINE_FILE" \
        && grep -qF 'ostyr/non-syslog' "$dir/non-syslog.yaml" && grep -qxF '    cp "$COMPOSE_DIR"/config/crowdsec/*.yaml "$OUT_DIR/crowdsec/config/"' "$BUILD_FILE" \
        && grep -qxF '    cp "$COMPOSE_DIR/config/crowdsec/hub-baseline.raw" "$OUT_DIR/crowdsec/hub-baseline.raw"' "$BUILD_FILE"
}

grc_files_are_pinned() {
    local module_tenant expected
    module_tenant="$(sed -n 's/^tenant: //p' "$CONFIG_DIR/module.yaml")"
    expected="$(printf '%s\n' "tenant: $module_tenant" 'pg_settings: /etc/ostyr/grc-pg.yaml' 'audit_file: /var/lib/ostyr-grc/audit.log' 'indicators_dir: /var/lib/ostyr-grc/indicators' \
        'manual_file: /etc/ostyr/grc-manual.yaml' 'frameworks: [builtin:nis2]' 'interval_seconds: 3600' 'max_reports: 1000' 'heartbeat_file: /run/ostyr-heartbeat/grc')"
    [[ -n "$module_tenant" && "$(cat "$CONFIG_DIR/grc.yaml")" == "$expected" ]] \
        && [[ "$(cat "$CONFIG_DIR/grc-pg.yaml")" == "$(printf '%s\n' 'host: postgres' 'database: ostyr' 'user: ostyr_service' 'password_file: /run/secrets/grc_pg_password' \
            'ca_file: /run/secrets/pg_ca' 'connect_timeout_secs: 5' 'statement_timeout_secs: 10')" ]] \
        && [[ "$(cat "$CONFIG_DIR/grc-manual.yaml")" == 'evidence: []' ]]
}

attackpaths_files_are_pinned() {
    local module_tenant expected
    module_tenant="$(sed -n 's/^tenant: //p' "$CONFIG_DIR/module.yaml")"
    expected="$(printf '%s\n' 'pg_settings: /etc/ostyr/attack-paths-pg.yaml' 'audit_file: /var/lib/ostyr-attack-paths/audit.log' 'tenants:' "  - tenant: $module_tenant" \
        "    snapshot_file: /var/lib/ostyr-attack-paths/$module_tenant/snapshot.json" '    tags_file: /etc/ostyr/attack-paths-tags.yaml' 'interval_seconds: 3600' \
        'deadline_seconds: 10' 'max_depth: 8' 'max_paths: 10000' 'heartbeat_file: /run/ostyr-heartbeat/attackpaths')"
    [[ -n "$module_tenant" && "$(cat "$CONFIG_DIR/attack-paths.yaml")" == "$expected" ]] \
        && [[ "$(cat "$CONFIG_DIR/attack-paths-pg.yaml")" == "$(printf '%s\n' 'host: postgres' 'database: ostyr' 'user: ostyr_service' 'password_file: /run/secrets/attack_paths_pg_password' \
            'ca_file: /run/secrets/pg_ca' 'connect_timeout_secs: 5' 'statement_timeout_secs: 10')" ]]
}

grc_and_attackpaths_settings_are_pinned() {
    grc_files_are_pinned && attackpaths_files_are_pinned
}

readonly TAGS_TRAILER_BYTES=82

attackpaths_tags_file_is_the_sealed_empty_file() {
    local file="$CONFIG_DIR/attack-paths-tags.yaml"
    [[ "$(wc -c <"$file")" -eq "$TAGS_TRAILER_BYTES" && "$(tail -n 1 "$file")" == "complete: sha256:$(head -n -1 "$file" | sha256sum | cut -d' ' -f1)" ]] \
        && [[ "$(head -n -1 "$file" | wc -c)" -eq 0 ]]
}

grc_and_attackpaths_files_are_plain_ascii() {
    local name
    for name in grc.yaml grc-pg.yaml grc-manual.yaml attack-paths.yaml attack-paths-pg.yaml attack-paths-tags.yaml; do
        [[ -f "$CONFIG_DIR/$name" ]] && ! LC_ALL=C grep -q -e '[^ -~]' -e '[!&*|>%@`]' "$CONFIG_DIR/$name" || return 1
    done
}

init_makes_the_grc_and_attackpaths_secrets() {
    grep -qx 'readonly GRC_UID=65523' "$CH_INIT_FILE" && grep -qx 'readonly ATTACK_PATHS_UID=65522' "$CH_INIT_FILE" \
        && grep -qF 'grc_pg_password) printf '"'"'%s:%s'"'"' "$GRC_UID" "$GRC_UID" ;;' "$CH_INIT_FILE" \
        && grep -qF 'attack_paths_pg_password) printf '"'"'%s:%s'"'"' "$ATTACK_PATHS_UID" "$ATTACK_PATHS_UID" ;;' "$CH_INIT_FILE" \
        && grep -qF '| certs_pg_password | grc_pg_password | attack_paths_pg_password | hunt_pg_password | hunt_clickhouse_password | oncall_pg_password | oncall_discord_webhook | synthetic_pg_password | statuspage_pg_password | sla_pg_password | sla_clickhouse_password | vuln_pg_password | vuln_clickhouse_password) printf '"'"'400'"'"' ;;' "$CH_INIT_FILE" \
        && grep -qx 'make_copy_file grc_pg_password pg_service_password' "$CH_INIT_FILE" && grep -qx 'make_copy_file attack_paths_pg_password pg_service_password' "$CH_INIT_FILE"
}

build_makes_the_grc_and_attackpaths_state_private() {
    grep -qx 'mkdir -p "\$OUT_DIR/grc-state/indicators" "\$OUT_DIR/attack-paths-state/default"' "$BUILD_FILE" \
        && grep -qx 'chmod 0700 "\$OUT_DIR/grc-state" "\$OUT_DIR/grc-state/indicators" "\$OUT_DIR/attack-paths-state" "\$OUT_DIR/attack-paths-state/default"' "$BUILD_FILE" \
        && grep -qx 'chmod 0600 "\$OUT_DIR/grc-state/.keep" "\$OUT_DIR/grc-state/indicators/.keep" "\$OUT_DIR/attack-paths-state/.keep" "\$OUT_DIR/attack-paths-state/default/.keep"' "$BUILD_FILE" \
        && grep -qx 'COPY --chown=65523:65523 grc-state/ /var/lib/ostyr-grc/' "$DOCKERFILE" && grep -qx 'COPY --chown=65522:65522 attack-paths-state/ /var/lib/ostyr-attack-paths/' "$DOCKERFILE"
}

hunt_is_hardened() {
    local block
    block="$(named_service hunt)"
    consumer_is_hardened hunt 65521 'pg_ca, hunt_pg_password, hunt_clickhouse_password' '"/usr/local/bin/ostyr-hunt", "/etc/ostyr/hunt.yaml"' huntstate:/var/lib/ostyr-hunt \
        && [[ "$(grep -A1 -x '      postgres:' <<<"$block" | tail -n 1)" == '        condition: service_healthy' ]] \
        && [[ "$(grep -A1 -x '      clickhouse:' <<<"$block" | tail -n 1)" == '        condition: service_healthy' ]] \
        && [[ "$(grep -A1 -x '      chschema:' <<<"$block" | tail -n 1)" == '        condition: service_completed_successfully' ]] \
        && ! grep -q -e '_key' -e clickhouse_reader -e clickhouse_ingest -e clickhouse_metrics -e clickhouse_events -e clickhouse_users -e nats_ -e certs_ -e grc_ -e attack_paths -e oncall_ \
            -e metricalerts -e detection_ -e playbooks_ -e pg_service_password -e '[ []pg_password' <<<"$block"
}

oncall_secret_block() {
    named_service oncall | awk '/^    secrets:$/ {inside = 1; print; next} inside && /^      / {print; next} {inside = 0}'
}

oncall_is_hardened() {
    local block expected
    block="$(named_service oncall)"
    expected="$(printf '%s\n' '    secrets:' '      - pg_ca' '      - oncall_pg_password' '      - source: oncall_discord_webhook' '        target: /run/secrets/oncall-channels/discord')"
    consumer_is_hardened oncall 65520 '' '"/usr/local/bin/ostyr-oncall", "/etc/ostyr/oncall.yaml"' oncallstate:/var/lib/ostyr-oncall \
        && [[ "$(oncall_secret_block)" == "$expected" ]] \
        && [[ "$(grep -c 'oncall_discord_webhook' <<<"$block")" -eq 1 ]] \
        && [[ "$(grep -c 'oncall_discord_webhook' "$COMPOSE_FILE")" -eq 3 ]] \
        && [[ "$(grep -c '/run/secrets/oncall-channels' "$COMPOSE_FILE")" -eq 1 ]] \
        && [[ "$(grep -A1 -x '      postgres:' <<<"$block" | tail -n 1)" == '        condition: service_healthy' ]] \
        && ! grep -q -e '_key' -e clickhouse_ -e nats_ -e certs_ -e grc_ -e attack_paths -e hunt_ -e metricalerts -e detection_ -e playbooks_ -e pg_service_password -e '[ []pg_password' <<<"$block"
}

readonly HUNT_STATEMENTS_PER_ROUND=2
readonly HUNT_ROLLBACK_SECONDS=10
readonly HUNT_CLIENT_MARGIN_SECONDS=5
readonly MILLIS_PER_SECOND=1000

hunt_stop_grace_is_the_stop_bound() {
    local connect statement timeout_ms run bound expected
    connect="$(setting_number "$CONFIG_DIR/hunt-pg.yaml" connect_timeout_secs)" && statement="$(setting_number "$CONFIG_DIR/hunt-pg.yaml" statement_timeout_secs)" \
        && timeout_ms="$(setting_number "$CONFIG_DIR/hunt-ch.yaml" timeout_ms)" || return 1
    run=$((timeout_ms / MILLIS_PER_SECOND))
    bound=$((connect + HUNT_STATEMENTS_PER_ROUND * statement + HUNT_CLIENT_MARGIN_SECONDS + HUNT_ROLLBACK_SECONDS + HUNT_CLIENT_MARGIN_SECONDS))
    [[ "$run" -le "$bound" ]] || bound="$run"
    expected=$((bound + STOP_MARGIN_SECONDS))
    [[ "$(stop_grace_seconds hunt)" == "$expected" ]]
}

oncall_stop_grace_is_the_statement_bound() {
    local statement
    statement="$(setting_number "$CONFIG_DIR/oncall-pg.yaml" statement_timeout_secs)" || return 1
    [[ "$(stop_grace_seconds oncall)" == "$((statement + STOP_MARGIN_SECONDS))" ]]
}

detection_stop_grace_is_the_statement_bound() {
    local statement
    statement="$(bus_number "$CONFIG_DIR/detection.yaml" statement_timeout_secs "$DEFAULT_STATEMENT_SECONDS")" || return 1
    [[ "$(stop_grace_seconds detection)" == "$((statement + STOP_MARGIN_SECONDS))" ]]
}

hunt_files_are_pinned() {
    local module_tenant expected
    module_tenant="$(sed -n 's/^tenant: //p' "$CONFIG_DIR/module.yaml")"
    expected="$(printf '%s\n' 'pg_settings: /etc/ostyr/hunt-pg.yaml' 'clickhouse_settings: /etc/ostyr/hunt-ch.yaml' 'packs_dir: /etc/ostyr/hunt-packs' \
        'audit_file: /var/lib/ostyr-hunt/audit.log' "tenants: [$module_tenant]" 'tick_seconds: 60' 'grace_seconds: 300' 'heartbeat_file: /run/ostyr-heartbeat/hunt')"
    [[ -n "$module_tenant" && "$module_tenant" == "$(sed -n 's/^readonly EVENTS_TENANT=//p' "$CH_INIT_FILE")" && "$(cat "$CONFIG_DIR/hunt.yaml")" == "$expected" ]] \
        && [[ "$(cat "$CONFIG_DIR/hunt-pg.yaml")" == "$(printf '%s\n' 'host: postgres' 'database: ostyr' 'user: ostyr_service' 'password_file: /run/secrets/hunt_pg_password' \
            'ca_file: /run/secrets/pg_ca' 'connect_timeout_secs: 5' 'statement_timeout_secs: 10')" ]] \
        && [[ "$(cat "$CONFIG_DIR/hunt-ch.yaml")" == "$(printf '%s\n' 'url: "https://clickhouse:8443"' 'user: events' 'password_file: /run/secrets/hunt_clickhouse_password' \
            'ca_file: /run/secrets/pg_ca' 'timeout_ms: 65000' 'database: ostyr')" ]]
}

oncall_files_are_pinned() {
    local module_tenant expected
    module_tenant="$(sed -n 's/^tenant: //p' "$CONFIG_DIR/module.yaml")"
    expected="$(printf '%s\n' 'pg_settings: /etc/ostyr/oncall-pg.yaml' 'label: compose' 'audit_file: /var/lib/ostyr-oncall/audit.log' 'heartbeat_file: /run/ostyr-heartbeat/oncall' \
        'language: en' 'meanings_file: /etc/ostyr/alert-meanings.yaml' 'source:' "  tenants: [$module_tenant]" \
        '  max_per_poll: 100' '  interval_seconds: 10' '  severity_map:' '    informational: info' '    low: info' '    medium: ticket' '    high: page' '    critical: page-now' \
        'notify:' '  enabled: false' '  channels_dir: /etc/ostyr/oncall-channels' '  channels: [discord.yaml]' '  send_names: [page, page-now]' '  max_per_round: 5' '  max_attempts: 3' \
        '  transport:' '    timeout_millis: 2000' '    secret_dirs:' "      $module_tenant: /run/secrets/oncall-channels")"
    [[ -n "$module_tenant" && "$(sed -e 's/^  enabled: true$/  enabled: false/' -e 's/^language: fr$/language: en/' -e '/^public_url: https:\/\/[a-z0-9.-]*:9443$/d' "$CONFIG_DIR/oncall.yaml")" == "$expected" ]] \
        && [[ "$(cat "$CONFIG_DIR/oncall-pg.yaml")" == "$(printf '%s\n' 'host: postgres' 'database: ostyr' 'user: ostyr_service' 'password_file: /run/secrets/oncall_pg_password' \
            'ca_file: /run/secrets/pg_ca' 'connect_timeout_secs: 5' 'statement_timeout_secs: 10')" ]]
}

oncall_notify_ships_disabled() {
    [[ "$(grep -c '^  enabled: ' "$CONFIG_DIR/oncall.yaml")" -eq 1 ]] && grep -qx '  enabled: false' "$CONFIG_DIR/oncall.yaml"
}

oncall_enabled_needs_the_secret() {
    ! grep -qx '  enabled: true' "$CONFIG_DIR/oncall.yaml" \
        || { named_service oncall | grep -qx '      - source: oncall_discord_webhook' && grep -qx '    file: ./secrets/oncall_discord_webhook' "$COMPOSE_FILE"; }
}

oncall_discord_channel_is_pinned() {
    local module_tenant
    module_tenant="$(sed -n 's/^tenant: //p' "$CONFIG_DIR/module.yaml")"
    [[ -n "$module_tenant" && "$(cat "$CONFIG_DIR/oncall-channels/discord.yaml")" == "$(printf '%s\n' 'name: discord' "tenant: $module_tenant" 'kind: discord' \
        'target: https://discord.com/api/webhooks' 'secret_file: discord')" ]] \
        && [[ "$(find "$CONFIG_DIR/oncall-channels" -mindepth 1 | wc -l)" -eq 1 ]]
}

oncall_secret_is_outside_config() {
    ! find "$CONFIG_DIR" -iname '*webhook*' | grep -q . && ! grep -rqiE 'token|secret:|[0-9]{6,}/[A-Za-z0-9_-]{20,}' "$CONFIG_DIR/oncall-channels"
}

init_handles_the_discord_webhook() {
    local work outcome=0 bad token129 token128 id33
    local -a bads
    token128="$(printf 'a%.0s' {1..128})"
    token129="${token128}a"
    id33="$(printf '1%.0s' {1..33})"
    bads=('https://discord.com/api/webhooks/1234/abcd-EFGH' '1234/abcd/efgh' '1234 /abcd' $'1234/abcd\n' '../1234/abcd' '1234/..' "1234/$token129" "$id33/abcd" '/abcd' '1234/' 'abcd/abcd')
    mkdir -p "$COMPOSE_DIR/../../target"
    work="$(mktemp -d "$COMPOSE_DIR/../../target/webhook.XXXXXX")"
    cp "$CH_INIT_FILE" "$work/init.sh"
    mkdir "$work/refused" "$work/ok"
    cp "$CH_INIT_FILE" "$work/refused/init.sh"
    cp "$CH_INIT_FILE" "$work/ok/init.sh"
    for bad in "${bads[@]}"; do
        ! DISCORD_WEBHOOK="$bad" bash "$work/refused/init.sh" webhook.example >"$work/refused.log" 2>&1 || outcome=1
        grep -qF '<id>/<token>' "$work/refused.log" || outcome=1
        ! grep -qF -e "${bad:0:6}" "$work/refused.log" || outcome=1
        [[ ! -e "$work/refused/secrets" ]] || outcome=1
    done
    DISCORD_WEBHOOK="1234/$token128" bash "$work/ok/init.sh" webhook.example >"$work/ok.log" 2>&1 || outcome=1
    [[ "$(stat -c %u:%g:%a:%s "$work/ok/secrets/oncall_discord_webhook")" == "65520:65520:400:133" ]] || outcome=1
    [[ "$(cat "$work/ok/secrets/oncall_discord_webhook")" == "1234/$token128" ]] || outcome=1
    ! grep -qF "$token128" "$work/ok.log" || outcome=1
    bash "$work/ok/init.sh" webhook.example >"$work/ok.log" 2>&1 || outcome=1
    [[ "$(cat "$work/ok/secrets/oncall_discord_webhook")" == "1234/$token128" ]] || outcome=1
    DISCORD_WEBHOOK=5678/new-TOKEN_1 bash "$work/ok/init.sh" webhook.example >"$work/ok.log" 2>&1 || outcome=1
    [[ "$(stat -c %u:%g:%a:%h "$work/ok/secrets/oncall_discord_webhook")" == "65520:65520:400:1" && "$(cat "$work/ok/secrets/oncall_discord_webhook")" == "5678/new-TOKEN_1" ]] || outcome=1
    bash "$work/refused/init.sh" webhook.example >"$work/empty.log" 2>&1 || outcome=1
    [[ "$(stat -c %u:%g:%a:%s "$work/refused/secrets/oncall_discord_webhook")" == "65520:65520:400:0" ]] || outcome=1
    rm -rf "$work"
    [[ "$outcome" -eq 0 ]]
}

hunt_and_oncall_settings_are_pinned() {
    hunt_files_are_pinned && oncall_files_are_pinned
}

hunt_timeout_covers_the_largest_pack_cost() {
    local timeout_ms largest
    timeout_ms="$(setting_number "$CONFIG_DIR/hunt-ch.yaml" timeout_ms)" || return 1
    largest="$(sed -n 's/^      max_seconds: \([0-9][0-9]*\)$/\1/p' "$CONFIG_DIR"/hunt-packs/*.yaml | sort -n | tail -n 1)"
    [[ -n "$largest" && "$timeout_ms" -ge $((largest * MILLIS_PER_SECOND + HUNT_CLIENT_MARGIN_SECONDS * MILLIS_PER_SECOND)) ]]
}

hunt_packs_are_the_shipped_examples() {
    local examples="$COMPOSE_DIR/../../crates/hunt-packs/examples/packs" name
    for name in clickhouse-rare-parent-child.yaml clickhouse-beaconing.yaml; do
        cmp -s "$examples/$name" "$CONFIG_DIR/hunt-packs/$name" || return 1
    done
    [[ "$(find "$CONFIG_DIR/hunt-packs" -mindepth 1 | wc -l)" -eq 2 ]]
}

hunt_and_oncall_files_are_plain_ascii() {
    local name
    for name in hunt.yaml hunt-pg.yaml hunt-ch.yaml oncall.yaml oncall-pg.yaml oncall-channels/discord.yaml; do
        [[ -f "$CONFIG_DIR/$name" ]] && ! LC_ALL=C grep -q -e '[^ -~]' -e '[!&*|>%@`]' "$CONFIG_DIR/$name" || return 1
    done
}

init_makes_the_hunt_and_oncall_secrets() {
    grep -qx 'readonly HUNT_UID=65521' "$CH_INIT_FILE" && grep -qx 'readonly ONCALL_UID=65520' "$CH_INIT_FILE" \
        && grep -qF 'hunt_pg_password | hunt_clickhouse_password) printf '"'"'%s:%s'"'"' "$HUNT_UID" "$HUNT_UID" ;;' "$CH_INIT_FILE" \
        && grep -qF 'oncall_pg_password | oncall_discord_webhook) printf '"'"'%s:%s'"'"' "$ONCALL_UID" "$ONCALL_UID" ;;' "$CH_INIT_FILE" \
        && grep -qF '| attack_paths_pg_password | hunt_pg_password | hunt_clickhouse_password | oncall_pg_password | oncall_discord_webhook | synthetic_pg_password | statuspage_pg_password | sla_pg_password | sla_clickhouse_password | vuln_pg_password | vuln_clickhouse_password) printf '"'"'400'"'"' ;;' "$CH_INIT_FILE" \
        && grep -qx 'make_copy_file hunt_pg_password pg_service_password' "$CH_INIT_FILE" && grep -qx 'make_copy_file hunt_clickhouse_password clickhouse_events_password' "$CH_INIT_FILE" \
        && grep -qx 'make_copy_file oncall_pg_password pg_service_password' "$CH_INIT_FILE"
}

build_makes_the_hunt_and_oncall_state_private() {
    grep -qx 'mkdir -p "\$OUT_DIR/hunt-state" "\$OUT_DIR/oncall-state"' "$BUILD_FILE" && grep -qx 'chmod 0700 "\$OUT_DIR/hunt-state" "\$OUT_DIR/oncall-state"' "$BUILD_FILE" \
        && grep -qx 'chmod 0600 "\$OUT_DIR/hunt-state/.keep" "\$OUT_DIR/oncall-state/.keep"' "$BUILD_FILE" \
        && grep -qx 'COPY --chown=65521:65521 hunt-state/ /var/lib/ostyr-hunt/' "$DOCKERFILE" && grep -qx 'COPY --chown=65520:65520 oncall-state/ /var/lib/ostyr-oncall/' "$DOCKERFILE"
}

certs_secret_block() {
    named_service certs | awk '/^    secrets:$/ {inside = 1; print; next} inside && /^      / {print; next} {inside = 0}'
}

certs_is_hardened() {
    local block expected
    block="$(named_service certs)"
    expected="$(printf '%s\n' '    secrets:' '      - certs_pg_password' '      - source: api_tls_cert' '        target: /srv/certs/api_tls.crt' '      - source: gateway_tls_cert' '        target: /srv/certs/gateway_tls.crt' '      - source: nats_server_cert' '        target: /srv/certs/nats_server.crt' '      - source: clickhouse_server_cert' '        target: /srv/certs/clickhouse_server.crt' '      - source: pg_server_cert' '        target: /srv/certs/pg_server.crt' '      - source: zitadel_tls_cert' '        target: /srv/certs/zitadel_server.crt' '      - source: pg_ca' '        target: /srv/certs/pg_ca.crt' '      - source: agent_ca' '        target: /srv/certs/agent_ca.crt')"
    grep -qx '    read_only: true' <<<"$block" && grep -qx '    cap_drop: \[ALL\]' <<<"$block" && grep -qF 'no-new-privileges:true' <<<"$block" \
        && grep -qx '    user: 65524:65524' <<<"$block" && grep -qx '    image: ostyr-platform:local' <<<"$block" \
        && grep -qxF '    command: ["/usr/local/bin/ostyr-certs", "/etc/ostyr/certs.yaml"]' <<<"$block" \
        && [[ "$(certs_secret_block)" == "$expected" ]] \
        && [[ "$(service_items certs volumes)" == '      - ./config:/etc/ostyr:ro'$'\n''      - certsstate:/var/lib/ostyr-certs' ]] \
        && [[ "$(grep -c '^ *- source:' "$COMPOSE_FILE")" -eq $(($(grep -c '^      - source:' <<<"$block") + $(grep -c '^      - source:' <<<"$(named_service oncall)"))) ]] \
        && ! grep -q -e '^    ports:' -e 'cap_add' -e 'network_mode' -e '_key' -e 'nats_conf' -e 'nats_admin' -e 'nats_gateway' -e 'clickhouse_users' \
            -e 'store_key' -e 'pg_service_password' -e '[ ]pg_password' -e 'zitadel_masterkey' -e 'zitadel_db' -e 'zitadel_login_token' <<<"$block"
}

certs_file_uses_only_its_inputs() {
    ! grep -h -o '/run/secrets/[a-z_.]*' "$CONFIG_DIR"/certs*.yaml | grep -v -x /run/secrets/certs_pg_password \
        && ! grep -h -o '/var/lib/[a-z-]*' "$CONFIG_DIR"/certs*.yaml | grep -v -x /var/lib/ostyr-certs \
        && ! grep -h -o '/srv/[A-Za-z_./]*' "$CONFIG_DIR"/certs*.yaml | grep -v -x -e /srv/certs -e /srv/certs/pg_ca.crt \
        && grep -qx 'roots: \[/srv/certs\]' "$CONFIG_DIR/certs.yaml" && [[ "$(sed -n 's/^tenant: //p' "$CONFIG_DIR/certs.yaml")" == "$(sed -n 's/^tenant: //p' "$CONFIG_DIR/module.yaml")" ]] \
        && grep -qx 'password_file: /run/secrets/certs_pg_password' "$CONFIG_DIR/certs-pg.yaml" && grep -qx 'ca_file: /srv/certs/pg_ca.crt' "$CONFIG_DIR/certs-pg.yaml"
}

init_makes_the_certs_secret() {
    grep -qx 'readonly CERTS_UID=65524' "$CH_INIT_FILE" && grep -qF 'certs_pg_password) printf '"'"'%s:%s'"'"' "$CERTS_UID" "$CERTS_UID" ;;' "$CH_INIT_FILE" \
        && grep -qF '| nats_init_password | certs_pg_password | grc_pg_password | attack_paths_pg_password | hunt_pg_password | hunt_clickhouse_password | oncall_pg_password | oncall_discord_webhook | synthetic_pg_password | statuspage_pg_password | sla_pg_password | sla_clickhouse_password | vuln_pg_password | vuln_clickhouse_password) printf' "$CH_INIT_FILE" && grep -qx 'make_copy_file certs_pg_password pg_service_password' "$CH_INIT_FILE"
}

detection_file_uses_only_its_secrets() {
    ! grep -h -o '/run/secrets/[a-z_.]*' "$CONFIG_DIR/detection.yaml" | grep -v -x -e /run/secrets/pg_ca -e /run/secrets/detection_pg_password -e /run/secrets/nats_detection_password \
        && ! grep -h -o '/var/lib/[a-z-]*' "$CONFIG_DIR/detection.yaml" | grep -v -x /var/lib/ostyr-detection \
        && grep -qx '  password_file: /run/secrets/detection_pg_password' "$CONFIG_DIR/detection.yaml" \
        && grep -qx '  nats_password_file: /run/secrets/nats_detection_password' "$CONFIG_DIR/detection.yaml"
}

detection_file_uses_its_own_nats_user() {
    grep -qx '  nats_user: detection' "$CONFIG_DIR/detection.yaml" && grep -qx '  nats_consumer: detection' "$CONFIG_DIR/detection.yaml" \
        && grep -qx 'sink: postgres' "$CONFIG_DIR/detection.yaml" && grep -qx '  user: ostyr_service' "$CONFIG_DIR/detection.yaml" \
        && grep -qx '  nats_stream: events' "$CONFIG_DIR/detection.yaml"
}

detection_mapping_is_the_ecs_mapping() {
    cmp -s "$MAPPING_SOURCE" "$CONFIG_DIR/detection-mapping.yaml" && grep -qx 'mapping_file: /etc/ostyr/detection-mapping.yaml' "$CONFIG_DIR/detection.yaml" \
        && grep -qx 'rule_files: \[/etc/ostyr/detection-rules.yaml\]' "$CONFIG_DIR/detection.yaml" && grep -qx 'id: tmp-process-seen' "$CONFIG_DIR/detection-rules.yaml" \
        && grep -qx '    gte: 1' "$CONFIG_DIR/detection-rules.yaml"
}

# No exceptions file and no line that names one: the health checks start no shell, so nothing of the platform has to be hidden.
detection_has_no_exceptions() {
    [[ ! -e "$CONFIG_DIR/detection-exceptions.yaml" && ! -L "$CONFIG_DIR/detection-exceptions.yaml" ]] \
        && ! grep -qi 'exceptions' "$CONFIG_DIR/detection.yaml" "$CONFIG_DIR/detection-rules.yaml"
}

# Every test is one line of the form ["CMD", "/...", so a string (a shell to Docker), CMD-SHELL and a list over several lines are refused, and no program or argument is a shell or starts one.
healthchecks_start_no_shell() {
    local tests checks
    tests="$(grep -E '^ *test:' "$COMPOSE_FILE")" || return 1
    checks="$(grep -c 'healthcheck:' "$COMPOSE_FILE")"
    [[ "$(wc -l <<<"$tests")" -eq "$checks" && "$(grep -c '^    healthcheck:$' "$COMPOSE_FILE")" -eq "$checks" ]] \
        && ! grep -qvE '^      test: \["CMD", "/[^"]*"(, "[^"]*")*\]$' <<<"$tests" && ! grep -qE '"([^"]*/)?(sh|bash|dash|ash|busybox|env)"' <<<"$tests"
}

readonly FAST_SERVICES="postgres clickhouse zitadel waflogkeep wafownlogkeep crowdsec"

fast_timeout() {
    case "$1" in
    crowdsec) printf '10s' ;;
    waflogkeep | wafownlogkeep) printf '3s' ;;
    *) printf '5s' ;;
    esac
}

fast_test() {
    case "$1" in
    postgres) printf '["CMD", "/usr/lib/postgresql/16/bin/pg_isready", "-U", "ostyr_service", "-d", "ostyr"]' ;;
    clickhouse) printf '["CMD", "/usr/bin/wget", "--no-verbose", "--tries=1", "--spider", "--no-check-certificate", "https://localhost:8443/ping"]' ;;
    zitadel) printf '["CMD", "/app/zitadel", "ready", "--config", "/etc/zitadel/runtime.yaml", "--config", "/run/secrets/zitadel_db"]' ;;
    waflogkeep | wafownlogkeep) printf '["CMD", "/usr/bin/test", "-f", "/var/log/caddy/access.log"]' ;;
    crowdsec) printf '["CMD", "/usr/bin/timeout", "-k", "1", "7", "/etc/ostyr-crowdsec/health.sh"]' ;;
    esac
}

# The six services that others wait for: every 5 s in the first 300 s, every 30 s after, unhealthy at the third failure. No other service has a start_interval or another interval.
fast_services_share_one_rhythm() {
    local service checks
    for service in $FAST_SERVICES; do
        [[ "$(named_service "$service" | sed -n '/^    healthcheck:$/,$p')" == "$(printf '    healthcheck:\n      test: %s\n      interval: 30s\n      timeout: %s\n      retries: 3\n      start_period: 300s\n      start_interval: 5s' "$(fast_test "$service")" "$(fast_timeout "$service")")" ]] || return 1
    done
    checks="$(grep -c '^    healthcheck:$' "$COMPOSE_FILE")"
    [[ "$(grep -c 'start_interval:' "$COMPOSE_FILE")" -eq "$(wc -w <<<"$FAST_SERVICES")" ]] \
        && [[ "$(grep -c '^      interval: 30s$' "$COMPOSE_FILE")" -eq "$checks" && "$(grep -c '^      retries: 3$' "$COMPOSE_FILE")" -eq "$checks" ]]
}

crowdsec_health_is_executable() {
    [[ -f "$CROWDSEC_HEALTH_FILE" && "$(stat -c %a "$CROWDSEC_HEALTH_FILE")" == 755 && "$(head -n 1 "$CROWDSEC_HEALTH_FILE")" == '#!/bin/bash' ]]
}

every_service_log_is_capped() {
    local name
    for name in $(compose_service_names); do
        [[ "$(named_service "$name" | grep -A 4 '^    logging:$')" == $'    logging:\n      driver: json-file\n      options:\n        max-size: 10m\n        max-file: 3' ]] || return 1
    done
    [[ "$(grep -c 'logging:' "$COMPOSE_FILE")" -eq "$(compose_service_names | wc -w)" ]]
}

chatty_services_log_at_info() {
    local name
    for name in siem metrics gateway; do
        [[ "$(named_service "$name" | grep -A 1 '^    environment:$')" == $'    environment:\n      RUST_LOG: info' ]] || return 1
    done
    [[ "$(grep -c 'RUST_LOG' "$COMPOSE_FILE")" -eq 3 ]]
}

# The cases store must exist before hunt reads it: platform is the one that migrates it.
hunt_waits_for_platform() {
    [[ "$(named_service hunt | sed -n '/^    depends_on:$/,/^    secrets:/p' | head -n 3)" == $'    depends_on:\n      platform:\n        condition: service_healthy' ]]
}

netdev_sync_is_in_the_image() {
    grep -qE -- '-p network-devices --bin ostyr-netdev-sync( |$)' "$BUILD_FILE" && grep -qE '^cp .* target/release/ostyr-netdev-sync .*"\$OUT_DIR/"$|^cp .* target/release/ostyr-netdev-sync "\$OUT_DIR/"$' "$BUILD_FILE" \
        && grep -qE '^COPY --chown=65532:65532 ([a-z-]+ )*ostyr-netdev-sync ([a-z-]+ )*/usr/local/bin/$' "$DOCKERFILE" && grep -qxF '!ostyr-netdev-sync' "$DOCKERIGNORE_FILE"
}

# The README tells what a way back costs before its first step, and starts an upgrade with a backup that was opened.
readme_tells_the_loss_first() {
    local back upgrade
    back="$(sed -n '/^### Going back to the previous version$/,/^### `starting`/p' "$README_FILE")"
    upgrade="$(sed -n '/^### Upgrade by hand$/,/^[.]\/init[.]sh /p' "$README_FILE")"
    [[ "$(sed -n 3p <<<"$back")" == '**All events and all measurements are lost, not only those since the backup**'* ]] \
        && [[ "$(grep -oE 'sudo rm -rf /srv/ostyr |^4[.] Restore the file' <<<"$back" | xargs)" == 'sudo rm -rf /srv/ostyr 4. Restore the file' ]] \
        && [[ "$(grep -m 1 '^1[.] ' <<<"$back")" == '1. **Before you remove anything**, prove the backup again, with `./restore.sh --check '* ]] \
        && [[ "$(grep -oE '^[.]/(backup|restore|init)[.]sh|^Then update the clone' <<<"$upgrade" | xargs)" == './backup.sh ./restore.sh Then update the clone ./init.sh' ]] \
        && [[ "$(grep -c 'an update, a backup or a restore' "$README_FILE")" -eq 1 ]]
}

# A command that fails in the block of an upgrade ends the starts that follow: old programs never start on new settings.
readme_upgrade_stops_at_a_failure() {
    local block
    block="$(sed -n '/^### Upgrade by hand$/,/^### /p' "$README_FILE" | sed -n '/^[.]\/init[.]sh /,/^```$/p' | sed '/^```$/,$d')"
    [[ "$(sed -E 's/ --force-recreate platform .*&&$/ --force-recreate platform \&\&/' <<<"$block" | head -n 5)" == './init.sh <public-host> &&
./take-images.sh &&
docker compose --profile passkey up -d --force-recreate platform &&
docker compose --profile passkey up -d
docker compose --profile passkey ps' ]]
}

# The four lines of "Upgrade by hand" that update the clone, run as written on a scratch clone: they end on the release, not on the commit after it, and a changed setting stays in a file that the release changes too.
readme_upgrade_finds_the_release() {
    local work block release outcome=0
    local -a git_test=(git -c user.name=test -c user.email=test@example.invalid)
    block="$(sed -n '/^### Upgrade by hand$/,/^### /p' "$README_FILE")"
    block="$(sed -n '/^cd \/srv\/ostyr\/deploy\/compose$/,/^```$/p' <<<"$block" | sed '/^```$/,$d')"
    [[ "$(wc -l <<<"$block")" -eq 4 ]] || return 1
    mkdir -p "$COMPOSE_DIR/../../target"
    work="$(mktemp -d "$COMPOSE_DIR/../../target/upgrade-lines.XXXXXX")" || return 1
    work="$(cd "$work" && pwd)"
    printf '%s\n' "${block//\/srv\/ostyr\//$work/clone/}" >"$work/lines.sh"
    (
        export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
        git init -q -b main "$work/origin" && mkdir -p "$work/origin/deploy/compose/config" && cd "$work/origin" \
            && seq 1 9 >deploy/compose/config/setting.yaml && git add -A && "${git_test[@]}" commit -qm older \
            && git clone -q -c user.name=test -c user.email=test@example.invalid "$work/origin" "$work/clone" && sed -i '1s/$/ mine/' "$work/clone/deploy/compose/config/setting.yaml" \
            && echo release >deploy/compose/images.digests && sed -i '9s/$/ newer/' deploy/compose/config/setting.yaml && git add -A && "${git_test[@]}" commit -qm release && git rev-parse HEAD >"$work/release" \
            && echo later >later.txt && git add -A && "${git_test[@]}" commit -qm later && bash "$work/lines.sh" && git -C "$work/clone" rev-parse HEAD >"$work/head"
    ) >"$work/log" 2>&1 || outcome=1
    release="$(cat "$work/release")" || outcome=1
    [[ "$outcome" -eq 0 && -n "$release" && "$(cat "$work/head")" == "$release" && "$(sed -n '1p;9p' "$work/clone/deploy/compose/config/setting.yaml")" == $'1 mine\n9 newer' ]] || { cat "$work/log" >&2; outcome=1; }
    rm -rf "$work"
    return "$outcome"
}

# The block of "The first update" in scratch clones: it brings the script of the last release, only where the version has none, and stops at a failure.
readme_first_update_brings_one_file() (
    block="$(sed -n '/^### The first update, from version 0[.]1[.]0$/,/^### Upgrade by hand$/p' "$README_FILE")"
    [[ "$(grep -cxF '```sh' <<<"$block")" -eq 1 ]] || exit 1
    block="$(sed -n '/^```sh$/,/^```$/p' <<<"$block" | sed '/^```/d')"
    [[ "$(wc -l <<<"$block")" -eq 4 && "$(tail -n 1 <<<"$block")" == 'sudo ./upgrade.sh' ]] || exit 1
    mkdir -p "$COMPOSE_DIR/../../target"
    work="$(mktemp -d "$COMPOSE_DIR/../../target/first-update.XXXXXX")" || exit 1
    trap 'rm -rf -- "${work:?}"' EXIT
    work="$(cd "$work" && pwd)"
    export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null PATH="$work/bin:$PATH"
    mkdir "$work/bin" && printf '#!/bin/bash\nexec "$@"\n' >"$work/bin/sudo" && chmod 0755 "$work/bin/sudo"
    # record <message> <words of upgrade.sh, or - for none> <a release: yes or no>
    record() {
        if [[ "$2" != - ]]; then printf '#!/bin/bash\necho "ran %s"\n' "$2" >upgrade.sh && chmod 0755 upgrade.sh; fi
        if [[ "$3" == yes ]]; then echo "$1" >images.digests; fi
        echo "$1" >setting && git add -A && git -c user.name=test -c user.email=test@example.invalid commit -qm "$1"
    }
    # paste_block <clone> <where the block goes>: the words that the update command printed
    paste_block() { printf '%s\n' "${block//\/srv\/ostyr\//$work/$2/}" >"$work/lines.sh" && (cd "$work/$1/deploy/compose" && bash "$work/lines.sh" 2>>"$work/log" | grep '^ran '); }
    says() { [[ "$2" == "$3" ]] || { printf '%s: "%s", not "%s"\n' "$1" "$2" "$3" >&2; tail -n 5 "$work/log" >&2; exit 1; }; }
    state() { git -C "$work/$1" diff HEAD; git -C "$work/$1" status --porcelain; }
    git init -q -b main "$work/origin" && mkdir -p "$work/origin/deploy/compose" && cd "$work/origin/deploy/compose" && record oldest - yes && git clone -q "$work/origin" "$work/none" || exit 1
    cp -r "$work/none" "$work/old"
    printf '#!/bin/bash\necho "ran stray"\n' >"$work/none/deploy/compose/upgrade.sh" && chmod 0755 "$work/none/deploy/compose/upgrade.sh"
    says "no newer version" "$(paste_block none none)" ""
    record release release yes && git clone -q "$work/origin" "$work/new" && record later later no || exit 1
    says "the first update" "$(paste_block old old)" "ran release"
    says "the clone after it" "$(state old)" '?? deploy/compose/upgrade.sh'
    says "pasted again" "$(paste_block old old)" "ran release"
    record newer newer yes || exit 1
    says "a version that has the command" "$(paste_block new new)" "ran release"
    says "its clone" "$(state new)" ""
    says "no directory of that name" "$(paste_block old nowhere)" ""
    mv "$work/origin" "$work/away"
    says "no answer of the origin" "$(paste_block old old)" ""
)

# Every name given to step has its own words, and only those names do.
installer_steps_have_words() {
    local steps worded
    steps="$({ sed -n 's/^ *step \([a-z-]*\) .*/\1/p' "$INSTALL_FILE"; sed -n 's/^.*fail_step \([a-z-]*\) ".*/\1/p' "$INSTALL_FILE"; } | sort -u)"
    worded="$(sed -n '/^often() {$/,/^}$/s/^    \([a-z][a-z |-]*\))$/\1/p' "$INSTALL_FILE" | tr -d ' ' | tr '|' '\n' | sort -u)"
    [[ -n "$steps" && "$steps" == "$worded" ]]
}

# The headings that install.sh and stack-watch.sh send the owner to: every one they name, and each exists in the README.
installer_headings_exist() {
    local names
    names="$(sed -n -e 's/^.*\(Follow\|read\) \\"\([A-Z][^"\\]*\)\\".*/\2/p' -e 's/^.*\(Suivez\|lisez\) « \([^»]*\) ».*/\2/p' "$INSTALL_FILE" "$WATCH_SCRIPT" | sort -u)"
    [[ "$names" == $'Administrator recovery\nDiscord alerts' ]] && grep -qE '^#+ Administrator recovery$' "$README_FILE" && grep -qE '^(#+ Discord alerts$|\*\*Discord alerts\*\*)' "$README_FILE"
}

installer_minutes_are_the_constant() {
    ! grep -v '^readonly ' "$INSTALL_FILE" | grep -E 'link|Link|lien' | grep -qE '[0-9]+ minutes'
}

# The key and the window of every fold, in the order of the file.
readonly EXPECTED_FOLDS='tmp-process-seen host.name, process.executable 3600
ids-alert-high-seen host.name, rule.name 86400
ids-alert-seen host.name, rule.name 3600
container-escape-tool-seen host.name, container.id, process.name 3600
container-package-manager-seen host.name, container.id 3600
container-shell-seen host.name, container.id 3600
site-collector-failed-seen host.name, message 86400
ssh-password-refused-seen host.name, source.ip 3600
ssh-password-guessed host.name, source.ip 3600
setting-refused-seen host.name, container.name 600
file-changed-seen host.name, file.path, process.executable 300
service-file-changed-seen host.name, process.executable 300
file-changed-from-container-seen host.name, container.id 3600
file-changed-by-user-seen host.name, user.id 3600
file-watch-blind-seen host.name, event.action 3600
file-records-cut-seen host.name 3600
file-change-uncertain-seen host.name, process.executable 3600
suricata-rules-old-seen host.name 82800
probe-blind-seen host.name, event.dataset 86400
probe-unsure-seen host.name, event.dataset 86400
probe-loses-seen host.name, event.dataset 3600
probe-loses-watched-seen host.name, event.dataset 3600
source-refused-seen host.name, ostyr.agent.source.name 3600
source-gap-seen host.name, ostyr.agent.source.name 3600
remote-addresses-cut-seen host.name, event.action 86400
remote-addresses-in-cut-seen host.name, event.action 86400
start-up-file-written-seen host.name, file.path 300
shell-start-file-written-seen host.name, file.path 300
container-wrote-start-up-file-seen host.name 3600
start-up-file-in-private-view-seen host.name 3600
tmp-process-resolved-seen host.name, ostyr.exec.paths 3600
web-user-ran-tool-seen host.name, process.name 3600
ssh-key-login-from-internet-seen host.name, source.ip 3600
watched-unit-stopped-seen host.name, event.action, service.name 3600
watched-unit-unknown-seen host.name, event.action, service.name 3600
disks-unread-seen host.name, event.action 86400
agent-tamper-seen event.action 3600
disk-failing-seen host.name, message 82800
disk-worn-seen host.name, message 86400'

detection_folds() {
    awk '$1 == "id:" {id = $2} $1 == "key:" {sub(/^ *key: \[/, ""); sub(/\]$/, ""); key = $0} $1 == "window_seconds:" {print id, key, $2}' "$CONFIG_DIR/detection-rules.yaml"
}

detection_dedupes_are_the_thirty_nine_named() {
    test "$(detection_folds)" == "$EXPECTED_FOLDS" && test "$(grep -c 'dedupe:' "$CONFIG_DIR/detection-rules.yaml")" -eq 39
}

# A key that an outsider can fill with values of his choice never lasts longer than an hour: 10 000 open folds switch off every fold of the house.
only_ten_folds_last_a_day() {
    test "$(detection_folds | awk '$NF > 3600 {print $1}' | xargs)" == 'ids-alert-high-seen site-collector-failed-seen suricata-rules-old-seen probe-blind-seen probe-unsure-seen remote-addresses-cut-seen remote-addresses-in-cut-seen disks-unread-seen disk-failing-seen disk-worn-seen'
}

detection_has_the_named_rules() {
    local rules="$CONFIG_DIR/detection-rules.yaml"
    test "$(grep -B 4 -x 'correlation:' "$rules" | sed -n 's/^id: //p' | xargs)" == 'tmp-process-seen decoy-file-opened-seen ids-alert-high-seen ids-alert-seen container-escape-tool-seen container-package-manager-seen container-shell-seen account-change-seen canary-hit-seen canary-summary-seen site-collector-failed-seen ssh-password-refused-seen ssh-password-guessed setting-refused-seen file-changed-seen service-file-changed-seen file-changed-from-container-seen file-changed-by-user-seen file-watch-blind-seen file-records-cut-seen file-change-uncertain-seen suricata-rules-old-seen probe-blind-seen probe-unsure-seen probe-loses-seen probe-loses-watched-seen source-refused-seen source-gap-seen remote-addresses-cut-seen remote-addresses-in-cut-seen start-up-file-written-seen shell-start-file-written-seen container-wrote-start-up-file-seen start-up-file-in-private-view-seen tmp-process-resolved-seen web-user-ran-tool-seen ssh-key-login-from-internet-seen watched-unit-stopped-seen watched-unit-unknown-seen disks-unread-seen agent-tamper-seen disk-failing-seen disk-worn-seen' \
        && test "$(grep -c '^  group-by:$' "$rules")" -eq 41 && ! grep -qE '^(id|title): .*[Ww]hoami' "$rules" && test "$(grep -ci 'whoami' "$rules")" -eq 1 \
        && grep -qx '      ProcessName: process.name' "$CONFIG_DIR/detection-mapping.yaml"
}

# The product and the cycle of each ecosystem that a feed of vuln.yaml lists, against the rows of the file that eol_file names.
each_judged_system_has_its_end_date() {
    local settings="$CONFIG_DIR/vuln.yaml" named wanted
    named="$(sed -n 's|^eol_file: /etc/ostyr/\([a-z0-9.-]*\)$|\1|p' "$settings")"
    wanted="$(sed -n 's/^    ecosystems: \[\(.*\)\]$/\1/p' "$settings" | tr -d '" ' | tr ',' '\n' | sed 's/:LTS$//' | tr 'A-Z' 'a-z')"
    [[ -n "$named" && -f "$CONFIG_DIR/$named" && "$(wc -l <<<"$wanted")" -eq "$(grep -o '\(Debian\|Ubuntu\):' "$settings" | wc -l)" ]] || return 1
    test -z "$(comm -23 <(sort -u <<<"$wanted") <(awk '$1 == "-" && $2 == "product:" {name = $3} $1 == "cycle:" {gsub(/"/, "", $2); print name ":" $2}' "$CONFIG_DIR/$named" | sort -u))"
}

# The services whose log says that a settings file was refused, by the form of the line; the others never print it.
readonly REFUSAL_TEXT_SERVICES='attackpaths certs detection gateway grc hunt intel metricalerts metrics oncall playbooks relay siem sla statuspage synthetic vuln wafapply'
readonly REFUSAL_JSON_SERVICES='passkeyenrol platform web'
readonly REFUSAL_NO_LINE_SERVICES='chschema clickhouse crowdsec crowdsecinit nats natsinit postgres waf waflogkeep wafownlogkeep zitadel zitadeladmin zitadelinit zitadelschema zitadelsetup'

# The container names of one selection of a rule of detection-rules.yaml, as services.
rule_containers() {
    awk -v id="$1" -v selection="$2" '$1 == "id:" {rule = $2} /^  [a-z]+:$/ {part = $1; sub(/:$/, "", part); listed = 0} rule == id && part == selection {
        if ($1 == "ContainerName:") {listed = 1; if ($2 != "") print $2; next} if (listed && $1 == "-") {print $2; next} listed = 0}' "$CONFIG_DIR/detection-rules.yaml" | sed 's/^ostyr-\(.*\)-1$/\1/' | xargs
}

refused_setting_names_every_service() {
    grep -qx 'name: ostyr' "$COMPOSE_FILE" && [[ "$(rule_containers setting-refused text)" == "$REFUSAL_TEXT_SERVICES" && "$(rule_containers setting-refused json)" == "$REFUSAL_JSON_SERVICES" ]] \
        && [[ "$(rule_containers synthetic-checks-refused selection)" == synthetic ]] \
        && [[ "$(tr ' ' '\n' <<<"$REFUSAL_TEXT_SERVICES $REFUSAL_JSON_SERVICES $REFUSAL_NO_LINE_SERVICES" | sort | xargs)" == "$(compose_service_names | xargs)" ]]
}

first_alert_plays_the_playbook() {
    grep -qx '  alert.rule_id: tmp-process-seen' "$CONFIG_DIR/playbooks-notify.yaml" && ! grep -qi 'whoami' "$CONFIG_DIR/playbooks-notify.yaml"
}

metrics_cmdb_is_wired() {
    local config="$CONFIG_DIR/metrics-ingest.yaml"
    grep -qx 'make_copy_file metrics_pg_password pg_service_password' "$CH_INIT_FILE" \
        && grep -qF 'nats_metrics_password | metrics_pg_password) printf' "$CH_INIT_FILE" \
        && grep -qF 'playbooks_pg_password | metrics_pg_password | metricalerts_pg_password |' "$CH_INIT_FILE" \
        && ! named_service metrics | grep -q -e '^      postgres:' \
        && grep -qx 'cmdb_postgres:' "$config" && grep -qx '  host: postgres' "$config" && grep -qx '  database: ostyr' "$config" \
        && grep -qx '  user: ostyr_service' "$config" && grep -qx '  password_file: /run/secrets/metrics_pg_password' "$config" \
        && grep -qx '  ca_file: /run/secrets/pg_ca' "$config"
}

init_makes_the_detection_secrets() {
    grep -qx 'readonly DETECTION_UID=65526' "$CH_INIT_FILE" && grep -qF 'detection_pg_password | nats_detection_password) printf' "$CH_INIT_FILE" \
        && grep -qF '| metricalerts_clickhouse_password | detection_pg_password | nats_init_password | certs_pg_password | grc_pg_password | attack_paths_pg_password | hunt_pg_password | hunt_clickhouse_password | oncall_pg_password | oncall_discord_webhook | synthetic_pg_password | statuspage_pg_password | sla_pg_password | sla_clickhouse_password | vuln_pg_password | vuln_clickhouse_password) printf' "$CH_INIT_FILE" \
        && grep -qx 'make_copy_file detection_pg_password pg_service_password' "$CH_INIT_FILE" && grep -qx 'make_random_file nats_detection_password base64' "$CH_INIT_FILE"
}

natsinit_is_hardened() {
    local block
    block="$(named_service natsinit)"
    grep -qx '    read_only: true' <<<"$block" && grep -qx '    cap_drop: \[ALL\]' <<<"$block" && grep -qF 'no-new-privileges:true' <<<"$block" \
        && grep -qx '    user: 65525:65525' <<<"$block" && grep -qxF '    secrets: [pg_ca, nats_init_password]' <<<"$block" \
        && grep -qxF '    command: ["/bin/sh", "/etc/ostyr-nats/init.sh"]' <<<"$block" \
        && grep -qx '    image: natsio/nats-box:0.19.7@sha256:ffce8bd103383f179f8c7f11cf645726acf5d17280706c530c3b342dbe16334c' <<<"$block" \
        && [[ "$(service_items natsinit volumes)" == '      - ./config/nats-init.sh:/etc/ostyr-nats/init.sh:ro' ]] \
        && ! grep -q -e '^    ports:' -e 'cap_add' -e 'network_mode' -e 'restart:' -e 'nats_conf' -e 'nats_admin' -e 'environment' -e 'password' <<<"$(grep -v -e '^    secrets:' <<<"$block")"
}

services_wait_for_natsinit() {
    local name
    for name in siem metrics detection gateway; do
        named_service "$name" | grep -qx '      natsinit:' || return 1
        [[ "$(named_service "$name" | grep -A1 -x '      natsinit:' | tail -n 1)" == '        condition: service_completed_successfully' ]] || return 1
    done
}

siem_waits_for_chschema() {
    named_service siem | grep -qx '      chschema:' \
        && [[ "$(named_service siem | grep -A1 -x '      chschema:' | tail -n 1)" == '        condition: service_completed_successfully' ]]
}

readonly ZITADEL_IMAGE='ghcr.io/zitadel/zitadel:v4.20.6@sha256:169179455987c52d89c6c719bcd2871d6797e8a8df7c44396cd96d34eec56363'

zitadel_service_pins() {
    local name="$1" secrets="$2" volumes="$3" networks="$4" block
    block="$(named_service "$name")"
    grep -qxF "    image: $ZITADEL_IMAGE" <<<"$block" && grep -qx '    user: 65532:65532' <<<"$block" && grep -qx '    read_only: true' <<<"$block" \
        && grep -qx '    cap_drop: \[ALL\]' <<<"$block" && grep -qF 'no-new-privileges:true' <<<"$block" && grep -qx "    secrets: \[$secrets\]" <<<"$block" \
        && grep -qx '      - net.ipv4.ip_forward=0' <<<"$block" && [[ "$(service_items "$name" volumes)" == "$volumes" ]] && [[ "$(service_networks "$name")" == "$networks" ]] \
        && ! grep -q -e '^    ports:' -e 'cap_add' -e 'environment' -e 'network_mode' -e 'extra_hosts' -e '--masterkey "' <<<"$block"
}

zitadel_services_are_pinned() {
    local runtime='      - ./config/zitadel-runtime.yaml:/etc/zitadel/runtime.yaml:ro'
    zitadel_service_pins zitadelschema 'zitadel_db, pg_ca' "$runtime" '      zitadel_pg: {}' \
        && zitadel_service_pins zitadelsetup 'zitadel_db, zitadel_masterkey, pg_ca' "$runtime"$'\n''      - ./config/zitadel-steps.yaml:/etc/zitadel/steps.yaml:ro'$'\n''      - ./secrets/zitadel-out:/run/zitadel-out' '      zitadel_pg: {}' \
        && zitadel_service_pins zitadel 'zitadel_db, zitadel_masterkey, zitadel_tls_key, zitadel_tls_cert, pg_ca' "$runtime" $'      zitadel_net: {}\n      zitadel_pg: {}' \
        && grep -qxF '    command: ["init", "zitadel", "--config", "/etc/zitadel/runtime.yaml", "--config", "/run/secrets/zitadel_db"]' <<<"$(named_service zitadelschema)" \
        && grep -qxF '    command: ["setup", "--config", "/etc/zitadel/runtime.yaml", "--config", "/run/secrets/zitadel_db", "--masterkeyFile", "/run/secrets/zitadel_masterkey", "--steps", "/etc/zitadel/steps.yaml", "--tlsMode", "enabled"]' <<<"$(named_service zitadelsetup)" \
        && grep -qxF '    command: ["start", "--config", "/etc/zitadel/runtime.yaml", "--config", "/run/secrets/zitadel_db", "--masterkeyFile", "/run/secrets/zitadel_masterkey", "--tlsMode", "enabled"]' <<<"$(named_service zitadel)" \
        && grep -qxF '      test: ["CMD", "/app/zitadel", "ready", "--config", "/etc/zitadel/runtime.yaml", "--config", "/run/secrets/zitadel_db"]' <<<"$(named_service zitadel)"
}

zitadelinit_is_pinned() {
    local block
    block="$(named_service zitadelinit)"
    grep -qx '    image: ostyr-zitadel-init:local' <<<"$block" && grep -qx '    pull_policy: never' <<<"$block" && grep -qx '    user: 65532:65532' <<<"$block" \
        && grep -qx '    read_only: true' <<<"$block" && grep -qx '    cap_drop: \[ALL\]' <<<"$block" && grep -qF 'no-new-privileges:true' <<<"$block" \
        && grep -qx '    secrets: \[pg_ca\]' <<<"$block" && grep -qx '      - net.ipv4.ip_forward=0' <<<"$block" && [[ "$(service_networks zitadelinit)" == '      zitadel_net: {}' ]] \
        && [[ "$(service_items zitadelinit volumes)" == '      - ./config/zitadel-init.sh:/etc/ostyr-zitadel-init/init.sh:ro'$'\n''      - ./config/zitadel.yaml:/etc/ostyr-zitadel-init/zitadel.yaml:ro'$'\n''      - ./secrets/zitadel-out:/run/zitadel-out'$'\n''      - ./secrets/zitadel-settings:/run/zitadel-settings'$'\n''      - ./secrets/zitadel-passkey:/run/zitadel-passkey'$'\n''      - ./secrets/passkey-rp:/run/passkey-rp:ro' ]] \
        && grep -qx '    command: \["/bin/sh", "/etc/ostyr-zitadel-init/init.sh"\]' <<<"$block" \
        && ! grep -q -e '^    ports:' -e 'cap_add' -e 'environment' -e 'network_mode' -e 'restart:' <<<"$block"
}

zitadel_networks_are_isolated() {
    local name members
    members=""
    for name in $(compose_service_names); do
        if service_networks "$name" | grep -qx '      zitadel_net: {}'; then
            members+="$name "
        fi
    done
    [[ "$members" == 'passkeyenrol platform zitadel zitadeladmin zitadelinit ' ]] || return 1
    members=""
    for name in $(compose_service_names); do
        if service_networks "$name" | grep -qx '      zitadel_pg: {}'; then
            members+="$name "
        fi
    done
    [[ "$members" == 'postgres zitadel zitadelschema zitadelsetup ' ]] \
        && [[ "$(service_networks platform)" == $'      default:\n        ipv4_address: 172.29.63.12\n      zitadel_net: {}\n      waf_api:\n        ipv4_address: 172.29.71.11' ]] && [[ "$(service_networks postgres)" == $'      default: {}\n      zitadel_pg: {}\n      passkey_pg: {}' ]] \
        && [[ "$(sed -n '/^  zitadel_net:$/,/^volumes:$/{/^volumes:$/!p}' "$COMPOSE_FILE")" == "$(printf '%s\n' '  zitadel_net:' '    internal: true' '    ipam:' '      config:' '        - subnet: 172.29.66.0/24' \
            '  zitadel_pg:' '    internal: true' '    ipam:' '      config:' '        - subnet: 172.29.67.0/24' \
            '  passkey_pg:' '    internal: true' '    ipam:' '      config:' '        - subnet: 172.29.69.0/24' \
        '  waf_edge:' '    ipam:' '      config:' '        - subnet: 172.29.70.0/24' '  waf_api:' '    internal: true' '    ipam:' '      config:' '        - subnet: 172.29.71.0/24' \
        '  waf_web:' '    internal: true' '    ipam:' '      config:' '        - subnet: 172.29.72.0/24' \
        '  waf_passkey:' '    internal: true' '    ipam:' '      config:' '        - subnet: 172.29.73.0/24' '  waf_ctl:' '    internal: true' '    ipam:' '      config:' '        - subnet: 172.29.74.0/24' \
        '  waf_cs:' '    internal: true' '    ipam:' '      config:' '        - subnet: 172.29.75.0/24' '  waf_status:' '    internal: true' '    ipam:' '      config:' '        - subnet: 172.29.76.0/24')" ]] \
        && [[ "$(grep -c 'net.ipv4.ip_forward=0' "$COMPOSE_FILE")" -eq 19 ]] && [[ "$(named_service postgres | grep -c 'net.ipv4.ip_forward=0')" -eq 1 ]] \
        && [[ "$(named_service platform | grep -c 'net.ipv4.ip_forward=0')" -eq 1 ]]
}

zitadel_key_directory_is_mounted_only_by_setup_and_init() {
    local name members=""
    for name in $(compose_service_names); do
        if service_items "$name" volumes | grep -q 'zitadel-out'; then
            members+="$name "
        fi
    done
    [[ "$members" == 'zitadeladmin zitadelinit zitadelsetup ' ]] && [[ "$(grep -c 'zitadel-out' "$COMPOSE_FILE")" -eq 4 ]] \
        && [[ "$(named_service platform | grep -c 'zitadel_login_token')" -eq 1 ]] && [[ "$(grep -c 'zitadel_login_token' "$COMPOSE_FILE")" -eq 2 ]] \
        && [[ "$(grep -c 'secrets/zitadel-settings:/etc/ostyr-zitadel:ro' "$COMPOSE_FILE")" -eq 1 ]] \
        && [[ "$(service_items platform volumes)" == '      - ./config:/etc/ostyr:ro'$'\n''      - ./secrets/zitadel-settings:/etc/ostyr-zitadel:ro'$'\n''      - state:/var/lib/ostyr' ]]
}

zitadel_authz_override_is_the_shipped_list_but_one_role() {
    local runtime="${STATIC_TEST_ZITADEL_RUNTIME:-$CONFIG_DIR/zitadel-runtime.yaml}" shipped="${STATIC_TEST_ZITADEL_SHIPPED:-$CONFIG_DIR/zitadel-authz-shipped.yaml}"
    local enrol_block=$'    - Role: "ORG_OSTYR_ENROL"\n      Permissions:\n        - "user.read"\n        - "user.credential.write"' expected
    expected="$(awk '
        /^    - Role: "IAM_LOGIN_CLIENT"$/ {print; print "      Permissions:"; print "        - \"session.read\""; print "        - \"session.write\""; print "        - \"session.link\""; print "        - \"session.delete\""; skip = 1; next}
        skip && /^    - Role:/ {skip = 0}
        skip {next}
        {print}' "$shipped")"
    [[ "$(sed -n '/^InternalAuthZ:$/,$p' "$runtime")" == "$expected"$'\n'"$enrol_block" ]] && [[ "$(sed -n '/^InternalAuthZ:$/,$p' "$shipped" | head -n 1)" == 'InternalAuthZ:' ]] \
        && [[ "$(grep -c 'IAM_LOGIN_CLIENT' "$runtime")" -eq 1 ]] && [[ "$(grep -c '^    - Role:' "$runtime")" -eq "$(($(grep -c '^    - Role:' "$shipped") + 1))" ]] \
        && [[ "$(grep -c 'ORG_OSTYR_ENROL' "$runtime")" -eq 1 ]] && ! grep -q 'ORG_OSTYR_ENROL' "$shipped" \
        && grep -qxF 'readonly ENROL_ROLE=ORG_OSTYR_ENROL' "${STATIC_TEST_ZITADEL_INIT_FILE:-$CONFIG_DIR/zitadel-init.sh}"
}

zitadel_runtime_pins() {
    local runtime="${STATIC_TEST_ZITADEL_RUNTIME:-$CONFIG_DIR/zitadel-runtime.yaml}"
    grep -qx 'ExternalDomain: zitadel' "$runtime" && grep -qx 'ExternalSecure: true' "$runtime" && grep -qx '  Enabled: true' "$runtime" \
        && grep -qx '    MinFailedAttempts: 1000000' "$runtime" && grep -qx '    MaxDuration: 0s' "$runtime" && grep -qx '    StepDuration: 0s' "$runtime" \
        && ! grep -q -e 'Password' -e 'Masterkey' -e 'masterkey' "$runtime" \
        || return 1
    grep -qx '      Password: ""' "$CONFIG_DIR/zitadel-steps.yaml" && grep -qx '  MachineKeyPath: /run/zitadel-out/admin-key.json' "$CONFIG_DIR/zitadel-steps.yaml" \
        && grep -qx '  LoginClientPatPath: /run/zitadel-out/login-client.pat' "$CONFIG_DIR/zitadel-steps.yaml"
}

zitadel_provisioning_names_the_five_roles() {
    local file="${STATIC_TEST_ZITADEL_PROVISIONING:-$CONFIG_DIR/zitadel.yaml}" roles
    roles="$(sed -n 's/^pub const ROLE_[A-Z]*: &str = "\([a-z]*\)";$/\1/p' "$RBAC_SOURCE" | sort | tr '\n' ' ')"
    [[ "$roles" == 'administrator analyst auditor reader responder ' ]] && [[ "$(sed -n 's/^  - //p' "$file" | sort | tr '\n' ' ')" == "$roles" ]] \
        && [[ "$(grep -c '^roles:$' "$file")" -eq 1 ]]
}

zitadelinit_script_keeps_secrets_out_of_argv() {
    local script="${STATIC_TEST_ZITADEL_INIT_FILE:-$CONFIG_DIR/zitadel-init.sh}"
    grep -qx 'set -eu' "$script" && grep -qxF 'chmod 0600 "$ADMIN_KEY"' "$script" && grep -qxF '    rm -f "$WORK/key.pem"' "$script" && grep -qxF 'readonly WORK=/tmp/work' "$script" \
        && grep -qF -- '--header "@$WORK/headers"' "$script" && grep -qF -- '--data-binary "@$WORK/body"' "$script" && grep -qF 'trap '"'"'rm -rf "$WORK"; rm -f "$STAGED_SECRET" "$STAGED_OIDC" "$STAGED_LOGIN" "$STAGED_PLATFORM" "$STAGED_ENROL" "$STAGED_IDS" "$STAGED_PASSKEY"'"'"' EXIT' "$script" \
        && grep -qxF 'rm -f "$STAGED_SECRET" "$STAGED_OIDC" "$STAGED_LOGIN" "$STAGED_PLATFORM" "$STAGED_ENROL" "$STAGED_IDS" "$STAGED_PASSKEY"' "$script" \
        && grep -qxF 'readonly SETUP_HUMAN=setup-human@ostyr-instance-admin.zitadel' "$script" && grep -qxF '      UserName: setup-human' "$CONFIG_DIR/zitadel-steps.yaml" && grep -qxF '    Name: ostyr-instance-admin' "$CONFIG_DIR/zitadel-steps.yaml" && grep -qx 'ExternalDomain: zitadel' "$CONFIG_DIR/zitadel-runtime.yaml" && grep -qF 'userNameQuery:{userName:$user' "$script" \
        && ! grep -n -e 'set -x' -e '--user' -e ' -u ' -e '--data-urlencode' -e 'echo ' -e 'curl .*Bearer' -e 'curl .*assertion=' "$script" \
        && [[ "$(grep -c '^        sleep ' "$script")" -le 1 ]] && sh -n "$script"
}

zitadelinit_script_refuses_what_it_does_not_know() {
    local script="${STATIC_TEST_ZITADEL_INIT_FILE:-$CONFIG_DIR/zitadel-init.sh}"
    grep -qxF "readonly BUILT_IN_ROLES='reader analyst responder administrator auditor'" "$script" && grep -qF 'the provisioning file names an unknown role key' "$script" && grep -qF 'the provisioning file has an unknown key' "$script" \
        && grep -qF 'the provisioning file must list exactly the five built-in roles' "$script" && grep -qF 'the live project roles disagree with the provisioning file' "$script" \
        && grep -qF 'the live application redirect URL disagrees with the provisioning file' "$script" && grep -qF 'is not 0/0: core-api limits the attempts' "$script" \
        && grep -qF '.forceMfa = true' "$script" && grep -qF '.ignoreUnknownUsernames = true' "$script" && grep -qF '.allowRegister = false' "$script" \
        && grep -qF '.allowExternalIdp = false' "$script" && grep -qF '.disableLoginWithEmail = true' "$script" && grep -qF 'SECOND_FACTOR_TYPE_U2F' "$script"
}

zitadelinit_validates_before_writing() {
    local script="${STATIC_TEST_ZITADEL_INIT_FILE:-$CONFIG_DIR/zitadel-init.sh}" body
    body="$(sed -n '/^check_live_state() {$/,/^}/p' "$script")"
    grep -qxF '    check_recorded_settings "$live_org"' <<<"$body" && grep -qxF '    check_decoy_free "$live_org"' <<<"$body" \
        && grep -qxF "    [ \"\$ORGANISATION\" != \"\$admin_name\" ] || fail 'the provisioning file names the instance-admin organisation'" <<<"$body" \
        && grep -qxF "    [ \"\$live_org\" != \"\$admin_org\" ] || fail 'the provisioning file names the instance-admin organisation'" <<<"$body" \
        && grep -qxF '    check_recorded_ids "$LIVE_PROJECT_ID" "$LIVE_CLIENT_ID"' <<<"$body" && grep -qF 'a renamed $kind is refused' "$script" \
        && grep -qF 'the live $kind is not the one the settings directory records' "$script" && grep -qF 'records no longer resolves' "$script" \
        && grep -qxF '    [ -z "$recorded_name" ] || [ "$recorded_name" = "$expected_name" ] \' "$script" \
        && grep -qxF '    [ -z "$recorded_id" ] || [ -z "$live_id" ] || [ "$recorded_id" = "$live_id" ] \' "$script" \
        && grep -qxF '    [ -z "$recorded_id" ] || [ -n "$live_id" ] || [ -n "$recorded_name" ] \' "$script" \
        && grep -qxF '    must GET /management/v1/orgs/me "$ORG_ID"' "$script" \
        && grep -qF "tr -d 'A-Za-z0-9._:/ \\n-' <\"\$PROVISIONING\" | wc -c)\" = 0 ]" "$script" \
        && grep -qF 'client_secret_client_id)" != "$CLIENT_ID" ]; then' "$script" && grep -qF 'decoy_user_id: %s\nclient_secret_client_id: %s' "$script" \
        && grep -qF 'the settings directory already records the tenant' "$script" && grep -qF 'the settings directory already records another organisation' "$script" \
        && grep -qF 'the decoy user name is already taken by a user that is not a human of the tenant organisation' "$script" \
        && [[ "$(grep -n -e '^check_live_state$' -e '^delete_setup_humans$' "$script" | cut -d: -f2 | tr '\n' ' ')" == 'check_live_state delete_setup_humans ' ]] \
        && [[ "$(grep -c 'STAGED_SECRET"$' "$script")" -ge 2 ]] && grep -qF 'mv -f "$STAGED_OIDC" "$SETTINGS_DIR/oidc.yaml"' "$script" \
        && grep -qF 'mv -f "$STAGED_LOGIN" "$SETTINGS_DIR/zitadel-login.yaml"' "$script" && grep -qF 'mv -f "$STAGED_PLATFORM" "$SETTINGS_DIR/zitadel-platform.yaml"' "$script" \
        && grep -qF 'login_base_uri: %s\norganisation_id: %s\ntenant: %s\ndecoy_user: %s\nlogin_client_token_file' "$script" && grep -qF 'mv -f "$STAGED_SECRET" "$SETTINGS_DIR/oidc-client-secret"' "$script" \
        && ! grep -n -e '>"\$secret_file"' -e '>"\$SETTINGS_DIR' -e '>>"\$SETTINGS_DIR' -e '--arg password' -e '--arg code' -e 'hexkey' -e '-hmac' -e '^ *call DELETE' -e '^ *call POST /admin' "$script" \
        && ! grep -n -e 'decoy-password' -e 'decoy-code' -e '/totp' -e 'password:{' "$script"
}

zitadelinit_validation_runs() {
    local script="${STATIC_TEST_ZITADEL_INIT_FILE:-$CONFIG_DIR/zitadel-init.sh}" good="${STATIC_TEST_ZITADEL_PROVISIONING:-$CONFIG_DIR/zitadel.yaml}" work long result=0
    work="$(mktemp -d "$COMPOSE_DIR/../../target/zitadel-validate.XXXXXX")"
    sed -e "s|^readonly PROVISIONING=.*|readonly PROVISIONING=$work/zitadel.yaml|" -e "s|^readonly WORK=.*|readonly WORK=$work/work|" \
        -e "s|^readonly SETTINGS_DIR=.*|readonly SETTINGS_DIR=$work/settings|" "$script" | sed -n '/^validate_provisioning$/q;p' >"$work/lib.sh"
    printf 'validate_provisioning\n' >>"$work/lib.sh"
    long="$(printf 'a%.0s' $(seq 1 65))"
    refuses() {
        local message="$1" output
        output="$(sh "$work/lib.sh" 2>&1 || true)"
        grep -qF "$message" <<<"$output"
    }
    cp "$good" "$work/zitadel.yaml"
    sh "$work/lib.sh" >"$work/good.out" 2>&1 && [[ ! -s "$work/good.out" ]] || result=1
    printf '%s' "$(cat "$good")" >"$work/zitadel.yaml"
    refuses 'does not end with a newline' || result=1
    sed 's/^  - reader$/  - reader analyst/' "$good" >"$work/zitadel.yaml"
    refuses 'must hold exactly one role word' || result=1
    sed 's/^tenant: .*/tenant: -x/' "$good" >"$work/zitadel.yaml"
    refuses 'does not follow the tenant grammar' || result=1
    sed "s/^tenant: .*/tenant: $long/" "$good" >"$work/zitadel.yaml"
    refuses 'does not follow the tenant grammar' || result=1
    sed 's/^tenant: .*/tenant: All/' "$good" >"$work/zitadel.yaml"
    refuses 'is a reserved name' || result=1
    sed 's/^tenant: .*/tenant: platform/' "$good" >"$work/zitadel.yaml"
    refuses 'is a reserved name' || result=1
    sed 's/^tenant: .*/tenant: pc02.corp/' "$good" >"$work/zitadel.yaml"
    refuses 'does not follow the tenant grammar' || result=1
    sed 's/^organisation: ostyr-default$/organisation: ostyr-def\x00ault/' "$good" >"$work/zitadel.yaml"
    refuses 'a byte outside its allowed set' || result=1
    long="$(printf 'a%.0s' $(seq 1 5000))"
    sed "s/^  - reader\$/  - $long/" "$good" >"$work/zitadel.yaml"
    refuses 'unknown role key: aaaa' || result=1
    refuses '... (4' || result=1
    refuses 'bytes omitted)' || result=1
    [[ "$(sh "$work/lib.sh" 2>&1 | wc -c)" -lt 400 ]] || result=1
    sed "s/^tenant: /$long: /" "$good" >"$work/zitadel.yaml"
    refuses 'unknown key: aaaa' || result=1
    [[ "$(sh "$work/lib.sh" 2>&1 | wc -c)" -lt 400 ]] || result=1
    rm -rf "$work"
    return "$result"
}

zitadeladmin_is_pinned() {
    local block
    block="$(named_service zitadeladmin)"
    grep -qx '    image: ostyr-zitadel-init:local' <<<"$block" && grep -qx '    pull_policy: never' <<<"$block" && grep -qx '    user: 65532:65532' <<<"$block" \
        && grep -qx '    read_only: true' <<<"$block" && grep -qx '    cap_drop: \[ALL\]' <<<"$block" && grep -qF 'no-new-privileges:true' <<<"$block" \
        && grep -qx '    profiles: \[admin\]' <<<"$block" && [[ "$(grep -c 'profiles:' "$COMPOSE_FILE")" -eq 2 ]] \
        && grep -qx '    secrets: \[pg_ca\]' <<<"$block" && grep -qx '      - net.ipv4.ip_forward=0' <<<"$block" && [[ "$(service_networks zitadeladmin)" == '      zitadel_net: {}' ]] \
        && [[ "$(service_items zitadeladmin volumes)" == '      - ./config/zitadel-admin.sh:/etc/ostyr-zitadel-init/admin.sh:ro'$'\n''      - ./secrets/zitadel-out/admin-key.json:/run/zitadel-out/admin-key.json:ro'$'\n''      - ./secrets/zitadel-settings:/run/zitadel-settings:ro'$'\n''      - ./secrets/admin-work:/run/admin-work' ]] \
        && grep -qx '    command: \["/bin/sh", "/etc/ostyr-zitadel-init/admin.sh"\]' <<<"$block" \
        && ! grep -q -e '^    ports:' -e 'cap_add' -e 'environment' -e 'network_mode' -e 'restart:' -e 'depends_on' <<<"$block"
}

zitadeladmin_steps_are_ordered() {
    local script="$1" previous=0 marker current
    for marker in 'write_work pending' 'must POST /v2/users/human' 'must POST "/management/v1/users/$ADMIN_ID/grants"' 'check_grant' \
        'write_work finished "$ADMIN_ID"'; do
        current="$(grep -n -F -- "$marker" "$script" | head -n 1 | cut -d: -f1)"
        [[ -n "$current" && "$current" -gt "$previous" ]] || return 1
        previous="$current"
    done
}

zitadeladmin_script_keeps_secrets_out_of_argv() {
    local script="${STATIC_TEST_ZITADEL_ADMIN_FILE:-$CONFIG_DIR/zitadel-admin.sh}"
    grep -qx 'set -eu' "$script" && grep -qx 'umask 077' "$script" && grep -qxF 'readonly WORK=/tmp/work' "$script" \
        && grep -qF -- '--header "@$WORK/headers"' "$script" && grep -qF -- '--data-binary "@$WORK/body"' "$script" && grep -qF -- 'trap '"'"'rm -rf "$WORK"; rm -f "$STAGED_FILE"'"'"' EXIT' "$script" \
        && zitadeladmin_steps_are_ordered "$script" \
        && ! grep -n -e 'set -x' -e '--arg password' -e '--arg code' -e '--arg secret' -e 'echo ' -e 'password:{' -e '/totp' -e '--data-urlencode' -e 'curl .*Bearer' -e 'curl .*assertion=' "$script" \
        && grep -qF 'the lockout policy of the tenant organisation is not 0/0' "$script" \
        && grep -qxF '    [ -z "$ADMIN_ID" ] || fail "the user $ADMIN_USER already exists in the tenant organisation but the credentials were not kept, $RECOVERY"' "$script" \
        && grep -qxF '    if [ -e "$WORK_FILE" ] || [ -L "$WORK_FILE" ]; then' "$script" && [[ "$(grep -c '^        sleep ' "$script")" -le 1 ]] && sh -n "$script"
}

zitadeladmin_cuts_what_it_prints() {
    local script="${STATIC_TEST_ZITADEL_ADMIN_FILE:-$CONFIG_DIR/zitadel-admin.sh}" work result=0 long output
    work="$(mktemp -d "$COMPOSE_DIR/../../target/zitadel-admin-bounded.XXXXXX")"
    sed -n '/^readonly MESSAGE_BYTES=/p;/^bounded() {$/,/^}$/p' "$script" >"$work/lib.sh"
    long="$(printf 'a%.0s' $(seq 1 5000))"
    printf 'bounded "$1"\n' >>"$work/lib.sh"
    output="$(sh "$work/lib.sh" "$long")"
    [[ "$output" == "$(printf 'a%.0s' $(seq 1 200))... (4800 bytes omitted)" ]] || result=1
    [[ "$(sh "$work/lib.sh" "short text")" == "short text" ]] || result=1
    [[ "$(sh "$work/lib.sh" $'a\nb\x1b[31m')" == 'a?b??31m' ]] || result=1
    grep -qF 'fail "$1 $2 answered $STATUS: $reply"' "$script" && grep -qxF "    printf 'error: %s\\n' \"\$(bounded \"\$1\")\" >&2" "$script" || result=1
    rm -rf "$work"
    return "$result"
}

zitadeladmin_checks_whole_values() {
    local script="${STATIC_TEST_ZITADEL_ADMIN_FILE:-$CONFIG_DIR/zitadel-admin.sh}" work result=0 value
    work="$(mktemp -d "$COMPOSE_DIR/../../target/zitadel-admin-values.XXXXXX")"
    sed -n '/^readonly ID_MAX_LENGTH=/p;/^readonly SECRET_LENGTH=/p;/^is_id() {$/,/^}$/p;/^is_totp_secret() {$/,/^}$/p' "$script" >"$work/lib.sh"
    printf 'is_id "$1"\n' >"$work/id.sh"
    printf 'is_totp_secret "$1"\n' >"$work/secret.sh"
    cat "$work/lib.sh" >>"$work/id.sh.full" && cat "$work/id.sh" >>"$work/id.sh.full" && cat "$work/lib.sh" "$work/secret.sh" >"$work/secret.sh.full"
    for value in 123 1 12345678901234567890123456789012; do
        sh "$work/id.sh.full" "$value" || result=1
    done
    for value in '' $'123\n../x' $'../x\n123' '12a' '-1' '123456789012345678901234567890123' $'123\n'; do
        ! sh "$work/id.sh.full" "$value" || result=1
    done
    sh "$work/secret.sh.full" JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP || result=1
    for value in '' $'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP\nx' $'JBSWY3DPEHPK3PXPJBSWY3DPEH\nPXP' jbswy3dpehpk3pxpjbswy3dpehpk3pxp JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PX1 JBSWY3DPEHPK3PXP; do
        ! sh "$work/secret.sh.full" "$value" || result=1
    done
    rm -rf "$work"
    [[ "$(grep -c '^    is_id "\$ORG_ID" || fail ' "$script")" -eq 1 && "$(grep -c '^    is_id "\$PROJECT_ID" || fail ' "$script")" -eq 1 ]] || result=1
    [[ "$(grep -c '^    \[ -z "\$ADMIN_ID" \] || is_id "\$ADMIN_ID" || fail .zitadel returned a user id of an unexpected form.$' "$script")" -eq 1 ]] || result=1
    [[ "$(grep -c '^    is_id "\$ADMIN_ID" || fail .zitadel returned a user id of an unexpected form.$' "$script")" -eq 1 ]] || result=1
    [[ "$(grep -c 'is_totp_secret "\$secret"' "$script")" -eq 0 ]] || result=1
    ! grep -n -e 'grep -Eq "\$ID_PATTERN"' -e 'grep -Eq "\$SECRET_PATTERN"' "$script" || result=1
    return "$result"
}

zitadeladmin_names_a_dead_connection() {
    local script="${STATIC_TEST_ZITADEL_ADMIN_FILE:-$CONFIG_DIR/zitadel-admin.sh}" work result=0 output status=0
    work="$(mktemp -d "$COMPOSE_DIR/../../target/zitadel-admin-dead.XXXXXX")"
    mkdir "$work/w"
    {
        printf 'set -eu\nreadonly WORK=%s/w\nreadonly CA_FILE=/nonexistent\nreadonly BASE=https://zitadel:8080\n' "$work"
        sed -n '/^readonly MESSAGE_BYTES=/p;/^readonly MAX_RESPONSE_BYTES=/p;/^bounded() {$/,/^}$/p;/^fail() {$/,/^}$/p;/^call() {$/,/^}$/p' "$script"
        printf 'curl() { return 7; }\nprintf x >"$WORK/token"\ncall GET /v2/probe\nprintf "reached\\n"\n'
    } >"$work/lib.sh"
    output="$(sh "$work/lib.sh" 2>&1)" || status=$?
    [[ "$status" -eq 1 && "$output" == 'error: GET /v2/probe got no answer from zitadel' ]] || result=1
    rm -rf "$work"
    return "$result"
}

zitadeladmin_helpers_are_the_init_ones() {
    local admin="${STATIC_TEST_ZITADEL_ADMIN_FILE:-$CONFIG_DIR/zitadel-admin.sh}" init="${STATIC_TEST_ZITADEL_INIT_FILE:-$CONFIG_DIR/zitadel-init.sh}" name
    for name in b64url fetch_token call wait_ready; do
        [[ -n "$(sed -n "/^$name() {\$/,/^}\$/p" "$init")" && "$(sed -n "/^$name() {\$/,/^}\$/p" "$admin")" == "$(sed -n "/^$name() {\$/,/^}\$/p" "$init")" ]] || return 1
    done
    for name in TOKEN_LIFETIME ADMIN_SCOPE; do
        [[ -n "$(grep -x "readonly $name=.*" "$init")" && "$(grep -x "readonly $name=.*" "$admin")" == "$(grep -x "readonly $name=.*" "$init")" ]] || return 1
    done
}

# Zitadel answers a search from its projections: a token made a moment ago can be missing from it. The real function runs against a stub: late once, always late, another expiry.
enrol_token_read_back_waits() {
    local script="${STATIC_TEST_ZITADEL_INIT_FILE:-$CONFIG_DIR/zitadel-init.sh}" work result=0 case_name
    mkdir -p "$COMPOSE_DIR/../../target"
    work="$(mktemp -d "$COMPOSE_DIR/../../target/enrol-read.XXXXXX")"
    {
        printf 'set -eu\nWORK=%s\nORG_ID=1\nENROL_ID=2\nENROL_PAT_ID=3\nENROL_PAT_EXPIRY=2030-01-01T00:00:00Z\n' "$work"
        sed -n '/^readonly ENROL_READ_ATTEMPTS=/p;/^enrol_token_reads_back() {$/,/^}$/p' "$script"
        printf 'fail() { printf "error: %%s\\n" "$1"; exit 1; }\nenrol_pause() { echo pause >>"$WORK/pauses"; }\n'
        printf 'must() {\n    echo "$1 $2" >>"$WORK/asked"\n    cp "$WORK/next" "$WORK/response"\n    [ "$CASE" != late ] || cp "$WORK/good" "$WORK/next"\n}\nenrol_token_reads_back\necho read\n'
    } >"$work/run.sh"
    printf '{"result":[{"id":"3","expirationDate":"2030-01-01T00:00:00Z"}]}' >"$work/good"
    for case_name in good late never other; do
        rm -f "$work/pauses" "$work/asked"
        case "$case_name" in
        good) cp "$work/good" "$work/next" ;;
        other) printf '{"result":[{"id":"3","expirationDate":"2031-01-01T00:00:00Z"}]}' >"$work/next" ;;
        *) printf '{}' >"$work/next" ;;
        esac
        CASE="$case_name" timeout 60 sh "$work/run.sh" >"$work/$case_name.out" 2>&1 || true
        touch "$work/pauses"
        printf '%s:%s:%s:%s\n' "$case_name" "$(cat "$work/$case_name.out")" "$(sort "$work/asked" | uniq -c | tr -s ' ')" "$(wc -l <"$work/pauses")"
    done >"$work/seen"
    [[ "$(cat "$work/seen")" == 'good:read: 1 POST /management/v1/users/2/pats/_search:0
late:read: 2 POST /management/v1/users/2/pats/_search:1
never:error: the new enrolment token does not read back with its expiry: 10 POST /management/v1/users/2/pats/_search:10
other:error: the new enrolment token does not read back with its expiry: 10 POST /management/v1/users/2/pats/_search:10' ]] || { cat "$work/seen" >&2; result=1; }
    grep -qxF '    enrol_token_reads_back' "$script" || result=1
    rm -rf "$work"
    return "$result"
}

zitadel_enrol_token_is_mounted_by_nobody() {
    local name members="" passkey_members="" rp_members=""
    ! grep -q -e 'enrol-client' -e 'enrol_zitadel_token' "$COMPOSE_FILE" || return 1
    for name in $(compose_service_names); do
        if service_items "$name" volumes | grep -qE 'zitadel-out(:|$)'; then
            members+="$name "
        fi
        if service_items "$name" volumes | grep -qF 'secrets/zitadel-passkey'; then
            passkey_members+="$name "
        fi
        if service_items "$name" volumes | grep -qF 'secrets/passkey-rp'; then
            rp_members+="$name "
        fi
    done
    [[ "$members" == 'zitadelinit zitadelsetup ' && "$passkey_members" == 'passkeyenrol zitadelinit ' && "$rp_members" == 'zitadelinit ' ]] \
        && [[ "$(service_items passkeyenrol volumes | grep -F 'secrets/zitadel-passkey')" == '      - ./secrets/zitadel-passkey:/run/ostyr-passkey:ro' ]] \
        && [[ "$(service_items zitadelinit volumes | grep -F 'secrets/zitadel-passkey')" == '      - ./secrets/zitadel-passkey:/run/zitadel-passkey' ]] \
        && [[ "$(service_items zitadelinit volumes | grep -F 'secrets/passkey-rp')" == '      - ./secrets/passkey-rp:/run/passkey-rp:ro' ]]
}

passkeyenrol_is_hardened() {
    local block module="${STATIC_TEST_PASSKEY_MODULE_FILE:-$CONFIG_DIR/passkey-enrol-module.yaml}" name members=""
    block="$(named_service passkeyenrol)"
    grep -qx '    image: ostyr-platform:local' <<<"$block" && grep -qx '    pull_policy: never' <<<"$block" && grep -qx '    user: 65532:65532' <<<"$block" \
        && grep -qx '    read_only: true' <<<"$block" && grep -qx '    cap_drop: \[ALL\]' <<<"$block" && grep -qF 'no-new-privileges:true' <<<"$block" \
        && grep -qx '    restart: unless-stopped' <<<"$block" && grep -qx '    profiles: \[passkey\]' <<<"$block" && [[ "$(grep -c 'profiles:' "$COMPOSE_FILE")" -eq 2 ]] \
        && grep -qx '    secrets: \[pg_service_password, pg_ca, api_tls_key, api_tls_cert, enrol_store_key\]' <<<"$block" && grep -qx '      - net.ipv4.ip_forward=0' <<<"$block" \
        && grep -qx '    command: \["/usr/local/bin/ostyr-passkey-enrol", "/etc/ostyr/passkey-enrol-module.yaml", "/run/ostyr-passkey/passkey-enrol.yaml"\]' <<<"$block" \
        && [[ "$(service_networks passkeyenrol)" == $'      passkey_pg: {}\n      zitadel_net: {}\n      waf_passkey:\n        ipv4_address: 172.29.73.11' ]] \
        && [[ "$(service_items passkeyenrol volumes)" == '      - ./config:/etc/ostyr:ro'$'\n''      - ./secrets/zitadel-passkey:/run/ostyr-passkey:ro'$'\n''      - passkeystate:/var/lib/ostyr-passkey-enrol' ]] \
        && ! service_has_key passkeyenrol ports \
        && grep -qx '        condition: service_completed_successfully' <<<"$block" && grep -qx '        condition: service_healthy' <<<"$block" \
        && ! grep -q -e 'cap_add' -e 'environment' -e 'network_mode' -e 'extra_hosts' <<<"$block" || return 1
    ! grep -q 'passkey_edge' "$COMPOSE_FILE" || return 1
    for name in $(compose_service_names); do
        if service_networks "$name" | grep -qx '      passkey_pg: {}'; then
            members+="$name "
        fi
    done
    [[ "$members" == 'passkeyenrol postgres ' ]] && [[ "$(grep -c 'passkey_pg' "$COMPOSE_FILE")" -eq 3 ]] \
        && [[ "$(grep -c 'enrol_store_key' "$COMPOSE_FILE")" -eq 2 && "$(grep -c 'passkeystate' "$COMPOSE_FILE")" -eq 2 ]] \
        && [[ "$(cat "$module")" == "$(printf '%s\n' 'name: ostyr-passkey-enrol' 'version: 0.0.0' 'listen: 0.0.0.0:8443' 'settings:' '  tls_certificate: /run/secrets/api_tls_cert' '  tls_key: /run/secrets/api_tls_key' \
            '  accounts_store: /var/lib/ostyr-passkey-enrol/accounts.json' '  audit_log: /var/lib/ostyr-passkey-enrol/audit.log' '  key_file: /run/secrets/enrol_store_key' '  compromised_list: /etc/ostyr/compromised.txt' '  trusted_forwarders: 172.29.73.10')" ]] \
        && ! grep -q -e 172.29.63.10 "$module"
}

passkey_scripts_behave() {
    local script="${STATIC_TEST_ZITADEL_INIT_FILE:-$CONFIG_DIR/zitadel-init.sh}" work result=0 bad
    mkdir -p "$COMPOSE_DIR/../../target"
    work="$(mktemp -d "$COMPOSE_DIR/../../target/passkey-rp.XXXXXX")"
    mkdir "$work/dir" "$work/out" "$work/rp"
    {
        printf 'set -eu\nfail() { printf "error: %%s\\n" "$1" >&2; exit 1; }\n'
        printf 'PASSKEY_RP_FILE=%s/rp/passkey-rp.yaml\nPASSKEY_DIR=%s/dir\nOUT_DIR=%s/out\n' "$work" "$work" "$work"
        sed -n '/^readonly RP_PATTERN=/p;/^readonly PASSKEY_PORT=/p;/^readonly WEB_PORT=/p;/^readonly PASSKEY_RP_NAME=/p;/^readonly RP_FILE_MAX_BYTES=/p;/^readonly ENROL_TOKEN_FILE=/p;/^readonly STAGED_ENROL=/p' "$script"
        sed -n '/^readonly ENROL_IDS_FILE=/p;/^readonly STAGED_IDS=/p;/^readonly ENROL_SETTINGS_FILE=/p;/^readonly STAGED_PASSKEY=/p;/^readonly LEFTOVER_ENROL_TOKEN=/p' "$script"
        sed -n '/^read_passkey_rp() {$/,/^}$/p;/^write_passkey_files() {$/,/^}$/p' "$script"
        printf 'ISSUER=https://zitadel:8080\nTENANT=default\nORG_ID=280000000000000001\nENROL_ID=280000000000000002\nENROL_PAT_ID=280000000000000003\nDECOY_ID=280000000000000004\n'
    } >"$work/lib.sh"
    printf 'read_passkey_rp\nprintf "rp=%%s\\n" "$RP_ID"\n' >"$work/read.sh"
    cat "$work/lib.sh" "$work/read.sh" >"$work/head.sh"
    sh "$work/head.sh" >"$work/absent.out" 2>&1 || result=1
    [[ "$(cat "$work/absent.out")" == 'rp=' ]] || result=1
    printf 'rp_id: lab.example\n' >"$work/rp/passkey-rp.yaml"
    sh "$work/head.sh" >"$work/good.out" 2>&1 || result=1
    [[ "$(cat "$work/good.out")" == 'rp=lab.example' ]] || result=1
    for bad in 'rp_id: Lab.example\n' 'rp_id: -x.example\n' 'rp_id: a b\n' 'rp_id: lab.example' 'rp_id: lab.example\n\n' 'rp_id: lab.example\nrp_id: x.example\n' 'rp_id: lab.example/x\n' 'rp_id: 192.0.2.7;\n' '\n' 'rp_id: \n'; do
        printf "$bad" >"$work/rp/passkey-rp.yaml"
        if sh "$work/head.sh" >"$work/bad.out" 2>&1 || grep -q '^rp=' "$work/bad.out" || ! grep -q 'refused' "$work/bad.out"; then
            result=1
        fi
    done
    rm -f "$work/rp/passkey-rp.yaml"
    ln -s /etc/hostname "$work/rp/passkey-rp.yaml"
    if sh "$work/head.sh" >"$work/bad.out" 2>&1 || ! grep -q 'not a regular file' "$work/bad.out"; then
        result=1
    fi
    rm -f "$work/rp/passkey-rp.yaml"
    printf 'rp_id: lab.example\n' >"$work/rp/passkey-rp.yaml"
    printf 'read_passkey_rp\numask 022\nprintf "%%s" planted-token >"$STAGED_ENROL"\nchmod 0600 "$STAGED_ENROL"\nprintf "%%s" old-token >"$LEFTOVER_ENROL_TOKEN"\nwrite_passkey_files\nprintf "done\\n"\n' >"$work/write.sh"
    cat "$work/lib.sh" "$work/write.sh" >"$work/head.sh"
    sh "$work/head.sh" >"$work/write.out" 2>&1 || result=1
    [[ "$(cat "$work/dir/enrol-ids.yaml")" == "$(printf 'enrol_user_id: 280000000000000002\nenrol_pat_id: 280000000000000003\ndecoy_user_id: 280000000000000004')" ]] || result=1
    [[ "$(cat "$work/dir/passkey-enrol.yaml")" == "$(printf '%s\n' 'pg_settings: /etc/ostyr/pg.yaml' 'zitadel_base_url: https://zitadel:8080' 'credential_token_file: /run/ostyr-passkey/enrol-client.pat' \
        'recorded_ids_file: /run/ostyr-passkey/enrol-ids.yaml' 'ca_file: /run/secrets/pg_ca' 'rp_id: lab.example' 'rp_origin: https://lab.example:9445' 'sign_in_url: https://lab.example:9443/login' 'rp_name: Ostyr' 'tenants:' \
        '  - tenant: default' '    organisation_id: "280000000000000001"')" ]] || result=1
    [[ "$(cat "$work/dir/enrol-client.pat")" == planted-token && ! -e "$work/out/enrol-client.pat" && "$(ls -A "$work/dir" | sort | tr '\n' ' ')" == 'enrol-client.pat enrol-ids.yaml passkey-enrol.yaml ' ]] || result=1
    [[ "$(stat -c %a "$work/dir/enrol-client.pat" "$work/dir/enrol-ids.yaml" "$work/dir/passkey-enrol.yaml" | tr '\n' ' ')" == '600 600 600 ' ]] || result=1
    rm -rf "$work/dir" "$work/out"
    mkdir "$work/dir" "$work/out"
    rm -f "$work/rp/passkey-rp.yaml"
    sh "$work/head.sh" >"$work/write.out" 2>&1 || result=1
    [[ "$(ls -A "$work/dir" | sort | tr '\n' ' ')" == 'enrol-client.pat enrol-ids.yaml ' ]] || result=1
    rm -rf "$work"
    return "$result"
}

init_renders_the_passkey_files() {
    local work outcome=0 text
    mkdir -p "$COMPOSE_DIR/../../target"
    work="$(mktemp -d "$COMPOSE_DIR/../../target/passkey-init.XXXXXX")"
    mkdir "$work/dns" "$work/dns/secrets" "$work/ip" "$work/ip/secrets"
    chmod 0700 "$work/dns/secrets" "$work/ip/secrets"
    cp "$CH_INIT_FILE" "$work/dns/init.sh"
    cp "$CH_INIT_FILE" "$work/ip/init.sh"
    bash "$work/dns/init.sh" Lab.Example >"$work/dns.log" 2>&1 || outcome=1
    [[ "$(cat "$work/dns/secrets/passkey-rp/passkey-rp.yaml")" == 'rp_id: lab.example' && "$(stat -c %u:%g:%a:%h "$work/dns/secrets/passkey-rp/passkey-rp.yaml")" == 0:0:644:1 \
        && "$(stat -c %u:%g:%a "$work/dns/secrets/passkey-rp")" == 0:0:755 && "$(ls -A "$work/dns/secrets/passkey-rp")" == passkey-rp.yaml ]] || outcome=1
    [[ "$(stat -c %u:%g:%a:%s "$work/dns/secrets/enrol_store.key")" == 65532:65532:400:32 && "$(stat -c %u:%g:%a "$work/dns/secrets/zitadel-passkey")" == 65532:65532:700 \
        && -z "$(ls -A "$work/dns/secrets/zitadel-passkey")" ]] || outcome=1
    find "$work/dns/secrets" -type f -exec sha256sum {} + | sort >"$work/before"
    bash "$work/dns/init.sh" Lab.Example >>"$work/dns.log" 2>&1 || outcome=1
    find "$work/dns/secrets" -type f -exec sha256sum {} + | sort >"$work/after"
    cmp -s "$work/before" "$work/after" || outcome=1
    if bash "$work/dns/init.sh" other.example >"$work/other.log" 2>&1 || ! grep -q 'another public host was given' "$work/other.log"; then
        outcome=1
    fi
    for text in 'rp_id: lab.example\n\n' 'rp_id: lab.example'; do
        printf "$text" >"$work/dns/secrets/passkey-rp/passkey-rp.yaml"
        if bash "$work/dns/init.sh" Lab.Example >"$work/plant.log" 2>&1 || ! grep -q 'another public host was given' "$work/plant.log"; then
            outcome=1
        fi
    done
    bash "$work/ip/init.sh" 192.0.2.7 >"$work/ip.log" 2>&1 || outcome=1
    [[ ! -e "$work/ip/secrets/passkey-rp" && -d "$work/ip/secrets/zitadel-passkey" && -f "$work/ip/secrets/enrol_store.key" ]] || outcome=1
    mkdir "$work/ip/secrets/passkey-rp"
    bash "$work/ip/init.sh" 192.0.2.7 >"$work/ip1.log" 2>&1 || outcome=1
    printf 'rp_id: x.example\n' >"$work/ip/secrets/passkey-rp/passkey-rp.yaml"
    if bash "$work/ip/init.sh" 192.0.2.7 >"$work/ip2.log" 2>&1 || ! grep -q 'no WebAuthn relying party id' "$work/ip2.log"; then
        outcome=1
    fi
    rm -rf "$work/dns/secrets/passkey-rp"
    ln -s /nonexistent "$work/dns/secrets/passkey-rp"
    if bash "$work/dns/init.sh" Lab.Example >"$work/link.log" 2>&1 || ! grep -q 'passkey-rp is a symlink, refused' "$work/link.log"; then
        outcome=1
    fi
    rm -f "$work/dns/secrets/passkey-rp"
    chmod 0644 "$work/dns/secrets/enrol_store.key"
    if bash "$work/dns/init.sh" Lab.Example >"$work/mode.log" 2>&1 || ! grep -q 'enrol_store.key must have mode 400' "$work/mode.log"; then
        outcome=1
    fi
    rm -rf "$work"
    [[ "$outcome" -eq 0 ]]
}

readonly WAF_DOCKERFILE="${STATIC_TEST_WAF_DOCKERFILE:-$COMPOSE_DIR/image/waf.Dockerfile}"
readonly WAF_BOOTSTRAP_FILE="${STATIC_TEST_WAF_BOOTSTRAP_FILE:-$COMPOSE_DIR/image/waf-bootstrap.json}"
readonly WAF_BOOTSTRAP='{"admin":{"listen":"unix//var/lib/ostyr-waf-admin/admin/caddy-admin.sock","config":{"persist":false}}}'
readonly CADDY_DIR="${STATIC_TEST_CADDY_DIR:-$COMPOSE_DIR/image/caddy}"
readonly CADDY_SCRIPT_FILE="${STATIC_TEST_CADDY_SCRIPT_FILE:-$CADDY_DIR/build-caddy.sh}"
readonly CADDY_MODULES_FILE="${STATIC_TEST_CADDY_MODULES_FILE:-$CADDY_DIR/modules.env}"
readonly GO_MOD_FILE="${STATIC_TEST_GO_MOD_FILE:-$CADDY_DIR/go.mod}"
readonly GO_SUM_FILE="${STATIC_TEST_GO_SUM_FILE:-$CADDY_DIR/go.sum}"
readonly PINS_FILE="${STATIC_TEST_PINS_FILE:-$COMPOSE_DIR/../../lab/images/pins.tsv}"
readonly CADDY_MODULES_LIST="${STATIC_TEST_CADDY_MODULES_LIST:-$TESTS_DIR/expected-caddy-modules.txt}"
readonly CADDY_MODULES_LIST_DIGEST=06d4487947e707649c358b1e43e7065335cf0b06730adf99980c7e36d6b62e7c
readonly CADDY_BINARY_DIGEST=589d2136f03cfbbe6d6df897a7855b0ebc80f1e472da545cd2abbfd118d362c5
readonly GO_SUM_DIGEST=8e2177909ad60c10049f118b0b362182e9943a100604eeb1837905ba376462f6
readonly UBUNTU_INDEX_DIGEST=168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
readonly CADDY_SCRIPT_ENVIRONMENT='export CGO_ENABLED=0
export PATH="$go_root/bin:$work_dir/gopath/bin:$PATH"
export GOPATH="$work_dir/gopath" GOCACHE="$work_dir/gocache" GOTOOLCHAIN=local
export GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org GONOSUMDB='"''"' GONOSUMCHECK='"''"' GOPRIVATE='"''"' GOINSECURE='"''"' GONOPROXY='"''"' GOFLAGS='"''"'
export TMPDIR="$work_dir/xcaddy-tmp"
GOFLAGS=-mod=readonly go build -trimpath -ldflags '"'-w -s'"' -o "$output" .'
readonly CADDY_MODULES='CADDY_MODULE=github.com/caddyserver/caddy/v2
CADDY_VERSION=v2.11.9
XCADDY_MODULE=github.com/caddyserver/xcaddy
XCADDY_VERSION=v0.4.7
BOUNCER_MODULE=github.com/hslatman/caddy-crowdsec-bouncer
BOUNCER_VERSION=v0.15.1'

bootstrap_is_pinned() {
    [[ "$(cat "$WAF_BOOTSTRAP_FILE"; printf x)" == "$WAF_BOOTSTRAP"x ]] && grep -qxF 'COPY --chown=0:0 bootstrap.json /etc/ostyr-waf/bootstrap.json' "$WAF_DOCKERFILE"
}

waf_image_is_pinned() {
    local expected platform_from
    platform_from="$(grep -m 1 '^FROM gcr.io/distroless/' "$DOCKERFILE")"
    expected="$(printf '%s\n' "$platform_from AS ca-bundle" \
        "FROM ubuntu:24.04@sha256:$UBUNTU_INDEX_DIGEST AS caddy-build" \
        'COPY --from=ca-bundle /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt' \
        'COPY go.tar.gz /tmp/go.tar.gz' \
        'COPY caddy-build/ /build/src/' \
        'RUN mkdir /opt/go /out && tar -xzf /tmp/go.tar.gz -C /opt/go --strip-components=1 && bash /build/src/build-caddy.sh /opt/go /build/work /out/caddy' \
        "RUN chmod 0755 /out/caddy && echo \"$CADDY_BINARY_DIGEST  /out/caddy\" | sha256sum --check -" \
        "$platform_from" \
        'COPY --from=caddy-build --chown=0:0 /out/caddy /usr/bin/caddy' \
        'COPY --chown=0:0 ostyr-waf /usr/local/bin/ostyr-waf' \
        'COPY --chown=0:0 ostyr-healthcheck /usr/local/bin/ostyr-healthcheck' \
        'COPY --chown=0:0 bootstrap.json /etc/ostyr-waf/bootstrap.json' \
        'COPY --chown=61183:61183 admin-state/ /var/lib/ostyr-waf-admin/' \
        'COPY --chown=61183:61183 waf-state/ /var/lib/ostyr-waf/' \
        'USER 61183:61183')"
    [[ "$(cat "$WAF_DOCKERFILE")" == "$expected" && "$platform_from" == FROM\ gcr.io/distroless/cc-debian13:nonroot@sha256:* ]] \
        && [[ -z "$(grep -iE 'caddy|waf' "$DOCKERFILE" || true)" ]] \
        && [[ "$(awk -F'\t' '$1 == "ubuntu-index" {print $2}' "$PINS_FILE")" == "$UBUNTU_INDEX_DIGEST" ]] \
        && [[ -z "$(grep -iE 'launchpad|dpkg-deb|gpgv|CADDY_DEB|fetch_caddy' "$BUILD_FILE" || true)" ]] \
        && grep -qxF '    fetch_go' "$BUILD_FILE" && grep -qxF '    cp -R "$COMPOSE_DIR/image/caddy" "$OUT_DIR/waf/caddy-build"' "$BUILD_FILE" \
        && grep -qxF '    docker build -t ostyr-waf:local "$OUT_DIR/waf"' "$BUILD_FILE"
}

caddy_build_is_pinned() {
    [[ "$(grep -E '^(export |GOFLAGS=)' "$CADDY_SCRIPT_FILE")" == "$CADDY_SCRIPT_ENVIRONMENT" ]] \
        && [[ "$(grep -vE '^#' "$CADDY_SCRIPT_FILE" | grep -cE 'go (build|install)|GO[A-Z]*=|CGO')" -eq 5 ]] \
        && [[ "$(cat "$CADDY_MODULES_FILE")" == "$CADDY_MODULES" ]] \
        && [[ "$(sha256sum <"$GO_SUM_FILE" | cut -d' ' -f1)" == "$GO_SUM_DIGEST" ]] \
        && [[ "$(awk -F'\t' '$1 == "waf-go" {print $2}' "$PINS_FILE")" == 625e6b3f7170876645a980a9c5813c1bba8b3182ba2d06f002b8dcbb599b9f1f ]] \
        && [[ -z "$(find "$CADDY_DIR" -mindepth 1 ! -name build-caddy.sh ! -name modules.env ! -name go.mod ! -name go.sum -print)" ]]
}

caddy_go_line_is_pinned() {
    [[ "$(grep -E '^[[:space:]]*go([[:space:]]|$)' "$GO_MOD_FILE")" == 'go 1.26.12' ]]
}

caddy_go_mod_replaces_nothing() {
    [[ -s "$GO_MOD_FILE" ]] && ! grep -qE '^[[:space:]]*replace([[:space:](]|$)' "$GO_MOD_FILE"
}

fetch_go_enforces_the_pinned_digest() {
    local work outcome=0 zeros
    zeros="$(printf '0%.0s' {1..64})"
    mkdir -p "$COMPOSE_DIR/../../target"
    work="$(mktemp -d "$COMPOSE_DIR/../../target/fetch-go.XXXXXX")"
    mkdir -p "$work/out/waf" "$work/dl"
    printf 'fake go\n' >"$work/dl/go.tar.gz"
    sed -n '/^digest_of() {$/,/^}$/p;/^pin_field() {$/,/^}$/p;/^fetch_go() {$/,/^}$/p' "$BUILD_FILE" >"$work/functions.sh"
    printf 'waf-go\t%s\tgo.tar.gz\t2026-12-07\thttp://127.0.0.1:9/none\n' "$(sha256sum "$work/dl/go.tar.gz" | cut -d' ' -f1)" >"$work/pins.tsv"
    printf 'set -euo pipefail\nDOWNLOAD_DIR=%s/dl\nOUT_DIR=%s/out\nPINS_FILE=%s/pins.tsv\nGO_PIN_ROW=waf-go\n' "$work" "$work" "$work" >"$work/good.sh"
    cat "$work/functions.sh" >>"$work/good.sh"
    printf 'fetch_go\n' >>"$work/good.sh"
    bash "$work/good.sh" >"$work/good.log" 2>&1 || outcome=1
    [[ "$(cat "$work/out/waf/go.tar.gz")" == 'fake go' && -f "$work/dl/go.tar.gz" ]] || outcome=1
    rm -f "$work/out/waf/go.tar.gz"
    sed -i "s|\t[0-9a-f]\{64\}\t|\t$zeros\t|" "$work/pins.tsv"
    if bash "$work/good.sh" >"$work/bad.log" 2>&1 || ! grep -q "$work/dl/go.tar.gz" "$work/bad.log" || [[ -e "$work/dl/go.tar.gz" || -e "$work/out/waf/go.tar.gz" ]]; then
        outcome=1
    fi
    rm -rf "$work"
    [[ "$outcome" -eq 0 ]]
}

caddy_modules_listed() {
    [[ "$(sha256sum <"$CADDY_MODULES_LIST" | cut -d' ' -f1)" == "$CADDY_MODULES_LIST_DIGEST" ]] \
        && grep -qxF http.handlers.appsec "$CADDY_MODULES_LIST" && grep -qxF http.handlers.crowdsec "$CADDY_MODULES_LIST" && grep -qxF crowdsec "$CADDY_MODULES_LIST"
}

waf_state_dirs_are_private() {
    local work outcome=0 stage directory mask
    mkdir -p "$COMPOSE_DIR/../../target"
    work="$(mktemp -d "$COMPOSE_DIR/../../target/waf-build.XXXXXX")"
    stage="$work/out"
    mkdir -p "$stage/waf" "$work/functions"
    {
        printf 'COMPOSE_DIR=%s\nOUT_DIR=%s\nfetch_go() { :; }\n' "$COMPOSE_DIR" "$stage"
        sed -n '/^build_waf_context() {$/,/^}$/p' "$BUILD_FILE"
        printf 'mkdir -p "%s/target/release"\ntouch "%s/target/release/ostyr-waf" "%s/target/release/ostyr-healthcheck"\ncd "%s"\nbuild_waf_context\n' "$work" "$work" "$work" "$work"
    } >"$work/functions/run.sh"
    for mask in 022 077; do
        rm -rf "$stage" && mkdir -p "$stage/waf"
        (umask "$mask" && bash "$work/functions/run.sh") >"$work/run-$mask.log" 2>&1 || outcome=1
        [[ "$(stat -c %a "$stage/waf/bootstrap.json")" == 644 && "$(stat -c %a "$stage/waf/ostyr-healthcheck")" == 755 ]] || outcome=1
        for directory in waf/admin-state waf/admin-state/admin waf/waf-state waf/waf-state/out waf/waf-state/audit; do
            [[ "$(stat -c %a "$stage/$directory")" == 700 ]] || outcome=1
        done
    done
    rm -rf "$work"
    [[ "$outcome" -eq 0 ]]
}

waf_files_match_golden() {
    local work outcome=0 secrets name before sans
    mkdir -p "$COMPOSE_DIR/../../target"
    work="$(mktemp -d "$COMPOSE_DIR/../../target/waf-files.XXXXXX")"
    chmod 0755 "$work"
    mkdir "$work/dns" "$work/dns/secrets" "$work/ip" "$work/ip/secrets"
    chmod 0700 "$work/dns/secrets" "$work/ip/secrets"
    cp "$CH_INIT_FILE" "$work/dns/init.sh"
    cp "$CH_INIT_FILE" "$work/ip/init.sh"
    secrets="$work/dns/secrets"
    bash "$work/dns/init.sh" Lab.Example >"$work/dns.log" 2>&1 || outcome=1
    [[ "$(stat -c %u:%g:%a "$secrets/waf")" == 61183:61183:700 && "$(ls -A "$secrets/waf" | tr '\n' ' ')" == 'front.crt front.key routes.yaml settings.yaml upstream-ca.crt ' ]] || outcome=1
    [[ "$(stat -c %u:%g:%a:%h "$secrets/waf/front.key")" == 61183:61183:600:1 ]] || outcome=1
    for name in front.crt upstream-ca.crt routes.yaml settings.yaml; do
        [[ "$(stat -c %u:%g:%a:%h "$secrets/waf/$name")" == 0:0:644:1 ]] || outcome=1
    done
    cmp -s "$secrets/waf/upstream-ca.crt" "$secrets/ca.crt" || outcome=1
    cmp -s "$secrets/waf/routes.yaml" "$TESTS_DIR/expected-waf-routes.yaml" || outcome=1
    cmp -s "$secrets/waf/settings.yaml" "$TESTS_DIR/expected-waf-settings.yaml" || outcome=1
    sans="$(openssl x509 -in "$secrets/waf/front.crt" -noout -ext subjectAltName)"
    [[ "$sans" == $'X509v3 Subject Alternative Name: \n    DNS:lab.example' ]] || outcome=1
    [[ "$(openssl x509 -in "$secrets/waf/front.crt" -noout -ext extendedKeyUsage)" == $'X509v3 Extended Key Usage: \n    TLS Web Server Authentication' ]] || outcome=1
    openssl x509 -in "$secrets/waf/front.crt" -noout -text >"$work/front.txt"
    { grep -q 'Public Key Algorithm: id-ecPublicKey' "$work/front.txt" && grep -q 'ASN1 OID: prime256v1' "$work/front.txt"; } || outcome=1
    openssl verify -CAfile "$secrets/ca.crt" "$secrets/waf/front.crt" >/dev/null 2>&1 || outcome=1
    [[ "$(openssl pkey -in "$secrets/waf/front.key" -pubout)" == "$(openssl x509 -in "$secrets/waf/front.crt" -noout -pubkey)" ]] || outcome=1
    [[ -z "$(find "$secrets" -name 'ca.key' -o -name '.tls.*')" ]] || outcome=1
    find "$secrets" -type f -exec sha256sum {} + | sort >"$work/before"
    printf '# edited\n' >>"$secrets/waf/routes.yaml"
    bash "$work/dns/init.sh" Lab.Example >>"$work/dns.log" 2>&1 || outcome=1
    [[ "$(tail -n 1 "$secrets/waf/routes.yaml")" == '# edited' ]] || outcome=1
    cp "$TESTS_DIR/expected-waf-routes.yaml" "$secrets/waf/routes.yaml"
    find "$secrets" -type f -exec sha256sum {} + | sort | cmp -s - "$work/before" || outcome=1
    chmod 0640 "$secrets/waf/front.key"
    if bash "$work/dns/init.sh" Lab.Example >"$work/mode.log" 2>&1 || ! grep -q 'waf/front.key must have mode 600' "$work/mode.log"; then
        outcome=1
    fi
    chmod 0600 "$secrets/waf/front.key"
    ln "$secrets/waf/front.key" "$work/second-link"
    if bash "$work/dns/init.sh" Lab.Example >"$work/link.log" 2>&1 || ! grep -q 'more than one hard link' "$work/link.log"; then
        outcome=1
    fi
    rm -f "$work/second-link"
    chown 0:0 "$secrets/waf/front.key"
    if bash "$work/dns/init.sh" Lab.Example >"$work/owner.log" 2>&1 || ! grep -q 'waf/front.key must be a regular file owned by 61183:61183' "$work/owner.log"; then
        outcome=1
    fi
    chown 61183:61183 "$secrets/waf/front.key"
    chown 0:0 "$secrets/waf"
    if bash "$work/dns/init.sh" Lab.Example >"$work/dir.log" 2>&1 || ! grep -q 'must be a directory owned by 61183' "$work/dir.log"; then
        outcome=1
    fi
    chown 61183:61183 "$secrets/waf"
    chmod 0755 "$secrets/waf"
    if bash "$work/dns/init.sh" Lab.Example >"$work/open.log" 2>&1 || ! grep -q 'must be a directory owned by 61183 with mode 700' "$work/open.log"; then
        outcome=1
    fi
    chmod 0700 "$secrets/waf"
    cp "$secrets/waf/upstream-ca.crt" "$work/ca-copy"
    printf 'other\n' >>"$secrets/waf/upstream-ca.crt"
    if bash "$work/dns/init.sh" Lab.Example >"$work/ca.log" 2>&1 || ! grep -q 'upstream-ca.crt differs from ca.crt' "$work/ca.log"; then
        outcome=1
    fi
    cp "$work/ca-copy" "$secrets/waf/upstream-ca.crt"
    before="$(find "$secrets" -type f -exec sha256sum {} + | sort | tr '\n' ' ')"
    mv "$secrets/waf" "$work/waf-moved"
    if bash "$work/dns/init.sh" Lab.Example >"$work/old.log" 2>&1 || ! grep -q 'platform-ca.pem' "$work/old.log" || [[ -e "$secrets/waf" ]]; then
        outcome=1
    fi
    mv "$work/waf-moved" "$secrets/waf"
    [[ "$(find "$secrets" -type f -exec sha256sum {} + | sort | tr '\n' ' ')" == "$before" ]] || outcome=1
    bash "$work/ip/init.sh" 192.0.2.7 >"$work/ip.log" 2>&1 || outcome=1
    { [[ ! -e "$work/ip/secrets/waf" ]] && [[ "$(grep -c 'is an IPv4 address, which has no name for the WAF front certificate' "$work/ip.log")" == 1 ]]; } || outcome=1
    bash "$work/ip/init.sh" 192.0.2.7 >"$work/ip2.log" 2>&1 || outcome=1
    rm -rf "$work"
    [[ "$outcome" -eq 0 ]]
}

org_login_policy_behaves() {
    local script="${STATIC_TEST_ZITADEL_INIT_FILE:-$CONFIG_DIR/zitadel-init.sh}" work result=0 field
    mkdir -p "$COMPOSE_DIR/../../target"
    work="$(mktemp -d "$COMPOSE_DIR/../../target/org-policy.XXXXXX")"
    mkdir "$work/w"
    {
        printf 'set -eu\nWORK=%s/w\nORG_ID=280000000000000001\nfail() { printf "error: %%s\\n" "$1" >&2; exit 1; }\n' "$work"
        printf 'must() { printf "%%s %%s\\n" "$1" "$2" >>"$WORK/calls"; case "$1 $2" in\n'
        printf '"GET /management/v1/policies/login") cp "$WORK/../policy.json" "$WORK/response" ;;\n'
        printf '"GET /v2/settings/login?ctx.orgId=280000000000000001") cp "$WORK/../settings.json" "$WORK/response" ;;\nesac; }\n'
        sed -n '/^org_login_policy_body() {$/,/^}$/p;/^org_login_policy_unchanged() {$/,/^}$/p;/^set_org_login_policy() {$/,/^}$/p;/^check_org_login_policy() {$/,/^}$/p' "$script"
    } >"$work/lib.sh"
    printf 'set_org_login_policy\n' >"$work/set.sh"
    printf 'check_org_login_policy 280000000000000001\n' >"$work/check.sh"
    cat "$work/lib.sh" "$work/set.sh" >"$work/set.full"
    cat "$work/lib.sh" "$work/check.sh" >"$work/check.full"
    printf '%s' '{"settings":{"resourceOwnerType":"RESOURCE_OWNER_TYPE_ORG","passkeysType":"PASSKEYS_TYPE_ALLOWED","ignoreUnknownUsernames":true,"hidePasswordReset":true}}' >"$work/settings.good"
    cp "$work/settings.good" "$work/settings.json"
    printf '%s' '{"policy":{"passwordlessType":"PASSWORDLESS_TYPE_ALLOWED","hidePasswordReset":true,"ignoreUnknownUsernames":true,"disableLoginWithEmail":true,"disableLoginWithPhone":true}}' >"$work/same.json"
    printf '%s' '{"policy":{"isDefault":true,"allowUsernamePassword":true}}' >"$work/policy.json"
    : >"$work/w/calls"
    sh "$work/set.full" >"$work/out" 2>&1 || result=1
    [[ "$(tr '\n' ',' <"$work/w/calls")" == 'GET /management/v1/policies/login,POST /management/v1/policies/login,GET /v2/settings/login?ctx.orgId=280000000000000001,' ]] || result=1
    jq '.policy.isDefault = true' "$work/same.json" >"$work/policy.json"
    : >"$work/w/calls"
    sh "$work/set.full" >"$work/out" 2>&1 || result=1
    [[ "$(tr '\n' ',' <"$work/w/calls")" == 'GET /management/v1/policies/login,POST /management/v1/policies/login,GET /v2/settings/login?ctx.orgId=280000000000000001,' ]] || result=1
    for field in absent false; do
        jq --arg field "$field" 'if $field == "false" then .policy.isDefault = false else . end' "$work/same.json" >"$work/policy.json"
        : >"$work/w/calls"
        sh "$work/set.full" >"$work/out" 2>&1 || result=1
        [[ "$(tr '\n' ',' <"$work/w/calls")" == 'GET /management/v1/policies/login,GET /v2/settings/login?ctx.orgId=280000000000000001,' && "$(cat "$work/out")" == 'org login policy unchanged' ]] || result=1
    done
    for field in allowUsernamePassword allowRegister allowExternalIdp forceMfa forceMfaLocalOnly passwordlessType hidePasswordReset ignoreUnknownUsernames allowDomainDiscovery \
        disableLoginWithEmail disableLoginWithPhone; do
        jq --arg field "$field" '.policy[$field] = (if $field == "passwordlessType" then "PASSWORDLESS_TYPE_NOT_ALLOWED" else ((.policy[$field] // false) | not) end)' "$work/same.json" >"$work/policy.json"
        : >"$work/w/calls"
        sh "$work/set.full" >"$work/out" 2>&1 || result=1
        [[ "$(tr '\n' ',' <"$work/w/calls")" == 'GET /management/v1/policies/login,PUT /management/v1/policies/login,GET /v2/settings/login?ctx.orgId=280000000000000001,' ]] || result=1
    done
    cp "$work/same.json" "$work/policy.json"
    for field in '.settings.allowUsernamePassword = true' '.settings.allowRegister = true' '.settings.allowExternalIdp = true' '.settings.forceMfa = true' \
        '.settings.secondFactors = ["SECOND_FACTOR_TYPE_OTP"]' '.settings.multiFactors = ["MULTI_FACTOR_TYPE_U2F_WITH_VERIFICATION"]' '.settings.ignoreUnknownUsernames = false' \
        '.settings.passkeysType = "PASSKEYS_TYPE_NOT_ALLOWED"' '.settings.resourceOwnerType = "RESOURCE_OWNER_TYPE_INSTANCE"'; do
        jq "$field" "$work/settings.good" >"$work/settings.json"
        if sh "$work/set.full" >"$work/out" 2>&1 || ! grep -q 'did not read back as passkey-only' "$work/out"; then
            result=1
        fi
    done
    cp "$work/settings.good" "$work/settings.json"
    sh "$work/check.full" >"$work/out" 2>&1 || result=1
    for field in '.settings.secondFactors = ["SECOND_FACTOR_TYPE_OTP"]' '.settings.multiFactors = ["MULTI_FACTOR_TYPE_U2F_WITH_VERIFICATION"]'; do
        jq "$field" "$work/settings.good" >"$work/settings.json"
        if sh "$work/check.full" >"$work/out" 2>&1 || ! grep -q 'refused before any write' "$work/out"; then
            result=1
        fi
    done
    jq '.settings.resourceOwnerType = "RESOURCE_OWNER_TYPE_INSTANCE" | .settings.secondFactors = ["SECOND_FACTOR_TYPE_OTP"]' "$work/settings.good" >"$work/settings.json"
    sh "$work/check.full" >"$work/out" 2>&1 || result=1
    grep -qxF '        check_org_login_policy "$live_org"' "$script" || result=1
    [[ "$(grep -n -e '^set_policies$' -e '^set_org_login_policy$' -e '^find_or_create_project$' "$script" | cut -d: -f2 | tr '\n' ' ')" == 'set_policies set_org_login_policy find_or_create_project ' ]] || result=1
    rm -rf "$work"
    return "$result"
}

passkey_login_files_agree() {
    local script="${STATIC_TEST_ZITADEL_INIT_FILE:-$CONFIG_DIR/zitadel-init.sh}" web="${STATIC_TEST_WEB_UI_FILE:-$CONFIG_DIR/web-ui.yaml}" module="${STATIC_TEST_MODULE_FILE:-$CONFIG_DIR/module.yaml}"
    grep -qF "nmfa_amr: [mfa]\\n' " "$script" && [[ "$(grep -c 'mfa_amr' "$script")" -eq 1 ]] \
        && grep -qxF "        printf 'rp_id: %s\\nrp_origin: https://%s:%s\\n' \"\$RP_ID\" \"\$RP_ID\" \"\$WEB_PORT\" >>\"\$STAGED_PLATFORM\"" "$script" \
        && [[ "$(grep -B1 -F "rp_id: %s\\nrp_origin: https://%s:%s\\n' \"\$RP_ID\" \"\$RP_ID\" \"\$WEB_PORT\"" "$script" | head -n 1)" == '    if [ -n "$RP_ID" ]; then' ]] \
        && grep -qxF 'readonly WEB_PORT=9443' "$script" \
        && ! sed '/^read_passkey_rp() {$/,/^}$/d' "$script" | grep -q 'RP_ID=' && grep -qxF 'login: passkey' "$web" && ! grep -q -i -e webauthn -e passkey "$module"
}


zitadelinit_provisions_the_enrolment_user() {
    local script="${STATIC_TEST_ZITADEL_INIT_FILE:-$CONFIG_DIR/zitadel-init.sh}"
    grep -qxF 'readonly ENROL_USER=enrol-client' "$script" && grep -qxF 'readonly ENROL_PAT_EXPIRY=2030-01-01T00:00:00Z' "$script" && grep -qxF 'readonly ENROL_TOKEN_MAX_BYTES=512' "$script" \
        && grep -qxF 'readonly ENROL_TOKEN_FILE="$PASSKEY_DIR/enrol-client.pat"' "$script" && grep -qxF 'readonly STAGED_ENROL="$PASSKEY_DIR/.enrol-client.pat.new"' "$script" \
        && grep -qxF 'readonly PASSKEY_DIR=/run/zitadel-passkey' "$script" && grep -qxF 'readonly LEFTOVER_ENROL_TOKEN="$OUT_DIR/enrol-client.pat"' "$script" \
        && grep -qF "tr -d 'A-Za-z0-9._-' <\"\$1\"" "$script" && grep -qF -- '--max-filesize "$MAX_RESPONSE_BYTES"' "$script" \
        && grep -qxF '        check_enrol_state "$live_org"' "$script" && grep -qxF '    check_enrol_members "$org" "$LIVE_ENROL_ID"' "$script" \
        && grep -qxF '    check_enrol_members "$ORG_ID" "$ENROL_ID"' "$script" && grep -qxF '    check_enrol_memberships "$ORG_ID" "$ENROL_ID" strict' "$script" \
        && grep -qxF '        check_enrol_memberships "$org" "$LIVE_ENROL_ID" loose' "$script" && grep -qxF '    CALL_TOKEN_FILE="$ENROL_TOKEN_FILE"' "$script" \
        && grep -qxF '        mv -f "$STAGED_ENROL" "$ENROL_TOKEN_FILE"' "$script" && grep -qxF '    ENROL_PAT_ID="$recorded_pat"' "$script" \
        && grep -qxF '            must DELETE "/management/v1/users/$ENROL_ID/pats/$id" "$ORG_ID"' "$script" && grep -qxF '            must DELETE "/management/v1/users/$ENROL_ID/keys/$id" "$ORG_ID"' "$script" \
        && grep -qxF '            must DELETE "/management/v1/users/$ENROL_ID/secret" "$ORG_ID"' "$script" \
        && grep -qF 'length) == 1 and $found[0].id == $id and $found[0].expirationDate > $now' "$script" && grep -qF '.id == $id and .expirationDate == $expiry' "$script" \
        && grep -qF 'then $shape == "loose"' "$script" && grep -qF '$found[0].roles == [$role]' "$script" && grep -qF 'the enrolment user holds a user grant' "$script" \
        && grep -qF 'is now another user' "$script" && grep -qF 'holds $ENROL_ROLE: refused' "$script" && grep -qF 'is longer than one page' "$script" \
        && grep -qF 'is already taken by a user that is not a machine user' "$script" && grep -qF 'enrol_user: %s\nenrol_user_id: %s\nenrol_pat_id: %s\n' "$script" \
        && [[ "$(grep -n -e '^read_passkey_rp$' -e '^check_live_state$' -e '^ensure_decoy$' -e '^ensure_enrol$' -e '^write_settings$' -e '^write_passkey_files$' -e '^prune_enrol_credentials$' "$script" | cut -d: -f2 | tr '\n' ' ')" \
            == 'read_passkey_rp check_live_state ensure_decoy ensure_enrol write_settings write_passkey_files prune_enrol_credentials ' ]] \
        && ! grep -n -e 'arg token' -e 'argjson token' -e 'STAGED_ENROL=.*SETTINGS_DIR' -e 'ENROL_TOKEN_FILE=.*SETTINGS_DIR' -e 'enrol-client.pat.*SETTINGS_DIR' "$script"
}

zitadelinit_sets_permission_check_v2() {
    local script="${STATIC_TEST_ZITADEL_INIT_FILE:-$CONFIG_DIR/zitadel-init.sh}"
    grep -qF '{loginV2:{required:true,baseUri:$uri},permissionCheckV2:true}' "$script" \
        && grep -qF "[ \"\$(jq -r '.permissionCheckV2.enabled // false' \"\$WORK/response\")\" = true ] || fail 'the instance permission check v2 feature did not stick'" "$script" \
        && [[ "$(sed -n '/^set_features() {$/,/^}/p' "$script" | grep -c -e 'must PUT /v2/features/instance' -e 'must GET /v2/features/instance')" -eq 2 ]]
}

zitadel_init_secrets_are_made() {
    grep -qF 'zitadel_server.key zitadel_server.crt agent_ca.crt' "$CH_INIT_FILE" && grep -qF 'make_leaf zitadel_server zitadel DNS:zitadel "$scratch"' "$CH_INIT_FILE" \
        && grep -qx 'make_masterkey' "$CH_INIT_FILE" && grep -qx 'make_random_file zitadel_db_password base64' "$CH_INIT_FILE" && grep -qx 'make_zitadel_db_yaml' "$CH_INIT_FILE" \
        && grep -qx 'make_zitadel_placeholders' "$CH_INIT_FILE" && grep -qF 'zitadel_server.key | zitadel_masterkey | zitadel_db.yaml | zitadel-out/login-client.pat | zitadel-settings/oidc-client-secret) printf' "$CH_INIT_FILE" \
        && sed -n '/^make_zitadel_db_yaml() {$/,/^}/p' "$CH_INIT_FILE" | grep -qF 'if ! cmp -s "$SECRETS_DIR/$name" "$temporary"; then' && grep -qx 'readonly MASTERKEY_LENGTH=32' "$CH_INIT_FILE" \
        && ! grep -q 'zitadel_db_password' <(sed -n '/^expected_owner() {$/,/^}/p' "$CH_INIT_FILE")
}

zitadel_postgres_role_is_least_privilege() {
    local script="${STATIC_TEST_PG_INIT_FILE:-$CONFIG_DIR/pg-init-service-role.sh}"
    grep -qF 'CREATE ROLE zitadel LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 20 PASSWORD' "$script" \
        && grep -qF 'CREATE DATABASE zitadel OWNER zitadel;' "$script" && grep -qF 'REVOKE ALL ON DATABASE zitadel FROM PUBLIC;' "$script" \
        && [[ "$(grep -c '^hostssl zitadel zitadel 172.29.67.0/24 scram-sha-256$' "$CONFIG_DIR/pg_hba.conf")" -eq 1 ]] && [[ "$(grep -c '^hostssl' "$CONFIG_DIR/pg_hba.conf")" -eq 2 ]] \
        && grep -qx '    MaxOpenConns: 10' "$CH_INIT_FILE" && grep -qx '    MaxIdleConns: 5' "$CH_INIT_FILE"
}

postgres_connection_clients() {
    local service names
    names="$(awk '/^services:/ {inside = 1; next} /^[^ ]/ {inside = 0} inside && /^  [a-z]+:$/ {gsub(/[ :]/, ""); print}' "$COMPOSE_FILE")"
    for service in $names; do
        if [[ "$service" != postgres ]] && named_service "$service" | grep -qE '_pg_password|pg_service_password|zitadel_pg|passkey_pg|zitadel_db'; then
            printf '%s\n' "$service"
        fi
    done
}

postgres_connections_are_sized() {
    local permits="${STATIC_TEST_PERMITS_FILE:-$COMPOSE_DIR/../../crates/platform/src/permits.rs}"
    local role_script="${STATIC_TEST_PG_INIT_FILE:-$CONFIG_DIR/pg-init-service-role.sh}"
    local platform_budget zitadel_budget clients table_names sum largest pinned settings
    local -r reserved=3
    local table='passkeyenrol 26 crates/passkey-enrol/src/limits.rs:128 ENROL_DB_PERMITS 8, limits.rs:143 ENROL_FINISH_MAX 16, drift.rs:256 and serve.rs:224 one each
playbooks 2 crates/response-playbooks/src/serve.rs:161,169,216 one connection per step, steps in sequence, one spare for a reconnect
metrics 2 crates/metrics-ingest/src/agent_writer.rs:286,291 one held connection and its replacement opened before the old one drops
metricalerts 2 crates/metric-alerts/src/serve.rs:170,228 one per step, one spare
detection 3 crates/detection/src/pg.rs:215 the alert store, the retro thread holds a second store (the detection crate notes, T932B3), one spare
certs 2 crates/cert-inventory/src/serve.rs:508,907 one per step, one spare
grc 2 crates/grc/src/serve.rs:333 and round.rs:411 one per step, one spare
attackpaths 2 crates/attack-paths/src/serve.rs:354,653 one per step, one spare
hunt 2 crates/hunt-packs/src/serve.rs:322 the migration, reconnect.rs:70 the kept client
oncall 2 crates/oncall/src/serve.rs:424,590 one session, one spare
synthetic 2 crates/synthetic-checks/src/serve.rs:518,935 one session, one spare
statuspage 2 crates/status-page/src/service.rs:34 one read per publisher tick, one spare
sla 2 crates/sla-report/src/session.rs:51 one session, one spare
vuln 2 crates/vuln-match/src/serve.rs:219,292 one per step, one spare
intel 2 crates/intel-feeds/src/retro_store.rs:60 one per step of the one retro thread, one spare
zitadelschema 1 the postgres admin user, one connection
zitadelsetup 0 runs as the zitadel role, inside its connection limit'
    platform_budget="$(sed -n 's/^pub const PLATFORM_PG_BUDGET: usize = \([0-9]*\);$/\1/p' "$permits")"
    zitadel_budget="$(sed -n 's/.*CONNECTION LIMIT \([0-9]*\) PASSWORD.*/\1/p' "$role_script")"
    if ! [[ "$platform_budget" =~ ^[0-9]+$ && "$zitadel_budget" =~ ^[0-9]+$ ]]; then
        echo "postgres sizing: PLATFORM_PG_BUDGET or the zitadel role limit not found" >&2
        return 1
    fi
    table="platform $platform_budget crates/platform/src/permits.rs PLATFORM_PG_BUDGET"$'\n'"zitadel $zitadel_budget pg-init-service-role.sh CONNECTION LIMIT"$'\n'"$table"
    clients="$(postgres_connection_clients | sort)"
    table_names="$(awk '{print $1}' <<<"$table" | sort)"
    if [[ "$clients" != "$table_names" ]]; then
        echo "postgres sizing: clients of compose.yaml differ from the table: $(diff <(printf '%s\n' "$clients") <(printf '%s\n' "$table_names") | tr '\n' ' ')" >&2
        return 1
    fi
    pinned="$(named_service postgres | grep -cxF '      - max_connections=200' || true)"
    settings="$(named_service postgres | grep -ciE -e 'max[-_]connections' -e '^ *- *["'"'"']?-N' || true)"
    if [[ "$pinned" -ne 1 || "$settings" -ne 1 ]]; then
        echo "postgres sizing: the command list must hold max_connections=200 and no other max_connections of any value" >&2
        return 1
    fi
    sum="$(awk '{total += $2} END {print total}' <<<"$table")"
    largest="$(sort -k2,2nr <<<"$table" | head -n 1)"
    if (( sum + reserved > 200 )); then
        echo "postgres max_connections 200 < sum $sum + reserved $reserved (largest: $(awk '{print $1 " " $2}' <<<"$largest"))" >&2
        return 1
    fi
    printf 'postgres sizing: sum %s + reserved %s <= 200\n%s\n' "$sum" "$reserved" "$(awk '{print "  " $1 " " $2}' <<<"$table")" >&2
}

natsinit_script_is_pinned() {
    local script="${STATIC_TEST_NATS_INIT_FILE:-$CONFIG_DIR/nats-init.sh}"
    grep -qxF 'readonly PASSWORD_FILE=/run/secrets/nats_init_password' "$script" && grep -qxF 'export NATS_PASSWORD' "$script" \
        && ! grep -q -e '--password' -e 'stream rm' -e 'stream purge' -e 'consumer rm' -e 'stream edit' -e 'stream delete' "$script" \
        && grep -qF 'nothing was changed or deleted' "$script" && grep -qxF 'for durable in siem-ingest metrics-ingest detection; do' "$script" \
        && grep -qF 'allow_direct: true' "$script" && grep -qF 'EVENTS_MAX_BYTES=1073741824' "$script"
}

init_makes_the_natsinit_secret() {
    grep -qx 'readonly NATSINIT_UID=65525' "$CH_INIT_FILE" && grep -qF '    nats_init_password) printf' "$CH_INIT_FILE" \
        && grep -qx 'make_copy_file nats_init_password nats_admin_password' "$CH_INIT_FILE"
}

dockerfile_of() {
    if [[ "$1" == ostyr-waf ]]; then
        printf '%s' "$WAF_DOCKERFILE"
    else
        printf '%s' "$DOCKERFILE"
    fi
}

every_command_binary_is_in_the_image() {
    local binary binaries
    binaries="$(grep -o '/usr/local/bin/ostyr-[a-z-]*' "$COMPOSE_FILE" | sort -u | sed 's|.*/||')"
    [[ -n "$binaries" ]] || return 1
    for binary in $binaries; do
        grep '^COPY ' "$(dockerfile_of "$binary")" | grep -qE "(^| )$binary( |\$)" && grep -qE -- "--bin $binary( |\$)" "$BUILD_FILE" \
            && grep -E '^ *cp ' "$BUILD_FILE" | grep -qE "target/release/$binary( |\")" || return 1
    done
}

platform_image_debian_stage_is_pinned() {
    [[ "$(grep -c '^FROM ' "$DOCKERFILE")" -eq 2 ]] && [[ "$(grep -cE '^FROM debian:trixie-slim@sha256:[0-9a-f]{64} AS prlimit-source$' "$DOCKERFILE")" -eq 1 ]] \
        && [[ "$(grep '^FROM ' "$DOCKERFILE" | head -n 1)" == FROM\ debian:trixie-slim@sha256:* ]] \
        && [[ -z "$(grep -E '^(RUN|ADD) |apt|dpkg' "$DOCKERFILE" || true)" ]]
}

platform_image_ships_prlimit() {
    grep -qxF 'COPY --from=prlimit-source /usr/bin/prlimit /usr/bin/prlimit' "$DOCKERFILE" \
        && grep -qxF 'COPY --from=prlimit-source /usr/lib/x86_64-linux-gnu/libsmartcols.so.1 /usr/lib/x86_64-linux-gnu/libsmartcols.so.1' "$DOCKERFILE" \
        && [[ "$(grep -c 'prlimit-source' "$DOCKERFILE")" -eq 3 ]] && platform_image_takes_no_other_stage
}

platform_image_prlimit_copies_keep_root_ownership() {
    [[ "$(grep -c '^COPY --from=prlimit-source ' "$DOCKERFILE")" -eq 2 ]] && [[ -z "$(grep '^COPY --from=prlimit-source ' "$DOCKERFILE" | grep -e '--chown' -e '--chmod' || true)" ]]
}

build_makes_the_binaries_executable() {
    grep -qxF 'chmod 0755 "$OUT_DIR"/ostyr-*' "$BUILD_FILE"
}

readonly HEARTBEAT_DIR=/run/ostyr-heartbeat
readonly HEARTBEAT_SERVICES="playbooks certs grc attackpaths hunt oncall metricalerts synthetic statuspage sla vuln intel"
readonly HEARTBEAT_PERIOD_SECONDS=60
readonly HEARTBEAT_MARGIN_SECONDS=60
readonly HEARTBEAT_AGE_CEILING=86400
readonly DEFAULT_CONNECT_SECONDS=5
readonly DEFAULT_STATEMENT_SECONDS=30
readonly MIGRATING_START_SECONDS=1800
readonly FAILED_CHECKS_SECONDS=90
readonly WATCH_TICK_SECONDS=60
readonly WATCH_FILE="$CONFIG_DIR/stack-watch.yaml"
readonly WATCH_SCRIPT="${STATIC_TEST_WATCH_SCRIPT:-$COMPOSE_DIR/stack-watch.sh}"
readonly RELOAD_SCRIPT="${STATIC_TEST_RELOAD_SCRIPT:-$COMPOSE_DIR/reload.sh}"
readonly FETCH_FEEDS_FILE="${STATIC_TEST_FETCH_FEEDS_FILE:-$COMPOSE_DIR/fetch-feeds.sh}"
readonly NOT_RELOADED_SERVICES="clickhouse nats postgres waf waflogkeep wafownlogkeep zitadel"
REPO_ROOT="$(cd "$COMPOSE_DIR/../.." && pwd)"
readonly REPO_ROOT
readonly PLANTED_FILE="${STATIC_TEST_PLANTED_FILE:-/dev/null}"
readonly DOCKER_HUP_RE='(docker|compose)[^|;&]*[[:space:]"]kill[[:space:]][^|;&]*(-s|--signal)[ =]*["'"'"']?(sig)?(hup|1)([^0-9a-z]|$)'
readonly DOCKER_HUP_FILES="crates/detection/tests/heartbeat-live.sh deploy/compose/tests/fetch-feeds-static-mutants.sh deploy/compose/tests/mutation-test.sh deploy/compose/tests/reload-proof.sh deploy/compose/tests/reload-test.sh"
readonly BACKUP_SCRIPT="${STATIC_TEST_BACKUP_SCRIPT:-$COMPOSE_DIR/backup.sh}"
readonly RESTORE_SCRIPT="${STATIC_TEST_RESTORE_SCRIPT:-$COMPOSE_DIR/restore.sh}"
readonly FEEDS_TIMER_SCRIPT="${STATIC_TEST_FEEDS_TIMER_SCRIPT:-$COMPOSE_DIR/feeds-timer.sh}"
readonly SERVER_AGENT_SCRIPT="${STATIC_TEST_SERVER_AGENT_SCRIPT:-$COMPOSE_DIR/server-agent.sh}"
readonly AGENT_INSTALL_FILE="${STATIC_TEST_AGENT_INSTALL_FILE:-$REPO_ROOT/deploy/agent-linux/install.sh}"
readonly QUICKSTART_FILE="${STATIC_TEST_QUICKSTART_FILE:-$REPO_ROOT/docs/quickstart.md}"
readonly WINDOWS_README_FILE="${STATIC_TEST_WINDOWS_README_FILE:-$REPO_ROOT/deploy/agent-windows/README.md}"
readonly REPAIR_FILE="${STATIC_TEST_REPAIR_FILE:-$CONFIG_DIR/restore-repair.sql}"
readonly WATCH_SERVICE_FILE="${STATIC_TEST_WATCH_SERVICE_FILE:-$TESTS_DIR/expected/ostyr-stack-watch.service}"
readonly CLICKHOUSE_CONFIG_FILE="$CONFIG_DIR/clickhouse-config.xml"
readonly NATS_EXPECTED_FILE="${STATIC_TEST_NATS_EXPECTED_FILE:-$TESTS_DIR/expected-nats.conf}"
readonly WATCH_DOCKER_CALLS=4
readonly WATCH_TIMER_FILE="${STATIC_TEST_WATCH_TIMER_FILE:-$TESTS_DIR/expected/ostyr-stack-watch.timer}"
readonly ONE_SHOT_SERVICES="chschema crowdsecinit natsinit zitadeladmin zitadelinit zitadelschema zitadelsetup"
readonly PLAYBOOKS_STATEMENTS_PER_ROUND=8
readonly CERTS_PROBE_STATEMENTS=1
readonly ONCALL_PURGE_STATEMENTS=6
readonly ONCALL_STATEMENTS_PER_SEND=2
readonly METRICALERTS_SLACK_STATEMENTS=2
readonly METRICALERTS_OPEN_READS=2
readonly HEARTBEAT_HEALTHCHECK_TAIL=$'      interval: 30s\n      timeout: 5s\n      retries: 3'

services_with_policy() {
    awk -v wanted="$1" '
        function flush() { if (name != "" && (policy == "unless-stopped") == wanted) print name }
        /^services:$/ {inside = 1; next}
        /^[^ ]/ {inside = 0}
        inside && /^  [^ ].*:$/ {flush(); name = $1; sub(/:$/, "", name); policy = ""}
        inside && /^    restart: / {policy = $2}
        END {flush()}' "$COMPOSE_FILE" | LC_ALL=C sort
}

watch_expects_every_service() {
    local expected
    expected="$(awk '/^expected:$/ {inside = 1; next} /^[^ ]/ {inside = 0} inside && /^  - [a-z]+$/ {print $2}' "$WATCH_FILE")"
    [[ "$(grep -c '^expected:' "$WATCH_FILE")" -eq 1 && "$(grep -c '^ignored:' "$WATCH_FILE")" -eq 1 && -n "$expected" && "$(LC_ALL=C sort <<<"$expected")" == "$(services_with_policy 1)" ]]
}

long_running_services_restart() {
    [[ "$(services_with_policy 0 | tr '\n' ' ')" == "$ONE_SHOT_SERVICES " ]]
}

service_binary() {
    awk -v wanted="  $1:" '/^  [a-z]/ { inside = ($0 == wanted) } inside && /^    command: \["\/usr\/local\/bin\/ostyr-/ { split($0, part, "\""); sub(/.*\//, "", part[2]); print part[2]; exit }' "$COMPOSE_FILE"
}

backup_script_is_pinned() {
    local limit
    [[ -x "$COMPOSE_DIR/backup.sh" && "$(head -n 1 "$BACKUP_SCRIPT")" == '#!/bin/bash -p' && "$(cat "$CONFIG_DIR/backup.conf")" == $'directory=/var/backups/ostyr\nkeep=7\nmount_point=' ]] || return 1
    for limit in PREPARE_SECONDS=600 DUMP_SECONDS=3600 PAUSE_SECONDS=300 UNPAUSE_SECONDS=120 COPY_SECONDS=300 CHECK_SECONDS=3600 ENCRYPT_SECONDS=7200 FINISH_SECONDS=600 SECRETS_LOCK_SECONDS=30 \
        KILL_AFTER_SECONDS=10 SPARE_BYTES=5368709120 PATCH_BYTES=16777216 MANIFEST_BYTES=65536 SETTINGS_BYTES=4096 RECIPIENT_FILE=/etc/ostyr-backup/recipient STATE_DIR=/var/lib/ostyr-backup \
        RUN_DIR=/run/ostyr-backup UPTIME_FILE=/proc/uptime PROC_DIR=/proc CGROUP_DIR=/sys/fs/cgroup UNPAUSE_ROUNDS=60 SETTLED_ANSWERS=11 \
        PRUNE_SECONDS=300 KEEP_LEAST=2 KEEP_MOST=60 REMOVED_AT_ONCE=2 REGISTER_LINES=1000 REGISTER_BYTES=200000 \
        NO_KEY_STATUS=3 HANDOVER_SECONDS=900 PASTE_TRIES=3 UNIT_START_SECONDS=17400 UNIT_STOP_SECONDS=900 FIRST_RUN_SECONDS=19800 SYSTEMCTL_TIMEOUT_SECONDS=180 SYSTEMCTL_KILL_SECONDS=10 JOURNAL_LINES=5 \
        UNIT_DIR=/etc/systemd/system SERVICE=ostyr-backup.service TIMER=ostyr-backup.timer SYSTEMD_RUN_DIR=/run/systemd/system; do
        grep -qxF "readonly $limit" "$BACKUP_SCRIPT" || return 1
    done
}

# constant <file> <name>: a constant that is a number.
constant() {
    local value
    value="$(sed -n "s/^readonly $2=\([0-9]*\)\$/\1/p" "$1")"
    [[ "$value" =~ ^[0-9]+$ ]] && printf '%s' "$value"
}

# The key is read from the terminal alone, and the key, the screen and the paste have the text and the limits of restore.sh. Every line that uses the key is one of those listed.
backup_keeps_the_key_to_the_terminal() {
    local name text
    grep -qxF 'ulimit -c 0' "$BACKUP_SCRIPT" || return 1
    for name in read_key restore_terminal; do
        text="$(shared_function "$BACKUP_SCRIPT" "$name" backup)"
        [[ -n "$text" && "$text" == "$(shared_function "$RESTORE_SCRIPT" "$name" restore)" ]] || return 1
    done
    for name in KEY_RE PASTE_LINES PASTE_LINE_BYTES PASTE_SILENCE_SECONDS; do
        text="$(grep "^readonly $name=" "$BACKUP_SCRIPT")"
        [[ -n "$text" && "$text" == "$(grep "^readonly $name=" "$RESTORE_SCRIPT")" ]] || return 1
    done
    diff "$TESTS_DIR/expected/backup-key-lines" <(sed '/^read_key() {$/,/^}$/d' "$BACKUP_SCRIPT" | grep -E '\$\{?(key|pair|private)([^_a-z]|$)') >&2
}

timer_scripts_agree() {
    local name text
    [[ -x "$COMPOSE_DIR/feeds-timer.sh" && "$(head -n 1 "$FEEDS_TIMER_SCRIPT")" == '#!/bin/bash -p' ]] || return 1
    for name in install_file systemctl_bounded stop_unit read_back_command reload_units enable_timer read_back_timer refuse_unsafe_directory refuse_unsafe_destination require_present check_clone; do
        text="$(shared_function "$WATCH_SCRIPT" "$name" stack-watch)"
        [[ -n "$text" && "$text" == "$(shared_function "$BACKUP_SCRIPT" "$name" backup)" && "$text" == "$(shared_function "$FEEDS_TIMER_SCRIPT" "$name" feeds-timer)" ]] || return 1
    done
    for name in PATH_RE GROUP_OTHER_WRITE UNIT_DIR SYSTEMD_RUN_DIR SYSTEMCTL_TIMEOUT_SECONDS SYSTEMCTL_KILL_SECONDS; do
        text="$(grep "^readonly $name=" "$WATCH_SCRIPT")"
        [[ -n "$text" && "$text" == "$(grep "^readonly $name=" "$BACKUP_SCRIPT")" && "$text" == "$(grep "^readonly $name=" "$FEEDS_TIMER_SCRIPT")" ]] || return 1
    done
}

server_agent_is_pinned() {
    local name text line
    [[ -x "$COMPOSE_DIR/server-agent.sh" && "$(head -n 1 "$SERVER_AGENT_SCRIPT")" == '#!/bin/bash -p' ]] || return 1
    for name in refuse_unsafe_directory refuse_unsafe_destination require_present; do
        text="$(shared_function "$SERVER_AGENT_SCRIPT" "$name" server-agent)"
        [[ -n "$text" && "$text" == "$(shared_function "$WATCH_SCRIPT" "$name" stack-watch)" ]] || return 1
    done
    for line in 'readonly TENANT=default' 'readonly RELAY_ADDRESS=127.0.0.1' 'readonly RELAY_PORT=7443' 'readonly GATEWAY_NAME=gateway' 'readonly STORE_TRIES=24' 'readonly STORE_PAUSE_SECONDS=5' 'readonly STORE_SECONDS=300' \
        '"$SHELL_PROGRAM" -p "$INSTALLER" "$stage" || exit 1' '    ("$SHELL_PROGRAM" -p "$INSTALLER" "$stage" "$work/bundle" "$digest" && : >"$work/installed")' '"$SHELL_PROGRAM" -p "$LOGS_SCRIPT" || exit 1'; do
        [[ "$(grep -cxF -- "$line" "$SERVER_AGENT_SCRIPT")" -eq 1 ]] || { printf 'not once: %s\n' "$line" >&2; return 1; }
    done
    absent grep -nE -e '--release-keys|shell\.yaml|--with-remote-desktop' "$SERVER_AGENT_SCRIPT"
}

# An isolated server would cut its own platform: the agent refuses the order as long as the section is not in its settings.
agent_installer_writes_no_isolation() {
    [[ "$(grep -c 'isolation' "$AGENT_INSTALL_FILE")" -eq "$(grep -cE '^readonly CARRIED_SECTIONS=.*isolation' "$AGENT_INSTALL_FILE")" ]]
}

# The block names its files one by one: waf-conncap.nft of the platform is in the same directory.
server_agent_removal_is_in_the_guide() {
    local block
    block="$(sed -n '/^### The agent of the server itself$/,/^### The server$/p' "$QUICKSTART_FILE")"
    grep -qF 'section 6, \"The agent of the server itself\"' "$SERVER_AGENT_SCRIPT" && [[ -n "$block" ]] && grep -qF 'must still show `waf-conncap.nft`' <<<"$block" \
        && absent grep -nE '^sudo (rm|rmdir|find) (.* )?/etc/ostyr/?( .*-(delete|exec).*)?$|^sudo rm .*(conncap|/etc/ostyr/?( |\*))' <<<"$(grep -v '^sudo find /etc/ostyr -maxdepth 1 -type f -name .linux.yaml.before-\*. -delete$' <<<"$block")"
}

# systemd must never cut a run that is inside its own limits: a cut backup leaves the platform to its stop command, a cut fetch leaves old files.
unit_limits_leave_the_scripts_theirs() {
    local name run=0 feeds=0 start stop
    for name in PREPARE DUMP PAUSE UNPAUSE UNPAUSE UNPAUSE COPY CHECK ENCRYPT FINISH PRUNE; do
        run=$((run + $(constant "$BACKUP_SCRIPT" "${name}_SECONDS")))
    done
    start="$(constant "$BACKUP_SCRIPT" UNIT_START_SECONDS)" && stop="$(constant "$BACKUP_SCRIPT" UNIT_STOP_SECONDS)" || return 1
    # Two archives of OSV, six small downloads, one JSON check for each of the eight feeds, OTX with its own total.
    for name in PREFLIGHT OSV_MAX_TIME OSV_MAX_TIME SMALL_MAX_TIME SMALL_MAX_TIME SMALL_MAX_TIME SMALL_MAX_TIME SMALL_MAX_TIME SMALL_MAX_TIME URLHAUS_MAX_TIME THREATFOX_MAX_TIME OTX_TOTAL JQ JQ JQ JQ JQ JQ JQ JQ RELOAD; do
        feeds=$((feeds + $(constant "$FETCH_FEEDS_FILE" "${name}_SECONDS")))
    done
    [[ "$run" -gt 10000 && "$start" -gt "$run" ]] || { printf 'a backup may take %s s, its unit %s s\n' "$run" "$start" >&2; return 1; }
    [[ "$stop" -gt $(($(constant "$BACKUP_SCRIPT" FINISH_SECONDS) + 2 * $(constant "$BACKUP_SCRIPT" UNPAUSE_SECONDS))) && "$(constant "$BACKUP_SCRIPT" FIRST_RUN_SECONDS)" -gt $((start + 2 * stop)) ]] || return 1
    [[ "$feeds" -gt 10000 && "$(constant "$FEEDS_TIMER_SCRIPT" UNIT_START_SECONDS)" -gt $((feeds + 600)) ]] || { printf 'the feeds may take %s s\n' "$feeds" >&2; return 1; }
}

# A backup made before the end of the installation would hold a platform that cannot be given back; the link comes last because it lives one hour.
install_keeps_its_order() {
    local steps
    steps="$(sed -nE 's/^ *step ([a-z-]+) .*/\1/p; s/^(run_backup|run_feeds|run_admin_link)$/\1/p; s/^write_done_file \|\| \{$/done/p; s/^trap tell_no_backup EXIT$/trap/p' "$INSTALL_FILE" | tr '\n' ' ')"
    [[ "$steps" == *"backup-key init build images up wait-healthy stack-watch decoy bootstrap-admin done trap run_backup run_feeds run_admin_link " ]] || { printf 'the steps are: %s\n' "$steps" >&2; return 1; }
}

# The digests are those of one release, for the images that build.sh makes; nothing but what no image holds may differ from its commit; both headings it names are in the README.
take_images_is_pinned() {
    local line names
    [[ -x "$COMPOSE_DIR/take-images.sh" && "$(head -n 1 "$TAKE_FILE")" == '#!/bin/bash -p' ]] || return 1
    for line in 'readonly REGISTRY=ghcr.io/sammonsempes' 'readonly IMAGES=(ostyr-platform ostyr-waf ostyr-zitadel-init ostyr-crowdsec)' 'readonly DIGESTS_BYTES=1024' 'readonly PULL_SECONDS=1800' 'readonly CALL_SECONDS=300' 'readonly KILL_SECONDS=10' 'readonly NO_IMAGE_LABEL=ostyr.no-image-has-it' \
        "readonly HOST_FILES_RE='^(README\\.md|docs/quickstart\\.md|deploy/compose/(README\\.md|images\\.digests|take-images\\.sh|install\\.sh|restore\\.sh|upgrade\\.sh|tests/.*))\$'" \
        'readonly WATCH_IN_IMAGE=/usr/share/ostyr/ostyr-stack-watch' 'readonly BUILD_DIR="$REPO_DIR/target/deploy-compose"' 'readonly WATCH_BIN="$BUILD_DIR/host/ostyr-stack-watch"' \
        'readonly RUN_DIR=/run/ostyr-take-images' 'readonly STAGES_DIR=/srv' 'readonly STAGE_WORK="$STAGES_DIR/.ostyr-stage.work"' 'readonly STAGE_SECONDS=60' \
        'put_stage Linux /usr/share/ostyr/agent-linux "$STAGES_DIR/ostyr-stage" .ostyr-agent-linux-stage usr/local/bin/ostyr-agent-linux . || true' \
        'put_stage Windows /usr/share/ostyr/agent-windows "$STAGES_DIR/ostyr-windows" .ostyr-agent-windows-stage stage/ostyr-agent-windows.exe stage 5 || true'; do
        grep -qxF -- "$line" "$TAKE_FILE" || { printf 'missing: %s\n' "$line" >&2; return 1; }
    done
    ! grep -vE '^ *#' "$TAKE_FILE" | grep -E ':latest|--force|image rm -f|docker_call (run|start|stop|restart)' || return 1
    names="$(sed -E '1s/ [0-9.]+$//; 2s/ [0-9a-f]{40}$//; 3,6s/ sha256:[0-9a-f]{64}$//' "$DIGESTS_FILE")"
    [[ "$names" == $'version\ncommit\nostyr-platform\nostyr-waf\nostyr-zitadel-init\nostyr-crowdsec' && "$(tail -c 1 "$DIGESTS_FILE" | od -An -tx1)" == ' 0a' ]] || return 1
    names="$(sed -n -e 's/^.*\(Follow\|Read\) \\"\([A-Z][^"\\]*\)\\".*/\2/p' -e 's/^.*\(Suivez\|Lisez\) « \([^»]*\) ».*/\2/p' "$TAKE_FILE" | sort -u)"
    [[ "$names" == $'Upgrade by hand\nYou made a commit in the clone' ]] && grep -qxF '### Upgrade by hand' "$README_FILE" && grep -qxF '### You made a commit in the clone' "$README_FILE"
}

# Who can open a file or a directory can hold its lock: each script that takes one names a place of root alone, none locks a directory it opened.
readonly LOCK_PLACES='backup.sh|readonly RUN_DIR=/run/ostyr-backup
fetch-feeds.sh|readonly LOCK_FILE=/run/ostyr-fetch-feeds/lock
init.sh|readonly LOCK_FILE="$SECRETS_DIR/.lock"
issue-agent.sh|readonly LEDGER="$SECRETS_DIR/issued-agents"
restore.sh|readonly RUN_DIR=/run/ostyr-backup
server-agent.sh|readonly RUN_DIR=/run/ostyr-server-agent
take-images.sh|readonly RUN_DIR=/run/ostyr-take-images
upgrade.sh|readonly RUN_DIR=/run/ostyr-upgrade'
locks_are_out_of_reach() {
    local entry name file line
    local -a places
    mapfile -t places <<<"$LOCK_PLACES"
    for entry in "${places[@]}"; do
        name="${entry%%|*}"
        case "$name" in take-images.sh) file="$TAKE_FILE" ;; upgrade.sh) file="$UPGRADE_FILE" ;; *) file="$COMPOSE_DIR/$name" ;; esac
        grep -qxF -- "${entry#*|}" "$file" || { printf '%s: missing: %s\n' "$name" "${entry#*|}" >&2; return 1; }
        ! grep -nE 'exec [0-9]+<[^&>]' "$file" >&2 || return 1
    done
    [[ "$(cd "$COMPOSE_DIR" && grep -l flock -- *.sh)" == "$(cut -d'|' -f1 <<<"$LOCK_PLACES")" ]] || { printf 'a script with a lock is not in the list\n' >&2; return 1; }
    for file in "$TAKE_FILE" "$UPGRADE_FILE"; do
        grep -qE '^    install -d -m 0700 -- "\$(RUN_DIR|2)" && \[ ! -L "\$(RUN_DIR|2)" \] && eval ' "$file" || return 1
    done
    line='[[ "$(stat -c %a target/release)" == 700 ]] || { chmod 0700 target/release && rm -f target/release/.cargo*lock; }'
    [[ "$(grep -xF -A 1 -- "$line" "$BUILD_FILE")" == "$line"$'\ncargo build '* ]]
}

# guide_block <file> <heading> <text in the block>: the first sh block of the section that holds the text.
guide_block() {
    awk -v heading="$2" -v text="$3" '/^#+ / && !inside { section = ($0 == heading); next } !section { next } /^```sh$/ { inside = 1; block = ""; next } /^```$/ && inside { inside = 0; if (!found && index(block, text)) { printf "%s", block; found = 1 } next } inside { block = block $0 "\n" }' "$1"
}

# block_run <block> <RELEASE>: the block of the guide in a scratch /srv, with this RELEASE in the stage; ssh and sudo write their arguments. Prints the calls.
block_run() (
    scratch="$(mktemp -d "$REPO_ROOT/target/guide-block.XXXXXX")" || exit 1
    trap 'rm -rf -- "${scratch:?}"' EXIT
    mkdir -p "$scratch/bin" "$scratch/ostyr-stage" "$scratch/ostyr/deploy/compose" "$scratch/ostyr/deploy/agent-linux"
    printf '#!/bin/bash\n[[ -t 0 ]] || timeout 5 cat >/dev/null\necho "%s" >>"%s/calls"\n' '${0##*/} $*' "$scratch" | tee "$scratch/bin/ssh" >"$scratch/bin/sudo"
    chmod 0755 "$scratch/bin/ssh" "$scratch/bin/sudo"
    printf 'version 0.2.0\ncommit %040d\nostyr-platform x\n' 2 >"$scratch/ostyr/deploy/compose/images.digests"
    : >"$scratch/ostyr/deploy/agent-linux/install.sh"
    : >"$scratch/calls"
    [[ "$2" == none ]] || printf "$2" >"$scratch/ostyr-stage/RELEASE"
    sed -e "s#cd /srv/#cd $scratch/#" -e "s#\([-C] \)/srv/#\1$scratch/#" -e 's/<endpoint>/endpoint/' <<<"$1" >"$scratch/block"
    PATH="$scratch/bin:/usr/bin:/bin" timeout 60 bash "$scratch/block" </dev/null >/dev/null 2>&1 || true
    cat "$scratch/calls"
)

# The guides copy or install only a stage of the version of the clone, and say who chooses the program.
published_stage_is_compared_first() {
    local block same='version 0.2.0\ncommit 0000000000000000000000000000000000000002\n' release
    local limit='What you copy from the server runs as root on your machines: whoever holds the server chooses it. The signature protects only the updates ordered from `/orders`. To keep them apart, build the stage on a machine of your own.'
    mkdir -p "$REPO_ROOT/target"
    grep -qF -- "$limit" <(sed -n '/^## 3\. Install the agent$/,/^### /p' "$QUICKSTART_FILE") && grep -qF -- "$limit" <(sed -n '/^### Update the agent of each Linux machine$/,/^### What a/p' "$README_FILE") || { echo "the limit is not said" >&2; return 1; }
    for heading in '## 3. Install the agent' '### Watch the server itself'; do
        block="$(guide_block "$QUICKSTART_FILE" "$heading" ostyr-stage)"
        [[ "$(sed -n 2p <<<"$block")" == 'head -n 2 '*'images.digests | cmp - /srv/ostyr-stage/RELEASE &&' && -z "$(sed '$d' <<<"$block" | grep -v ' &&$')" ]] || { printf 'the block of %s\n' "$heading" >&2; return 1; }
        [[ -n "$(block_run "$block" "$same")" ]] || { printf 'nothing is done with the right stage: %s\n' "$heading" >&2; return 1; }
        for release in none 'version 0.1.0\ncommit 0000000000000000000000000000000000000002\n' 'version 0.2.0\ncommit 0000000000000000000000000000000000000001\n'; do
            [[ -z "$(block_run "$block" "$release")" ]] || { printf 'a stage of another release is used: %s\n' "$heading" >&2; return 1; }
        done
    done
    [[ "$(guide_block "$QUICKSTART_FILE" '## 3. Install the agent' ostyr-stage | grep -c 'sudo rm -rf /srv/ostyr-stage && sudo install -d')" -eq 1 ]] || { echo "the former stage of the endpoint stays" >&2; return 1; }
    sed -n '/^For the server itself, do not run/,/^### /p' "$README_FILE" | grep -qxE '1\. `head -n 2 images\.digests \| cmp - /srv/ostyr-stage/RELEASE`\. It must print nothing\. If it prints a line, stop: .*'
}

# windows_block <text>: the indented block of section 3 of the Windows guide that holds the text.
windows_block() {
    sed -n '/^## 3\. Install/,/^## 4\. /p' "$WINDOWS_README_FILE" | awk -v text="$1" '/^    / { block = block substr($0, 5) "\n"; next } { if (!found && index(block, text)) { printf "%s", block; found = 1 } block = "" }'
}

# windows_block_run <block> <RELEASE> [again]: the block of the server in a scratch /srv and a scratch home; sudo gives an empty archive, ssh-keygen a word. Prints what the PC would copy, then the words.
windows_block_run() (
    scratch="$(mktemp -d "$REPO_ROOT/target/windows-block.XXXXXX")" || exit 1
    trap 'rm -rf -- "${scratch:?}"' EXIT
    mkdir -p "$scratch/bin" "$scratch/home" "$scratch/ostyr-windows/stage" "$scratch/ostyr/deploy/compose" "$scratch/ostyr/deploy/agent-windows"
    printf '#!/bin/bash\n[[ "$1" != tar ]] || exec /usr/bin/tar -cf - -T /dev/null\n' >"$scratch/bin/sudo"
    printf '#!/bin/bash\necho key-of-the-server\n' >"$scratch/bin/ssh-keygen"
    chmod 0755 "$scratch/bin/sudo" "$scratch/bin/ssh-keygen"
    printf 'version 0.2.0\ncommit %040d\nostyr-platform x\n' 2 >"$scratch/ostyr/deploy/compose/images.digests"
    echo installer >"$scratch/ostyr/deploy/agent-windows/install.ps1"
    echo sums >"$scratch/ostyr-windows/stage/SHA256SUMS"
    [[ "$2" == none ]] || printf "$2" >"$scratch/ostyr-windows/RELEASE"
    [[ $# -lt 3 ]] || mkdir "$scratch/home/ostyr-pc02"
    sed "s#/srv/#$scratch/#g" <<<"$1" >"$scratch/block"
    HOME="$scratch/home" PATH="$scratch/bin:/usr/bin:/bin" timeout 60 bash "$scratch/block" </dev/null >"$scratch/words" 2>/dev/null || true
    [[ ! -f "$scratch/home/ostyr-pc02/install.ps1" ]] || stat -c %a "$scratch/home/ostyr-pc02" "$scratch/home/ostyr-pc02/bundle"
    (cd "$scratch/home" && find . -type f | sort)
    cat "$scratch/words"
)

# The Windows guide: Smart App Control first, a stage of the version of the clone only, the installer compared before anything runs, and who chooses the program.
windows_guide_is_safe() {
    local block same='version 0.2.0\ncommit 0000000000000000000000000000000000000002\n' release wanted line lines section last=0 number
    mkdir -p "$REPO_ROOT/target"
    section="$(sed -n '/^## 3\. Install/,/^What it does, in order/p' "$WINDOWS_README_FILE")"
    mapfile -t lines <<'LINES'
    (Get-MpComputerStatus).SmartAppControlState
- If it says `On`, stop: Windows then blocks programs without a signature, and the agent has none. The installation fails, or the agent stops at a later start.
- `Eval`: Windows may switch it to `On` by itself; the agent can then stop, and the platform sees a silent PC.
If Windows or Defender refuses a file, stop. Never switch a protection off and never add an exclusion.
    mkdir "C:\Program Files\ostyr-install" -ErrorAction Stop
    head -n 2 deploy/compose/images.digests | cmp - /srv/ostyr-windows/RELEASE &&
    C:\Windows\System32\OpenSSH\scp.exe -r "<account>@<server-ip>:ostyr-pc02/*" "C:\Program Files\ostyr-install"
    (Get-FileHash -Algorithm SHA256 "C:\Program Files\ostyr-install\install.ps1").Hash -eq "<second line>"
LINES
    lines+=("$(grep -m 1 -F -- '-File "C:\Program Files\ostyr-install\install.ps1" -Stage ' <<<"$section")")
    for line in "${lines[@]}"; do
        number="$(grep -nxF -m 1 -- "$line" <<<"$section" | cut -d: -f1)"
        [[ -n "$line" && -n "$number" && "$number" -gt "$last" ]] || { printf 'missing or out of its place: %s\n' "$line" >&2; return 1; }
        last="$number"
    done
    for line in 'It must print `True`. Otherwise stop: run nothing from this directory.' 'answer `yes` only if it is the one that the server printed.' 'Whoever holds the server chooses what runs as SYSTEM on your PC' 'take `install.ps1` on a machine of your own.' 'sudo rm -rf /root/bundle-pc02'; do
        grep -qF -- "$line" <<<"$section" || { printf 'not said: %s\n' "$line" >&2; return 1; }
    done
    grep -qxF '### Replace an older agent' "$WINDOWS_README_FILE" && grep -qF '("Replace an older agent" in `deploy/agent-windows/README.md`)' "$README_FILE" || { echo "the older agent" >&2; return 1; }
    block="$(windows_block 'ostyr-windows/RELEASE')"
    [[ -z "$(sed '$d' <<<"$block" | grep -v ' &&$')" ]] || { echo "the block goes on after a failure" >&2; return 1; }
    wanted="$(printf '700\n700\n./ostyr-pc02/install.ps1\n./ostyr-pc02/stage/SHA256SUMS\n%s\n%s\nkey-of-the-server' "$(echo sums | sha256sum)" "$(echo installer | sha256sum)")"
    [[ "$(windows_block_run "$block" "$same")" == "$wanted" ]] || { printf 'the block gives: %s\n' "$(windows_block_run "$block" "$same")" >&2; return 1; }
    [[ -z "$(windows_block_run "$block" "$same" again)" ]] || { echo "a directory that is there is used" >&2; return 1; }
    for release in none 'version 0.1.0\ncommit 0000000000000000000000000000000000000002\n' 'version 0.2.0\ncommit 0000000000000000000000000000000000000001\n'; do
        [[ -z "$(windows_block_run "$block" "$release" | grep -v ' differ: ')" ]] || { echo "a stage of another release is copied" >&2; return 1; }
    done
}

build_names_the_agent() {
    [[ "$(tail -n 2 "$BUILD_FILE")" == 'printf '"'"'%s\n'"'"' "$OUT_DIR"'$'\n''printf '"'"'The Linux agent is not in this build: deploy/agent-linux/build.sh makes it, see "Build host" in docs/quickstart.md.\n'"'"' >&2' ]] \
        && [[ "$(guide_block "$QUICKSTART_FILE" '### Build host' '/srv/ostyr-stage')" == $'cd /srv/ostyr &&\nsudo deploy/agent-linux/build.sh /srv/ostyr-stage &&\n'* ]]
}

# The limits and the places of upgrade.sh are written here again: a limit multiplied by a thousand or another path is a change that a test with short limits does not see.
upgrade_is_pinned() {
    local line
    [[ -x "$COMPOSE_DIR/upgrade.sh" && "$(head -n 1 "$UPGRADE_FILE")" == '#!/bin/bash -p' ]] || return 1
    for line in STATE_DIR=/var/lib/ostyr-upgrade 'STATE_FILE="$STATE_DIR/state"' STATE_BYTES=4096 TAKEN_BYTES=65536 REGISTRY=ghcr.io/sammonsempes PROJECT_LABEL=com.docker.compose.project=ostyr RESTORE_MARKER=/var/lib/ostyr-restore/started \
        RECIPIENT_FILE=/etc/ostyr-backup/recipient RUN_DIR=/run/ostyr-upgrade BACKUP_RUN_DIR=/run/ostyr-backup FEEDS_RUN_DIR=/run/ostyr-fetch-feeds IMAGES_BYTES=6442450944 SPARE_BYTES=5368709120 CALL_SECONDS=300 COPY_SECONDS=3600 IMAGES_SECONDS=21600 \
        BACKUP_SECONDS=20000 LOCK_SECONDS=1800 STOP_SECONDS=1800 UP_SECONDS=3600 UP_PAUSE_SECONDS=60 READY_SECONDS=2700 READY_ROUNDS=540 READY_PAUSE_SECONDS=5 LOG_AFTER_SECONDS=300 KILL_SECONDS=10 KEY_TRIES=3 SHOWN_LINES=10 LOG_LINES=200 SHOWN_LOG_LINES=5 PASTE_LINES=50 PASTE_SILENCE_SECONDS=0.3; do
        grep -qxF -- "readonly $line" "$UPGRADE_FILE" || { printf 'missing: %s\n' "$line" >&2; return 1; }
    done
    for line in install.sh:RESTORE_MARKER backup.sh:RECIPIENT_FILE backup.sh:BACKUP_RUN_DIR fetch-feeds.sh:FEEDS_RUN_DIR; do
        grep -qE "^(readonly )?[A-Z_]+=\"?$(sed -n "s/^readonly ${line#*:}=//p" "$UPGRADE_FILE")\"?$" "$COMPOSE_DIR/${line%%:*}" || { printf 'not the place of %s\n' "$line" >&2; return 1; }
    done
    ! grep -vE '^ *#' "$UPGRADE_FILE" | grep -E 'image rm -f|down -v|--volumes|--force( |$)|volume rm|system prune|reset --hard|git stash' || return 1
    [[ "$(grep -c "profile '\\*' down " "$UPGRADE_FILE")" -eq 1 && "$(grep -vE '^ *#' "$UPGRADE_FILE" | grep -cE ' down( |$)')" -eq 1 ]]
}

# The guide of the update: one command, every heading that the script names, and each sentence of its table is one that the script says.
readme_upgrade_is_one_command() {
    local section names name outcome=0
    section="$(sed -n '/^## Upgrade$/,/^### /p' "$README_FILE")"
    [[ "$(sed -n '/^```sh$/,/^```$/p' <<<"$section")" == $'```sh\ncd /srv/ostyr/deploy/compose\nsudo ./upgrade.sh\n```' ]] || return 1
    names="$(grep -vE '^ *#' "$UPGRADE_FILE" | grep -oE '(\\"|« )(Upgrade|Going|You made|After a|What a)[^"»\\]*' | sed -E 's/^(\\"|« )//; s/ $//' | sort -u)"
    [[ "$(wc -l <<<"$names")" -eq 6 ]] || { printf 'headings named: %s\n' "$names" >&2; return 1; }
    while IFS= read -r name; do
        grep -qxE "#{2,3} $name" "$README_FILE" || { printf 'no heading: %s\n' "$name" >&2; outcome=1; }
    done <<<"$names"
    names="$(sed -n 's/^| `\([^`]*\)`.* |.*/\1/p' <<<"$section")"
    [[ "$(wc -l <<<"$names")" -eq 9 ]] || return 1
    while IFS= read -r name; do
        grep -qF -- "$name" "$UPGRADE_FILE" || { printf 'the script does not say: %s\n' "$name" >&2; outcome=1; }
    done <<<"$names"
    [[ "$outcome" -eq 0 ]]
}

# The watch reads the very files that the two scripts write, with the limits of a night and a day missed.
watch_reads_the_stamps() {
    local expected
    expected="files:
  - name: backup
    path: $(sed -n 's/^readonly STATE_DIR=//p' "$BACKUP_SCRIPT")/last-success
    max_age_seconds: 129600
  - name: feeds
    path: $(sed -n 's/^readonly STAMP_FILE=//p' "$FETCH_FEEDS_FILE")
    max_age_seconds: 259200"
    grep -qxF 'readonly STAMP_FILE="$STATE_DIR/last-success"' "$BACKUP_SCRIPT" && [[ "$(sed -n '/^files:$/,$p' "$WATCH_FILE")" == "$expected" && "$(head -n 1 "$WATCH_FILE")" == expected: ]]
}

restore_script_is_pinned() {
    local line
    [[ -x "$COMPOSE_DIR/restore.sh" && "$(head -n 1 "$RESTORE_SCRIPT")" == '#!/bin/bash -p' ]] || return 1
    for line in "readonly KEY_RE='^AGE-SECRET-KEY-1[02-9AC-HJ-NP-Z]{58}\$'" 'readonly PASTE_LINES=50' 'readonly PASTE_LINE_BYTES=4096' 'readonly PASTE_SILENCE_SECONDS=0.3' 'readonly MANIFEST_BYTES=65536' \
        'readonly TAR_SPARE_BYTES=4096' 'readonly TAR_MEMORY_KIB=524288' 'readonly LISTED_LINE_BYTES=4096' 'readonly MEMBER_COMMAND='\''printf "%s %s " "$TAR_FILENAME" "$TAR_SIZE"; exec sha256sum'\''' 'ulimit -c 0' 'exec </dev/null'; do
        grep -qxF -- "$line" "$RESTORE_SCRIPT" || return 1
    done
    [[ "$(grep -c -e '--to-command' "$RESTORE_SCRIPT")" -eq 1 && "$(grep -c -F -e '--to-command="$MEMBER_COMMAND"' "$RESTORE_SCRIPT")" -eq 1 && "$(grep -cE '(^| )read .*[^a-z]key( |$)' "$RESTORE_SCRIPT")" -eq 1 ]] \
        && grep -qF 'read -r ${1:+-t "$1"} key <&"$terminal"' "$RESTORE_SCRIPT" && ! grep -qE 'export key|mktemp|/tmp' "$RESTORE_SCRIPT" || return 1
    # A here-string can lie in a file: only the functions copied from backup.sh and install.sh have one, on names, modes and states.
    ! grep -qF '<<' <<<"$(sed -E '/^(check_clone|refuse_unsafe_destination|all_ready|service_line)\(\) \{$/,/^\}$/d' "$RESTORE_SCRIPT")" || return 1
    for line in STATE_DIR=/var/lib/ostyr-restore 'WORK_DIR="$STATE_DIR/work"' 'MARKER_FILE="$STATE_DIR/started"' RECIPIENT_FILE=/etc/ostyr-backup/recipient RUN_DIR=/run/ostyr-backup UPTIME_FILE=/proc/uptime CARGO_FILE=/root/.cargo/bin/cargo NFT_FILE=/usr/sbin/nft \
        AGE_SECONDS=604800 AHEAD_SECONDS=300 BUILD_BYTES=16106127360 IMAGES_BYTES=5368709120 DEFAULT_MARGIN=500 MOST_MARGIN=899 LEDGER_BYTES=1048576 MARKER_BYTES=65536 PROBE_SECONDS=5 PROBES=8 SHOWN_LINES=20 KILL_AFTER_SECONDS=10 PREPARE_SECONDS=600 OPEN_SECONDS=7200 \
        FILES_SECONDS=600 INIT_SECONDS=300 BUILD_SECONDS=10800 IMAGES_SECONDS=21600 CREATE_SECONDS=3600 VOLUMES_SECONDS=3600 POSTGRES_SECONDS=600 DATABASES_SECONDS=14400 REPAIR_SECONDS=600 UP_SECONDS=3600 AFTER_SECONDS=900 STOP_SECONDS=300 STOP_GRACE_SECONDS=60 \
        COMPOSE_CALL_SECONDS=60 DISCARD_SECONDS=600 POSTGRES_ROUNDS=300; do
        grep -qxF -- "readonly $line" "$RESTORE_SCRIPT" || return 1
    done
}

# list_text <file> <name>: a list constant, on one line or on several.
list_text() {
    awk -v start="readonly $2=(" 'index($0, start) == 1 {inside = 1} inside {print} inside && /\)$/ {exit}' "$1"
}

restore_copies_agree() {
    local name text
    for name in phase remaining start_job wait_job bounded refuse_unsafe_directory refuse_unsafe_destination require_present check_clone git_clone check_install; do
        text="$(shared_function "$BACKUP_SCRIPT" "$name" backup)"
        [[ -n "$text" && "$text" == "$(shared_function "$RESTORE_SCRIPT" "$name" restore)" ]] || return 1
    done
    for name in service_line all_ready wait_ready; do
        text="$(shared_function "$INSTALL_FILE" "$name" install)"
        [[ -n "$text" && "$text" == "$(shared_function "$RESTORE_SCRIPT" "$name" restore)" ]] || return 1
    done
    for name in SAVED_VOLUMES LEFT_OUT_VOLUMES OPTIONAL_FILES; do
        text="$(list_text "$BACKUP_SCRIPT" "$name")"
        [[ -n "$text" && "$text" == "$(list_text "$RESTORE_SCRIPT" "$name")" ]] || return 1
    done
    for name in COMPLETED_SERVICES RUNNING_SERVICES RUNNING_WITHOUT_HEALTH_SERVICES; do
        text="$(list_text "$INSTALL_FILE" "$name")"
        [[ -n "$text" && "$text" == "$(list_text "$RESTORE_SCRIPT" "$name")" ]] || return 1
    done
    for name in PATH_RE HOST_LINE_RE GROUP_OTHER_WRITE; do
        text="$(grep "^readonly $name=" "$BACKUP_SCRIPT")"
        [[ -n "$text" && "$text" == "$(grep "^readonly $name=" "$RESTORE_SCRIPT")" ]] || return 1
    done
    for name in API_PORT PASSKEY_PORT READY_ATTEMPTS READY_PAUSE_SECONDS STABLE_PAUSE_SECONDS; do
        text="$(grep "^readonly $name=" "$INSTALL_FILE")"
        [[ -n "$text" && "$text" == "$(grep "^readonly $name=" "$RESTORE_SCRIPT")" ]] || return 1
    done
    text="$(sed -n 's/^readonly RAISE_STATEMENT="\(.*\)"$/\1/p' "$RESTORE_SCRIPT")"
    for name in routine sensitive; do
        [[ -n "$text" ]] && grep -qxF -- "sudo docker compose exec -T postgres psql -X -U ostyr_service -d ostyr -c \"${text/<class>/$name}\"" "$COMPOSE_DIR/README.md" || return 1
    done
    grep -qxF 'readonly extra_services=(passkeyenrol)' "$RESTORE_SCRIPT" && grep -qxF 'readonly PASSKEY_SERVICE=passkeyenrol' "$INSTALL_FILE" && grep -qxF 'readonly RESTORE_MARKER=/var/lib/ostyr-restore/started' "$INSTALL_FILE"
}

# Every word that a superuser would run with the rows of a stranger's dump: none, and the repair is one transaction with one place for the ledger.
restore_repair_is_pinned() {
    [[ "$(grep -c '^BEGIN;$' "$REPAIR_FILE")" -eq 1 && "$(grep -c '^COMMIT;$' "$REPAIR_FILE")" -eq 1 && "$(tail -n 1 "$REPAIR_FILE")" == 'COMMIT;' && "$(grep -c '^COPY ' "$REPAIR_FILE")" -eq 1 && "$(sed -n '/^COPY /{n;p}' "$REPAIR_FILE")" == '\.' ]] \
        && grep -qxF "SET LOCAL statement_timeout = '300s';" "$REPAIR_FILE" && ! grep -qiE 'superuser|set role|session authorization' "$REPAIR_FILE" \
        && [[ "$(grep -c -- ' -U postgres' "$RESTORE_SCRIPT")" -eq 1 && "$(grep -c -- 'pg_isready -q -h 127.0.0.1 -U postgres' "$RESTORE_SCRIPT")" -eq 1 ]]
}

# Every volume of compose.yaml is in exactly one of the two lists of backup.sh: a new one is saved, or left out with a reason, never forgotten.
backup_knows_every_volume() {
    local declared listed
    declared="$(sed -n '/^volumes:$/,/^[^ ]/p' "$COMPOSE_FILE" | sed -n 's/^  \([A-Za-z0-9_]*\):.*/\1/p' | sort)"
    listed="$({ sed -n '/^readonly SAVED_VOLUMES=($/,/^)$/p' "$BACKUP_SCRIPT" | sed -n 's/^    \([a-z]*\)$/\1/p'
        sed -n '/^readonly LEFT_OUT_VOLUMES=($/,/^)$/p' "$BACKUP_SCRIPT" | sed -n 's/^    "\([a-z]*\) [a-z].*"$/\1/p'; } | sort)"
    [[ -n "$declared" && "$declared" == "$listed" ]] || { diff <(printf '%s\n' "$declared") <(printf '%s\n' "$listed") >&2; return 1; }
}

backup_judges_files_like_the_watch() {
    local name text
    for name in refuse_unsafe_directory refuse_unsafe_destination require_present check_clone; do
        text="$(shared_function "$WATCH_SCRIPT" "$name" stack-watch)"
        [[ -n "$text" && "$text" == "$(shared_function "$BACKUP_SCRIPT" "$name" backup)" ]] || return 1
    done
    [[ "$(grep -c '^readonly GROUP_OTHER_WRITE=\$((8#022))$' "$BACKUP_SCRIPT")" -eq 1 && "$(grep '^readonly PATH_RE=' "$BACKUP_SCRIPT")" == "$(grep '^readonly PATH_RE=' "$WATCH_SCRIPT")" ]]
}

reload_script_is_pinned() {
    [[ -x "$COMPOSE_DIR/reload.sh" && "$(head -n 1 "$RELOAD_SCRIPT")" == '#!/bin/bash -p' ]] \
        && grep -qxF 'readonly DOCKER=/usr/bin/docker' "$RELOAD_SCRIPT" && grep -qxF 'readonly TIMEOUT=/usr/bin/timeout' "$RELOAD_SCRIPT" && grep -qxF 'readonly PROC_DIR=/proc' "$RELOAD_SCRIPT" \
        && grep -qxF 'readonly DOCKER_SECONDS=15' "$RELOAD_SCRIPT" && grep -qxF 'readonly SETTLE_SECONDS=2' "$RELOAD_SCRIPT" && grep -qxF 'readonly RELOAD_SECONDS=60' "$FETCH_FEEDS_FILE" \
        && grep -qxF 'readonly RELOAD="$COMPOSE_DIR/reload.sh"' "$FETCH_FEEDS_FILE" && grep -qxF 'readonly CGROUP_LINES=64' "$RELOAD_SCRIPT" \
        && grep -qxF '    "$TIMEOUT" -s KILL "$DOCKER_SECONDS" "$DOCKER" "$@" </dev/null' "$RELOAD_SCRIPT" \
        && grep -qxF '    exec /usr/bin/env -i PATH=/usr/bin:/bin HOME=/root LC_ALL=C OSTYR_RELOAD_CLEAN=1 /bin/bash -p "$SELF" "$@"' "$RELOAD_SCRIPT" \
        && [[ "$(grep -A1 -F '    kill -HUP "$pid" ||' "$RELOAD_SCRIPT" | tail -n 1)" == '    sleep "$SETTLE_SECONDS"' ]]
}

registers_sighup() {
    local text
    text="$(grep -rhv --include='*.rs' '^[[:space:]]*//' "$1" | tr '\n' ' ')"
    grep -qE 'Signals::new\(\[[^]]*\bSIGHUP\b|signal\(SignalKind::hangup\(\)\)|(reload_on_signals(_with)?|spawn_signal_worker)\([^;]*&\[[^]]*\bSIGHUP\b' <<<"$text"
}
calls_a_crate_that_registers() {
    local text call module function crate
    text="$(grep -rhv --include='*.rs' '^[[:space:]]*//' "$1" | tr '\n' ' ')"
    for call in 'core_config::signal early_signals core-config' 'agent_channel::app keep_signals agent-channel'; do
        read -r module function crate <<<"$call"
        if grep -qE "$module::($function\\(|\\{[^}]*\\b$function\\b)" <<<"$text" && registers_sighup "$CRATES_DIR/$crate/src"; then
            return 0
        fi
    done
    return 1
}
reload_list_is_what_the_code_reloads() {
    local listed expected name binary source
    listed="$(sed -n '/^readonly RELOADABLE=($/,/^)$/p' "$RELOAD_SCRIPT" | sed -n 's/^    //p')"
    expected="$(services_with_policy 1 | grep -vxF -e "$(tr ' ' '\n' <<<"$NOT_RELOADED_SERVICES")")"
    [[ -n "$listed" && "$listed" == "$expected" ]] || return 1
    for name in $listed; do
        [[ "$name" != crowdsec ]] || continue
        binary="$(service_binary "$name")"
        source="$(compgen -G "$CRATES_DIR/*/src/bin/${binary:-none}.rs" || true)"
        [[ -n "$source" ]] && { registers_sighup "${source%/bin/*}" || calls_a_crate_that_registers "${source%/bin/*}"; } || { printf '%s: no SIGHUP handler found in the code of %s\n' "$name" "${binary:-no binary}" >&2; return 1; }
    done
}

# No text tells Docker to send the SIGHUP; the files listed do it to prove the fault, to plant this very text, or to a container started by hand.
docker_hup_files() {
    { grep -rlIiE --include='*.md' --include='*.sh' --include='*.py' --include='*.yaml' --include='*.yml' --include='*.service' --include='*.timer' --include='*.conf' --include='*.rs' \
        --exclude-dir=secrets --exclude-dir=target -e "$DOCKER_HUP_RE" "$1/deploy" "$1/docs" "$1/lab" "$1/tools" "$1/crates" "$1/README.md" || true; } | sed "s|^$1/||" | LC_ALL=C sort | tr '\n' ' '
}
no_reload_goes_through_docker() {
    local found
    found="$(docker_hup_files "$REPO_ROOT")$(grep -lIiE -e "$DOCKER_HUP_RE" "$PLANTED_FILE" || true)"
    [[ "$found" == "$DOCKER_HUP_FILES " ]] || { printf 'a SIGHUP through Docker is named in: %s\n' "$found" >&2; return 1; }
}
reload_scan_reads_every_text() {
    local tree file expected found kill_word=kill
    local -a planted=(README.md crates/x/src/a.rs deploy/a.conf deploy/a.md deploy/a.py deploy/a.service deploy/a.sh deploy/a.timer deploy/a.yaml deploy/a.yml docs/a.md lab/a.sh tools/a.sh)
    mkdir -p "$COMPOSE_DIR/../../target"
    tree="$(mktemp -d "$(cd "$COMPOSE_DIR/../../target" && pwd -P)/reload-scan.XXXXXX")"
    for file in "${planted[@]}"; do
        mkdir -p "$(dirname "$tree/$file")"
        printf 'docker compose %s -s HUP vuln\n' "$kill_word" >"$tree/$file"
    done
    printf "docker compose %s --signal 'HUP' web\n" "$kill_word" >"$tree/deploy/quoted.md"
    expected="$(printf '%s\n' "${planted[@]}" deploy/quoted.md | LC_ALL=C sort | tr '\n' ' ')"
    found="$(docker_hup_files "$tree")"
    rm -rf -- "${tree:?}"
    [[ "$found" == "$expected" ]] || { printf 'the scan found only: %s\n' "$found" >&2; return 1; }
}

watch_number() {
    [[ "$(grep -c "^$1:" "$WATCH_FILE")" -eq 1 ]] && sed -n "s/^$1: \([0-9]*\)\$/\1/p" "$WATCH_FILE"
}

watch_times_are_pinned() {
    local slow
    slow="$(watch_number not_serving_after_seconds)"
    [[ "$(watch_number unhealthy_after_seconds)" == 600 && "$slow" == 2100 && "$(watch_number settled_after_seconds)" == 1800 && "$(watch_number repeat_after_seconds)" == 86400 ]] \
        && [[ "$slow" -ge $((MIGRATING_START_SECONDS + FAILED_CHECKS_SECONDS + WATCH_TICK_SECONDS)) ]]
}

watch_file_holds_nothing_else() {
    grep -qxF 'ignored: []' "$WATCH_FILE" \
        && ! grep -vE '^(expected:|  - [a-z]+|ignored: \[\]|(unhealthy_after|not_serving_after|settled_after|repeat_after)_seconds: [0-9]+|language: (en|fr)|restart_nats_after_full_disk: [a-z-]+|disks:|files:|  - name: [a-z-]+|    path: [a-z/-]+|    max_age_seconds: [0-9]+|    min_free_bytes: [0-9]+)$' "$WATCH_FILE" | grep -q .
}

# The disk of Docker's data, told while twice what ClickHouse keeps for itself is free, and the restart of the bus that follows a full one: a wrong name here is refused by the watch, which then keeps no disk at all.
watch_tells_the_data_disk() {
    local head reserve free full
    head="$(sed -n '/^repeat_after_seconds:/,/^files:$/p' "$WATCH_FILE" | sed -e '1d;$d' -e 's/^language: fr$/language: en/' -e 's/^    min_free_bytes: [0-9]*$/    min_free_bytes: N/')"
    [[ "$head" == 'language: en
restart_nats_after_full_disk: data-disk
disks:
  - name: data-disk
    path: /var/lib/docker/volumes
    min_free_bytes: N' ]] || { printf 'the settings of the disk are: %s\n' "$head" >&2; return 1; }
    free="$(sed -n 's/^    min_free_bytes: \([0-9]*\)$/\1/p' "$WATCH_FILE")"
    reserve="$(sed -n 's|^ *<keep_free_space_bytes>\([0-9]*\)</keep_free_space_bytes>$|\1|p' "$CLICKHOUSE_CONFIG_FILE")"
    full="$(crate_number oncall/src/limits.rs DISK_FULL_BYTES)" || return 1
    [[ "$reserve" =~ ^[1-9][0-9]*$ && "$free" =~ ^[1-9][0-9]*$ ]] || return 1
    [[ "$free" -ge $((2 * reserve)) ]] || { printf 'the disk is told at %s free bytes, ClickHouse stops at %s\n' "$free" "$reserve" >&2; return 1; }
    [[ "$full" -ge "$reserve" ]] || { printf 'the watch calls a disk full at %s free bytes, ClickHouse stops at %s\n' "$full" "$reserve" >&2; return 1; }
}

# The watch knows the bus by "running" alone: a health check, a port or the monitoring page of NATS would make other states of it, or a way in.
nats_has_no_health_and_no_door() {
    ! service_has_key nats healthcheck && ! service_has_key nats ports && ! grep -qiE '^[[:space:]]*(http|https|http_port|https_port|monitor_port)[[:space:]:=]' "$NATS_EXPECTED_FILE"
}

# systemd must not cut a run that is inside its own limits, and the scripts must wait longer than systemd.
watch_unit_outlasts_a_run() {
    local limits=oncall/src/limits.rs call kill_after restart send unit wait_seconds
    call="$(crate_number "$limits" DOCKER_LIMIT_SECONDS)" && kill_after="$(crate_number "$limits" DOCKER_KILL_AFTER_SECONDS)" && restart="$(crate_number "$limits" RESTART_LIMIT_SECONDS)" \
        && send="$(crate_number "$limits" WATCH_SEND_TIMEOUT_MILLIS)" && wait_seconds="$(constant "$WATCH_SCRIPT" SYSTEMCTL_TIMEOUT_SECONDS)" || return 1
    unit="$(sed -n 's/^TimeoutStartSec=\([0-9]*\)$/\1/p' "$WATCH_SERVICE_FILE")"
    [[ "$unit" =~ ^[1-9][0-9]*$ ]] || return 1
    [[ "$unit" -gt $((WATCH_DOCKER_CALLS * (call + kill_after) + send / MILLIS_PER_SECOND + restart + kill_after)) ]] || { printf 'the unit gives a run %s s, less than it may take\n' "$unit" >&2; return 1; }
    [[ "$wait_seconds" -gt "$unit" ]] || { printf 'stack-watch.sh waits %s s for a run that may take %s\n' "$wait_seconds" "$unit" >&2; return 1; }
}

# A restore stops, empties and starts the bus itself.
watch_stays_out_of_a_restore() {
    [[ "$(grep '^Condition' "$WATCH_SERVICE_FILE")" == "ConditionPathExists=!$(sed -n 's/^readonly RESTORE_MARKER=//p' "$WATCH_SCRIPT")" ]] \
        && [[ "$(grep '^readonly RESTORE_MARKER=' "$WATCH_SCRIPT")" == "$(grep '^readonly RESTORE_MARKER=' "$INSTALL_FILE")" ]] \
        && [[ "$(sed -n 's/^readonly RESTORE_MARKER=//p' "$WATCH_SCRIPT")" == "$(sed -n 's/^readonly STATE_DIR=//p' "$RESTORE_SCRIPT")/started" ]] && grep -qxF 'readonly MARKER_FILE="$STATE_DIR/started"' "$RESTORE_SCRIPT"
}

watch_units_wait_for_nothing() {
    [[ -f "$WATCH_SERVICE_FILE" && -f "$WATCH_TIMER_FILE" ]] \
        && ! grep -niE 'docker|^(After|Before|Wants|Requires|Requisite|BindsTo|PartOf|Upholds|Conflicts|Standard[A-Za-z]*|Environment[A-Za-z]*)=' "$WATCH_SERVICE_FILE" "$WATCH_TIMER_FILE"
}

watch_runs_every_minute_and_keeps_its_state() {
    grep -qx 'OnCalendar=minutely' "$WATCH_TIMER_FILE" && grep -qx 'RuntimeDirectoryPreserve=yes' "$WATCH_SERVICE_FILE" \
        && grep -qx 'TimeoutStartSec=150' "$WATCH_SERVICE_FILE"
}

shared_function() {
    sed -n "/^$2() {\$/,/^}\$/p" "$1" | sed "s/echo \"$3: /echo \"/"
}

watch_judges_files_like_the_installer() {
    local name text
    for name in refuse_unsafe_directory refuse_unsafe_destination; do
        text="$(shared_function "$INSTALL_FILE" "$name" install)"
        [[ -n "$text" && "$text" == "$(shared_function "$WATCH_SCRIPT" "$name" stack-watch)" ]] || return 1
    done
    [[ "$(grep -c '^readonly GROUP_OTHER_WRITE=\$((8#022))$' "$WATCH_SCRIPT")" -eq 1 ]]
}

build_makes_the_watch() {
    grep -qF -- ' -p oncall --bin ostyr-oncall --bin ostyr-stack-watch ' "$BUILD_FILE" && grep -qxF 'HOST_DIR="$REPO_DIR/target/deploy-compose/host"' "$BUILD_FILE" \
        && grep -qxF 'install -m 0755 target/release/ostyr-stack-watch "$HOST_DIR/ostyr-stack-watch"' "$BUILD_FILE" && ! grep -q 'OUT_DIR.*stack-watch' "$BUILD_FILE" && ! grep -q 'stack-watch' "$DOCKERFILE"
}

crate_number() {
    local value
    value="$(sed -n "s/^\(pub \)\{0,1\}const $2: [a-z0-9]* = \([0-9_]*\);\$/\2/p" "$CRATES_DIR/$1" | tr -d _)"
    [[ "$value" =~ ^[0-9]+$ ]] && printf '%s' "$value"
}

pg_number() {
    if grep -q "^$2: " "$1"; then
        setting_number "$1" "$2"
    else
        printf '%s' "$3"
    fi
}

flow_list_count() {
    local line
    line="$(grep -m 1 -E "^ *$2: \[[^]]*\]\$" "$1")" || return 1
    line="${line#*\[}"
    awk -F',' '{print NF}' <<<"${line%\]*}"
}

heartbeat_pg_name() {
    case "$1" in
    attackpaths) printf '%s' attack-paths-pg ;;
    metricalerts) printf '%s' metric-alerts-pg ;;
    synthetic) printf '%s' synthetic-pg ;;
    statuspage) printf '%s' status-page-pg ;;
    sla) printf '%s' sla-pg ;;
    vuln) printf '%s' vuln-pg ;;
    intel) printf '%s' intel-pg ;;
    playbooks | certs | grc | hunt | oncall) printf '%s-pg' "$1" ;;
    *) return 1 ;;
    esac
}

heartbeat_settings_name() {
    case "$1" in
    attackpaths) printf '%s' attack-paths ;;
    metricalerts) printf '%s' metric-alerts ;;
    synthetic) printf '%s' synthetic ;;
    statuspage) printf '%s' status-page-server ;;
    sla) printf '%s' sla ;;
    vuln) printf '%s' vuln ;;
    intel) printf '%s' intel ;;
    playbooks | certs | grc | hunt | oncall) printf '%s' "$1" ;;
    *) return 1 ;;
    esac
}

certs_statements_per_round() {
    local files max_certs batch per_insert
    files="$(grep -c '^        target: /srv/certs/' "$COMPOSE_FILE")"
    max_certs="$(setting_number "$CONFIG_DIR/certs.yaml" max_certs)" && batch="$(crate_number cert-inventory/src/store.rs MAX_STORE_BATCH)" \
        && per_insert="$(crate_number alerts/src/store.rs MAX_ALERTS_PER_INSERT)" || return 1
    printf '%s' $((files + (max_certs + batch - 1) / batch + (max_certs + per_insert - 1) / per_insert + CERTS_PROBE_STATEMENTS))
}

hunt_round_bound() {
    local connect="$1" statement="$2" timeout_ms tenants packs due runs per_tick
    timeout_ms="$(setting_number "$CONFIG_DIR/hunt-ch.yaml" timeout_ms)" && tenants="$(flow_list_count "$CONFIG_DIR/hunt.yaml" tenants)" \
        && due="$(crate_number hunt-packs/src/schedule.rs MAX_DUE_RUNS)" && per_tick="$(crate_number hunt-packs/src/tick.rs DEFAULT_MAX_RUNS_PER_TICK)" || return 1
    ! grep -q '^max_runs_per_tick:' "$CONFIG_DIR/hunt.yaml" || return 1
    packs="$(find "$CONFIG_DIR/hunt-packs" -maxdepth 1 -name '*.yaml' | wc -l)"
    runs=$((tenants * packs * due))
    [[ "$runs" -le "$per_tick" ]] || runs="$per_tick"
    printf '%s' $((connect + runs * (timeout_ms / MILLIS_PER_SECOND + HUNT_STATEMENTS_PER_ROUND * statement + HUNT_CLIENT_MARGIN_SECONDS + HUNT_ROLLBACK_SECONDS + HUNT_CLIENT_MARGIN_SECONDS)))
}

heartbeat_round_bound() {
    local service="$1" pg_file settings_file connect statement tenants rules queries per_statement statements deadline per_poll sends interval channels
    pg_file="$CONFIG_DIR/$(heartbeat_pg_name "$service").yaml" && settings_file="$CONFIG_DIR/$(heartbeat_settings_name "$service").yaml" || return 1
    connect="$(pg_number "$pg_file" connect_timeout_secs "$DEFAULT_CONNECT_SECONDS")" && statement="$(pg_number "$pg_file" statement_timeout_secs "$DEFAULT_STATEMENT_SECONDS")" || return 1
    per_statement=$((2 * statement + STATEMENT_MARGIN_SECONDS))
    case "$service" in
    grc) printf "%s" $((connect + GRC_STATEMENTS_PER_ROUND * 2 * (statement + STATEMENT_MARGIN_SECONDS))) ;;
    attackpaths)
        tenants="$(grep -c '^  - tenant: ' "$settings_file")" && deadline="$(setting_number "$settings_file" deadline_seconds)" || return 1
        printf '%s' $((tenants * (2 * deadline + STATEMENT_MARGIN_SECONDS) + connect))
        ;;
    hunt) hunt_round_bound "$connect" "$statement" ;;
    playbooks) printf '%s' $((connect + PLAYBOOKS_STATEMENTS_PER_ROUND * per_statement)) ;;
    certs)
        statements="$(certs_statements_per_round)" && deadline="$(setting_number "$settings_file" deadline_seconds)" || return 1
        [[ "$deadline" -ge "$statement" ]] || deadline="$statement"
        printf '%s' $((connect + statements * (2 * deadline + STATEMENT_MARGIN_SECONDS)))
        ;;
    oncall)
        tenants="$(flow_list_count "$settings_file" tenants)" && per_poll="$(sed -n 's/^  max_per_poll: \([0-9]*\)$/\1/p' "$settings_file")" && [[ "$per_poll" =~ ^[0-9]+$ ]] || return 1
        channels="$(flow_list_count "$settings_file" channels)" || return 1
        statements=$((3 * tenants + 1 + tenants * per_poll + ONCALL_PURGE_STATEMENTS + channels))
        sends="$(sed -n 's/^  max_per_round: \([0-9]*\)$/\1/p' "$settings_file")" && interval="$(sed -n 's/^  interval_seconds: \([0-9]*\)$/\1/p' "$settings_file")" \
            && [[ "$sends" =~ ^[0-9]+$ && "$interval" =~ ^[0-9]+$ ]] || return 1
        printf '%s' $((connect + (statements + ONCALL_STATEMENTS_PER_SEND * sends) * per_statement + interval))
        ;;
    metricalerts)
        tenants="$(flow_list_count "$settings_file" tenants)" && rules="$(grep -c '^  - id: ' "$CONFIG_DIR/metric-alerts-rules.yaml")" \
            && deadline="$(setting_number "$CONFIG_DIR/metric-alerts-fetch.yaml" timeout_ms)" || return 1
        queries=$((rules + $(grep -c '^    for_each: ' "$CONFIG_DIR/metric-alerts-rules.yaml")))
        printf '%s' $((connect + tenants * ((rules + 1 + METRICALERTS_SLACK_STATEMENTS + METRICALERTS_OPEN_READS + rules) * per_statement + queries * (deadline / MILLIS_PER_SECOND))))
        ;;
    synthetic) printf '%s' $((SYNTHETIC_COMPOSE_AGE - HEARTBEAT_PERIOD_SECONDS - HEARTBEAT_MARGIN_SECONDS)) ;;
    statuspage) printf '%s' $((STATUSPAGE_COMPOSE_AGE - HEARTBEAT_PERIOD_SECONDS - HEARTBEAT_MARGIN_SECONDS)) ;;
    sla) sla_round_bound ;;
    vuln) vuln_round_bound ;;
    intel) intel_round_bound ;;
    *) return 1 ;;
    esac
}

service_user_id() {
    named_service "$1" | sed -n 's/^    user: \([0-9]*\):\1$/\1/p'
}

heartbeat_service_is_pinned() {
    local service="$1" uid name floor_age block age round
    name="$(heartbeat_settings_name "$service")" && uid="$(service_user_id "$service")" && [[ "$uid" =~ ^[0-9]+$ ]] || return 1
    block="$(named_service "$service")"
    [[ "$(service_items "$service" tmpfs)" == "      - $HEARTBEAT_DIR:uid=$uid,gid=$uid,mode=0700,size=64k" ]] || return 1
    [[ "$(grep -c '^heartbeat_file: ' "$CONFIG_DIR/$name.yaml")" -eq 1 ]] && grep -qxF "heartbeat_file: $HEARTBEAT_DIR/$service" "$CONFIG_DIR/$name.yaml" || return 1
    age="$(sed -n "s|^      test: \[\"CMD\", \"/usr/local/bin/ostyr-healthcheck\", \"file-age\", \"$HEARTBEAT_DIR/$service\", \"\([0-9]*\)\"\]\$|\1|p" <<<"$block")"
    [[ "$age" =~ ^[0-9]+$ ]] && healthcheck_tail_is_exact "$block" "$MIGRATING_START_SECONDS" || return 1
    round="$(heartbeat_round_bound "$service")" || return 1
    floor_age=$((HEARTBEAT_PERIOD_SECONDS + round + HEARTBEAT_MARGIN_SECONDS))
    [[ "$age" -ge "$floor_age" && "$age" -le "$HEARTBEAT_AGE_CEILING" ]] && ! grep -q 'CMD-SHELL' <<<"$block" \
        && { [[ "$service" != sla ]] || sla_max_age_follows_the_crate_rule "$age"; } && { [[ "$service" != vuln ]] || vuln_max_age_follows_the_crate_rule "$age"; } \
        && { [[ "$service" != intel ]] || intel_max_age_is_the_round_rule "$age"; }
}

heartbeat_services_are_pinned() {
    local service
    for service in $HEARTBEAT_SERVICES; do
        heartbeat_service_is_pinned "$service" || return 1
    done
}

migrating_services_share_one_start_period() {
    local service start
    for service in $HEARTBEAT_SERVICES platform passkeyenrol; do
        [[ "$(named_service "$service" | grep 'start_period')" == "      start_period: ${MIGRATING_START_SECONDS}s" ]] || return 1
    done
    for start in $(sed -n 's/^ *start_period: *//p' "$COMPOSE_FILE"); do
        [[ "$start" =~ ^[1-9][0-9]{0,8}s$ && "${start%s}" -le "$MIGRATING_START_SECONDS" ]] || return 1
    done
}

heartbeat_directory_is_named_only_there() {
    local services
    services="$(wc -w <<<"$HEARTBEAT_SERVICES $BUS_HEARTBEAT_SERVICES")"
    [[ "$(grep -c "$HEARTBEAT_DIR" "$COMPOSE_FILE")" -eq $((2 * services + 1)) && "$(grep -c "^      - $HEARTBEAT_DIR:" "$COMPOSE_FILE")" -eq "$services" ]] \
        && [[ "$(grep -c "^      test: \[\"CMD\", \"/usr/local/bin/ostyr-healthcheck\", \"file-age\", \"$HEARTBEAT_DIR/" "$COMPOSE_FILE")" -eq "$services" ]] \
        && [[ "$(grep -c 'ostyr-healthcheck' "$COMPOSE_FILE")" -eq $((services + $(wc -w <<<"$HTTPS_SERVICES waf"))) ]]
}

nobody_depends_on_a_heartbeat_service() {
    local service
    for service in $HEARTBEAT_SERVICES; do
        ! awk -v target="$service" '{sub(/ +$/, "")} /^  [^ ]/ || /^[^ ]/ {inside = 0} $0 == "    depends_on:" {inside = 1; next} inside && /^    [^ ]/ {inside = 0}
            inside && ($0 == "      - " target || $0 == "      " target ":") {found = 1} END {exit !found}' "$COMPOSE_FILE" || return 1
    done
}

heartbeat_wiring_is_pinned() {
    heartbeat_services_are_pinned && heartbeat_directory_is_named_only_there && nobody_depends_on_a_heartbeat_service
}

readonly BUS_HEARTBEAT_SERVICES="siem metrics detection gateway relay"
readonly RELAY_START_SECONDS=30
readonly NATS_ANSWER_FLOORS_PINGS=3

bus_number() {
    local value
    if grep -q -E "^ *$2:" "$1"; then
        value="$(sed -n "s/^ *$2: \([0-9][0-9]*\)\$/\1/p" "$1" | head -n 1)"
        [[ -n "$value" ]] && printf '%s' "$value"
    else
        printf '%s' "$3"
    fi
}

ceil_seconds() {
    [[ "$1" =~ ^[0-9]+$ ]] && printf '%s' $((($1 + MILLIS_PER_SECOND - 1) / MILLIS_PER_SECOND))
}

bus_backoff_ms() {
    local attempts="$1" initial="$2" maximum="$3" total=0 delay i
    for ((i = 0; i + 1 < attempts; i++)); do
        delay=$((initial << i))
        [[ "$delay" -le "$maximum" ]] || delay="$maximum"
        total=$((total + delay))
    done
    printf '%s' "$total"
}

bus_settings_file() {
    case "$1" in
    siem) printf '%s' siem-ingest ;;
    metrics) printf '%s' metrics-ingest ;;
    detection | gateway) printf '%s' "$1" ;;
    *) return 1 ;;
    esac
}

bus_ingest_ms() {
    local file="$1" fetch request
    fetch="$(bus_number "$file" nats_fetch_deadline_ms "$(crate_number siem-ingest/src/nats_settings.rs DEFAULT_NATS_FETCH_DEADLINE_MS)")" \
        && request="$(bus_number "$file" nats_request_timeout_ms "$(crate_number siem-ingest/src/nats_settings.rs DEFAULT_NATS_REQUEST_TIMEOUT_MS)")" || return 1
    printf '%s' $((fetch + request))
}

bus_insert_ms() {
    local file="$1" attempts initial maximum insert
    attempts="$(bus_number "$file" retry_attempts "$(crate_number siem-ingest/src/settings.rs DEFAULT_RETRY_ATTEMPTS)")" \
        && initial="$(bus_number "$file" backoff_initial_ms "$(crate_number siem-ingest/src/settings.rs DEFAULT_BACKOFF_INITIAL_MS)")" \
        && maximum="$(bus_number "$file" backoff_max_ms "$(crate_number siem-ingest/src/settings.rs DEFAULT_BACKOFF_MAX_MS)")" \
        && insert="$(bus_number "$file" insert_timeout_ms "$(crate_number siem-ingest/src/settings.rs DEFAULT_INSERT_TIMEOUT_MS)")" || return 1
    printf '%s' $((attempts * insert + $(bus_backoff_ms "$attempts" "$initial" "$maximum")))
}

bus_detection_round() {
    local file="$CONFIG_DIR/detection.yaml" ingest connect statement per_batch shares per_insert ping inserts round floor_ping
    connect="$(bus_number "$file" connect_timeout_secs "$DEFAULT_CONNECT_SECONDS")" && statement="$(bus_number "$file" statement_timeout_secs "$DEFAULT_STATEMENT_SECONDS")" \
        && per_batch="$(crate_number detection/src/model.rs MAX_ALERTS_PER_BATCH)" && shares="$(crate_number detection/src/model.rs SHARES_PER_BATCH)" && per_insert="$(crate_number alerts/src/store.rs MAX_ALERTS_PER_INSERT)" \
        && ping="$(bus_number "$file" nats_ping_interval_ms "$(crate_number siem-ingest/src/nats_settings.rs DEFAULT_NATS_PING_INTERVAL_MS)")" || return 1
    inserts=$(((per_batch * shares + per_insert - 1) / per_insert))
    ingest="$(bus_ingest_ms "$file")" && ingest="$(ceil_seconds "$ingest")" || return 1
    round=$((ingest + connect + inserts * (2 * statement + STATEMENT_MARGIN_SECONDS)))
    floor_ping=$(($(ceil_seconds "$ping") * NATS_ANSWER_FLOORS_PINGS))
    [[ "$round" -ge "$floor_ping" ]] || round="$floor_ping"
    printf '%s' "$round"
}

bus_round_bound() {
    local file ingest insert
    case "$1" in
    siem | metrics)
        file="$CONFIG_DIR/$(bus_settings_file "$1").yaml"
        ingest="$(bus_ingest_ms "$file")" && insert="$(bus_insert_ms "$file")" && ceil_seconds $((ingest + insert))
        ;;
    detection) bus_detection_round ;;
    gateway) ceil_seconds "$(bus_number "$CONFIG_DIR/gateway-settings.yaml" connect_timeout_ms "$(crate_number event-gateway/src/model.rs DEFAULT_CONNECT_TIMEOUT_MS)")" ;;
    relay) ceil_seconds "$(crate_number relay/src/model.rs ACCEPT_ERROR_PAUSE_MILLIS)" ;;
    *) return 1 ;;
    esac
}

bus_start_bound() {
    case "$1" in
    relay) printf '%s' "$RELAY_START_SECONDS" ;;
    gateway) printf '%s' $((2 * HEARTBEAT_PERIOD_SECONDS + $(bus_round_bound gateway))) ;;
    *) printf '%s' $((2 * HEARTBEAT_PERIOD_SECONDS + DEFAULT_CONNECT_SECONDS)) ;;
    esac
}

bus_path_is_pinned() {
    local service="$1" path="$HEARTBEAT_DIR/$1" name file
    if [[ "$service" == relay ]]; then
        grep -qxF "    command: [\"/usr/local/bin/ostyr-relay\", \"/etc/ostyr/relay/relay.yaml\", \"/var/lib/ostyr-relay/relay-audit.log\", \"$path\"]" <<<"$(named_service relay)"
    else
        name="$(bus_settings_file "$service")" && file="$CONFIG_DIR/$name.yaml" || return 1
        [[ "$(grep -c 'heartbeat_file:' "$file")" -eq 1 ]] && grep -qxF "heartbeat_file: $path" "$file" && ! grep -q 'heartbeat_file' "$CONFIG_DIR/gateway-server.yaml"
    fi
}

bus_service_is_pinned() {
    local service="$1" uid block age start tail_lines round floor_start floor_age
    uid="$(service_user_id "$service")" && [[ "$uid" =~ ^[0-9]+$ ]] || return 1
    block="$(named_service "$service")"
    [[ "$(service_items "$service" tmpfs)" == "      - $HEARTBEAT_DIR:uid=$uid,gid=$uid,mode=0700,size=64k" ]] && bus_path_is_pinned "$service" || return 1
    age="$(sed -n "s|^      test: \[\"CMD\", \"/usr/local/bin/ostyr-healthcheck\", \"file-age\", \"$HEARTBEAT_DIR/$service\", \"\([0-9]*\)\"\]\$|\1|p" <<<"$block")"
    start="$(sed -n 's/^      start_period: \([0-9]*\)s$/\1/p' <<<"$block")"
    [[ "$age" =~ ^[0-9]+$ && "$start" =~ ^[0-9]+$ ]] || return 1
    tail_lines="$(sed -n '/^    healthcheck:$/,$p' <<<"$block")"
    [[ "$(wc -l <<<"$tail_lines")" -eq 6 && "$(sed -n '/^      interval: /,/^      retries: /p' <<<"$tail_lines")" == "$HEARTBEAT_HEALTHCHECK_TAIL" ]] || return 1
    round="$(bus_round_bound "$service")" && floor_start="$(bus_start_bound "$service")" || return 1
    floor_age=$((HEARTBEAT_PERIOD_SECONDS + round + HEARTBEAT_MARGIN_SECONDS))
    [[ "$age" -ge "$floor_age" && "$age" -le "$HEARTBEAT_AGE_CEILING" && "$start" -ge "$floor_start" ]] && ! grep -q 'CMD-SHELL' <<<"$block"
}

bus_services_are_pinned() {
    local service
    for service in $BUS_HEARTBEAT_SERVICES; do
        bus_service_is_pinned "$service" || return 1
    done
}

nobody_depends_on_a_bus_service_healthy() {
    local service
    for service in $BUS_HEARTBEAT_SERVICES; do
        ! awk -v target="$service" '{sub(/ +$/, "")} /^  [^ ]/ || /^[^ ]/ {inside = 0} $0 == "    depends_on:" {inside = 1; next} inside && /^    [^ ]/ {inside = 0}
            inside && $0 == "      " target ":" {armed = 1; next} armed && $0 == "        condition: service_healthy" {found = 1} {armed = 0} END {exit !found}' "$COMPOSE_FILE" || return 1
    done
}

readonly HTTPS_CA_ARGUMENT=/run/secrets/pg_ca
readonly HTTPS_SERVER_NAME=platform
readonly HTTPS_DEADLINE_MS=3000
readonly PROBE_START_SECONDS=120
readonly HTTPS_SERVICES="platform web passkeyenrol"
readonly WAF_PROBE_PORT=8443

https_expected_secrets() {
    case "$1" in
    platform) printf '%s' '    secrets: [pg_service_password, pg_ca, api_tls_key, api_tls_cert, clickhouse_events_password, clickhouse_metricsread_password, zitadel_login_token, nats_platform_password, command_update_seed, command_policy_seed, command_routine_seed, command_keys]' ;;
    web) printf '%s' '    secrets: [pg_ca, api_tls_key, api_tls_cert]' ;;
    passkeyenrol) printf '%s' '    secrets: [pg_service_password, pg_ca, api_tls_key, api_tls_cert, enrol_store_key]' ;;
    *) return 1 ;;
    esac
}

https_expected_volumes() {
    case "$1" in
    platform) printf '%s' $'      - ./config:/etc/ostyr:ro\n      - ./secrets/zitadel-settings:/etc/ostyr-zitadel:ro\n      - state:/var/lib/ostyr' ;;
    web) printf '%s' $'      - ./config:/etc/ostyr:ro\n      - webstate:/var/lib/ostyr' ;;
    passkeyenrol) printf '%s' $'      - ./config:/etc/ostyr:ro\n      - ./secrets/zitadel-passkey:/run/ostyr-passkey:ro\n      - passkeystate:/var/lib/ostyr-passkey-enrol' ;;
    *) return 1 ;;
    esac
}

https_expected_port() {
    case "$1" in
    web) printf '9443' ;;
    *) printf '8443' ;;
    esac
}

healthcheck_tail_is_exact() {
    local block="$1" start_seconds="$2" tail_lines
    tail_lines="$(sed -n '/^    healthcheck:$/,$p' <<<"$block")"
    [[ "$(wc -l <<<"$tail_lines")" -eq 6 && "$(tail -n 4 <<<"$tail_lines")" == "$HEARTBEAT_HEALTHCHECK_TAIL"$'\n'"      start_period: ${start_seconds}s" ]]
}

https_expected_start() {
    case "$1" in
    web) printf '%s' "$PROBE_START_SECONDS" ;;
    *) printf '%s' "$MIGRATING_START_SECONDS" ;;
    esac
}

https_service_is_pinned() {
    local service="$1" block port
    block="$(named_service "$service")" && port="$(https_expected_port "$service")" || return 1
    grep -qxF "      test: [\"CMD\", \"/usr/local/bin/ostyr-healthcheck\", \"https\", \"127.0.0.1:$port\", \"$HTTPS_SERVER_NAME\", \"$HTTPS_CA_ARGUMENT\", \"/health\", \"$HTTPS_DEADLINE_MS\"]" <<<"$block" \
        && [[ "$(grep -c 'ostyr-healthcheck' <<<"$block")" -eq 1 && "$(grep -c '^      test: ' <<<"$block")" -eq 1 ]] \
        && healthcheck_tail_is_exact "$block" "$(https_expected_start "$service")" && ! grep -q 'CMD-SHELL' <<<"$block" \
        && [[ "$(grep '^    secrets:' <<<"$block")" == "$(https_expected_secrets "$service")" && "$(service_items "$service" volumes)" == "$(https_expected_volumes "$service")" ]] \
        && ! service_has_key "$service" tmpfs
}

https_services_are_pinned() {
    local service
    for service in $HTTPS_SERVICES; do
        https_service_is_pinned "$service" || return 1
    done
    [[ "$(grep -c '^  pg_ca:$' "$COMPOSE_FILE")" -eq 1 && "$(sed -n '/^  pg_ca:$/{n;p}' "$COMPOSE_FILE")" == '    file: ./secrets/ca.crt' ]]
}

waf_probe_is_pinned() {
    local block
    block="$(named_service waf)"
    grep -qxF "      test: [\"CMD\", \"/usr/local/bin/ostyr-healthcheck\", \"tcp\", \"127.0.0.1:$WAF_PROBE_PORT\", \"$HTTPS_DEADLINE_MS\"]" <<<"$block" \
        && [[ "$(grep -c 'ostyr-healthcheck' <<<"$block")" -eq 1 && "$(grep -c '^      test: ' <<<"$block")" -eq 1 ]] && healthcheck_tail_is_exact "$block" "$PROBE_START_SECONDS" && ! grep -q 'CMD-SHELL' <<<"$block"
}

readonly MENU_MODULES='/alerts alerts
/cases cases
/assets cmdb
/hosts cmdb
/workstations cmdb
/network cmdb
/risk risk
/certificates certificates
/alert-groups alerts
/hunts hunts
/events events
/compliance compliance
/vulnerabilities vulnerabilities
/dhcp dhcp
/posture posture
/oncall oncall
/grc grc
/sla sla
/playbooks playbooks
/backups backups
/attack-paths attack_paths
/remote-shell remote_shell
/remote-desktop remote_desktop
/deployments deployments
/orders commands
/status-incidents status'
readonly MENU_EXTRAS=()

menu_agrees_with_modules() {
    local modules page module absent=() pages="$CRATES_DIR/web-ui/src/pages.rs"
    modules="$(sed -n 's/^  modules: //p' "$CONFIG_DIR/module.yaml")"
    [[ -n "$modules" ]] || return 1
    while read -r page module; do
        [[ ", $modules, " == *", $module, "* ]] || absent+=("$page")
    done <<<"$MENU_MODULES"
    [[ "$(sed -n '/^pub const NAV:/,/^];/s/^    ("\([^"]*\)".*/\1/p' "$pages")" == "$(cut -d' ' -f1 <<<"$MENU_MODULES")" ]] \
        && [[ "$(sed -n 's/^absent_pages: \[\(.*\)\]$/\1/p' "$CONFIG_DIR/web-ui.yaml")" == "$(printf '%s, ' "${absent[@]}" | sed 's/, $//')" ]] \
        && [[ "$(sed -n 's/^hidden_links: \[\(.*\)\]$/\1/p' "$CONFIG_DIR/web-ui.yaml")" == "$(printf '%s, ' "${absent[@]}" "${MENU_EXTRAS[@]}" | sed 's/, $//')" ]]
}

waits_healthy_for() {
    awk -v target="$1" '{sub(/ +$/, "")} /^[^ ]/ {inside = 0; service = ""} /^  [^ ]/ {inside = 0; service = $1; sub(/:$/, "", service)} $0 == "    depends_on:" {inside = 1; next} inside && /^    [^ ]/ {inside = 0}
        inside && $0 == "      " target ":" {armed = 1; next} armed && $0 == "        condition: service_healthy" {print service} {armed = 0}' "$COMPOSE_FILE"
}

only_hunt_waits_for_an_https_service_healthy() {
    local service
    [[ "$(waits_healthy_for platform)" == hunt ]] || return 1
    for service in $HTTPS_SERVICES waf; do
        [[ "$service" == platform || -z "$(waits_healthy_for "$service")" ]] || return 1
    done
}

waf_image_ships_the_probe() {
    [[ "$(grep -cxF 'COPY --chown=0:0 ostyr-healthcheck /usr/local/bin/ostyr-healthcheck' "$WAF_DOCKERFILE")" -eq 1 && "$(grep -c 'ostyr-healthcheck' "$WAF_DOCKERFILE")" -eq 1 ]] \
        && grep -qxF '    cp target/release/ostyr-healthcheck "$OUT_DIR/waf/ostyr-healthcheck"' "$BUILD_FILE" && grep -qxF '    chmod 0755 "$OUT_DIR/waf/ostyr-healthcheck"' "$BUILD_FILE"
}

platform_image_ships_the_healthcheck() {
    [[ "$(grep -cxF 'COPY --chown=0:0 ostyr-healthcheck /usr/local/bin/' "$DOCKERFILE")" -eq 1 && "$(grep -c 'ostyr-healthcheck' "$DOCKERFILE")" -eq 1 ]] \
        && [[ -z "$(grep -E '^RUN ' "$DOCKERFILE" || true)" ]] && grep -qxF '!ostyr-healthcheck' "$DOCKERIGNORE_FILE" \
        && grep -qE -- '-p healthcheck --bin ostyr-healthcheck( |$)' "$BUILD_FILE"
}

platform_image_takes_no_other_stage() {
    [[ "$(grep -c -e '--from' "$DOCKERFILE")" -eq 2 && "$(grep -c '^COPY --from=prlimit-source ' "$DOCKERFILE")" -eq 2 ]]
}

build_makes_the_detection_state_private() {
    grep -qx 'chmod 0700 "\$OUT_DIR/detection-state" "\$OUT_DIR/detection-state/checkpoints"' "$BUILD_FILE" \
        && grep -qx 'chmod 0600 "\$OUT_DIR/detection-state/.keep" "\$OUT_DIR/detection-state/checkpoints/.keep"' "$BUILD_FILE" \
        && grep -qx 'COPY --chown=65526:65526 detection-state/ /var/lib/ostyr-detection/' "$DOCKERFILE"
}

build_makes_the_empty_account_store() {
    grep -qxF "printf '{\"version\":2,\"accounts\":[],\"credentials\":[]}\\n' >\"\$OUT_DIR/state/accounts.json\"" "$BUILD_FILE" && grep -qxF 'chmod 0600 "$OUT_DIR/state/accounts.json"' "$BUILD_FILE" \
        && grep -qx 'COPY --chown=65532:65532 state/ /var/lib/ostyr/' "$DOCKERFILE"
}

ingest_files_use_only_their_secrets() {
    ! grep -h -o '/run/secrets/[a-z_.]*' "$CONFIG_DIR/siem-ingest.yaml" | grep -v -x -e /run/secrets/pg_ca -e /run/secrets/clickhouse_ingest_password -e /run/secrets/nats_siem_password \
        && ! grep -h -o '/run/secrets/[a-z_.]*' "$CONFIG_DIR/metrics-ingest.yaml" | grep -v -x -e /run/secrets/pg_ca -e /run/secrets/clickhouse_metrics_password -e /run/secrets/nats_metrics_password -e /run/secrets/metrics_pg_password \
        && ! grep -h -o '/run/secrets/[a-z_.]*' "$CONFIG_DIR"/metric-alerts*.yaml | grep -v -x -e /run/secrets/pg_ca -e /run/secrets/metricalerts_pg_password -e /run/secrets/metricalerts_clickhouse_password \
        && ! grep -h -o '/var/lib/[a-z-]*' "$CONFIG_DIR/siem-ingest.yaml" | grep -v -x /var/lib/ostyr-siem \
        && ! grep -h -o '/var/lib/[a-z-]*' "$CONFIG_DIR/metrics-ingest.yaml" | grep -v -x -e /var/lib/ostyr-metrics -e /var/lib/ostyr-relay-spool \
        && ! grep -h -o '/var/lib/[a-z-]*' "$CONFIG_DIR"/metric-alerts*.yaml | grep -v -x /var/lib/ostyr-metric-alerts
}

relay_spool_definition() {
    sed -n '/^  relayspool:$/,/^  chdata:/p' "$COMPOSE_FILE"
}

# The server's own agent, its containers and every machine behind the router share one source address at the relay.
relay_admits_a_house_from_one_address() {
    [[ "$(grep '^max_connections' "$CONFIG_DIR/relay/relay.yaml")" == 'max_connections_per_source: 64' ]]
}

relay_spool_is_capped_and_agrees() {
    [[ "$(relay_spool_definition | grep -c 'o: size=1m,uid=65531,mode=0755,nosuid,nodev,noexec$')" -eq 1 \
        && "$(relay_spool_definition | grep -c -e 'type: tmpfs' -e 'device: tmpfs')" -eq 2 \
        && "$(grep -c 'relayspool' "$COMPOSE_FILE")" -eq 3 \
        && "$(service_items relay volumes | grep -c 'relayspool:/var/lib/ostyr-relay-spool$')" -eq 1 \
        && "$(service_items metrics volumes | grep -c 'relayspool:/var/lib/ostyr-relay-spool:ro$')" -eq 1 ]] \
        && grep -qx 'spool_dir: /var/lib/ostyr-relay-spool' "$CONFIG_DIR/relay/relay.yaml" && grep -qx '  dir: /var/lib/ostyr-relay-spool' "$CONFIG_DIR/metrics-ingest.yaml" \
        && [[ "$(sed -n 's/^relay_name: //p' "$CONFIG_DIR/relay/relay.yaml")" == "$(sed -n 's/^  relay_name: //p' "$CONFIG_DIR/metrics-ingest.yaml")" ]] \
        && grep -qx 'relay_name: edge' "$CONFIG_DIR/relay/relay.yaml"
}

ingest_files_use_their_own_clickhouse_user() {
    grep -qx 'clickhouse_user: ingest' "$CONFIG_DIR/siem-ingest.yaml" && grep -qx '  clickhouse_user: metrics' "$CONFIG_DIR/metrics-ingest.yaml" \
        && grep -qx 'user: reader' "$CONFIG_DIR/metric-alerts-fetch.yaml" && grep -qx 'nats_user: siem_ingest' "$CONFIG_DIR/siem-ingest.yaml" \
        && grep -qx '  nats_user: metrics_ingest' "$CONFIG_DIR/metrics-ingest.yaml"
}

nats_consumer_accounts_are_scoped() {
    grep -qF 'readonly NATS_CONSUMERS=(SIEM:siem_ingest:siem-ingest METRICS:metrics_ingest:metrics-ingest DETECTION:detection:detection)' "$CH_INIT_FILE" \
        && grep -qF 'accounts: [$account] }' "$CH_INIT_FILE" && grep -qF '{ service: "$NATS_DEAD_SUBJECT", accounts: [SIEM, METRICS, DETECTION] }' "$CH_INIT_FILE" \
        && grep -qF 'response_type: stream, response_threshold: "$NATS_PULL_THRESHOLD"' "$CH_INIT_FILE" \
        && grep -qF 'subscribe: { allow: ["_INBOX_$user.>"] }' "$CH_INIT_FILE" && ! grep -q -e 'CONSUMER.CREATE' -e 'CONSUMER.DURABLE' -e 'STREAM.PURGE' -e 'JS.API.>' "$CH_INIT_FILE"
}

nats_conf_matches_golden() {
    local work rendered outcome=0
    mkdir -p "$COMPOSE_DIR/../../target"
    work="$(mktemp -d "$COMPOSE_DIR/../../target/nats-conf.XXXXXX")"
    mkdir "$work/secrets"
    chmod 0700 "$work/secrets"
    cp "$CH_INIT_FILE" "$work/init.sh"
    if bash "$work/init.sh" golden.example >"$work/init.log" 2>&1; then
        rendered="$(
            ADMIN_PASSWORD="$(cat "$work/secrets/nats_admin_password")" GATEWAY_PASSWORD="$(cat "$work/secrets/nats_gateway_password")" \
                SIEM_PASSWORD="$(cat "$work/secrets/nats_siem_password")" METRICS_PASSWORD="$(cat "$work/secrets/nats_metrics_password")" DETECTION_PASSWORD="$(cat "$work/secrets/nats_detection_password")" PLATFORM_PASSWORD="$(cat "$work/secrets/nats_platform_password")" \
                "$TESTS_DIR/mark-nats-passwords.sh" <"$work/secrets/nats.conf"
        )"
        [[ "$rendered" == "$(cat "$TESTS_DIR/expected-nats.conf")" ]] || outcome=1
        [[ "$(stat -c %u:%g:%a "$work/secrets/nats_platform_password")" == 65532:65532:600 ]] || outcome=1
    else
        outcome=1
    fi
    rm -rf "$work"
    [[ "$outcome" -eq 0 ]]
}

nats_claim_subject_only_in_gateway_and_platform() {
    local stanza
    stanza="$(awk '/^    [A-Z]+ \{$/ { name = $1 } /desktop\.claim/ { print name }' "$TESTS_DIR/expected-nats.conf" | sort | uniq -c | tr -s ' ' | tr '\n' ';')"
    [[ "$(grep -c 'desktop\.claim' "$TESTS_DIR/expected-nats.conf")" -eq 4 ]] && [[ "$stanza" == " 2 GATEWAY; 2 PLATFORM;" ]] \
        && grep -qF 'allow_responses: { max: 1, expires: "10s" }' "$TESTS_DIR/expected-nats.conf"
}

nats_init_refuses_other_conf() {
    local work outcome=0
    mkdir -p "$COMPOSE_DIR/../../target"
    work="$(mktemp -d "$COMPOSE_DIR/../../target/nats-refuse.XXXXXX")"
    mkdir "$work/secrets"
    chmod 0700 "$work/secrets"
    cp "$CH_INIT_FILE" "$work/init.sh"
    bash "$work/init.sh" refuse.example >"$work/first.log" 2>&1 || outcome=1
    bash "$work/init.sh" refuse.example >"$work/same.log" 2>&1 || outcome=1
    printf '\n' >>"$work/secrets/nats.conf"
    ! bash "$work/init.sh" refuse.example >"$work/edited.log" 2>&1 || outcome=1
    grep -q 'nats.conf is not the file init.sh renders' "$work/edited.log" || outcome=1
    rm -rf "$work"
    [[ "$outcome" -eq 0 ]]
}

nats_platform_password_is_platform_only() {
    [[ "$(grep -c 'nats_platform_password' "$COMPOSE_FILE")" -eq 3 ]] && [[ "$(named_service platform | grep -c 'nats_platform_password')" -eq 1 ]] \
        && grep -qx 'make_random_file nats_platform_password base64' "$CH_INIT_FILE" \
        && ! named_service gateway | grep -q 'nats_platform_password' && ! named_service nats | grep -q 'nats_platform_password'
}

routine_derivation_matches_rfc8032() {
    local work outcome=0 vector
    local -a vectors=(
        9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60:d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a
        4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb:3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c
        c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7:fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025
    )
    mkdir -p "$COMPOSE_DIR/../../target"
    work="$(mktemp -d "$COMPOSE_DIR/../../target/routine-derive.XXXXXX")"
    {
        printf 'set -euo pipefail\n'
        grep -E '^readonly (OPENSSL_BINARY|ED25519_PKCS8_PREFIX|PUBLIC_KEY_BYTES|HEX_KEY_PATTERN)=' "$CH_INIT_FILE"
        sed -n '/^derive_public_key() {$/,/^}$/p' "$CH_INIT_FILE"
        printf 'derive_public_key "$1"\n'
    } >"$work/derive.sh"
    for vector in "${vectors[@]}"; do
        [[ "$(bash "$work/derive.sh" "${vector%%:*}")" == "${vector##*:}" ]] || outcome=1
    done
    ! bash "$work/derive.sh" 9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f6 >/dev/null 2>&1 || outcome=1
    sed -n '/^derive_public_key() {$/,/^}$/p' "$CH_INIT_FILE" | grep -q 'SECRETS_DIR' && outcome=1
    rm -rf "$work"
    [[ "$outcome" -eq 0 ]]
}

routine_derivation_failure_stops_init() {
    local work outcome=0
    mkdir -p "$COMPOSE_DIR/../../target"
    work="$(mktemp -d "$COMPOSE_DIR/../../target/routine-prefix.XXXXXX")"
    mkdir "$work/secrets"
    chmod 0700 "$work/secrets"
    sed 's/^readonly ED25519_PKCS8_PREFIX=302e/readonly ED25519_PKCS8_PREFIX=312e/' "$CH_INIT_FILE" >"$work/init.sh"
    ! bash "$work/init.sh" refuse.example >"$work/run.log" 2>&1 || outcome=1
    grep -q 'a command public key could not be derived from its seed' "$work/run.log" || outcome=1
    [[ ! -e "$work/secrets/command-keys.yaml" && ! -e "$work/secrets/command_routine_seed" ]] || outcome=1
    rm -rf "$work"
    [[ "$outcome" -eq 0 ]]
}

readonly COMMAND_SEED_FILES="command_routine_seed command_update_seed command_policy_seed command_av_scan_seed command_deploy_seed command_shell_seed"
readonly COMMAND_FILES="$COMMAND_SEED_FILES command-keys.yaml"
readonly COMMAND_NEW_SEEDS="command_av_scan_seed command_deploy_seed command_shell_seed"
readonly COMMAND_RECOVERY_STEPS=': restore secrets/ from the backup ("A lost or damaged command key" in deploy/compose/README.md). Only without a backup, or after a leak of a key: in deploy/compose run rm -f secrets/command_routine_seed secrets/command_update_seed secrets/command_policy_seed secrets/command_av_scan_seed secrets/command_deploy_seed secrets/command_shell_seed secrets/command-keys.yaml, run init.sh again, then run docker compose --profile passkey up -d --force-recreate platform (until then the platform keeps the old keys), then issue and install every agent bundle again (until then an agent accepts the old keys and refuses every new order, and so does an agent whose installer warns that it kept its keys file)'

logs_hold_no_seed() {
    local secrets="$1" log="$2" name seed
    [[ -s "$log" ]] || return 1
    for name in $COMMAND_SEED_FILES; do
        seed="$(head -c 64 "$secrets/$name")" && [[ "$seed" =~ ^[0123456789abcdef]{64}$ ]] && ! grep -qiF -- "$seed" "$log" || return 1
    done
}

command_scratch() {
    local work
    mkdir -p "$COMPOSE_DIR/../../target"
    work="$(cd "$(mktemp -d "$COMPOSE_DIR/../../target/$1.XXXXXX")" && pwd)"
    mkdir "$work/secrets" "$work/backup"
    chmod 0700 "$work/secrets"
    cp "$CH_INIT_FILE" "$work/init.sh"
    printf '%s' "$work"
}

copy_command_files() {
    local from="$1" to="$2" name
    for name in $COMMAND_FILES; do
        rm -rf "${to:?}/$name"
        cp -a "$from/$name" "$to/"
    done
}

command_state() {
    (cd "$1" && stat -c '%n %u:%g:%a:%h %s %Y %i' command* && find . -maxdepth 1 -name 'command*' -type f -exec cksum {} + | sort)
}

command_state_without_inodes() {
    command_state "$1" | sed '/^command/s/ [0-9]*$//'
}

masked_keys() {
    sed -e 's/public_key: [0-9a-f]\{64\}$/public_key: PUBLIC_KEY/' -e 's/not_before: [0-9]*$/not_before: NOT_BEFORE/' -e 's/not_after: [0-9]*$/not_after: NOT_AFTER/' "$1"
}

keys_match_their_seeds() {
    local work="$1" name line=4
    {
        printf 'set -euo pipefail\n'
        grep -E '^readonly (OPENSSL_BINARY|ED25519_PKCS8_PREFIX|PUBLIC_KEY_BYTES|HEX_KEY_PATTERN)=' "$CH_INIT_FILE"
        sed -n '/^derive_public_key() {$/,/^}$/p' "$CH_INIT_FILE"
        printf 'derive_public_key "$1"\n'
    } >"$work/derive.sh"
    for name in $COMMAND_SEED_FILES; do
        [[ "$(sed -n "${line}s/^    public_key: //p" "$work/secrets/command-keys.yaml")" == "$(bash "$work/derive.sh" "$(head -c 64 "$work/secrets/$name")")" ]] || return 1
        [[ "$(stat -c %u:%g:%a:%h:%s "$work/secrets/$name")" == 65532:65532:400:1:65 ]] || return 1
        line=$((line + 6))
    done
    [[ "$(stat -c %u:%g:%a:%h "$work/secrets/command-keys.yaml")" == 0:0:644:1 ]] && masked_keys "$work/secrets/command-keys.yaml" | cmp -s - "$TESTS_DIR/expected-command-keys.yaml"
}

# routine_case <description> <expected text> <mutation> <secrets> <backup> <log>: refused by name, with the advice of its cause, every file untouched.
routine_case() {
    local description="$1" expected_text="$2" mutation="$3" secrets="$4" backup="$5" log="$6" status=0 before
    rm -rf "${secrets:?}/seed2"
    copy_command_files "$backup" "$secrets"
    (cd "$secrets" && eval "$mutation")
    before="$(command_state "$secrets")"
    if bash "$secrets/../init.sh" refuse.example >"$log" 2>&1; then
        status=1
    fi
    [[ "$(command_state "$secrets")" == "$before" ]] || status=1
    grep -qF -- "$expected_text" "$log" || status=1
    if [[ "$expected_text" == 'must belong to '* ]]; then
        ! grep -qF 'rm -f' "$log" || status=1
    else
        [[ "$(cat "$log")" == *"$COMMAND_RECOVERY_STEPS" ]] || status=1
    fi
    logs_hold_no_seed "$backup" "$log" || status=1
    [[ "$status" -eq 0 ]] || printf 'routine case failed: %s\n' "$description" >&2
    return "$status"
}

routine_pair_is_checked_on_rerun() {
    local work outcome=0 secrets before name line count shorten seed_owner case_args wrong_key=1111111111111111111111111111111111111111111111111111111111111111
    local mutated='is not the file init.sh writes for the seeds of its keys' length='is not a file init.sh writes (7, 19 or 37 lines, 2048 bytes at most)'
    work="$(command_scratch routine-pair)"
    secrets="$work/secrets"
    bash "$work/init.sh" refuse.example >"$work/first.log" 2>&1 || outcome=1
    [[ "$(sed -n 's/^command key \([a-z]*-1\) expires on [0-9]\{4\}-[0-9][0-9]-[0-9][0-9]: .*/\1/p' "$work/first.log" | tr '\n' ' ')" == 'routine-1 update-1 policy-1 scan-1 deploy-1 shell-1 ' ]] || outcome=1
    grep -qx 'new command keys: routine-1, update-1, policy-1, scan-1, deploy-1, shell-1' "$work/first.log" && ! grep -q 'command keys upgraded\|go on working' "$work/first.log" || outcome=1
    logs_hold_no_seed "$secrets" "$work/first.log" && keys_match_their_seeds "$work" || outcome=1
    copy_command_files "$secrets" "$work/backup"
    before="$(command_state "$secrets")"
    bash "$work/init.sh" refuse.example >"$work/same.log" 2>&1 || outcome=1
    ! grep -q 'upgraded\|new command keys\|go on working' "$work/same.log" && [[ "$(grep -c '^command key .* expires on ' "$work/same.log")" -eq 6 ]] || outcome=1
    logs_hold_no_seed "$secrets" "$work/same.log" && [[ "$before" == "$(command_state "$secrets")" ]] || outcome=1
    [[ "$outcome" -eq 0 ]] || printf 'routine pair: the first run or its rerun is wrong\n' >&2
    case_args=("$secrets" "$work/backup" "$work/case.log")
    for name in $COMMAND_SEED_FILES; do
        routine_case "$name another seed" "$mutated" "openssl rand -hex 32 >$name" "${case_args[@]}" || outcome=1
        routine_case "$name missing with six keys" "these are missing: secrets/$name (" "rm $name" "${case_args[@]}" || outcome=1
    done
    for name in command_routine_seed $COMMAND_NEW_SEEDS; do
        seed_owner="must belong to 65532:65532 with mode 400: in deploy/compose run chown 65532:65532 secrets/$name && chmod 0400 secrets/$name and"
        routine_case "$name without newline" "secrets/$name is not 65 bytes long" "truncate -s 64 $name" "${case_args[@]}" || outcome=1
        routine_case "$name of 66 bytes" "secrets/$name is not 65 bytes long" "printf a >>$name" "${case_args[@]}" || outcome=1
        routine_case "$name uppercase" "secrets/$name is not the 64 lowercase hex" "printf '%064d\n' 0 | tr 0 A >$name" "${case_args[@]}" || outcome=1
        routine_case "$name a link" "secrets/$name is not a regular file" "mv $name seed2 && ln -s seed2 $name" "${case_args[@]}" || outcome=1
        routine_case "$name a pipe" "secrets/$name is not a regular file" "rm $name && mkfifo $name" "${case_args[@]}" || outcome=1
        routine_case "$name of another owner" "$seed_owner" "chown 0:0 $name" "${case_args[@]}" || outcome=1
        routine_case "$name with a group bit" "$seed_owner" "chmod 0440 $name" "${case_args[@]}" || outcome=1
        routine_case "$name with two links" "secrets/$name has more than one hard link" "ln $name seed2" "${case_args[@]}" || outcome=1
    done
    routine_case 'two seeds missing are both named' 'these are missing: secrets/command_update_seed secrets/command_shell_seed (' 'rm command_update_seed command_shell_seed' "${case_args[@]}" || outcome=1
    routine_case 'seed with a NUL' 'is not the 64 lowercase hex' "printf '\\\\0' | dd of=command_routine_seed bs=1 seek=7 conv=notrunc 2>/dev/null" "${case_args[@]}" || outcome=1
    routine_case 'seed ends in a non-newline byte' 'is not the 64 lowercase hex' "printf a | dd of=command_routine_seed bs=1 seek=64 conv=notrunc 2>/dev/null" "${case_args[@]}" || outcome=1
    routine_case 'keys file missing' 'secrets/command-keys.yaml is missing, and these are there: secrets/command_routine_seed secrets/command_update_seed' 'rm command-keys.yaml' "${case_args[@]}" || outcome=1
    routine_case 'keys file missing, one new seed left' 'secrets/command-keys.yaml is missing, and these are there: secrets/command_shell_seed (' \
        'rm command-keys.yaml command_routine_seed command_update_seed command_policy_seed command_av_scan_seed command_deploy_seed' "${case_args[@]}" || outcome=1
    routine_case 'keys file mode 0600' 'must belong to 0:0 with mode 644: in deploy/compose run chown 0:0 secrets/command-keys.yaml && chmod 0644 secrets/command-keys.yaml and' 'chmod 0600 command-keys.yaml' "${case_args[@]}" || outcome=1
    routine_case 'keys file of another owner' 'must belong to 0:0 with mode 644' 'chown 65532:65532 command-keys.yaml' "${case_args[@]}" || outcome=1
    routine_case 'keys file symlink' 'secrets/command-keys.yaml is not a regular file' 'mv command-keys.yaml seed2 && ln -s seed2 command-keys.yaml' "${case_args[@]}" || outcome=1
    routine_case 'keys file two links' 'secrets/command-keys.yaml has more than one hard link' 'ln command-keys.yaml seed2' "${case_args[@]}" || outcome=1
    for count in 37 19 7; do
        shorten="sed -i '$((count + 1)),\$d' command-keys.yaml"
        for ((line = 4; line < count; line += 6)); do
            routine_case "$count lines, the public key of line $line is not of its seed" "$mutated" "$shorten && sed -i -E '${line}s/public_key: .*/public_key: $wrong_key/' command-keys.yaml" "${case_args[@]}" || outcome=1
        done
        routine_case "$count lines, the last window moved" "$mutated" "$shorten && sed -i '$((count - 1))s/\$/1/' command-keys.yaml" "${case_args[@]}" || outcome=1
        routine_case "$count lines, the last scope widened" "$mutated" "$shorten && sed -i '${count}s/]/, isolate]/' command-keys.yaml" "${case_args[@]}" || outcome=1
    done
    routine_case 'empty public key' "$mutated" 'sed -i "s/public_key: .*/public_key: /" command-keys.yaml' "${case_args[@]}" || outcome=1
    routine_case 'actions empty' "$mutated" 'sed -i "s/actions: .*/actions: []/" command-keys.yaml' "${case_args[@]}" || outcome=1
    routine_case 'actions dropped' "$length" 'sed -i "/actions:/d" command-keys.yaml' "${case_args[@]}" || outcome=1
    routine_case 'not_after dropped' "$length" 'sed -i "/not_after:/d" command-keys.yaml' "${case_args[@]}" || outcome=1
    routine_case 'trailing line' "$length" 'printf "  extra: 1\n" >>command-keys.yaml' "${case_args[@]}" || outcome=1
    routine_case 'keys file of 36 lines' "$length" 'sed -i "\$d" command-keys.yaml' "${case_args[@]}" || outcome=1
    routine_case 'keys file of eight lines' "$length" 'sed -i "9,\$d" command-keys.yaml' "${case_args[@]}" || outcome=1
    routine_case 'keys file above 2048 bytes' "$length" 'sed -i "1s/\$/$(printf "%02048d" 0)/" command-keys.yaml' "${case_args[@]}" || outcome=1
    routine_case 'a text after the last newline' "$mutated" 'printf "  extra" >>command-keys.yaml' "${case_args[@]}" || outcome=1
    routine_case 'keys swapped' "$mutated" 'sed -i "8s/.*/  - id: policy-1/;14s/.*/  - id: update-1/" command-keys.yaml' "${case_args[@]}" || outcome=1
    routine_case 'class changed' "$mutated" 'sed -i "33s/.*/    class: routine/" command-keys.yaml' "${case_args[@]}" || outcome=1
    routine_case 'equal new seeds with equal public keys' 'secrets/command_av_scan_seed and secrets/command_shell_seed hold the same seed' \
        'cat command_av_scan_seed >command_shell_seed && sed -i "34s/.*/$(sed -n 22p command-keys.yaml)/" command-keys.yaml' "${case_args[@]}" || outcome=1
    routine_case 'a new seed equal to an old one' 'secrets/command_update_seed and secrets/command_deploy_seed hold the same seed' 'cat command_update_seed >command_deploy_seed' "${case_args[@]}" || outcome=1
    rm -rf "$work"
    [[ "$outcome" -eq 0 ]]
}

command_mend_text_works() {
    local work outcome=0 secrets name before mend
    work="$(command_scratch command-mend)"
    secrets="$work/secrets"
    bash "$work/init.sh" refuse.example >"$work/first.log" 2>&1 || outcome=1
    for name in $COMMAND_NEW_SEEDS command-keys.yaml; do
        before="$(command_state "$secrets")"
        chown 1:1 "$secrets/$name"
        chmod 0640 "$secrets/$name"
        ! bash "$work/init.sh" refuse.example >"$work/mend.log" 2>&1 || outcome=1
        mend="$(sed -n 's/^error: .*: in deploy\/compose run \(.*\) and then init.sh again, nothing was changed$/\1/p' "$work/mend.log")"
        if [[ "$mend" =~ ^chown\ [0-9:]+\ secrets/[a-z_.-]+\ \&\&\ chmod\ 0[0-7]{3}\ secrets/[a-z_.-]+$ ]]; then
            (cd "$work" && eval "$mend") || outcome=1
        fi
        bash "$work/init.sh" refuse.example >"$work/mend.log" 2>&1 && [[ "$(command_state "$secrets")" == "$before" ]] || { printf 'mend case failed: %s\n' "$name" >&2; outcome=1; }
    done
    rm -rf "$work"
    [[ "$outcome" -eq 0 ]]
}

# command_recovery_case <work> <removed>: the message, then its two ways followed to their end: the files of the backup, and the seven files removed.
command_recovery_case() {
    local work="$1" removed="$2" log="$1/run.log" secrets="$1/secrets" name removal before
    copy_command_files "$work/backup" "$secrets"
    before="$(command_state_without_inodes "$secrets")"
    for name in $removed; do
        rm "$secrets/$name" || return 1
    done
    ! bash "$work/init.sh" refuse.example >"$log" 2>&1 || return 1
    [[ "$(cat "$log")" == *"$COMMAND_RECOVERY_STEPS" ]] || return 1
    if [[ "$removed" == command_shell_seed || "$removed" == command-keys.yaml ]]; then
        copy_command_files "$work/backup" "$secrets"
        bash "$work/init.sh" refuse.example >"$work/back.log" 2>&1 && ! grep -q 'new command keys' "$work/back.log" || return 1
        [[ "$(command_state_without_inodes "$secrets")" == "$before" ]] || return 1
        rm "$secrets/$removed"
    fi
    removal="$(sed -n 's/^error: .* in deploy\/compose run \(rm -f [a-z_/. -]*\), run init.sh again, then .*$/\1/p' "$log")"
    [[ -n "$removal" ]] || return 1
    (cd "$work" && eval "$removal") || return 1
    [[ -z "$(find "$secrets" -maxdepth 1 -name 'command*')" ]] || return 1
    bash "$work/init.sh" refuse.example >"$log" 2>&1 && keys_match_their_seeds "$work" && logs_hold_no_seed "$secrets" "$log"
}

command_recovery_message_works() {
    local work outcome=0 removed
    work="$(command_scratch command-recovery)"
    bash "$work/init.sh" refuse.example >"$work/first.log" 2>&1 || outcome=1
    copy_command_files "$work/secrets" "$work/backup"
    for removed in $COMMAND_FILES 'command_routine_seed command_update_seed command_shell_seed command-keys.yaml'; do
        command_recovery_case "$work" "$removed" || { printf 'recovery case failed: %s\n' "$removed" >&2; outcome=1; }
    done
    grep -qx '### A lost or damaged command key' "$README_FILE" || outcome=1
    rm -rf "$work"
    [[ "$outcome" -eq 0 ]]
}

# upgrade_case <work> <lines held> <seeds of an earlier run that was cut>: held rows and seeds byte for byte, 30 days old; the text names the made ids only.
upgrade_case() {
    local work="$1" held="$2" kept="$3" secrets="$1/secrets" log="$1/upgrade.log" index=0 name id old_inode seeds_before before started expected_made="" expected_old=""
    local -a names ids=(routine-1 update-1 policy-1 scan-1 deploy-1 shell-1) seeds_there
    read -r -a names <<<"$COMMAND_SEED_FILES"
    copy_command_files "$work/backup" "$secrets"
    head -n "$held" "$work/backup/command-keys.yaml" >"$work/held.yaml"
    cat "$work/held.yaml" >"$secrets/command-keys.yaml"
    for name in "${names[@]}"; do
        id="${ids[index]}"
        if [[ "$((index * 6 + 1))" -lt "$held" ]]; then
            expected_old+=", $id"
        elif [[ " $kept " != *" $name "* ]]; then
            rm "$secrets/$name"
            expected_made+=", $id"
        fi
        index=$((index + 1))
    done
    old_inode="$(stat -c %i "$secrets/command-keys.yaml")"
    mapfile -t seeds_there < <(cd "$secrets" && ls command_*)
    seeds_before="$(cd "$secrets" && cksum "${seeds_there[@]}")"
    started="$(date +%s)"
    bash "$work/init.sh" refuse.example >"$log" 2>&1 || return 1
    [[ "$(cd "$secrets" && cksum "${seeds_there[@]}")" == "$seeds_before" ]] || return 1
    head -n "$held" "$secrets/command-keys.yaml" | cmp -s - "$work/held.yaml" && keys_match_their_seeds "$work" || return 1
    [[ "$(stat -c %i "$secrets/command-keys.yaml")" != "$old_inode" ]] || return 1
    [[ "$(sed -n "$((held + 1)),\$s/^    not_before: //p" "$secrets/command-keys.yaml" | sort -u | awk -v started="$started" '$1 >= started {found++} END {print found + 0, NR}')" == '1 1' ]] || return 1
    [[ "$(sed -n 's/^new command keys: /, /p' "$log")" == "$expected_made" ]] || return 1
    if [[ -n "$expected_made" ]]; then
        grep -qx 'a machine that already holds another key under one of these ids refuses its orders: give every machine a new bundle' "$log" || return 1
    fi
    grep -qx 'a machine needs an agent of this release first, then the new bundle' "$log" || return 1
    for name in $kept; do
        grep -q "^command key [a-z]*-1: secrets/$name was made by an earlier run that was cut, it is kept\$" "$log" || return 1
    done
    [[ "$(grep -c 'it is kept$' "$log")" -eq "$(wc -w <<<"$kept")" ]] || return 1
    grep -qx "the older keys go on working meanwhile: ${expected_old#, }" "$log" || return 1
    grep -q '^command keys upgraded: run docker compose --profile passkey up -d --force-recreate platform (' "$log" || return 1
    [[ "$(grep -c '^command key .* expires on ' "$log")" -eq 6 ]] && ! grep -qi 'three keys\|four files' "$log" && logs_hold_no_seed "$secrets" "$log" || return 1
    [[ -z "$kept" ]] || return 0
    before="$(command_state "$secrets")"
    bash "$work/init.sh" refuse.example >"$log" 2>&1 && ! grep -q 'upgraded\|new command keys' "$log" && [[ "$(command_state "$secrets")" == "$before" ]]
}

cut_upgrade_keeps_the_old_file() {
    local work="$1" secrets="$1/secrets" line
    copy_command_files "$work/backup" "$secrets"
    sed -i '20,$d' "$secrets/command-keys.yaml"
    rm "$secrets/command_av_scan_seed" "$secrets/command_deploy_seed" "$secrets/command_shell_seed"
    cp "$secrets/command-keys.yaml" "$work/held.yaml"
    line="$(grep -n 'then ln "${command_seed_temporaries' "$work/init.sh" | cut -d: -f1)"
    [[ "$line" =~ ^[0-9]+$ ]] && sed "${line}a kill -9 \$\$" "$work/init.sh" >"$work/cut.sh" || return 1
    { bash "$work/cut.sh" refuse.example >"$work/cut.log" 2>&1; } 2>/dev/null && return 1
    [[ -f "$secrets/command_av_scan_seed" ]] && cmp -s "$work/held.yaml" "$secrets/command-keys.yaml" || return 1
    bash "$work/init.sh" refuse.example >"$work/cut.log" 2>&1 && keys_match_their_seeds "$work"
}

routine_upgrade_is_checked() {
    local work outcome=0 secrets kept held name cut mutated='is not the file init.sh writes for the seeds of its keys'
    local -a case_args
    work="$(command_scratch routine-upgrade)"
    secrets="$work/secrets"
    bash "$work/init.sh" refuse.example >"$work/first.log" 2>&1 || outcome=1
    awk '/^    not_(before|after): / {printf "    %s %d\n", $1, $2 - 30 * 86400; next} {print}' "$secrets/command-keys.yaml" >"$work/old.yaml"
    cat "$work/old.yaml" >"$secrets/command-keys.yaml"
    copy_command_files "$secrets" "$work/backup"
    for kept in 19: 19:command_av_scan_seed '19:command_av_scan_seed command_deploy_seed' "19:$COMMAND_NEW_SEEDS" 7: 7:command_update_seed "7:command_update_seed command_policy_seed $COMMAND_NEW_SEEDS"; do
        held="${kept%%:*}"
        upgrade_case "$work" "$held" "${kept#*:}" || { printf 'upgrade case failed: %s\n' "$kept" >&2; outcome=1; }
    done
    cut_upgrade_keeps_the_old_file "$work" || { printf 'a run ended after the first new seed changed the keys file\n' >&2; outcome=1; }
    case_args=("$secrets" "$work/backup" "$work/case.log")
    cut="sed -i '20,\$d' command-keys.yaml"
    for name in command_routine_seed command_update_seed command_policy_seed; do
        routine_case "19 lines without $name" "these are missing: secrets/$name (" "$cut && rm $name $COMMAND_NEW_SEEDS" "${case_args[@]}" || outcome=1
    done
    routine_case '7 lines without the routine seed' 'these are missing: secrets/command_routine_seed (' "sed -i '8,\$d' command-keys.yaml && rm command_routine_seed" "${case_args[@]}" || outcome=1
    routine_case '19 lines with the fourth row in place of the third' "$mutated" "sed -i '14,19d;26,\$d' command-keys.yaml && rm $COMMAND_NEW_SEEDS" "${case_args[@]}" || outcome=1
    routine_case '19 lines, a new seed that is not whole' 'secrets/command_av_scan_seed is not 65 bytes long' "$cut && rm command_deploy_seed command_shell_seed && truncate -s 9 command_av_scan_seed" "${case_args[@]}" || outcome=1
    routine_case '19 lines, a new seed that is a link to the update seed' 'secrets/command_deploy_seed is not a regular file' "$cut && rm command_deploy_seed && ln -s command_update_seed command_deploy_seed" "${case_args[@]}" || outcome=1
    routine_case '19 lines, a new seed equal to the update seed' 'secrets/command_update_seed and secrets/command_deploy_seed hold the same seed' "$cut && cat command_update_seed >command_deploy_seed" "${case_args[@]}" || outcome=1
    rm -rf "$work"
    [[ "$outcome" -eq 0 ]]
}

# bash_key_table <script> <prefix of its constants>: one line per key from the lists of the script, then the length of each list and the two sizes.
bash_key_table() {
    local file="$1" prefix="$2" work
    work="$(mktemp -d "$COMPOSE_DIR/../../target/key-table.XXXXXX")"
    {
        grep -E "^readonly (ROUTINE_ACTIONS|${prefix}KEY_(IDS|CLASSES|ACTIONS|COUNT))=" "$file"
        printf 'for ((j = 0; j < PREKEY_COUNT; j++)); do printf "%%s|%%s|%%s\\n" "${PREKEY_IDS[j]}" "${PREKEY_CLASSES[j]}" "${PREKEY_ACTIONS[j]}"; done\n' | sed "s/PRE/$prefix/g"
        printf 'printf "%%s %%s %%s\\n" "${#PREKEY_IDS[@]}" "${#PREKEY_CLASSES[@]}" "${#PREKEY_ACTIONS[@]}"\n' | sed "s/PRE/$prefix/g"
    } >"$work/table.sh"
    bash -p "$work/table.sh"
    rm -rf "$work"
}

windows_key_list() {
    sed -n "s/^\$$1 = @('\(.*\)')\r\{0,1\}\$/\1/p" "$WINDOWS_INSTALL_FILE" | sed "s/', '/\n/g"
}

command_tables_agree() {
    local golden
    mkdir -p "$COMPOSE_DIR/../../target"
    golden="$(awk '/^  - id: /{id=$3} /^    class: /{class=$2} /^    actions: /{sub(/^    actions: /, ""); print id "|" class "|" $0}' "$TESTS_DIR/expected-command-keys.yaml")"
    [[ "$(wc -l <<<"$golden")" -eq 6 ]] || return 1
    [[ "$(bash_key_table "$CH_INIT_FILE" COMMAND_)" == "$golden"$'\n6 6 6' && "$(bash_key_table "$ISSUE_FILE" '')" == "$golden"$'\n6 6 6' ]] || return 1
    [[ "$(bash_key_table "$COMPOSE_DIR/../agent-linux/install.sh" '')" == "$golden"$'\n6 6 6' ]] || return 1
    [[ "$(paste -d '|' <(windows_key_list KEY_IDS) <(windows_key_list KEY_CLASSES) <(windows_key_list KEY_ACTIONS))" == "$golden" ]]
}

# The seeds of the scan, the deployments and the shell are in secrets/ and nowhere else; those of the updates and of the policies are in the platform and in no other service.
command_seeds_reach_the_platform_only() {
    local name
    ! grep -qE 'command_(av_scan|deploy|shell)_seed' "$COMPOSE_FILE" && ! grep -rqE 'command_(av_scan|deploy|shell)_seed' "$CONFIG_DIR" || return 1
    for name in command_update_seed command_policy_seed; do
        [[ "$(grep -c "$name" "$COMPOSE_FILE")" -eq 3 && "$(named_service platform | grep -c "^    secrets: .* ${name}[],]")" -eq 1 && "$(grep -rl "$name" "$CONFIG_DIR")" == "$CONFIG_DIR/module.yaml" ]] || return 1
    done
}

module_setting() {
    sed -n "s|^  $1: ||p" "$CONFIG_DIR/module.yaml"
}

# key_id_of_seed <directory of init.sh> <path in the container>: the id that the written keys file gives to the public key of the seed Compose mounts at that path.
key_id_of_seed() {
    local file seed public
    file="$(awk -v name="  ${2#/run/secrets/}:" '/^secrets:$/ {inside = 1} inside && $0 == name {found = 1; next} found {sub(/^    file: \.\/secrets\//, ""); print; exit}' "$COMPOSE_FILE")" && [[ -n "$file" ]] || return 1
    seed="$(head -c 64 "$1/secrets/$file")" || return 1
    public="$(printf '302e020100300506032b657004220420%s' "$seed" | tr abcdef ABCDEF | basenc --base16 -d | openssl pkey -inform DER -pubout -outform DER | tail -c 32 | od -An -v -tx1 | tr -d ' \n')"
    awk -v wanted="$public" '$2 == "id:" {id = $3} $1 == "public_key:" && $2 == wanted {print id}' "$1/secrets/command-keys.yaml"
}

command_key_ids_are_those_init_writes() {
    local work pair outcome=0
    work="$(command_scratch command-ids)"
    bash "$work/init.sh" ids.example >"$work/run.log" 2>&1 || outcome=1
    for pair in 'commands.routine_seed_file commands.key_id' 'commands.release_seed_file commands.release_key_id' 'commands.policy_seed_file commands.policy_key_id'; do
        [[ -n "$(module_setting "${pair#* }")" && "$(key_id_of_seed "$work" "$(module_setting "${pair% *}")")" == "$(module_setting "${pair#* }")" ]] || outcome=1
    done
    rm -rf "$work"
    [[ "$outcome" -eq 0 ]]
}

package_store_is_wired() {
    [[ "$(grep -c '/packages' "$COMPOSE_FILE")" -eq 1 && "$(grep -c 'ostyr-packages' "$COMPOSE_FILE")" -eq 1 ]] \
        && gateway_service | grep -qxF '      - ./packages:/var/lib/ostyr-packages:ro' \
        && [[ "$(grep -r 'packages_dir' "$CONFIG_DIR")" == "$CONFIG_DIR/gateway-settings.yaml:packages_dir: /var/lib/ostyr-packages" ]] \
        && grep -qxF 'packages/' "$COMPOSE_DIR/.gitignore"
}

init_makes_the_package_store() {
    local work outcome=0 facts
    grep -qx 'readonly PACKAGES_DIR="$COMPOSE_DIR/packages"' "$CH_INIT_FILE" && [[ "$(grep -c 'PACKAGES_DIR' "$CH_INIT_FILE")" -eq 4 ]] || return 1
    work="$(command_scratch package-store)"
    mkdir -m 0751 "$work/elsewhere"
    ln -s elsewhere "$work/packages"
    ! bash "$work/init.sh" store.example >"$work/run.log" 2>&1 && grep -qF "$work/packages must be a directory, not a symlink or a file" "$work/run.log" || outcome=1
    [[ "$(stat -c %a "$work/elsewhere")" == 751 && ! -e "$work/secrets/command-keys.yaml" ]] || outcome=1
    rm "$work/packages"
    : >"$work/packages"
    ! bash "$work/init.sh" store.example >"$work/run.log" 2>&1 && grep -qF "$work/packages must be a directory, not a symlink or a file" "$work/run.log" || outcome=1
    rm "$work/packages"
    mkdir -m 0700 "$work/packages"
    printf 'a build\n' >"$work/packages/kept"
    touch -d 2020-01-01 "$work/packages/kept"
    facts="$(stat -c '%i %Y %s %a %u' "$work/packages/kept")"
    bash "$work/init.sh" store.example >"$work/run.log" 2>&1 || outcome=1
    [[ "$(stat -c '%F %u:%g %a' "$work/packages")" == 'directory 0:0 755' && "$(stat -c '%i %Y %s %a %u' "$work/packages/kept")" == "$facts" && "$(cat "$work/packages/kept")" == 'a build' ]] || outcome=1
    rm -rf "$work"
    [[ "$outcome" -eq 0 ]]
}

# One setting without the other refuses the start of the platform; an agent without a class counts as critical, and no class is shipped.
approval_files_are_exact() {
    [[ "$(module_setting commands.approval_policy_file)" == /etc/ostyr/command-approval.yaml && "$(module_setting commands.agent_map_file)" == /etc/ostyr/command-agents.yaml ]] \
        && [[ "$(module_setting commands.policies_dir)" == /etc/ostyr/policies && -f "$CONFIG_DIR/policies/.gitkeep" && "$(find "$CONFIG_DIR/policies" -mindepth 1 | wc -l)" -eq 1 ]] \
        && [[ "$(cat "$CONFIG_DIR/command-approval.yaml")" == 'dual_approval_from: critical' ]] \
        && [[ "$(cat "$CONFIG_DIR/command-agents.yaml")" == "tenant: $(sed -n 's/^tenant: //p' "$CONFIG_DIR/module.yaml")"$'\nagents:\n  - agent_id: example-agent\n    asset: example-asset' ]]
}

array_of() {
    sed -n "s/^readonly COMMAND_SEED_NAMES=(\(.*\))\$/\1/p" "$1" | sed 's/"\$ROUTINE_SEED_NAME"/command_routine_seed/'
}

backup_asks_for_the_keys_of_init() {
    [[ -n "$(array_of "$CH_INIT_FILE")" && "$(array_of "$BACKUP_SCRIPT")" == "$(array_of "$CH_INIT_FILE")" ]] \
        && [[ "$(constant "$BACKUP_SCRIPT" COMMAND_KEY_LINES)" == "$(constant "$CH_INIT_FILE" COMMAND_KEY_LINES)" && "$(constant "$BACKUP_SCRIPT" MAX_COMMAND_KEYS_BYTES)" == "$(constant "$CH_INIT_FILE" MAX_COMMAND_KEYS_BYTES)" ]] \
        && grep -qxF "readonly COMMAND_KEYS_FILE=\"\$SECRETS_DIR/$(sed -n 's/^readonly ROUTINE_KEYS_NAME=//p' "$CH_INIT_FILE")\"" "$BACKUP_SCRIPT"
}

backup_names_the_packages() {
    grep -q '^readonly LEFT_OUT_OTHERS=.* packages/ (you build and sign them again), ' "$BACKUP_SCRIPT"
}

# The services that stay up and mount one file of config/: git pull gives the file a new inode, and only a new container sees it.
services_with_single_files() {
    local service="" kept=0 line path
    while IFS= read -r line; do
        if [[ "$line" =~ ^\ \ ([a-z][a-z0-9_]*):$ ]]; then
            service="${BASH_REMATCH[1]}"
            kept=0
        elif [[ "$line" =~ ^\ \ \ \ restart:\ (unless-stopped|always)$ ]]; then
            kept=1
        elif [[ "$line" =~ ^\ \ \ \ \ \ -\ \./config/([^:]+): ]]; then
            path="${BASH_REMATCH[1]}"
            if [[ "$kept" -eq 1 && -f "$CONFIG_DIR/$path" ]]; then printf '%s\n' "$service"; fi
        fi
    done <"$COMPOSE_FILE" | sort -u
}

upgrade_recreates_single_files() {
    local section forced services name outcome=0
    section="$(sed -n '/^### Upgrade by hand$/,/^### /p' "$README_FILE")"
    forced="$(grep -m 1 '^docker compose --profile passkey up -d --force-recreate ' <<<"$section")" || return 1
    services="$(services_with_single_files)"
    [[ "$(wc -l <<<"$services")" -ge 7 ]] || return 1
    for name in platform nats $services; do
        [[ " $forced " == *" $name "* ]] || { printf 'the upgrade does not recreate %s\n' "$name" >&2; outcome=1; }
    done
    [[ "$outcome" -eq 0 ]]
}

routine_pair_wiring_is_exact() {
    local ok=0
    [[ "$(grep -c 'command_routine_seed' "$COMPOSE_FILE")" -eq 3 && "$(grep -c 'command_keys' "$COMPOSE_FILE")" -eq 2 ]] || ok=1
    named_service platform | grep -q 'command_routine_seed, command_keys\]' || ok=1
    [[ "$(cat "$CONFIG_DIR/commands-nats.yaml")" == 'url: tls://nats:4222
tls_first: true
ca_file: /run/secrets/pg_ca
user: platform
password_file: /run/secrets/nats_platform_password' ]] || ok=1
    grep -qx '  commands.nats_file: /etc/ostyr/commands-nats.yaml' "$CONFIG_DIR/module.yaml" || ok=1
    grep -qx '  commands.keys_file: /run/secrets/command_keys' "$CONFIG_DIR/module.yaml" || ok=1
    grep -qx '  commands.routine_seed_file: /run/secrets/command_routine_seed' "$CONFIG_DIR/module.yaml" || ok=1
    grep -qx '  commands.key_id: routine-1' "$CONFIG_DIR/module.yaml" || ok=1
    grep -qx 'readonly ROUTINE_KEY_DAYS=825' "$CH_INIT_FILE" || ok=1
    grep -qx "readonly ROUTINE_ACTIONS='\[ping, collect_status\]'" "$CH_INIT_FILE" || ok=1
    ! named_service platform | grep -q 'natsinit' || ok=1
    [[ "$ok" -eq 0 ]]
}

natsinit_stub() {
    cat >"$1/bin/nats" <<'STUB'
#!/bin/sh
while [ "$#" -gt 0 ]; do
    case "$1" in
    --server | --tlsca | --user | --password) shift 2 ;;
    --tlsfirst) shift ;;
    *) break ;;
    esac
done
printf '%s\n' "$*" >>"$NATSINIT_CALLS"
case "$1" in
request)
    case "$2" in
    '$JS.API.STREAM.INFO.'*) cat "$NATSINIT_FIXTURES/st_${2#\$JS.API.STREAM.INFO.}.json" ;;
    '$JS.API.CONSUMER.INFO.events.'*) cat "$NATSINIT_FIXTURES/c_${2#\$JS.API.CONSUMER.INFO.events.}.json" ;;
    *) exit 1 ;;
    esac
    ;;
account | consumer) exit 0 ;;
stream)
    case "$2" in
    info) [ ! -e "$NATSINIT_FIXTURES/missing_$3" ] ;;
    add) exit 0 ;;
    *) exit 1 ;;
    esac
    ;;
*) exit 1 ;;
esac
STUB
    chmod 755 "$1/bin/nats"
}

natsinit_run() {
    local work="$1" cases="$2" status=0
    : >"$work/calls.log"
    PATH="$work/bin:$PATH" NATSINIT_CALLS="$work/calls.log" NATSINIT_FIXTURES="$cases" sh "$work/init.sh" >"$work/out.log" 2>&1 || status=$?
    return "$status"
}

natsinit_checks_every_stream_field() {
    local script="${STATIC_TEST_NATS_INIT_FILE:-$CONFIG_DIR/nats-init.sh}" fixtures="$TESTS_DIR/natsinit-fixtures" work outcome=0 entry file filter field
    local -a drifts=(
        'st_orders.json|.config.max_age=600000000000|max_age' 'st_orders.json|.config.discard="old"|discard'
        'st_orders.json|del(.config.discard_new_per_subject)|discard_new_per_subject' 'st_orders.json|.config.max_msgs_per_subject=65|max_msgs_per_subject'
        'st_orders.json|.config.max_consumers=-1|max_consumers' 'st_orders.json|.config.max_msg_size=65537|max_msg_size'
        'st_orders.json|.config.max_bytes=1073741824|max_bytes' 'st_orders.json|.config.max_msgs=-1|max_msgs'
        'st_orders.json|.config.allow_direct=false|allow_direct' 'st_orders.json|.config.subjects=["orders.>"]|subjects'
        'st_events.json|.config.discard_new_per_subject=true|discard_new_per_subject' 'st_events.json|.config.max_age=1000|max_age'
        'st_dead.json|.config.discard="new"|discard'
    )
    mkdir -p "$COMPOSE_DIR/../../target"
    work="$(mktemp -d "$COMPOSE_DIR/../../target/natsinit-run.XXXXXX")"
    mkdir "$work/bin" "$work/cases"
    natsinit_stub "$work"
    printf 'x' >"$work/password"
    sed -e "s|/run/secrets/pg_ca|$work/password|" -e "s|/run/secrets/nats_init_password|$work/password|" "$script" >"$work/init.sh"
    cp "$fixtures"/*.json "$work/cases/"
    natsinit_run "$work" "$work/cases" || outcome=1
    [[ "$(grep -c ' ok$' "$work/out.log")" -eq 6 ]] || outcome=1
    grep -qx 'natsinit: stream orders ok' "$work/out.log" || outcome=1
    ! grep -q '^stream add' "$work/calls.log" || outcome=1
    for entry in "${drifts[@]}"; do
        IFS='|' read -r file filter field <<<"$entry"
        rm -rf "$work/drift"
        cp -r "$work/cases" "$work/drift"
        jq -c "$filter" "$work/cases/$file" >"$work/drift/$file"
        if natsinit_run "$work" "$work/drift"; then
            outcome=1
        fi
        grep -qF "differs from the expected configuration on: $field (nothing was changed or deleted)" "$work/out.log" || outcome=1
        ! grep -q -e '^stream add' -e '^stream rm' -e '^stream edit' -e '^stream purge' "$work/calls.log" || outcome=1
    done
    touch "$work/cases/missing_orders"
    natsinit_run "$work" "$work/cases" || outcome=1
    [[ "$(grep '^stream add' "$work/calls.log")" == 'stream add orders --subjects orders.*.* --storage file --retention limits --discard new --max-msgs=100000 --max-bytes=536870912 --max-age=330s --max-msg-size=65536 --max-msgs-per-subject=64 --max-consumers=8 --discard-per-subject --dupe-window 2m --replicas 1 --no-allow-rollup --no-deny-delete --no-deny-purge' ]] || outcome=1
    rm "$work/cases/missing_orders"
    touch "$work/cases/missing_events"
    natsinit_run "$work" "$work/cases" || outcome=1
    [[ "$(grep '^stream add' "$work/calls.log")" == 'stream add events --subjects events.> --storage file --retention limits --discard old --max-msgs=-1 --max-bytes=1073741824 --max-age=-1 --max-msg-size=-1 --max-msgs-per-subject=-1 --max-consumers=-1 --dupe-window 2m --replicas 1 --no-allow-rollup --no-deny-delete --no-deny-purge' ]] || outcome=1
    rm -rf "$work"
    [[ "$outcome" -eq 0 ]]
}

init_refuses_planted_secrets() {
    local work outcome=0 name plant user
    local -a planted_list
    local -a names=(nats_gateway_password nats_admin_password nats_siem_password nats_metrics_password nats_detection_password nats_platform_password pg_password pg_service_password)
    local -a plants=('x",permissions:{publish:">"}},{user:q,pass:"' 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' 'AAAAAAAAAAAAAAAAAAAAAA"AAAAAAAAAAAAAAAAAAAA=' 'AAAAAAAAAAAAAAAAAAAAAA}AAAAAAAAAAAAAAAAAAAA=' $'AAAAAAAAAAAAAAAAAAAAAA\nAAAAAAAAAAAAAAAAAAAA=')
    mkdir -p "$COMPOSE_DIR/../../target"
    work="$(mktemp -d "$COMPOSE_DIR/../../target/planted.XXXXXX")"
    mkdir "$work/secrets"
    chmod 0700 "$work/secrets"
    cp "$CH_INIT_FILE" "$work/init.sh"
    bash "$work/init.sh" planted.example >"$work/first.log" 2>&1 || outcome=1
    for user in schema ingest reader metrics events intelload intelread; do
        names+=("clickhouse_${user}_password")
    done
    for name in "${names[@]}"; do
        cp -p "$work/secrets/$name" "$work/good"
        planted_list=("${plants[0]}")
        if [[ "$name" == nats_gateway_password || "$name" == clickhouse_schema_password ]]; then
            planted_list=("${plants[@]}")
        fi
        for plant in "${planted_list[@]}"; do
            printf '%s' "$plant" >"$work/secrets/$name"
            rm -f "$work/secrets/nats.conf" "$work/secrets/clickhouse_users"
            ! bash "$work/init.sh" planted.example >"$work/planted.log" 2>&1 || outcome=1
            grep -q "error: .*/secrets/$name is not the 44 base64 characters" "$work/planted.log" || outcome=1
            ! grep -qF -e "${plant:0:20}" "$work/planted.log" || outcome=1
            [[ ! -e "$work/secrets/clickhouse_users" ]] || outcome=1
            [[ "$name" == clickhouse_* || ! -e "$work/secrets/nats.conf" ]] || outcome=1
        done
        printf '%s\0%s' AAAAAAAAAAAAAAAAAAAAAA AAAAAAAAAAAAAAAAAAAAA >"$work/secrets/$name"
        [[ "$name" != nats_admin_password && "$name" != clickhouse_reader_password ]] || ! bash "$work/init.sh" planted.example >"$work/planted.log" 2>&1 || outcome=1
        cp "$work/good" "$work/secrets/$name"
    done
    bash "$work/init.sh" planted.example >"$work/last.log" 2>&1 || outcome=1
    rm -rf "$work"
    [[ "$outcome" -eq 0 ]]
}

mark_refuses_planted_password() {
    local good=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= bad='x",permissions:{publish:">"}},{user:q,pass:"'
    local accent=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA$'\303\251'=
    ! ADMIN_PASSWORD="$good" GATEWAY_PASSWORD="$bad" SIEM_PASSWORD="$good" METRICS_PASSWORD="$good" DETECTION_PASSWORD="$good" PLATFORM_PASSWORD="$good" bash "$MARK_FILE" </dev/null >/dev/null 2>&1 \
        && ! LC_ALL=en_US.UTF-8 ADMIN_PASSWORD="$good" GATEWAY_PASSWORD="$accent" SIEM_PASSWORD="$good" METRICS_PASSWORD="$good" DETECTION_PASSWORD="$good" PLATFORM_PASSWORD="$good" bash "$MARK_FILE" </dev/null >/dev/null 2>&1 \
        && ADMIN_PASSWORD="$good" GATEWAY_PASSWORD="$good" SIEM_PASSWORD="$good" METRICS_PASSWORD="$good" DETECTION_PASSWORD="$good" PLATFORM_PASSWORD="$good" bash "$MARK_FILE" </dev/null >/dev/null 2>&1
}

init_renders_from_checked_text() {
    ! sed -n '/^make_nats_conf() {$/,/^make_copy_file() {$/p' "$CH_INIT_FILE" | grep -q 'cat "\$SECRETS_DIR'
}


clickhouse_has() {
    clickhouse_service | grep -q -- "$1"
}

chschema_has() {
    chschema_service | grep -q -- "$1"
}

clickhouse_is_hardened() {
    clickhouse_has '^    read_only: true$' && clickhouse_has '^    cap_drop: \[ALL\]$' && clickhouse_has 'no-new-privileges:true' \
        && clickhouse_has '^    user: 101:101$' \
        && clickhouse_has '^    image: clickhouse/clickhouse-server:26.8.46@sha256:[0-9a-f]\{64\}$' \
        && clickhouse_has '^    secrets: \[clickhouse_server_key, clickhouse_server_cert, clickhouse_users, pg_ca\]$' \
        && clickhouse_has '^    command: \["clickhouse-server", "--config-file=/etc/clickhouse-server/ostyr-config.xml"\]$' \
        && ! clickhouse_has '^    ports:' && ! clickhouse_has 'cap_add' && ! clickhouse_has 'store_key' && ! clickhouse_has 'pg_service_password' \
        && ! clickhouse_has 'intel' && ! clickhouse_has 'network_mode' && ! clickhouse_has 'schema_password'
}

chschema_is_hardened() {
    chschema_has '^    read_only: true$' && chschema_has '^    cap_drop: \[ALL\]$' && chschema_has 'no-new-privileges:true' \
        && chschema_has '^    user: 65530:65530$' && chschema_has '^    restart: on-failure:5$' \
        && chschema_has '^    image: clickhouse/clickhouse-server:26.8.46@sha256:[0-9a-f]\{64\}$' \
        && chschema_has '^    secrets: \[pg_ca, clickhouse_schema_password\]$' \
        && chschema_has '^    command: \["/bin/bash", "/etc/ostyr-schema/apply.sh"\]$' \
        && ! chschema_has '^    ports:' && ! chschema_has 'cap_add' && ! chschema_has 'clickhouse_users' && ! chschema_has 'clickhouse_server' \
        && ! chschema_has 'network_mode'
}

clickhouse_one_image() {
    [[ "$(grep '^    image: clickhouse/' "$COMPOSE_FILE" | sort -u | wc -l)" -eq 1 ]]
}

clickhouse_config_has() {
    grep -qxF -- "$1" "$CH_CONFIG_FILE"
}

clickhouse_config_section() {
    sed -n "/^    <$1>\$/,/^    <\/$1>\$/p" "$CH_CONFIG_FILE"
}

clickhouse_serves_https_only() {
    clickhouse_config_has '    <https_port>8443</https_port>' && ! grep -q -e 'http_port' -e 'tcp_port' -e 'mysql_port' -e 'postgresql_port' -e 'interserver' \
        -e 'grpc' -e 'prometheus' "$CH_CONFIG_FILE" \
        && [[ "$(grep -o '<[a-z_]*port[a-z_]*>' "$CH_CONFIG_FILE" | tr -d '\n')" == '<https_port><port>' && "$(grep -c 'listen_host' "$CH_CONFIG_FILE")" -eq 1 ]] \
        && clickhouse_config_has '            <verificationMode>none</verificationMode>' && clickhouse_config_has '            <loadDefaultCAFile>false</loadDefaultCAFile>' \
        && clickhouse_config_has '            <certificateFile>/run/secrets/clickhouse_server_cert</certificateFile>' \
        && clickhouse_config_has '            <privateKeyFile>/run/secrets/clickhouse_server_key</privateKeyFile>' \
        && clickhouse_config_has '            <path>/run/secrets/clickhouse_users</path>'
}

clickhouse_dictionary_listener_is_loopback() {
    [[ "$(grep -c 'protocols>' "$CH_CONFIG_FILE")" -eq 2 && "$(clickhouse_config_section protocols)" == '    <protocols>
        <dictionary_native>
            <type>tcp</type>
        </dictionary_native>
        <dictionary_tls>
            <type>tls</type>
            <impl>dictionary_native</impl>
            <host>127.0.0.1</host>
            <port>9440</port>
            <description>native protocol over TLS, loopback, for the dictionary</description>
        </dictionary_tls>
    </protocols>' ]]
}

clickhouse_client_verifies_the_chain() {
    [[ "$(grep -c 'openSSL>' "$CH_CONFIG_FILE")" -eq 2 && "$(grep -c 'client>' "$CH_CONFIG_FILE")" -eq 2 \
        && "$(clickhouse_config_section openSSL | sed -n '/^        <client>$/,/^        <\/client>$/p')" == '        <client>
            <caConfig>/run/secrets/pg_ca</caConfig>
            <loadDefaultCAFile>false</loadDefaultCAFile>
            <verificationMode>strict</verificationMode>
            <disableProtocols>sslv2,sslv3,tlsv1,tlsv1_1</disableProtocols>
            <invalidCertificateHandler>
                <name>RejectCertificateHandler</name>
            </invalidCertificateHandler>
        </client>' ]]
}

clickhouse_allow_list_is_loopback() {
    [[ "$(grep -c 'remote_url_allow_hosts>' "$CH_CONFIG_FILE")" -eq 2 && "$(clickhouse_config_section remote_url_allow_hosts)" == '    <remote_url_allow_hosts>
        <host>127.0.0.1:9440</host>
    </remote_url_allow_hosts>' ]]
}

clickhouse_masks_the_searched_text() {
    [[ "$(grep -c 'query_masking_rules' "$CH_CONFIG_FILE")" -eq 2 && "$(clickhouse_config_section query_masking_rules)" == '    <query_masking_rules>
        <rule>
            <name>searched text that cannot be parsed</name>
            <regexp>(?s)[Vv]alue .* cannot be parsed as String for query parameter '"'"'text'"'"'.*</regexp>
            <replace>value '"'"'***'"'"' cannot be parsed as String for query parameter '"'"'text'"'"' ***</replace>
        </rule>
        <rule>
            <name>searched text of the events page</name>
            <regexp>(?s)positionCaseInsensitive\(.*</regexp>
            <replace>positionCaseInsensitive(***</replace>
        </rule>
    </query_masking_rules>' ]]
}

clickhouse_config_is_golden() {
    cmp -s "$CH_CONFIG_FILE" "$TESTS_DIR/expected/clickhouse-config.xml"
}

rendered_profiles_are_pinned() {
    [[ "$(sed -n '/^    <users>$/,/^    <\/users>$/{s/^        <\([a-z_]*\)>$/\1/p;s/^ *<profile>\(.*\)<\/profile>$/\1/p}' <<<"$rendered_users" | tr '\n' ' ')" \
        == 'schema readwrite ingest readwrite reader reader metrics readwrite events reader synthetic readwrite statuspage reader slametrics reader metricsread reader intelload readwrite intelread reader ostyr_dict dictionary ' ]]
}

render_clickhouse_users() {
    local work user
    rendered_users="" rendered_passwords="" rendered_hashes="" rendered_rerun=""
    mkdir -p "$COMPOSE_DIR/../../target"
    work="$(mktemp -d "$COMPOSE_DIR/../../target/clickhouse-users.XXXXXX")"
    mkdir "$work/secrets"
    chmod 0700 "$work/secrets"
    cp "$CH_INIT_FILE" "$work/init.sh"
    if bash "$work/init.sh" users.example >"$work/init.log" 2>&1; then
        rendered_users="$(sed 's|<password_sha256_hex>[0-9a-f]\{64\}</password_sha256_hex>|<password_sha256_hex>HASH</password_sha256_hex>|' "$work/secrets/clickhouse_users")"
        rendered_passwords="$(cd "$work/secrets" && stat -c '%n %u:%g:%a:%s' clickhouse_intelload_password clickhouse_intelread_password)"
        rendered_hashes="$(for user in intelload intelread; do
            [[ "$(sed -n "/^        <$user>\$/,/^        <\/$user>\$/s|^ *<password_sha256_hex>\([0-9a-f]\{64\}\)</password_sha256_hex>\$|\1|p" "$work/secrets/clickhouse_users")" == "$(sha256sum "$work/secrets/clickhouse_${user}_password" | cut -d' ' -f1)" ]] && printf 'own '
        done
        sha256sum "$work"/secrets/clickhouse_*_password | cut -d' ' -f1 | sort -u | wc -l)"
        rendered_rerun="$(clickhouse_users_rerun "$work")"
    fi
    rm -rf "$work"
}

secret_digests() {
    find "$1" -type f -print0 | sort -z | xargs -0 sha256sum
}

clickhouse_users_rerun() {
    local work="$1" before edited
    before="$(secret_digests "$work/secrets")"
    bash "$work/init.sh" users.example >"$work/same.log" 2>&1 || printf 'refused '
    [[ "$(secret_digests "$work/secrets")" == "$before" ]] && printf 'unchanged '
    sed -i '/^        <intelload>$/,/^        <\/intelload>$/d' "$work/secrets/clickhouse_users"
    edited="$(sha256sum "$work/secrets/clickhouse_users")"
    bash "$work/init.sh" users.example >"$work/old.log" 2>&1 || grep -o 'clickhouse_users is not the file init.sh renders from the eleven password files' "$work/old.log"
    [[ "$(sha256sum "$work/secrets/clickhouse_users")" == "$edited" ]] && printf 'kept'
    true
}

rendered_user_is() {
    [[ "$(sed -n "/^        <$1>\$/,/^        <\/$1>\$/p" <<<"$rendered_users")" == "$2" ]]
}

rendered_users_are_the_twelve() {
    [[ "$(sed -n 's/^        <\([a-z_]*\)>$/\1/p' <<<"$rendered_users" | tr '\n' ' ')" == 'readwrite reader dictionary schema ingest reader metrics events synthetic statuspage slametrics metricsread intelload intelread ostyr_dict ' \
        && "$(sed -n '/<profiles>/,/<\/profiles>/p' <<<"$rendered_users" | tr -d ' \n')" == '<profiles><readwrite><readonly>0</readonly></readwrite><reader><readonly>2</readonly></reader><dictionary><readonly>1</readonly></dictionary></profiles>' ]]
}

rendered_intelload_is_exact() {
    rendered_user_is intelload '        <intelload>
            <password_sha256_hex>HASH</password_sha256_hex>
            <networks><ip>172.29.63.0/24</ip></networks>
            <profile>readwrite</profile>
            <grants>
                <query>GRANT CREATE DATABASE ON ostyr.*</query>
                <query>GRANT SELECT, CREATE TABLE, ALTER ADD COLUMN ON ostyr.iocs</query>
                <query>GRANT SELECT, INSERT, CREATE TABLE, DROP TABLE ON ostyr.iocs_v2_staging_*</query>
                <query>GRANT SELECT, INSERT, CREATE TABLE ON ostyr.iocs_v2</query>
                <query>GRANT CREATE DICTIONARY, DROP DICTIONARY ON ostyr.ioc_trie</query>
            </grants>
        </intelload>'
}

rendered_intelread_is_exact() {
    rendered_user_is intelread "        <intelread>
            <password_sha256_hex>HASH</password_sha256_hex>
            <networks><ip>172.29.63.0/24</ip></networks>
            <profile>reader</profile>
            <grants>
                <query>GRANT SELECT ON ostyr.events</query>
                <query>GRANT SELECT ON ostyr.iocs_v2</query>
                <query>GRANT dictGet ON ostyr.ioc_trie</query>
            </grants>
            <databases>
                <ostyr>
                    <events>
                        <filter>tenant = 'default'</filter>
                    </events>
                </ostyr>
            </databases>
        </intelread>"
}

rendered_ostyr_dict_is_exact() {
    [[ "$(grep -c 'no_password' <<<"$rendered_users")" -eq 1 ]] && rendered_user_is ostyr_dict '        <ostyr_dict>
            <no_password/>
            <networks><ip>127.0.0.1</ip><ip>::1</ip></networks>
            <profile>dictionary</profile>
            <grants>
                <query>GRANT SELECT ON ostyr.iocs_v2</query>
            </grants>
        </ostyr_dict>'
}

rendered_intel_passwords_are_private() {
    [[ "$rendered_passwords" == $'clickhouse_intelload_password 61170:61170:400:44\nclickhouse_intelread_password 61170:61170:400:44' && "$rendered_hashes" == 'own own 11' ]]
}

rendered_users_rerun_is_checked() {
    [[ "$rendered_rerun" == $'unchanged clickhouse_users is not the file init.sh renders from the eleven password files\nkept' ]]
}

clickhouse_is_bounded() {
    clickhouse_config_has '    <max_server_memory_usage>2147483648</max_server_memory_usage>' \
        && clickhouse_config_has '                <keep_free_space_bytes>2147483648</keep_free_space_bytes>' \
        && clickhouse_config_has '    <allow_feature_tier>1</allow_feature_tier>'
}

clickhouse_users_are_least_privilege() {
    local users
    users="$(sed -n '/^<clickhouse>$/,/^<\/clickhouse>$/p' "$CH_INIT_FILE")"
    ! grep -q -e '<default>' -e 'access_management' -e 'GRANT ALL' -e '<password></password>' -e '<password>' -e '::/0' -e '0.0.0.0/0' <<<"$users" \
        && grep -qF '<readonly>2</readonly>' <<<"$users" && [[ "$(grep -c '<password_sha256_hex>' <<<"$users")" -eq 11 ]] \
        && [[ "$(grep -c 'no_password' <<<"$users")" -eq 1 && "$(grep -c '<networks>' <<<"$users")" -eq 12 ]] \
        && [[ "$(grep -c '<networks><ip>$CLICKHOUSE_SUBNET</ip></networks>' <<<"$users")" -eq 11 ]] \
        && grep -qF 'readonly CLICKHOUSE_SUBNET=172.29.63.0/24' "$CH_INIT_FILE" \
        && grep -qF '<query>GRANT SELECT ON $CLICKHOUSE_DATABASE.*</query>' <<<"$users" \
        && grep -qF '<query>GRANT INSERT ON $CLICKHOUSE_DATABASE.events</query>' <<<"$users" \
        && grep -qF '<query>GRANT INSERT ON $CLICKHOUSE_DATABASE.metric_samples</query>' <<<"$users" \
        && [[ "$(grep -o 'GRANT ' <<<"$users" | wc -l)" -eq 26 ]] \
        && grep -qF '<query>GRANT ALTER MODIFY SETTING ON $CLICKHOUSE_DATABASE.events</query>' <<<"$users" \
        && grep -qF '<query>GRANT ALTER ADD COLUMN ON $CLICKHOUSE_DATABASE.events</query>' <<<"$users" \
        && grep -qF '<query>GRANT SELECT ON $CLICKHOUSE_DATABASE.events</query>' <<<"$users" \
        && grep -qF "<filter>tenant = '\$EVENTS_TENANT'</filter>" <<<"$users" && [[ "$(grep -c '<filter>' <<<"$users")" -eq 11 ]] \
        && grep -qx 'readonly EVENTS_TENANT=default' "$CH_INIT_FILE" \
        && grep -qF 'GRANT CREATE DATABASE, CREATE TABLE, CREATE VIEW, SELECT, INSERT ON $CLICKHOUSE_DATABASE.*' <<<"$users"
}

clickhouse_schema_is_idempotent() {
    ! grep '^CREATE ' "$CH_SCHEMA_FILE" | grep -q -v 'IF NOT EXISTS' && grep -q '^CREATE TABLE IF NOT EXISTS `events`$' "$CH_SCHEMA_FILE"
}

clickhouse_apply_names_the_events_settings() {
    [[ "$(grep '^readonly \(DEDUP\|VERTICAL\)' "$CH_APPLY_FILE")" == $'readonly DEDUP_WINDOW=100000\nreadonly VERTICAL_MERGE_MIN_ROWS=1\nreadonly VERTICAL_MERGE_MIN_BYTES=0' \
        && "$(grep '^set_events_setting [^(]' "$CH_APPLY_FILE")" == 'set_events_setting non_replicated_deduplication_window "$DEDUP_WINDOW"'$'\n''set_events_setting vertical_merge_algorithm_min_rows_to_activate "$VERTICAL_MERGE_MIN_ROWS"'$'\n''set_events_setting vertical_merge_algorithm_min_bytes_to_activate "$VERTICAL_MERGE_MIN_BYTES"' \
        && "$(grep -c 'ALTER TABLE' "$CH_APPLY_FILE")" -eq 1 ]] \
        && grep -qF "printf 'ALTER TABLE events MODIFY SETTING %s = %s' \"\$name\" \"\$expected\" >\"\$STATEMENT_FILE\"" "$CH_APPLY_FILE" \
        && grep -qF "extract(engine_full, '%s = ([0-9]+)') FROM system.tables WHERE database = '%s' AND name = 'events'" "$CH_APPLY_FILE" \
        && grep -qF 'if [[ "$seen" != "$expected" ]]; then' "$CH_APPLY_FILE"
}

clickhouse_apply_stub() {
    cat >"$1/bin/wget" <<'STUB'
#!/bin/bash
for argument in "$@"; do
    case "$argument" in
    --post-file=*) statement="$(cat "${argument#--post-file=}")" ;;
    esac
done
alter='^ALTER TABLE events MODIFY SETTING ([a-z_]+) = ([0-9]+)$'
read_back="^SELECT extract\(engine_full, '(.*)'\) FROM system\.tables WHERE database = 'ostyr' AND name = 'events'$"
if [[ "$statement" =~ $alter ]]; then
    name="${BASH_REMATCH[1]}"
    value="${BASH_REMATCH[2]}"
    case "$CH_APPLY_CASE" in
    "refused $name")
        printf 'Code: 115. DB::Exception: Unknown setting %s\n' "$name"
        exit 8
        ;;
    "missing $name") ;;
    "different $name") printf ', %s = 7' "$name" >>"$CH_APPLY_TABLE" ;;
    *) printf ', %s = %s' "$name" "$value" >>"$CH_APPLY_TABLE" ;;
    esac
elif [[ "$statement" =~ $read_back ]]; then
    pattern="${BASH_REMATCH[1]}"
    [[ "$(cat "$CH_APPLY_TABLE")" =~ $pattern ]]
    printf '%s\n' "${BASH_REMATCH[1]:-}"
fi
STUB
    chmod 755 "$1/bin/wget"
}

clickhouse_apply_run() {
    local work="$1" status=0
    printf 'MergeTree SETTINGS index_granularity = 8192' >"$work/table"
    PATH="$work/bin:$PATH" CH_APPLY_TABLE="$work/table" CH_APPLY_CASE="$2" bash "$work/apply.sh" >"$work/out.log" 2>&1 || status=$?
    return "$status"
}

clickhouse_apply_stops_on_a_setting() {
    local work outcome=0 entry name value
    mkdir -p "$COMPOSE_DIR/../../target"
    work="$(mktemp -d "$COMPOSE_DIR/../../target/clickhouse-apply.XXXXXX")"
    mkdir "$work/bin"
    clickhouse_apply_stub "$work"
    printf 'x' >"$work/password"
    printf 'SELECT 1\n;\n' >"$work/schema.sql"
    sed -e "s|/run/secrets/clickhouse_schema_password|$work/password|" -e "s|/etc/ostyr-schema/schema.sql|$work/schema.sql|" -e "s|=/tmp/|=$work/|" "$CH_APPLY_FILE" >"$work/apply.sh"
    clickhouse_apply_run "$work" none || outcome=1
    [[ "$(cat "$work/table")" == 'MergeTree SETTINGS index_granularity = 8192, non_replicated_deduplication_window = 100000, vertical_merge_algorithm_min_rows_to_activate = 1, vertical_merge_algorithm_min_bytes_to_activate = 0' ]] || outcome=1
    grep -qx 'schema applied: 1 statements' "$work/out.log" || outcome=1
    for entry in 'non_replicated_deduplication_window 100000' 'vertical_merge_algorithm_min_rows_to_activate 1' 'vertical_merge_algorithm_min_bytes_to_activate 0'; do
        read -r name value <<<"$entry"
        ! clickhouse_apply_run "$work" "missing $name" || outcome=1
        [[ "$(tail -n 1 "$work/out.log")" == "events setting $name is not set, expected $value" ]] || outcome=1
        ! clickhouse_apply_run "$work" "different $name" || outcome=1
        [[ "$(tail -n 1 "$work/out.log")" == "events setting $name is 7, expected $value" ]] || outcome=1
        ! clickhouse_apply_run "$work" "refused $name" || outcome=1
        [[ "$(tail -n 1 "$work/out.log")" == "Code: 115. DB::Exception: Unknown setting $name" ]] || outcome=1
    done
    rm -rf "$work"
    [[ "$outcome" -eq 0 ]]
}

clickhouse_views_run_as_schema() {
    [[ "$(grep -c '^CREATE MATERIALIZED VIEW ' "$CH_SCHEMA_FILE")" -eq 3 \
        && "$(grep -c '^CREATE MATERIALIZED VIEW .* DEFINER = schema SQL SECURITY DEFINER AS$' "$CH_SCHEMA_FILE")" -eq 3 ]]
}

clickhouse_serves_no_web_page() {
    [[ "$(grep -c '<url>' "$CH_CONFIG_FILE")" -eq 2 ]] && clickhouse_config_has '            <url>/ping</url>' && clickhouse_config_has '            <url>/</url>' \
        && ! grep -q -e '<defaults' -e 'play' -e 'dashboard' -e 'binary' -e 'js' "$CH_CONFIG_FILE"
}

events_settings_are_exact() {
    [[ "$(cat "$CONFIG_DIR/events-fetch.yaml")" == 'url: "https://clickhouse:8443"
user: events
password_file: /run/secrets/clickhouse_events_password
ca_file: /run/secrets/pg_ca
timeout_ms: 15000
database: ostyr' ]]
}

metrics_settings_are_exact() {
    [[ "$(cat "$CONFIG_DIR/metrics-fetch.yaml")" == 'url: "https://clickhouse:8443"
user: metricsread
password_file: /run/secrets/clickhouse_metricsread_password
ca_file: /run/secrets/pg_ca
timeout_ms: 15000
database: ostyr' ]]
}

metricsread_secret_is_private() {
    grep -qF "    clickhouse_events_password | clickhouse_metricsread_password) printf '%s:%s' \"\$SERVICE_UID\" \"\$SERVICE_UID\" ;;" "$CH_INIT_FILE" \
        && grep -qF "    clickhouse_events_password | clickhouse_metricsread_password | enrol_store.key | command_update_seed | command_policy_seed | command_routine_seed | command_av_scan_seed | command_deploy_seed | command_shell_seed) printf '400' ;;" "$CH_INIT_FILE" \
        && grep -qF 'statuspage slametrics metricsread intelload intelread)' "$CH_INIT_FILE" \
        && [[ "$(grep -c 'clickhouse_metricsread_password' "$COMPOSE_FILE")" -eq 3 ]]
}

metricsread_user_is_read_only_on_the_metric_tables() {
    local block tables
    block="$(sed -n '/^        <metricsread>$/,/^        <\/metricsread>$/p' "$CH_INIT_FILE")"
    tables="metric_samples metric_rollup_1m metric_rollup_1h metric_rollup_1d"
    [[ "$(grep -c 'GRANT ' <<<"$block")" -eq 4 && "$(grep -c '<filter>tenant = .\$EVENTS_TENANT.</filter>' <<<"$block")" -eq 4 ]] \
        && grep -qF '<profile>reader</profile>' <<<"$block" && ! grep -q -e 'INSERT' -e 'ALTER' -e 'CREATE' -e 'events' -e 'DATABASE\.\*' <<<"$block" \
        && [[ "$(for table in $tables; do grep -c "GRANT SELECT ON \$CLICKHOUSE_DATABASE.$table</query>" <<<"$block"; done | tr -d '\n')" == 1111 ]]
}

platform_holds_only_the_events_password() {
    awk '/^  platform:$/ {inside = 1; print; next} /^  [^ ]/ || /^[^ ]/ {inside = 0} inside' "$COMPOSE_FILE" | grep -qx '    secrets: \[pg_service_password, pg_ca, api_tls_key, api_tls_cert, clickhouse_events_password, clickhouse_metricsread_password, zitadel_login_token, nats_platform_password, command_update_seed, command_policy_seed, command_routine_seed, command_keys\]' \
        && [[ "$(grep -c 'clickhouse_events_password' "$COMPOSE_FILE")" -eq 3 ]]
}

clickhouse_init_refuses_other_users() {
    grep -qF 'if ! cmp -s "$SECRETS_DIR/$name" "$temporary"; then' "$CH_INIT_FILE" \
        && grep -qF 'is not the file init.sh renders from the eleven password files' "$CH_INIT_FILE"
}

nats_has() {
    nats_service | grep -q -- "$1"
}

gateway_has() {
    gateway_service | grep -q -- "$1"
}

relay_has() {
    relay_service | grep -q -- "$1"
}

nats_is_hardened() {
    nats_has '^    read_only: true$' && nats_has '^    cap_drop: \[ALL\]$' && nats_has 'no-new-privileges:true' \
        && nats_has '^    secrets: \[nats_conf, nats_server_key, nats_server_cert\]$' \
        && nats_has '^    command: \["--config", "/run/secrets/nats_conf"\]$' \
        && nats_has '^    image: nats:2.15.2-scratch@sha256:[0-9a-f]\{64\}$' \
        && ! nats_has '^    ports:' && ! nats_has 'cap_add' && ! nats_has 'store_key' && ! nats_has 'gateway_tls_key' && ! nats_has 'nats_gateway_password' \
        && ! nats_has 'network_mode'
}

gateway_is_hardened() {
    gateway_has '^    read_only: true$' && gateway_has '^    cap_drop: \[ALL\]$' && gateway_has 'no-new-privileges:true' \
        && gateway_has '^    user: 65534:65534$' \
        && gateway_has '^    secrets: \[pg_ca, gateway_tls_key, gateway_tls_cert, agent_ca, nats_gateway_password\]$' \
        && gateway_has '^    command: \["/usr/local/bin/ostyr-event-gateway", "/etc/ostyr/gateway-server.yaml", "/etc/ostyr/gateway.yaml"\]$' \
        && gateway_has '^      - net.ipv4.ip_forward=0$' && gateway_has '^        ipv4_address: 172.29.63.11$' && gateway_has '^      RUST_LOG: info$' \
        && ! gateway_has '^    ports:' && ! gateway_has 'cap_add' && ! gateway_has 'store_key' && ! gateway_has 'pg_service_password' \
        && ! gateway_has 'nats_conf' && ! gateway_has 'api_tls'
}

relay_is_hardened() {
    relay_has '^    read_only: true$' && relay_has '^    cap_drop: \[ALL\]$' && relay_has 'no-new-privileges:true' \
        && relay_has '^    user: 65531:65531$' \
        && relay_has '^    command: \["/usr/local/bin/ostyr-relay", "/etc/ostyr/relay/relay.yaml", "/var/lib/ostyr-relay/relay-audit.log", "/run/ostyr-heartbeat/relay"\]$' \
        && relay_has '^        ipv4_address: 172.29.64.12$' \
        && relay_has '^      - net.ipv4.ip_forward=0$' && ! relay_has '^    secrets:' && ! relay_has 'cap_add' && ! relay_has 'network_mode' && ! relay_has 'extra_hosts'
}

gateway_volume_items() {
    gateway_service | awk '/^    volumes:$/ {inside = 1; next} inside && /^      - / {print; next} {inside = 0}'
}

relay_volume_items() {
    relay_service | awk '/^    volumes:$/ {inside = 1; next} inside && /^      - / {print; next} {inside = 0}'
}

nats_volume_items() {
    nats_service | awk '/^    volumes:$/ {inside = 1; next} inside && /^      - / {print; next} {inside = 0}'
}

agent_path_mounts_only_its_volumes() {
    [[ "$(nats_volume_items)" == '      - natsdata:/data' \
        && "$(gateway_volume_items)" == '      - ./config:/etc/ostyr:ro'$'\n''      - gatewaystate:/var/lib/ostyr-gateway'$'\n''      - ./packages:/var/lib/ostyr-packages:ro' \
        && "$(relay_volume_items)" == '      - ./config/relay:/etc/ostyr/relay:ro'$'\n''      - relaystate:/var/lib/ostyr-relay'$'\n''      - relayspool:/var/lib/ostyr-relay-spool' ]]
}

only_the_relay_publishes_the_agent_port() {
    [[ "$(service_items relay ports)" == '      - "0.0.0.0:7443:7443"' ]] && ! service_has_key nats ports && ! service_has_key gateway ports
}

relay_net_address() {
    awk '/^      relay_net:$/ {found = 1; next} found {sub(/^        ipv4_address: /, ""); print; found = 0}'
}

agent_path_addresses_agree() {
    local gateway_address relay_address
    gateway_address="$(relay_net_address < <(gateway_service))"
    relay_address="$(relay_net_address < <(relay_service))"
    [[ "$gateway_address" =~ ^172\.29\.64\.[0-9]+$ && "$relay_address" =~ ^172\.29\.64\.[0-9]+$ ]] \
        && grep -qx "relay_listen: \"$gateway_address:7443\"" "$CONFIG_DIR/gateway-server.yaml" \
        && grep -qx "upstream: \"$gateway_address:7443\"" "$CONFIG_DIR/relay/relay.yaml" \
        && grep -qx 'listen: "0.0.0.0:7443"' "$CONFIG_DIR/relay/relay.yaml" \
        && grep -qx "relay_sources: \[$relay_address\]" "$CONFIG_DIR/channel-settings.yaml" \
        && grep -qx 'listen: "127.0.0.1:7444"' "$CONFIG_DIR/gateway-server.yaml"
}

service_networks() {
    awk -v name="$1" '$0 == "  " name ":" {inside = 1; next} /^  [^ ]/ || /^[^ ]/ {inside = 0; found = 0}
        inside && $0 == "    networks:" {found = 1; next} inside && found && /^      / {print; next} {found = 0}' "$COMPOSE_FILE"
}

network_members() {
    local name members=""
    for name in $(compose_service_names); do
        if service_networks "$name" | grep -qx "      $1:.*"; then
            members+="$name "
        fi
    done
    printf '%s' "$members"
}

relay_networks_are_isolated() {
    local expected
    expected="$(printf '%s\n' 'networks:' '  default:' '    ipam:' '      config:' '        - subnet: 172.29.63.0/24' '          ip_range: 172.29.63.128/25' \
        '  relay_edge:' '    ipam:' '      config:' '        - subnet: 172.29.65.0/24' '          ip_range: 172.29.65.128/25' '  relay_net:' '    internal: true' '    ipam:' '      config:' \
        '        - subnet: 172.29.64.0/24' '          ip_range: 172.29.64.128/25' '  zitadel_net:' '    internal: true' '    ipam:' '      config:' '        - subnet: 172.29.66.0/24' \
        '  zitadel_pg:' '    internal: true' '    ipam:' '      config:' '        - subnet: 172.29.67.0/24' \
        '  passkey_pg:' '    internal: true' '    ipam:' '      config:' '        - subnet: 172.29.69.0/24' \
        '  waf_edge:' '    ipam:' '      config:' '        - subnet: 172.29.70.0/24' '  waf_api:' '    internal: true' '    ipam:' '      config:' '        - subnet: 172.29.71.0/24' \
        '  waf_web:' '    internal: true' '    ipam:' '      config:' '        - subnet: 172.29.72.0/24' \
        '  waf_passkey:' '    internal: true' '    ipam:' '      config:' '        - subnet: 172.29.73.0/24' '  waf_ctl:' '    internal: true' '    ipam:' '      config:' '        - subnet: 172.29.74.0/24' \
        '  waf_cs:' '    internal: true' '    ipam:' '      config:' '        - subnet: 172.29.75.0/24' '  waf_status:' '    internal: true' '    ipam:' '      config:' '        - subnet: 172.29.76.0/24')"
    [[ "$(sed -n '/^networks:$/,/^volumes:$/{/^volumes:$/!p}' "$COMPOSE_FILE")" == "$expected" ]] \
        && [[ "$(service_networks relay)" == $'      relay_edge:\n        ipv4_address: 172.29.65.10\n      relay_net:\n        ipv4_address: 172.29.64.12' ]] \
        && [[ "$(service_networks gateway)" == $'      default:\n        ipv4_address: 172.29.63.11\n      relay_net:\n        ipv4_address: 172.29.64.11' ]] \
        && [[ "$(grep -c 'relay_edge' "$COMPOSE_FILE")" -eq 3 && "$(grep -c 'relay_net' "$COMPOSE_FILE")" -eq 3 ]] \
        && [[ "$(network_members relay_edge)" == 'relay synthetic ' && "$(network_members relay_net)" == 'gateway relay ' ]] \
        && ! grep -q -e 'extra_hosts' "$COMPOSE_FILE"
}

gateway_files_use_only_its_secrets_and_state() {
    ! grep -n -e '/run/secrets/' "$COMPOSE_DIR/config/gateway-server.yaml" "$COMPOSE_DIR/config/gateway-settings.yaml" \
        | grep -v -e '/run/secrets/gateway_tls_cert$' -e '/run/secrets/gateway_tls_key$' -e '/run/secrets/agent_ca$' -e '/run/secrets/pg_ca$' \
            -e '/run/secrets/nats_gateway_password$' \
        && ! grep -h -e '^[a-z_]*file: /var/lib\|^commands_dir: ' "$COMPOSE_DIR/config/gateway-server.yaml" "$COMPOSE_DIR/config/gateway.yaml" \
        | grep -v ': /var/lib/ostyr-gateway/'
}

gateway_has_no_command_directory_and_shares_no_volume() {
    ! grep -q 'gateway-state/commands' "$BUILD_FILE" && grep -qxF 'touch "$OUT_DIR/gateway-state/.keep"' "$BUILD_FILE" \
        && [[ "$(grep -c 'gatewaystate:' "$COMPOSE_FILE")" -eq 2 ]] && [[ "$(gateway_service | grep -c 'gatewaystate:/var/lib/ostyr-gateway$')" -eq 1 ]] \
        && ! grep -q 'commands' <(gateway_service)
}

playbooks_has() {
    playbooks_service | grep -q -- "$1"
}

playbooks_is_hardened() {
    playbooks_has '^    read_only: true$' && playbooks_has '^    cap_drop: \[ALL\]$' && playbooks_has 'no-new-privileges:true' \
        && playbooks_has '^    user: 65533:65533$' && playbooks_has '^    secrets: \[playbooks_pg_password, pg_ca\]$' \
        && playbooks_has '^    command: \["/usr/local/bin/ostyr-playbooks", "/etc/ostyr/playbooks.yaml"\]$' \
        && ! playbooks_has '^    ports:' && ! playbooks_has 'cap_add' && ! playbooks_has 'store_key' && ! playbooks_has 'pg_service_password'
}

playbooks_volume_items() {
    playbooks_service | awk '/^    volumes:$/ {inside = 1; next} inside && /^      - / {print; next} {inside = 0}'
}

playbooks_mounts_only_settings_and_its_state() {
    [[ "$(playbooks_volume_items)" == '      - ./config:/etc/ostyr:ro'$'\n''      - playbooksstate:/var/lib/ostyr-playbooks' ]]
}

web_volume_items() {
    web_service | awk '/^    volumes:$/ {inside = 1; next} inside && /^      - / {print; next} {inside = 0}'
}

web_mounts_only_settings_and_state() {
    [[ "$(web_volume_items)" == '      - ./config:/etc/ostyr:ro'$'\n''      - webstate:/var/lib/ostyr' ]]
}

block_scalar_lines() {
    printf '%s\n' '      - |' \
        '        install -d -m 0700 -o postgres -g postgres /run/pgtls' \
        '        install -m 0600 -o postgres -g postgres /run/secrets/pg_service_password /run/pgtls/service_password' \
        '        install -m 0600 -o postgres -g postgres /run/secrets/zitadel_db_password /run/pgtls/zitadel_password' \
        '        install -m 0600 -o postgres -g postgres /run/secrets/pg_server_key /run/pgtls/server.key' \
        '        install -m 0644 -o postgres -g postgres /run/secrets/pg_server_cert /run/pgtls/server.crt' \
        '        exec docker-entrypoint.sh "$$@"'
}

unknown_shapes() {
    LC_ALL=C grep -v -x -F -f <(block_scalar_lines) "$COMPOSE_FILE" | LC_ALL=C awk -v keys="$ALLOWED_KEYS" -v flow="$FLOW_KEYS" -v blocks="$BLOCK_KEYS" '
        function key_line(text,    key, value) {
            if (!match(text, /^[A-Za-z_][A-Za-z0-9_-]*:/)) {return 0}
            key = substr(text, 1, RLENGTH - 1)
            value = substr(text, RLENGTH + 1)
            if (!(key in allowed)) {return 0}
            if (value == "") {return 1}
            if ((key in block) || value !~ /^ [^ ]/) {return 0}
            value = substr(value, 2)
            if (value ~ /^\[/) {return key in flowing}
            return value == "{}" || value !~ /^[\[{&*!|>%@`"\047?-]/
        }
        function item_at_parent_indent(current, indent,    j) {
            for (j = current - 1; j > 0; j--) {
                if (line_indent[j] <= indent) {return !line_is_item[j] && line_indent[j] == indent}
            }
            return 0
        }
        BEGIN {
            split(keys, a, " "); for (i in a) {allowed[a[i]] = 1}
            split(flow, b, " "); for (i in b) {flowing[b[i]] = 1}
            split(blocks, c, " "); for (i in c) {block[c[i]] = 1}
        }
        {
            body = $0
            sub(/^ */, "", body)
            indent = length($0) - length(body)
            lines_seen++
            line_indent[lines_seen] = indent
            line_is_item[lines_seen] = (body ~ /^- /)
            if ($0 !~ /^[ -~]*$/ || body == "") {print; next}
            if (body ~ /^- /) {
                if (item_at_parent_indent(lines_seen, indent)) {print; next}
                body = substr(body, 3)
                if (body !~ /^([A-Za-z0-9_\/."]|-[A-Za-z])/ || body ~ /:$/) {print; next}
                if (body !~ /^[A-Za-z_][A-Za-z0-9_]*: /) {next}
            }
            if (!key_line(body)) {print}
        }'
}

shapes_are_allowed() {
    ! unknown_shapes | grep -q .
}

stray_compose_inputs() {
    find "$PROJECT_DIR" -maxdepth 1 \( -name 'compose*.y*ml' -o -name 'docker-compose*' -o -name '.env*' \) ! -name compose.yaml
}

entrypoint_block_in_place() {
    [[ "$(grep -c -x -F -f <(block_scalar_lines) "$COMPOSE_FILE")" -eq "$(block_scalar_lines | wc -l)" && "$(grep -c -x -F -- '      - -ec' "$COMPOSE_FILE")" -eq 1 \
        && "$(grep -x -F -A "$(block_scalar_lines | wc -l)" -- '      - -ec' "$COMPOSE_FILE" | tail -n +2)" == "$(block_scalar_lines)" ]]
}

no_other_compose_input() {
    ! stray_compose_inputs | grep -q .
}

dollar_outside_entrypoint() {
    [[ -n "$(LC_ALL=C grep -v -x -F -f <(block_scalar_lines) "$COMPOSE_FILE" | grep -F '$')" ]]
}

no_interpolation() {
    ! dollar_outside_entrypoint
}

outside_allowlist() {
    LC_ALL=C grep -a -v -x -F -f <(block_scalar_lines) "$COMPOSE_FILE" | LC_ALL=C sed 's/: {}$/:/' \
        | LC_ALL=C grep -a -v -x '[]A-Za-z0-9 _./:=,"'"'"'@[-]*'
}

only_allowlisted_bytes() {
    ! outside_allowlist | grep -q .
}

no_backslash() {
    ! LC_ALL=C grep -a -q -F '\' "$COMPOSE_FILE"
}

environment_valueless_items() {
    LC_ALL=C awk '/^ *environment:/ {match($0, /^ */); base = RLENGTH; inside = 1; next}
        inside {match($0, /^ */); if (RLENGTH <= base) {inside = 0}}
        inside {
            item = $0
            sub(/^ */, "", item)
            sub(/ *$/, "", item)
            if (item ~ /^- /) {if (item !~ /^- [A-Za-z_][A-Za-z0-9_]*=/) {print}; next}
            if (item !~ /^[A-Za-z_][A-Za-z0-9_]*: +[^ ]/ || item ~ /: +(~|[Nn]ull|NULL)$/) {print}
        }' "$COMPOSE_FILE"
}

no_environment_passthrough() {
    ! environment_valueless_items | grep -q .
}

published_port_items() {
    awk '/^ *ports:/ {match($0, /^ */); base = RLENGTH; inside = 1; next}
        inside {match($0, /^ */); if (RLENGTH < base || (RLENGTH == base && $0 !~ /^ *- /)) {inside = 0}}
        inside && /^ *- / {sub(/^ */, ""); print}' "$COMPOSE_FILE"
}

entry_ports_are_pinned() {
    [[ "$(published_port_items)" == '- "127.0.0.1:18443:8443"'$'\n''- "127.0.0.1:19443:9443"'$'\n''- "0.0.0.0:8443:8443"'$'\n''- "0.0.0.0:9443:9443"'$'\n''- "0.0.0.0:9445:9445"'$'\n''- "0.0.0.0:9446:9446"'$'\n''- "0.0.0.0:7443:7443"' ]] \
        && ! grep -q '^ *ports:.' "$COMPOSE_FILE"
}

service_items() {
    awk -v name="$1" -v key="    $2:" '$0 == "  " name ":" {inside = 1; next} /^  [^ ]/ || /^[^ ]/ {inside = 0; found = 0}
        inside && $0 == key {found = 1; next} inside && found && /^      - / {print; next} {found = 0}' "$COMPOSE_FILE"
}

service_has_key() {
    awk -v name="$1" -v key="    $2:" '$0 == "  " name ":" {inside = 1; next} /^  [^ ]/ || /^[^ ]/ {inside = 0} inside && index($0, key) == 1 {found = 1} END {exit !found}' "$COMPOSE_FILE"
}

each_service_publishes_only_its_port() {
    [[ "$(service_items platform ports)" == '      - "127.0.0.1:18443:8443"' && "$(service_items web ports)" == '      - "127.0.0.1:19443:9443"' \
        && "$(service_items waf ports)" == '      - "0.0.0.0:8443:8443"'$'\n''      - "0.0.0.0:9443:9443"'$'\n''      - "0.0.0.0:9445:9445"'$'\n''      - "0.0.0.0:9446:9446"' ]] && ! service_has_key wafapply ports \
        && ! service_has_key postgres ports && ! service_has_key playbooks ports
}

every_service_mounts_only_its_volumes() {
    [[ "$(service_items postgres volumes)" == '      - pgdata:/var/lib/postgresql/data'$'\n''      - ./config/pg_hba.conf:/etc/postgresql/pg_hba.conf:ro'$'\n''      - ./config/pg-init-service-role.sh:/docker-entrypoint-initdb.d/10-service-role.sh:ro' \
        && "$(service_items platform volumes)" == '      - ./config:/etc/ostyr:ro'$'\n''      - ./secrets/zitadel-settings:/etc/ostyr-zitadel:ro'$'\n''      - state:/var/lib/ostyr' ]] && web_mounts_only_settings_and_state \
        && playbooks_mounts_only_settings_and_its_state && agent_path_mounts_only_its_volumes && clickhouse_mounts_only_its_volumes \
        && [[ "$(service_items siem volumes)" == '      - ./config:/etc/ostyr:ro'$'\n''      - siemstate:/var/lib/ostyr-siem' ]] \
        && [[ "$(service_items metrics volumes)" == '      - ./config:/etc/ostyr:ro'$'\n''      - metricsstate:/var/lib/ostyr-metrics'$'\n''      - relayspool:/var/lib/ostyr-relay-spool:ro' ]] \
        && [[ "$(service_items metricalerts volumes)" == '      - ./config:/etc/ostyr:ro'$'\n''      - alertsstate:/var/lib/ostyr-metric-alerts' ]] \
        && [[ "$(service_items detection volumes)" == '      - ./config:/etc/ostyr:ro'$'\n''      - detectionstate:/var/lib/ostyr-detection' ]] \
        && [[ "$(service_items certs volumes)" == '      - ./config:/etc/ostyr:ro'$'\n''      - certsstate:/var/lib/ostyr-certs' ]] \
        && [[ "$(service_items grc volumes)" == '      - ./config:/etc/ostyr:ro'$'\n''      - grcstate:/var/lib/ostyr-grc' ]] \
        && [[ "$(service_items attackpaths volumes)" == '      - ./config:/etc/ostyr:ro'$'\n''      - attackpathsstate:/var/lib/ostyr-attack-paths' ]] \
        && [[ "$(service_items hunt volumes)" == '      - ./config:/etc/ostyr:ro'$'\n''      - huntstate:/var/lib/ostyr-hunt' ]] \
        && [[ "$(service_items oncall volumes)" == '      - ./config:/etc/ostyr:ro'$'\n''      - oncallstate:/var/lib/ostyr-oncall' ]] \
        && [[ "$(service_items synthetic volumes)" == '      - ./config:/etc/ostyr:ro'$'\n''      - syntheticstate:/var/lib/ostyr-synthetic' ]] \
        && [[ "$(service_items statuspage volumes)" == '      - ./config:/etc/ostyr:ro'$'\n''      - statusstate:/var/lib/ostyr-status-page' ]] \
        && [[ "$(service_items sla volumes)" == '      - ./config:/etc/ostyr:ro'$'\n''      - slastate:/var/lib/ostyr-sla' ]] \
        && [[ "$(service_items vuln volumes)" == '      - ./config:/etc/ostyr:ro'$'\n''      - vulnstate:/var/lib/ostyr-vuln'$'\n''      - ./feeds:/var/lib/ostyr-vuln-feeds:ro' ]] \
        && [[ "$(service_items intel volumes)" == '      - ./config:/etc/ostyr:ro'$'\n''      - intelstate:/var/lib/ostyr-intel'$'\n''      - ./intel-feeds:/var/lib/ostyr-intel-feeds:ro' ]] \
        && [[ "$(service_items natsinit volumes)" == '      - ./config/nats-init.sh:/etc/ostyr-nats/init.sh:ro' ]]
}

clickhouse_mounts_only_its_volumes() {
    [[ "$(service_items clickhouse volumes)" == '      - chdata:/var/lib/clickhouse'$'\n''      - ./config/clickhouse-config.xml:/etc/clickhouse-server/ostyr-config.xml:ro' \
        && "$(service_items chschema volumes)" == '      - ./config/clickhouse-apply.sh:/etc/ostyr-schema/apply.sh:ro'$'\n''      - ./config/clickhouse-schema.sql:/etc/ostyr-schema/schema.sql:ro' ]]
}

only_postgres_adds_capabilities() {
    ! service_has_key siem cap_add && ! service_has_key metrics cap_add && ! service_has_key metricalerts cap_add && ! service_has_key detection cap_add && ! service_has_key detection ports && ! service_has_key certs ports && ! service_has_key certs cap_add && ! service_has_key grc ports && ! service_has_key grc cap_add && ! service_has_key attackpaths ports && ! service_has_key attackpaths cap_add && ! service_has_key hunt ports && ! service_has_key hunt cap_add && ! service_has_key oncall ports && ! service_has_key oncall cap_add && ! service_has_key siem ports && ! service_has_key metrics ports \
        && ! service_has_key metricalerts ports && only_postgres_adds_capabilities_listed
}

only_postgres_adds_capabilities_listed() {
    [[ "$(count_lines 'cap_add')" -eq 1 ]] && service_has_key postgres cap_add && ! service_has_key platform cap_add && ! service_has_key web cap_add && ! service_has_key playbooks cap_add \
        && ! service_has_key nats cap_add && ! service_has_key gateway cap_add && ! service_has_key relay cap_add \
        && ! service_has_key clickhouse cap_add && ! service_has_key chschema cap_add && ! service_has_key synthetic cap_add && ! service_has_key statuspage cap_add && ! service_has_key sla cap_add && ! service_has_key vuln cap_add && ! service_has_key vuln ports && ! service_has_key intel cap_add && ! service_has_key intel ports
}

definitions_are_pinned() {
    local expected
    expected="$(printf '%s\n' 'volumes:' '  pgdata: {}' '  state: {}' '  webstate: {}' '  playbooksstate: {}' '  natsdata: {}' '  gatewaystate: {}' '  relaystate: {}' '  relayspool:' '    driver: local' '    driver_opts:' '      type: tmpfs' '      device: tmpfs' '      o: size=1m,uid=65531,mode=0755,nosuid,nodev,noexec' '  chdata: {}' '  siemstate: {}' '  metricsstate: {}' '  alertsstate: {}' '  detectionstate: {}' '  certsstate: {}' '  grcstate: {}' '  attackpathsstate: {}' '  huntstate: {}' '  oncallstate: {}' '  syntheticstate: {}' '  statusstate: {}' '  slastate: {}' '  vulnstate: {}' '  intelstate: {}' '  passkeystate: {}' '  wafadmin: {}' '  wafstate: {}' '  crowdsecstate: {}' '  crowdsecownkey: {}' '  waflog:' '    driver: local' '    driver_opts:' '      type: tmpfs' '      device: tmpfs' '      o: size=40m,uid=61183,gid=61183,mode=0750' '  wafownlog:' '    driver: local' '    driver_opts:' '      type: tmpfs' '      device: tmpfs' '      o: size=40m,uid=61183,gid=61183,mode=0750' 'secrets:' \
        '  pg_password:' '    file: ./secrets/pg_password' '  pg_service_password:' '    file: ./secrets/pg_service_password' \
        '  pg_server_key:' '    file: ./secrets/pg_server.key' '  pg_server_cert:' '    file: ./secrets/pg_server.crt' \
        '  pg_ca:' '    file: ./secrets/ca.crt' '  playbooks_pg_password:' '    file: ./secrets/playbooks_pg_password' '  api_tls_key:' '    file: ./secrets/api_tls.key' '  api_tls_cert:' '    file: ./secrets/api_tls.crt' \
        '  gateway_tls_key:' '    file: ./secrets/gateway_tls.key' '  gateway_tls_cert:' '    file: ./secrets/gateway_tls.crt' \
        '  nats_server_key:' '    file: ./secrets/nats_server.key' '  nats_server_cert:' '    file: ./secrets/nats_server.crt' '  nats_conf:' '    file: ./secrets/nats.conf' \
        '  agent_ca:' '    file: ./secrets/agent_ca.crt' '  nats_gateway_password:' '    file: ./secrets/nats_gateway_password' '  nats_platform_password:' '    file: ./secrets/nats_platform_password' '  command_update_seed:' '    file: ./secrets/command_update_seed' '  command_policy_seed:' '    file: ./secrets/command_policy_seed' '  command_routine_seed:' '    file: ./secrets/command_routine_seed' '  command_keys:' '    file: ./secrets/command-keys.yaml' \
        '  clickhouse_server_key:' '    file: ./secrets/clickhouse_server.key' '  clickhouse_server_cert:' '    file: ./secrets/clickhouse_server.crt' \
        '  clickhouse_users:' '    file: ./secrets/clickhouse_users' '  clickhouse_schema_password:' '    file: ./secrets/clickhouse_schema_password' \
        '  clickhouse_ingest_password:' '    file: ./secrets/clickhouse_ingest_password' '  clickhouse_metrics_password:' '    file: ./secrets/clickhouse_metrics_password' '  clickhouse_events_password:' '    file: ./secrets/clickhouse_events_password' '  clickhouse_metricsread_password:' '    file: ./secrets/clickhouse_metricsread_password' \
        '  nats_siem_password:' '    file: ./secrets/nats_siem_password' '  nats_metrics_password:' '    file: ./secrets/nats_metrics_password' '  metrics_pg_password:' '    file: ./secrets/metrics_pg_password' \
        '  metricalerts_pg_password:' '    file: ./secrets/metricalerts_pg_password' '  metricalerts_clickhouse_password:' '    file: ./secrets/metricalerts_clickhouse_password' \
        '  detection_pg_password:' '    file: ./secrets/detection_pg_password' '  nats_detection_password:' '    file: ./secrets/nats_detection_password' '  nats_init_password:' '    file: ./secrets/nats_init_password' '  certs_pg_password:' '    file: ./secrets/certs_pg_password' '  grc_pg_password:' '    file: ./secrets/grc_pg_password' '  attack_paths_pg_password:' '    file: ./secrets/attack_paths_pg_password' '  hunt_pg_password:' '    file: ./secrets/hunt_pg_password' '  hunt_clickhouse_password:' '    file: ./secrets/hunt_clickhouse_password' '  oncall_pg_password:' '    file: ./secrets/oncall_pg_password' '  oncall_discord_webhook:' '    file: ./secrets/oncall_discord_webhook' '  synthetic_pg_password:' '    file: ./secrets/synthetic_pg_password' '  statuspage_pg_password:' '    file: ./secrets/statuspage_pg_password' \
        '  clickhouse_synthetic_password:' '    file: ./secrets/clickhouse_synthetic_password' '  clickhouse_statuspage_password:' '    file: ./secrets/clickhouse_statuspage_password' '  sla_pg_password:' '    file: ./secrets/sla_pg_password' '  sla_clickhouse_password:' '    file: ./secrets/sla_clickhouse_password' '  vuln_pg_password:' '    file: ./secrets/vuln_pg_password' '  vuln_clickhouse_password:' '    file: ./secrets/vuln_clickhouse_password' '  intel_pg_password:' '    file: ./secrets/intel_pg_password' '  clickhouse_intelload_password:' '    file: ./secrets/clickhouse_intelload_password' '  clickhouse_intelread_password:' '    file: ./secrets/clickhouse_intelread_password' \
        '  zitadel_db_password:' '    file: ./secrets/zitadel_db_password' '  zitadel_db:' '    file: ./secrets/zitadel_db.yaml' '  zitadel_masterkey:' '    file: ./secrets/zitadel_masterkey' \
        '  zitadel_tls_key:' '    file: ./secrets/zitadel_server.key' '  zitadel_tls_cert:' '    file: ./secrets/zitadel_server.crt' '  zitadel_login_token:' '    file: ./secrets/zitadel-out/login-client.pat' \
        '  enrol_store_key:' '    file: ./secrets/enrol_store.key')"
    [[ "$(sed -n '/^volumes:$/,$p' "$COMPOSE_FILE")" == "$expected" && "$(count_lines '^ *name:')" -eq 1 && "$(count_lines '^name: ostyr$')" -eq 1 ]]
}

compose_service_names() {
    sed -n '/^services:$/,/^[a-z]/{s/^  \([A-Za-z_][A-Za-z0-9_]*\):$/\1/p}' "$COMPOSE_FILE" | sort | tr '\n' ' '
}

init_service_names() {
    sed -n 's/^readonly SERVICE_NAMES=(\(.*\))$/\1/p' "$CH_INIT_FILE" | tr ' ' '\n' | sort | tr '\n' ' '
}

init_lists_compose_services() {
    [[ -n "$(compose_service_names)" && "$(compose_service_names)" == "$(init_service_names)" ]]
}

san_extension_der() {
    local body="" name hex
    for name in "$@"; do
        hex="$(printf '%s' "$name" | od -An -tx1 | tr -d ' \n')"
        body+="$(printf '82%02x%s' $((${#hex} / 2)) "$hex")"
    done
    printf '30%02x%s' $((${#body} / 2)) "$body"
}

make_san_certificate() {
    local output="$1" extension="$2"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout /dev/null -out "$output" -subj /CN=gateway -addext "subjectAltName=$extension" 2>/dev/null
}

run_init_function() {
    local functions="$1" secrets="$2" before
    shift 2
    before="$(sha256sum "$secrets"/*)"
    (
        SECRETS_DIR="$secrets"
        TLS_FILES=(a b)
        export SECRETS_DIR TLS_FILES
        # shellcheck source=/dev/null
        source "$functions"
        "$@"
    ) 2>&1
    [[ "$(sha256sum "$secrets"/*)" == "$before" ]] || printf 'CHANGED a file of %s\n' "$secrets"
}

init_warnings_behave() {
    local work secrets name outcome=0
    mkdir -p "$COMPOSE_DIR/../../target"
    work="$(mktemp -d "$COMPOSE_DIR/../../target/init-warnings.XXXXXX")"
    secrets="$work/secrets"
    mkdir "$secrets"
    sed -n '/^warn_gateway_san() {/,/^}/p' "$CH_INIT_FILE" >"$work/functions.sh"
    make_san_certificate "$work/good.crt" DNS:gateway
    make_san_certificate "$work/extra.crt" DNS:gateway,DNS:platform
    make_san_certificate "$work/newline.crt" "DER:$(san_extension_der $'gateway\nSubject Alternative Name' platform)"
    cp "$work/good.crt" "$secrets/gateway_tls.crt"
    [[ -z "$(run_init_function "$work/functions.sh" "$secrets" warn_gateway_san)" ]] || outcome=1
    for name in extra newline; do
        cp "$work/$name.crt" "$secrets/gateway_tls.crt"
        run_init_function "$work/functions.sh" "$secrets" warn_gateway_san | grep -q 'gateway_tls.crt names more than DNS:gateway' || outcome=1
        run_init_function "$work/functions.sh" "$secrets" warn_gateway_san | grep -q CHANGED && outcome=1
    done
    rm -rf "$work"
    [[ "$outcome" -eq 0 ]]
}

init_warns_on_old_files() {
    grep -qF 'gateway_tls.crt names more than DNS:gateway' "$CH_INIT_FILE"
}

web_has() {
    web_service | grep -q -- "$1"
}

web_is_hardened() {
    web_has '^    read_only: true$' && web_has '^    cap_drop: \[ALL\]$' && web_has 'no-new-privileges:true' \
        && web_has '^    secrets: \[pg_ca, api_tls_key, api_tls_cert\]$' && web_has '^      - "127.0.0.1:19443:9443"$' && web_has '^      - net.ipv4.ip_forward=0$'
}

web_lacks() {
    ! web_has "$1"
}

web_yaml_has() {
    grep -qx -- "$1" "$COMPOSE_DIR/config/web-ui.yaml"
}

web_yaml_serves_tls_and_verifies_api() {
    web_yaml_has 'tls:' && web_yaml_has '  certificate: /run/secrets/api_tls_cert' && web_yaml_has '  key: /run/secrets/api_tls_key' \
        && web_yaml_has 'api:' && web_yaml_has '  base_url: https://platform:8443' && web_yaml_has '  ca: /run/secrets/pg_ca'
}

compose_config_accepts() {
    local scratch name
    scratch="$(mktemp -d "$COMPOSE_DIR/../../target/compose-static.XXXXXX")"
    mkdir -p "$scratch/secrets"
    for name in pg_password pg_service_password pg_server.key pg_server.crt ca.crt api_tls.key api_tls.crt store.key playbooks_pg_password gateway_tls.key gateway_tls.crt nats_server.key nats_server.crt nats.conf agent_ca.crt nats_gateway_password nats_platform_password command_routine_seed command-keys.yaml clickhouse_server.key clickhouse_server.crt clickhouse_users clickhouse_schema_password clickhouse_ingest_password clickhouse_metrics_password clickhouse_events_password clickhouse_metricsread_password synthetic_pg_password statuspage_pg_password clickhouse_synthetic_password clickhouse_statuspage_password nats_siem_password nats_metrics_password metrics_pg_password metricalerts_pg_password metricalerts_clickhouse_password detection_pg_password nats_detection_password; do
        : >"$scratch/secrets/$name"
    done
    cp -r "$COMPOSE_DIR/config" "$scratch/"
    cp "$COMPOSE_FILE" "$scratch/compose.yaml"
    docker compose --profile "*" -f "$scratch/compose.yaml" config -q
    rm -rf "$scratch"
}

parsed_config_passes() {
    local scratch name status=0
    scratch="$(mktemp -d "$COMPOSE_DIR/../../target/compose-static.XXXXXX")"
    mkdir -p "$scratch/secrets"
    for name in pg_password pg_service_password pg_server.key pg_server.crt ca.crt api_tls.key api_tls.crt store.key playbooks_pg_password gateway_tls.key gateway_tls.crt nats_server.key nats_server.crt nats.conf agent_ca.crt nats_gateway_password nats_platform_password command_routine_seed command-keys.yaml clickhouse_server.key clickhouse_server.crt clickhouse_users clickhouse_schema_password clickhouse_ingest_password clickhouse_metrics_password clickhouse_events_password clickhouse_metricsread_password synthetic_pg_password statuspage_pg_password clickhouse_synthetic_password clickhouse_statuspage_password nats_siem_password nats_metrics_password metrics_pg_password metricalerts_pg_password metricalerts_clickhouse_password detection_pg_password nats_detection_password; do
        : >"$scratch/secrets/$name"
    done
    cp -r "$COMPOSE_DIR/config" "$scratch/"
    cp "$COMPOSE_FILE" "$scratch/compose.yaml"
    docker compose --profile "*" -f "$scratch/compose.yaml" config --format json | python3 -I "$TESTS_DIR/config-check.py" "$scratch" "$TESTS_DIR/expected-projection.json" || status=1
    rm -rf "$scratch"
    return "$status"
}

readonly SYNTHETIC_UID=61181
readonly STATUSPAGE_UID=61180
readonly SYNTHETIC_TARGETS=$'https://platform:8443/health\nrelay:7443'
readonly SYNTHETIC_COMPOSE_AGE=1100
readonly STATUSPAGE_COMPOSE_AGE=600

synthetic_is_hardened() {
    local block
    block="$(named_service synthetic)"
    consumer_is_hardened synthetic "$SYNTHETIC_UID" 'pg_ca, synthetic_pg_password, clickhouse_synthetic_password' '"/usr/local/bin/ostyr-synthetic", "/etc/ostyr/synthetic.yaml"' \
        syntheticstate:/var/lib/ostyr-synthetic \
        && [[ "$(service_networks synthetic)" == $'      default: {}\n      relay_edge: {}' ]] \
        && grep -qx '    sysctls:' <<<"$block" && [[ "$(service_items synthetic sysctls)" == '      - net.ipv4.ip_forward=0' ]] \
        && [[ "$(grep -A1 -x '      platform:' <<<"$block" | tail -n 1)" == '        condition: service_started' ]] \
        && [[ "$(grep -A1 -x '      relay:' <<<"$block" | tail -n 1)" == '        condition: service_started' ]] \
        && ! grep -q -e '_key' -e clickhouse_reader -e clickhouse_ingest -e clickhouse_metrics -e clickhouse_events -e clickhouse_users -e clickhouse_statuspage -e statuspage_ -e nats_ -e certs_ \
            -e grc_ -e attack_paths -e oncall_ -e hunt_ -e pg_service_password -e '[ []pg_password' -e relay_net -e waf_ -e zitadel <<<"$block"
}

statuspage_is_hardened() {
    local block
    block="$(named_service statuspage)"
    consumer_is_hardened statuspage "$STATUSPAGE_UID" 'pg_ca, statuspage_pg_password, clickhouse_statuspage_password' '"/usr/local/bin/ostyr-status-page", "/etc/ostyr/status-page-server.yaml"' \
        statusstate:/var/lib/ostyr-status-page \
        && [[ "$(service_networks statuspage)" == $'      default: {}\n      waf_status:\n        ipv4_address: 172.29.76.11' ]] \
        && [[ "$(service_items statuspage sysctls)" == '      - net.ipv4.ip_forward=0' ]] \
        && ! grep -q -e '_key' -e clickhouse_reader -e clickhouse_ingest -e clickhouse_metrics -e clickhouse_events -e clickhouse_users -e clickhouse_synthetic -e synthetic_ -e nats_ -e certs_ \
            -e grc_ -e attack_paths -e oncall_ -e hunt_ -e pg_service_password -e '[ []pg_password' -e relay_ -e zitadel -e '9446' <<<"$block"
}

status_networks_are_pinned() {
    [[ "$(service_address statuspage waf_status)" == 172.29.76.11 && "$(service_address waf waf_status)" == 172.29.76.10 ]] \
        && grep -qx 'listen_address: "172.29.76.11:8081"' "$CONFIG_DIR/status-page-server.yaml" \
        && [[ "$(service_address platform default)" == 172.29.63.12 && "$(service_address relay relay_edge)" == 172.29.65.10 ]]
}

synthetic_files_are_pinned() {
    local module_tenant
    module_tenant="$(sed -n 's/^tenant: //p' "$CONFIG_DIR/module.yaml")"
    [[ -n "$module_tenant" && "$module_tenant" == "$(sed -n 's/^readonly EVENTS_TENANT=//p' "$CH_INIT_FILE")" ]] \
        && [[ "$(cat "$CONFIG_DIR/synthetic.yaml")" == "$(printf '%s\n' "tenant: $module_tenant" 'location: compose' 'checks_file: /etc/ostyr/synthetic-checks.yaml' \
            'pg_settings: /etc/ostyr/synthetic-pg.yaml' 'audit_file: /var/lib/ostyr-synthetic/audit.log' 'clickhouse_settings: /etc/ostyr/synthetic-ch.yaml' \
            'heartbeat_file: /run/ostyr-heartbeat/synthetic')" ]] \
        && [[ "$(cat "$CONFIG_DIR/synthetic-pg.yaml")" == "$(printf '%s\n' 'host: postgres' 'database: ostyr' 'user: ostyr_service' 'password_file: /run/secrets/synthetic_pg_password' \
            'ca_file: /run/secrets/pg_ca' 'connect_timeout_secs: 5' 'statement_timeout_secs: 10')" ]] \
        && [[ "$(cat "$CONFIG_DIR/synthetic-ch.yaml")" == "$(printf '%s\n' 'url: "https://clickhouse:8443"' 'user: synthetic' 'password_file: /run/secrets/clickhouse_synthetic_password' \
            'ca_file: /run/secrets/pg_ca' 'database: ostyr' 'table: metric_samples' 'timeout_ms: 10000')" ]]
}

synthetic_checks_file_is_pinned() {
    local file="$CONFIG_DIR/synthetic-checks.yaml"
    [[ "$(cat "$file")" == "$(cat "$TESTS_DIR/expected-synthetic-checks.yaml")" ]] \
        && [[ "$(sed -n 's/^    target: "\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' "$file")" == "$SYNTHETIC_TARGETS" ]] \
        && [[ "$(grep -c '^    kind: ' "$file")" -eq 2 && "$(grep -c '^    kind: http$' "$file")" -eq 1 && "$(grep -c '^    kind: tcp$' "$file")" -eq 1 ]] \
        && grep -qx 'ca_file: /run/secrets/pg_ca' "$file" && ! grep -q -e 'connect:' -e 'nat64_prefix' -e 'certificate_days' -e 'max_redirects' -e '@' -e 'http://' "$file"
}

synthetic_scope_is_the_probed_addresses_only() {
    local file="$CONFIG_DIR/synthetic-checks.yaml" platform relay
    platform="$(service_address platform default)" && relay="$(service_address relay relay_edge)" || return 1
    [[ "$platform" =~ ^172\.29\.63\.[0-9]+$ && "$relay" =~ ^172\.29\.65\.[0-9]+$ ]] \
        && [[ "$(sed -n '/^scope:$/,/^ca_file:/{/^  - /p}' "$file")" == "$(printf '  - %s/32\n  - %s/32' "$platform" "$relay")" ]] \
        && [[ "$(grep -c '^scope:$' "$file")" -eq 1 ]]
}

statuspage_files_are_pinned() {
    local module_tenant
    module_tenant="$(sed -n 's/^tenant: //p' "$CONFIG_DIR/module.yaml")"
    [[ -n "$module_tenant" ]] \
        && [[ "$(cat "$CONFIG_DIR/status-page-server.yaml")" == "$(printf '%s\n' 'page_file: /etc/ostyr/status-page.yaml' 'settings_file: /etc/ostyr/status-page-settings.yaml' \
            'audit_file: /var/lib/ostyr-status-page/audit.log' 'pg_file: /etc/ostyr/status-page-pg.yaml' 'checks_fetch: /etc/ostyr/status-page-fetch.yaml' \
            'listen_address: "172.29.76.11:8081"' 'heartbeat_file: /run/ostyr-heartbeat/statuspage')" ]] \
        && [[ "$(cat "$CONFIG_DIR/status-page-settings.yaml")" == "$(printf '%s\n' 'rate_per_second: 50' 'burst: 100' 'max_connections: 256' 'max_connections_per_source: 64' \
            'publish_interval_seconds: 60')" ]] \
        && ! grep -q 'trusted_proxies' "$CONFIG_DIR/status-page-settings.yaml" \
        && [[ "$(cat "$CONFIG_DIR/status-page-pg.yaml")" == "$(printf '%s\n' 'host: postgres' 'database: ostyr' 'user: ostyr_service' 'password_file: /run/secrets/statuspage_pg_password' \
            'ca_file: /run/secrets/pg_ca' 'connect_timeout_secs: 5' 'statement_timeout_secs: 10')" ]] \
        && [[ "$(cat "$CONFIG_DIR/status-page-fetch.yaml")" == "$(printf '%s\n' 'url: "https://clickhouse:8443"' 'user: statuspage' 'password_file: /run/secrets/clickhouse_statuspage_password' \
            'ca_file: /run/secrets/pg_ca' 'timeout_ms: 10000' 'database: ostyr')" ]] \
        && [[ "$(cat "$CONFIG_DIR/status-page.yaml")" == "$(printf '%s\n' 'id: ostyr' "tenant: $module_tenant" 'title: Ostyr status' 'checks: [platform-health, relay-tcp]' 'locations: [compose]' \
            'components:' '  - name: Platform' '    service: platform' '    rule:' '      checks: [platform-health]' '      degraded_after: 1' '      down_after: 1' '      recover_after: 2' \
            '      window_seconds: 300' '  - name: Agent gateway' '    service: gateway' '    rule:' '      checks: [relay-tcp]' '      degraded_after: 1' '      down_after: 1' '      recover_after: 2' \
            '      window_seconds: 300')" ]]
}

status_page_names_the_checks_and_location_of_the_runner() {
    local names runner_location
    names="$(sed -n 's/^  - name: \(.*\)$/\1/p' "$CONFIG_DIR/synthetic-checks.yaml" | tr '\n' ' ')"
    runner_location="$(sed -n 's/^location: //p' "$CONFIG_DIR/synthetic.yaml")"
    [[ "$names" == 'platform-health relay-tcp ' && "$(sed -n 's/^checks: \[\(.*\)\]$/\1/p' "$CONFIG_DIR/status-page.yaml")" == 'platform-health, relay-tcp' ]] \
        && [[ "$(sed -n 's/^locations: \[\(.*\)\]$/\1/p' "$CONFIG_DIR/status-page.yaml")" == "$runner_location" ]] \
        && [[ "$(grep -c '^    locations: \[' "$CONFIG_DIR/synthetic-checks.yaml")" -eq 2 && "$(grep -c "^    locations: \[$runner_location\]\$" "$CONFIG_DIR/synthetic-checks.yaml")" -eq 2 ]]
}

status_files_are_plain_ascii() {
    local name
    for name in synthetic.yaml synthetic-pg.yaml synthetic-ch.yaml synthetic-checks.yaml status-page-server.yaml status-page-settings.yaml status-page-pg.yaml status-page-fetch.yaml status-page.yaml; do
        [[ -f "$CONFIG_DIR/$name" ]] && ! LC_ALL=C grep -q -e '[^ -~]' -e '[!&*|>%@`]' -e '^ *#' "$CONFIG_DIR/$name" || return 1
    done
}

status_route_is_its_own_port() {
    local routes="$TESTS_DIR/expected-waf-routes.yaml"
    [[ "$(grep -c 'listen_port: 9446$' "$routes")" -eq 1 && "$(grep -c 'statuspage:8081' "$routes")" -eq 1 && "$(grep -c '^  - hosts:' "$routes")" -eq 4 ]] \
        && [[ "$(tail -n 6 "$routes")" == "$(printf '%s\n' '  - hosts: [lab.example]' '    listen_port: 9446' '    backends: ["statuspage:8081"]' '    health:' '      path: /' '      interval_seconds: 10')" ]] \
        && ! grep -q -e 'paths:' -e 'prefix' -e '/status' "$routes" \
        && grep -qx 'readonly STATUS_PORT=9446' "$CH_INIT_FILE" && grep -qx 'readonly STATUS_BACKEND=statuspage:8081' "$CH_INIT_FILE"
}

init_makes_the_status_secrets() {
    grep -qx 'readonly SYNTHETIC_UID=61181' "$CH_INIT_FILE" && grep -qx 'readonly STATUSPAGE_UID=61180' "$CH_INIT_FILE" \
        && grep -qF 'synthetic_pg_password | clickhouse_synthetic_password) printf '"'"'%s:%s'"'"' "$SYNTHETIC_UID" "$SYNTHETIC_UID" ;;' "$CH_INIT_FILE" \
        && grep -qF 'statuspage_pg_password | clickhouse_statuspage_password) printf '"'"'%s:%s'"'"' "$STATUSPAGE_UID" "$STATUSPAGE_UID" ;;' "$CH_INIT_FILE" \
        && grep -qF '| oncall_pg_password | oncall_discord_webhook | synthetic_pg_password | statuspage_pg_password | sla_pg_password | sla_clickhouse_password | vuln_pg_password | vuln_clickhouse_password) printf '"'"'400'"'"' ;;' "$CH_INIT_FILE" \
        && grep -qx 'make_copy_file synthetic_pg_password pg_service_password' "$CH_INIT_FILE" && grep -qx 'make_copy_file statuspage_pg_password pg_service_password' "$CH_INIT_FILE" \
        && grep -qx 'readonly CLICKHOUSE_USERS=(schema ingest reader metrics events synthetic statuspage slametrics metricsread intelload intelread)' "$CH_INIT_FILE"
}

clickhouse_status_users_are_least_privilege() {
    local users synthetic statuspage
    users="$(sed -n '/^<clickhouse>$/,/^<\/clickhouse>$/p' "$CH_INIT_FILE")"
    synthetic="$(sed -n '/^        <synthetic>$/,/^        <\/synthetic>$/p' <<<"$users")"
    statuspage="$(sed -n '/^        <statuspage>$/,/^        <\/statuspage>$/p' <<<"$users")"
    [[ "$(grep -c 'GRANT ' <<<"$synthetic")" -eq 1 && "$(grep -c '<query>GRANT INSERT ON $CLICKHOUSE_DATABASE.metric_samples</query>' <<<"$synthetic")" -eq 1 \
        && "$(grep -c '<profile>readwrite</profile>' <<<"$synthetic")" -eq 1 && "$(grep -c '<filter>' <<<"$synthetic")" -eq 0 ]] \
        && [[ "$(grep -c 'GRANT ' <<<"$statuspage")" -eq 1 && "$(grep -c '<query>GRANT SELECT ON $CLICKHOUSE_DATABASE.metric_samples</query>' <<<"$statuspage")" -eq 1 \
            && "$(grep -c '<profile>reader</profile>' <<<"$statuspage")" -eq 1 ]] \
        && [[ "$(grep -c "<filter>tenant = '\$EVENTS_TENANT'</filter>" <<<"$statuspage")" -eq 1 && "$(grep -c '<metric_samples>' <<<"$statuspage")" -eq 1 ]] \
        && grep -qF '<password_sha256_hex>${hashes[synthetic]}</password_sha256_hex>' <<<"$synthetic" && grep -qF '<password_sha256_hex>${hashes[statuspage]}</password_sha256_hex>' <<<"$statuspage" \
        && ! grep -q -e 'readonly>0' <<<"$statuspage"
}

build_makes_the_status_state_private() {
    grep -qx 'mkdir -p "\$OUT_DIR/synthetic-state" "\$OUT_DIR/status-state"' "$BUILD_FILE" && grep -qx 'chmod 0700 "\$OUT_DIR/synthetic-state" "\$OUT_DIR/status-state"' "$BUILD_FILE" \
        && grep -qx 'chmod 0600 "\$OUT_DIR/synthetic-state/.keep" "\$OUT_DIR/status-state/.keep"' "$BUILD_FILE" \
        && grep -qx 'COPY --chown=61181:61181 synthetic-state/ /var/lib/ostyr-synthetic/' "$DOCKERFILE" && grep -qx 'COPY --chown=61180:61180 status-state/ /var/lib/ostyr-status-page/' "$DOCKERFILE" \
        && grep -qF -- '-p synthetic-checks --bin ostyr-synthetic -p status-page --bin ostyr-status-page' "$BUILD_FILE" && grep -qx '!ostyr-synthetic' "$DOCKERIGNORE_FILE" \
        && grep -qx '!ostyr-status-page' "$DOCKERIGNORE_FILE" && grep -qx '!synthetic-state' "$DOCKERIGNORE_FILE" && grep -qx '!status-state' "$DOCKERIGNORE_FILE"
}

readonly SLA_UID=61179
readonly SLA_CALL_SECONDS=30
readonly SLA_CRATE_MARGIN_SECONDS=300
readonly SLA_CLICKHOUSE_TABLES="metric_samples metric_rollup_1m metric_rollup_1h metric_rollup_1d"

sla_round_bound() {
    local definitions services timeout_ms periods
    definitions="$(grep -c '^  - id: ' "$CONFIG_DIR/sla-reports.yaml")" && services="$(flow_list_count "$CONFIG_DIR/sla-reports.yaml" services)" \
        && timeout_ms="$(setting_number "$CONFIG_DIR/sla-fetch.yaml" timeout_ms)" && periods="$(crate_number sla-report/src/schedule.rs MAX_DUE_PERIODS)" || return 1
    grep -qxF 'pub const CALL_DEADLINE: Duration = Duration::from_secs(30);' "$CRATES_DIR/sla-report/src/session.rs" || return 1
    printf '%s' $((SLA_CALL_SECONDS + definitions * periods * (services * timeout_ms / MILLIS_PER_SECOND + SLA_CALL_SECONDS)))
}

sla_max_age_follows_the_crate_rule() {
    local round_seconds round
    round_seconds="$(setting_number "$CONFIG_DIR/sla.yaml" round_seconds)" && round="$(sla_round_bound)" || return 1
    [[ "$1" -ge $((round_seconds + round + SLA_CRATE_MARGIN_SECONDS)) ]]
}

sla_stop_grace_is_the_call_bound() {
    local timeout_ms
    timeout_ms="$(setting_number "$CONFIG_DIR/sla-fetch.yaml" timeout_ms)" || return 1
    [[ "$(stop_grace_seconds sla)" == "$((SLA_CALL_SECONDS + timeout_ms / MILLIS_PER_SECOND + STOP_MARGIN_SECONDS))" ]]
}

sla_is_hardened() {
    local block
    block="$(named_service sla)"
    consumer_is_hardened sla "$SLA_UID" 'pg_ca, sla_pg_password, sla_clickhouse_password' '"/usr/local/bin/ostyr-sla-report", "/etc/ostyr/sla.yaml"' slastate:/var/lib/ostyr-sla \
        && ! service_has_key sla networks && grep -qx '    sysctls:' <<<"$block" && [[ "$(service_items sla sysctls)" == '      - net.ipv4.ip_forward=0' ]] \
        && [[ "$(grep -A1 -x '      postgres:' <<<"$block" | tail -n 1)" == '        condition: service_healthy' ]] \
        && [[ "$(grep -A1 -x '      clickhouse:' <<<"$block" | tail -n 1)" == '        condition: service_healthy' ]] \
        && [[ "$(grep -A1 -x '      chschema:' <<<"$block" | tail -n 1)" == '        condition: service_completed_successfully' ]] \
        && ! grep -q -e '_key' -e clickhouse_reader -e clickhouse_slametrics -e clickhouse_events -e clickhouse_users -e clickhouse_ingest -e clickhouse_metrics -e clickhouse_synthetic \
            -e clickhouse_statuspage -e metricalerts_ -e statuspage_ -e synthetic_ -e nats_ -e certs_ -e grc_ -e attack_paths -e oncall_ -e hunt_ -e pg_service_password -e '[ []pg_password' \
            -e relay -e waf_ -e zitadel <<<"$block"
}

sla_files_are_pinned() {
    local module_tenant
    module_tenant="$(sed -n 's/^tenant: //p' "$CONFIG_DIR/module.yaml")"
    [[ -n "$module_tenant" && "$module_tenant" == "$(sed -n 's/^readonly EVENTS_TENANT=//p' "$CH_INIT_FILE")" ]] \
        && [[ "$(cat "$CONFIG_DIR/sla.yaml")" == "$(printf '%s\n' 'fetch_settings: /etc/ostyr/sla-fetch.yaml' 'reports_file: /etc/ostyr/sla-reports.yaml' 'output_dir: /var/lib/ostyr-sla/reports' \
            'state_file: /var/lib/ostyr-sla/state.json' 'audit_file: /var/lib/ostyr-sla/audit.log' 'pg_settings: /etc/ostyr/sla-pg.yaml' "tenant: $module_tenant" 'round_seconds: 3600' \
            'max_gap_seconds: 120' 'heartbeat_file: /run/ostyr-heartbeat/sla')" ]] \
        && [[ "$(cat "$CONFIG_DIR/sla-pg.yaml")" == "$(printf '%s\n' 'host: postgres' 'database: ostyr' 'user: ostyr_service' 'password_file: /run/secrets/sla_pg_password' \
            'ca_file: /run/secrets/pg_ca' 'connect_timeout_secs: 5' 'statement_timeout_secs: 10')" ]] \
        && [[ "$(cat "$CONFIG_DIR/sla-fetch.yaml")" == "$(printf '%s\n' 'url: "https://clickhouse:8443"' 'user: slametrics' 'password_file: /run/secrets/sla_clickhouse_password' \
            'ca_file: /run/secrets/pg_ca' 'timeout_ms: 10000' 'database: ostyr')" ]] \
        && ! grep -q -e '\.\.' -e '/run/secrets/clickhouse_' "$CONFIG_DIR/sla.yaml" "$CONFIG_DIR/sla-pg.yaml" "$CONFIG_DIR/sla-fetch.yaml"
}

sla_reports_name_the_synthetic_checks() {
    local file="$CONFIG_DIR/sla-reports.yaml" module_tenant names listed
    module_tenant="$(sed -n 's/^tenant: //p' "$CONFIG_DIR/module.yaml")"
    names="$(sed -n 's/^  - name: \(.*\)$/\1/p' "$CONFIG_DIR/synthetic-checks.yaml" | tr '\n' ',')"
    listed="$(sed -n 's/^    services: \[\(.*\)\]$/\1/p' "$file" | tr -d ' ')"
    [[ -n "$module_tenant" && "$names" == "${listed},"  ]] \
        && [[ "$(grep -c '^  - id: ' "$file")" -eq 1 && "$(grep -c '^    tenant: ' "$file")" -eq 1 && "$(grep -c "^    tenant: $module_tenant\$" "$file")" -eq 1 ]] \
        && [[ "$(grep -c '^    cadence: monthly$' "$file")" -eq 1 && "$(grep -c '^    cadence: ' "$file")" -eq 1 ]] \
        && [[ "$(grep -c '^    formats: \[csv, json\]$' "$file")" -eq 1 ]] \
        && [[ "$(grep -c '^    tenant: ' "$CONFIG_DIR/sla.yaml")" -eq 0 && "$(sed -n 's/^tenant: //p' "$CONFIG_DIR/sla.yaml")" == "$module_tenant" ]]
}

sla_files_are_plain_ascii() {
    local name
    for name in sla.yaml sla-pg.yaml sla-fetch.yaml sla-reports.yaml; do
        [[ -f "$CONFIG_DIR/$name" ]] && ! LC_ALL=C grep -q -e '[^ -~]' -e '[!&*|>%@`]' -e '^ *#' "$CONFIG_DIR/$name" || return 1
    done
}

init_makes_the_sla_secrets() {
    grep -qx 'readonly SLA_UID=61179' "$CH_INIT_FILE" \
        && grep -qF 'sla_pg_password | sla_clickhouse_password) printf '"'"'%s:%s'"'"' "$SLA_UID" "$SLA_UID" ;;' "$CH_INIT_FILE" \
        && grep -qF '| statuspage_pg_password | sla_pg_password | sla_clickhouse_password | vuln_pg_password | vuln_clickhouse_password) printf '"'"'400'"'"' ;;' "$CH_INIT_FILE" \
        && grep -qx 'make_copy_file sla_pg_password pg_service_password' "$CH_INIT_FILE" && grep -qx 'make_copy_file sla_clickhouse_password clickhouse_slametrics_password' "$CH_INIT_FILE" \
        && grep -qx 'readonly CLICKHOUSE_USERS=(schema ingest reader metrics events synthetic statuspage slametrics metricsread intelload intelread)' "$CH_INIT_FILE" \
        && grep -qF 'crowdsec synthetic statuspage sla vuln intel)' "$CH_INIT_FILE"
}

clickhouse_slametrics_user_is_least_privilege() {
    local users slametrics table
    users="$(sed -n '/^<clickhouse>$/,/^<\/clickhouse>$/p' "$CH_INIT_FILE")"
    slametrics="$(sed -n '/^        <slametrics>$/,/^        <\/slametrics>$/p' <<<"$users")"
    [[ "$(grep -c 'GRANT ' <<<"$slametrics")" -eq 4 && "$(grep -c '<profile>reader</profile>' <<<"$slametrics")" -eq 1 && "$(grep -c '<profile>' <<<"$slametrics")" -eq 1 ]] \
        && [[ "$(grep -c '<filter>' <<<"$slametrics")" -eq 4 && "$(grep -c "<filter>tenant = '\$EVENTS_TENANT'</filter>" <<<"$slametrics")" -eq 4 ]] \
        && grep -qF '<password_sha256_hex>${hashes[slametrics]}</password_sha256_hex>' <<<"$slametrics" && ! grep -q -e 'readonly>0' -e 'GRANT [A-Z, ]*ON [^ ]*\*' <<<"$slametrics" \
        || return 1
    for table in $SLA_CLICKHOUSE_TABLES; do
        [[ "$(grep -c "<query>GRANT SELECT ON \$CLICKHOUSE_DATABASE.$table</query>" <<<"$slametrics")" -eq 1 && "$(grep -c "^                    <$table>\$" <<<"$slametrics")" -eq 1 ]] \
            && [[ "$(sed -n "/^                    <$table>\$/,/^                    <\/$table>\$/p" <<<"$slametrics" | grep -c "<filter>tenant = '\$EVENTS_TENANT'</filter>")" -eq 1 ]] || return 1
    done
}

build_makes_the_sla_state_private() {
    grep -qx 'mkdir -p "\$OUT_DIR/sla-state/reports"' "$BUILD_FILE" && grep -qx 'chmod 0700 "\$OUT_DIR/sla-state" "\$OUT_DIR/sla-state/reports"' "$BUILD_FILE" \
        && grep -qx 'chmod 0600 "\$OUT_DIR/sla-state/.keep" "\$OUT_DIR/sla-state/reports/.keep"' "$BUILD_FILE" \
        && grep -qx 'COPY --chown=61179:61179 sla-state/ /var/lib/ostyr-sla/' "$DOCKERFILE" \
        && grep -qF -- '-p sla-report --bin ostyr-sla-report' "$BUILD_FILE" && grep -qx '!ostyr-sla-report' "$DOCKERIGNORE_FILE" && grep -qx '!sla-state' "$DOCKERIGNORE_FILE"
}

readonly VULN_UID=61178
readonly VULN_ROUND_BOUND_SECONDS=600
readonly VULN_CRATE_MARGIN_SECONDS=300
readonly VULN_SCAN_DEADLINE_SECONDS=120
readonly VULN_FEEDS_MOUNT='./feeds:/var/lib/ostyr-vuln-feeds:ro'

vuln_round_bound() {
    local read_seconds
    read_seconds="$(crate_number vuln-match/src/clickhouse.rs TIMEOUT_SECONDS)" || return 1
    grep -qxF 'pub const SCAN_DEADLINE: Duration = Duration::from_secs(120);' "$CRATES_DIR/vuln-match/src/serve.rs" || return 1
    [[ "$VULN_ROUND_BOUND_SECONDS" -ge $((VULN_SCAN_DEADLINE_SECONDS + read_seconds)) ]] && printf '%s' "$VULN_ROUND_BOUND_SECONDS"
}

vuln_max_age_follows_the_crate_rule() {
    local round_seconds round
    round_seconds="$(setting_number "$CONFIG_DIR/vuln.yaml" round_seconds)" && round="$(vuln_round_bound)" || return 1
    [[ "$1" -ge $((round_seconds + round + VULN_CRATE_MARGIN_SECONDS)) ]]
}

vuln_stop_grace_is_the_scan_bound() {
    local read_seconds
    read_seconds="$(crate_number vuln-match/src/clickhouse.rs TIMEOUT_SECONDS)" || return 1
    grep -qxF 'pub const SCAN_DEADLINE: Duration = Duration::from_secs(120);' "$CRATES_DIR/vuln-match/src/serve.rs" || return 1
    [[ "$(stop_grace_seconds vuln)" == "$((VULN_SCAN_DEADLINE_SECONDS + read_seconds + STOP_MARGIN_SECONDS))" ]]
}

vuln_is_hardened() {
    local block
    block="$(named_service vuln)"
    consumer_is_hardened vuln "$VULN_UID" 'pg_ca, vuln_pg_password, vuln_clickhouse_password' '"/usr/local/bin/ostyr-vuln", "/etc/ostyr/vuln.yaml"' vulnstate:/var/lib/ostyr-vuln "$VULN_FEEDS_MOUNT" \
        && ! service_has_key vuln networks && grep -qx '    sysctls:' <<<"$block" && [[ "$(service_items vuln sysctls)" == '      - net.ipv4.ip_forward=0' ]] \
        && [[ "$(grep -A1 -x '      postgres:' <<<"$block" | tail -n 1)" == '        condition: service_healthy' ]] \
        && [[ "$(grep -A1 -x '      clickhouse:' <<<"$block" | tail -n 1)" == '        condition: service_healthy' ]] \
        && [[ "$(grep -A1 -x '      chschema:' <<<"$block" | tail -n 1)" == '        condition: service_completed_successfully' ]] \
        && ! grep -q -e '_key' -e clickhouse_reader -e clickhouse_slametrics -e clickhouse_events -e clickhouse_users -e clickhouse_ingest -e clickhouse_metrics -e clickhouse_synthetic \
            -e clickhouse_statuspage -e metricalerts_ -e statuspage_ -e synthetic_ -e sla_ -e nats_ -e certs_ -e grc_ -e attack_paths -e oncall_ -e hunt_ -e pg_service_password -e '[ []pg_password' \
            -e relay -e waf_ -e zitadel <<<"$block"
}

vuln_files_are_pinned() {
    local module_tenant
    module_tenant="$(sed -n 's/^tenant: //p' "$CONFIG_DIR/module.yaml")"
    [[ -n "$module_tenant" && "$module_tenant" == "$(sed -n 's/^readonly EVENTS_TENANT=//p' "$CH_INIT_FILE")" ]] \
        && [[ "$(cat "$CONFIG_DIR/vuln.yaml")" == "$(printf '%s\n' "tenant: $module_tenant" 'pg_settings: /etc/ostyr/vuln-pg.yaml' 'audit_file: /var/lib/ostyr-vuln/audit.log' \
            'inventory_dir: /var/lib/ostyr-vuln/inventory' 'inventory_source: clickhouse:/etc/ostyr/vuln-ch.yaml' \
            'kev_file: /var/lib/ostyr-vuln-feeds/kev.json' 'epss_file: /var/lib/ostyr-vuln-feeds/epss.csv' 'eol_file: /etc/ostyr/os-end-of-life.yaml' 'round_seconds: 3600' 'heartbeat_file: /run/ostyr-heartbeat/vuln' \
            'feeds:' '  - osv_archive: /var/lib/ostyr-vuln-feeds/osv-debian.zip' '    sha256_file: /var/lib/ostyr-vuln-feeds/osv-debian.sha256' '    prefix_licences:' '      "": CC-BY-4.0' \
            '    allowed_licences: [CC-BY-4.0]' '    ecosystems: [Debian:11, Debian:12, Debian:13]' '  - osv_archive: /var/lib/ostyr-vuln-feeds/osv-ubuntu.zip' \
            '    sha256_file: /var/lib/ostyr-vuln-feeds/osv-ubuntu.sha256' '    prefix_licences:' '      "": CC-BY-4.0' '    allowed_licences: [CC-BY-4.0]' \
            '    ecosystems: ["Ubuntu:22.04:LTS", "Ubuntu:24.04:LTS", "Ubuntu:26.04:LTS"]')" ]] \
        && [[ "$(cat "$CONFIG_DIR/vuln-pg.yaml")" == "$(printf '%s\n' 'host: postgres' 'database: ostyr' 'user: ostyr_service' 'password_file: /run/secrets/vuln_pg_password' \
            'ca_file: /run/secrets/pg_ca' 'connect_timeout_secs: 5' 'statement_timeout_secs: 60')" ]] \
        && [[ "$(cat "$CONFIG_DIR/vuln-ch.yaml")" == "$(printf '%s\n' 'url: "https://clickhouse:8443"' 'user: events' 'password_file: /run/secrets/vuln_clickhouse_password' \
            'ca_file: /run/secrets/pg_ca' 'timeout_ms: 30000' 'database: ostyr')" ]] \
        && ! grep -q -e '\.\.' -e '/run/secrets/clickhouse_' -e '/run/secrets/sla_' "$CONFIG_DIR/vuln.yaml" "$CONFIG_DIR/vuln-pg.yaml" "$CONFIG_DIR/vuln-ch.yaml" \
        && ! grep -q -e '^inventory_dir: /var/lib/ostyr-vuln-feeds' -e '^heartbeat_file: /var/lib' "$CONFIG_DIR/vuln.yaml"
}

vuln_pins_lie_under_the_read_only_feeds_mount() {
    local pins count
    pins="$(sed -n -E 's/^ +sha256_file: //p' "$CONFIG_DIR/vuln.yaml")"
    count="$(grep -c . <<<"$pins")" || true
    [[ "$count" -ge 1 ]] && ! grep -qv -E '^/var/lib/ostyr-vuln-feeds/[a-z0-9-]+\.sha256$' <<<"$pins" \
        && [[ "$(sed -n -E 's#^ +- \./feeds:(/var/lib/ostyr-vuln-feeds):ro$#\1#p' "$COMPOSE_DIR/compose.yaml")" == /var/lib/ostyr-vuln-feeds ]] \
        && ! grep -q -e '^ *sha256:' "$CONFIG_DIR/vuln.yaml"
}

fetch_feeds_cgroup_is_pinned() {
    local file="$1"
    grep -qxF 'readonly CGROUP_ROOT=/sys/fs/cgroup' "$file" && grep -qxF 'readonly CGROUP_FS_TYPE=cgroup2fs' "$file" \
        && grep -qxF 'readonly CGROUP_LEAF="$CGROUP_PARENT/run"' "$file" && grep -qxF 'readonly CGROUP_PARENT="$CGROUP_ROOT/ostyr-fetch-feeds"' "$file" \
        && [[ "$(grep -c 'BASHPID' "$file")" -eq 1 ]] && grep -qxF '        printf '"'"'%s\n'"'"' "$BASHPID" >"$CGROUP_LEAF/cgroup.procs" || exit 1' "$file" \
        && [[ "$(grep -n -m1 -F 'cgroup.procs' "$file" | cut -d: -f1)" -lt "$(grep -n -m1 -F 'exec "$ENV_BIN" -i PATH="$FIXED_PATH" "$TIMEOUT"' "$file" | cut -d: -f1)" ]] \
        && grep -qxF '    [[ "$type" == "$CGROUP_FS_TYPE" ]] || { complain "$CGROUP_ROOT is not a cgroup v2 mount (type $type): cgroup v2 is required, refusing to run"; return 1; }' "$file" \
        && grep -qxF '    check_directory "$CGROUP_PARENT" || { complain "$CGROUP_PARENT is not a root-owned directory, not group or other writable"; return 1; }' "$file" \
        && grep -qF -e '[[ -e "$CGROUP_LEAF/cgroup.kill" ]] ||' "$file" && grep -qF -e 'printf '"'"'1\n'"'"' | "$TEE" "$CGROUP_LEAF/cgroup.kill"' "$file" \
        && grep -qxF "    grep -qx 'populated 0' \"\$CGROUP_LEAF/cgroup.events\"" "$file" && grep -qxF '    leaf_gone && ! fetch_uid_has_processes' "$file" \
        && grep -qF -e 'cgroup_empty && "$RMDIR" -- "$CGROUP_LEAF"' "$file" && grep -qxF '    reap_leaf || failed=1' "$file" \
        && [[ "$(grep -c -e '^    reap_leaf || return 1$' "$file")" -ge 2 ]] && [[ "$(grep -c -e 'new_leaf || return 1' "$file")" -eq 2 ]] \
        && ! grep -qE -e 'kill (-[A-Za-z0-9]+ )*(-- )?-1' -e 'pkill|killall' "$file"
}

function_text() {
    sed -n "/^$2() {\$/,/^}\$/p" "$1"
}

lines_come_in_this_order() {
    local text="$1" wanted found previous=0
    shift
    for wanted in "$@"; do
        [[ "$(grep -c -xF -e "$wanted" <<<"$text")" -eq 1 ]] || return 1
        found="$(grep -n -xF -e "$wanted" <<<"$text" | cut -d: -f1)"
        [[ "$found" -gt "$previous" ]] || return 1
        previous="$found"
    done
}

fetch_feeds_readonly_call_is_pinned() {
    local file="$1" child code
    child="$(function_text "$file" sandbox_child)"
    code="$(grep -v '^ *#' "$file")"
    grep -qxF 'readonly READONLY_PROGRAM='"'"'my $attr = pack("Q4", 1, 0, 0, 0); my $path = "/"; my $done = syscall(442, -100, $path, 0x8000, $attr, length $attr); $done == 0 or die "mount_setattr: $!\n";'"'" "$file" \
        && [[ "$(grep -c -F 'READONLY_PROGRAM' <<<"$code")" -eq 2 && "$(grep -c -F '"$PERL"' <<<"$code")" -eq 2 && "$(grep -c -F 'syscall' <<<"$code")" -eq 1 ]] \
        && grep -qF -e '[[ -x "$UNSHARE" && -x "$MOUNT" && -x "$PERL" ]]' "$file" \
        && [[ "$(grep -o -e 'remount[^ ]*' <<<"$code")" == 'remount,bind,rw,nosuid,nodev,noexec' ]] && ! grep -q -F -e 'umount' <<<"$code" \
        && lines_come_in_this_order "$child" \
            '    own_namespace="$("$READLINK" -- /proc/self/ns/mnt)" && first_namespace="$("$READLINK" -- /proc/1/ns/mnt)" || { complain "cannot read the mount namespaces: refusing to run"; return 1; }' \
            '    [[ "$own_namespace" != "$first_namespace" ]] || { complain "the sandbox mode runs outside a new mount namespace: refusing to run"; return 1; }' \
            '    refuse_shared_mounts || return 1' \
            '    writable=("${targets[@]}" "$MQUEUE_TARGET")' \
            '    clean "$PERL" -e "$READONLY_PROGRAM" || { complain "cannot make every mount of the sandbox read-only: refusing to run"; return 1; }' \
            '    if [[ -d "$STAGE_DIR" && ! -L "$STAGE_DIR" ]]; then' \
            '        "$MOUNT" -n --bind "$STAGE_DIR" "$STAGE_DIR" || { complain "cannot bind the staging directory in the sandbox: refusing to run"; return 1; }' \
            '        "$MOUNT" -n -o remount,bind,rw,nosuid,nodev,noexec none "$STAGE_DIR" || { complain "cannot make the staging directory writable in the sandbox: refusing to run"; return 1; }' \
            '        writable+=("$STAGE_DIR")' \
            '    "$MOUNT" -n -t mqueue -o nosuid,nodev,noexec mqueue "$MQUEUE_TARGET" || { complain "cannot mount a private mqueue over $MQUEUE_TARGET: refusing to run"; return 1; }' \
            '    require_private_mounts "${writable[@]}" || return 1' \
        && [[ "$(tail -n 3 <<<"$child" | head -n 2)" == $'    require_private_mounts "${writable[@]}" || return 1\n    exec "$ENV_BIN" -i PATH="$FIXED_PATH" "$@"' ]]
}

fetch_feeds_mount_check_is_pinned() {
    local file="$1" check
    check="$(function_text "$file" require_private_mounts)"
    grep -qxF 'readonly MOUNTINFO=/proc/self/mountinfo' "$file" && grep -qxF 'readonly MAX_MOUNTS=8192' "$file" && grep -qxF 'readonly PREFLIGHT_SECONDS=60' "$file" \
        && grep -qxF "readonly MOUNT_LINE_RE='^[^ ]+ [^ ]+ [^ ]+ [^ ]+ ([^ ]+) ([^ ]+) '" "$file" && grep -qxF "readonly SHARED_MOUNT_RE=' (shared|master):'" "$file" \
        && grep -qxF '    mapfile -t -n "$((MAX_MOUNTS + 1))" mount_lines <"$MOUNTINFO" || { complain "cannot read $MOUNTINFO: refusing to run"; return 1; }' "$file" \
        && grep -qxF '    (( ${#mount_lines[@]} > 0 )) || { complain "$MOUNTINFO is empty: refusing to run"; return 1; }' "$file" \
        && grep -qxF '    (( ${#mount_lines[@]} <= MAX_MOUNTS )) || { complain "$MOUNTINFO holds more than $MAX_MOUNTS mounts: refusing to run"; return 1; }' "$file" \
        && lines_come_in_this_order "$check" '    load_mounts || return 1' '        options="${BASH_REMATCH[2]}"' '        if [[ ",$options," == *,ro,* ]]; then' '        elif is_listed "$point" "$@"; then' \
            '            complain "a mount is still writable in the sandbox, refusing to run: $point"' '            return 1' \
            '    (( root_is_readonly == 1 )) || { complain "$MOUNTINFO holds no read-only entry for /: refusing to run"; return 1; }' \
            '        (( count == 1 )) || { complain "the private mount over $target is seen writable $count times, not once: refusing to run"; return 1; }' \
        && lines_come_in_this_order "$(function_text "$file" prepare_directories)" '    new_stage || return 1' '    sandbox_preflight || return 1'
}

fetch_feeds_sandbox_is_pinned() {
    local file="$1"
    grep -qxF 'readonly UNSHARE=/usr/bin/unshare' "$file" && grep -qxF 'readonly MOUNT=/usr/bin/mount' "$file" && grep -qxF 'readonly PERL=/usr/bin/perl' "$file" \
        && grep -qxF 'readonly SANDBOX_TARGETS=(/tmp /var/tmp /dev/shm /run/lock)' "$file" && grep -qxF 'readonly MQUEUE_TARGET=/dev/mqueue' "$file" \
        && grep -qF -e 'size=$SANDBOX_TMPFS_SIZE,nr_inodes=$SANDBOX_TMPFS_INODES,mode=1777,nosuid,nodev,noexec' "$file" \
        && grep -qF -e '"$MOUNT" -n -t mqueue -o nosuid,nodev,noexec mqueue "$MQUEUE_TARGET"' "$file" \
        && grep -qxF '    [[ "$(sandbox_mount_type "$MQUEUE_TARGET")" == mqueue ]] || { complain "$MQUEUE_TARGET is not a private mqueue after the mount: refusing to run"; return 1; }' "$file" \
        && grep -qxF '    sandbox_preflight || return 1' "$file" && fetch_feeds_readonly_call_is_pinned "$file" && fetch_feeds_mount_check_is_pinned "$file" \
        && grep -qxF '[[ "${1:-}" != "$SANDBOX_MODE" ]] || sandbox_child "$@" || exit 1' "$file" \
        && [[ "$(grep -n -m1 -F -e 'sandbox_child "$@"' "$file" | cut -d: -f1)" -lt "$(grep -n -m1 -F -e 'refuse_shared_uid || exit 1' "$file" | cut -d: -f1)" ]] \
        && [[ "$(grep -n -m1 -F -e 'sandbox_child "$@"' "$file" | cut -d: -f1)" -lt "$(grep -n -m1 -F -e 'trap cleanup EXIT' "$file" | cut -d: -f1)" ]]
}

fetch_feeds_intel_is_pinned() {
    local file="$1"
    grep -qxF 'readonly JQ=/usr/bin/jq' "$file" && grep -qxF 'readonly DATE=/usr/bin/date' "$file" \
        && grep -qxF 'readonly FEODO_URL=https://feodotracker.abuse.ch/downloads/ipblocklist.csv' "$file" \
        && grep -qxF 'readonly URLHAUS_KEYED_URL=https://urlhaus-api.abuse.ch/v2/files/exports/@KEY@/recent.csv' "$file" \
        && grep -qxF 'readonly OTX_BASE_URL=https://otx.alienvault.com/api/v1/pulses/subscribed' "$file" \
        && grep -qxF "readonly KEY_RE='^[A-Za-z0-9]{1,128}\$'" "$file" && grep -qxF 'readonly KEY_READ_BYTES=129' "$file" \
        && grep -qxF 'readonly KEY_MODE_REFUSED=$((8#177))' "$file" && grep -qxF 'readonly SECRETS_MODE_REFUSED=$((8#077))' "$file" \
        && grep -qxF 'readonly FEODO_CAP_BYTES=8388608' "$file" && grep -qxF 'readonly URLHAUS_CAP_BYTES=67108864' "$file" && grep -qxF 'readonly OTX_PAGE_CAP_BYTES=8388608' "$file" \
        && grep -qxF 'readonly OTX_DOCUMENT_CAP_BYTES=67108864' "$file" && grep -qxF 'readonly NEXT_CAP_BYTES=2048' "$file" && grep -qxF 'readonly MAX_OTX_PAGES=20' "$file" \
        && grep -qxF 'readonly POLITE_SECONDS=300' "$file" && grep -qxF 'readonly URLHAUS_MAX_TIME_SECONDS=600' "$file" && grep -qxF 'readonly OTX_TOTAL_SECONDS=900' "$file" \
        && grep -qxF '    [[ -x "$JQ" ]] || { complain "$JQ is missing (install the jq package): refusing to run"; return 1; }' "$file" \
        && grep -qxF '    [[ -f "$file" ]] || { complain "$file is not a regular file: refused"; return 1; }' "$file" \
        && grep -qxF '    exec {descriptor}<"$file" || { complain "cannot open $file"; return 1; }' "$file" \
        && grep -qxF '    [[ ! -L "$file" && "$file" -ef "$proc" ]] || { complain "$file is a symlink or is not the file that was opened: refused"; return 1; }' "$file" \
        && grep -qF -e "[[ \"\$kind\" == 'regular file' && \"\$owner\" == \"\$OWNER_UID\" && \"\$links\" == 1 ]] ||" "$file" \
        && grep -qxF '    (( (8#$mode & KEY_MODE_REFUSED) == 0 )) || { complain "$file gives rights to a group or to others, or an execute bit: refused"; return 1; }' "$file" \
        && grep -qxF '    (( size >= 1 && size <= KEY_READ_BYTES )) || { complain "$file is empty or longer than $KEY_READ_BYTES bytes: refused"; return 1; }' "$file" \
        && grep -qxF '    (( ${#text} == size )) || { complain "$file holds a byte the shell cannot keep: refused"; return 1; }' "$file" \
        && grep -qxF '    [[ "$text" != *$'"'"'\n'"'"' ]] || text="${text%$'"'"'\n'"'"'}"' "$file" \
        && grep -qxF '    [[ "$text" =~ $KEY_RE ]] || { complain "$file does not hold exactly one line of 1 to 128 letters and digits: refused"; return 1; }' "$file" \
        && grep -qF -e '(( (8#$secrets_mode & SECRETS_MODE_REFUSED) == 0 ))' "$file" \
        && [[ "$(grep -c -x '    return "$status"' "$file")" -eq 2 ]] && grep -qxF '        say "$label: skipped, $file is absent"' "$file" \
        && ! grep -F 'key_text' "$file" | grep -qvF -e 'key_text=""' -e 'key_text="$text"' -e '${2//@KEY@/$key_text}' -e 'X-OTX-API-KEY: %s"\n'"'"' "$key_text"' \
        && [[ "$(grep -c -e '--config -' "$file")" -eq 1 ]] && grep -qF -e '--output - < <(curl_config "$kind" "$template")' "$file" \
        && [[ "$(grep -c -e 'printf .*url = ' -e 'printf .*X-OTX-API-KEY' "$file")" -eq 2 ]] && ! grep -qE -e '<<<.*key_text' -e 'key_text.*>>?[ ]*"?\$' "$file" \
        && grep -qF -e "if (( redact_errors == 1 )); then" "$file" && [[ "$(grep -c -e 'redact_errors=1' "$file")" -eq 1 ]] \
        && grep -qxF '            (( number <= 2 )) || eval "exec $number>&-"' "$file" \
        && [[ "$(grep -c -e '^        changed=1$' "$file")" -eq 2 ]] && ! grep -qE -e 'reload_vuln.*(feodo|urlhaus|threatfox|otx)' -e 'publish_intel.*changed' "$file" \
        && grep -qxF '    (( age >= 0 && age < POLITE_SECONDS )) || return 1' "$file" && grep -qxF '    touch -d "@$now" -- "$LOCK_DIR/last-$1"' "$file" \
        && grep -qF -e "grep -qxF -- \"\$expected\" <<<\"\$text\" ||" "$file" && grep -qxF 'run_feed fetch_feodo' "$file" && grep -qxF 'run_feed fetch_urlhaus' "$file" && fetch_feeds_threatfox_is_pinned "$file" && grep -qxF 'run_feed fetch_otx' "$file" \
        && grep -qxF "readonly OTX_PAGE_PROGRAM='[limit(2; inputs)] | if length != 1 then error(\"not exactly one JSON value\") elif (.[0] | type) != \"object\" then error(\"not a page object\") elif (.[0] | has(\"next\") | not) then error(\"no next field\") elif .[0].next == null then \"last\" elif .[0].next == \$expected then \"more\" else error(\"unexpected next\") end'" "$file" \
        && grep -qF -e '"$JQ" -ner --arg expected "$expected_next" "$OTX_PAGE_PROGRAM"' "$file" && ! grep -qF -e 'next="$(<' "$file" \
        && grep -qxF '        if [[ "$verdict" == last ]]; then' "$file" \
        && [[ "$(grep -n -m1 -F -e 'expected_next="$OTX_BASE_URL' "$file" | cut -d: -f1)" -lt "$(grep -n -m1 -F -e 'otx_page "$url" "$page_copy"' "$file" | cut -d: -f1)" ]] \
        && grep -qxF '    [[ ! -L "$SECRETS_DIR" ]] || { complain "$SECRETS_DIR must be a root-owned directory with no group or other rights: refused"; return 1; }' "$file" \
        && grep -qxF '    [[ -e "$SECRETS_DIR" || -L "$SECRETS_DIR" ]] || return 2' "$file" \
        && [[ "$(grep -n -m1 -F -e '[[ -e "$SECRETS_DIR" || -L "$SECRETS_DIR" ]] || return 2' "$file" | cut -d: -f1)" -lt "$(grep -n -m1 -F -e '[[ -e "$file" || -L "$file" ]] || return 2' "$file" | cut -d: -f1)" ]] \
        && grep -qxF '    (( remaining > 0 )) || { complain "otx.json: the total deadline of $OTX_TOTAL_SECONDS s has passed"; return 1; }' "$file" \
        && grep -qxF '    printf '"'"'%s'"'"' "$(( remaining < limit ? remaining : limit ))"' "$file" \
        && grep -qxF '        (( total + size + reserve <= OTX_DOCUMENT_CAP_BYTES )) || { complain "otx.json: the joined document would pass $OTX_DOCUMENT_CAP_BYTES bytes: the old file stays"; return 1; }' "$file" \
        && grep -qxF '        elif [[ "$verdict" == more ]]; then' "$file" && grep -qxF '        elif (( page == MAX_OTX_PAGES )); then' "$file" \
        && grep -qxF '    for page in $(seq 1 "$MAX_OTX_PAGES"); do' "$file" \
        && grep -qxF '        expected_next="$OTX_BASE_URL?limit=$OTX_PAGE_LIMIT&modified_since=$since&page=$((page + 1))"' "$file" \
        && grep -qxF '    since="${since//:/%3A}"' "$file" && grep -qxF '    [[ "$since" =~ $OTX_SINCE_RE ]] || { complain "otx.json: the date text is not a plain UTC time: refused"; return 1; }' "$file" \
        && ! grep -qE -e '"\$(next|verdict)"[^=]*(CURL|stage_fetch)' -e 'stage_fetch(_keyed)? "\$(next|verdict)' "$file" \
        && [[ "$(grep -c -e 'stage_fetch_keyed "' "$file")" -eq 3 ]] && grep -qF -e 'refuse_unsafe_destination "$INTEL_DIR/feodo.csv"' "$file" \
        && grep -qxF 'readonly INTEL_DIR="$COMPOSE_DIR/intel-feeds"' "$file"
}

fetch_feeds_threatfox_is_pinned() {
    local file="$1" line previous=0 current
    local pinned=(
        'readonly TAIL=/usr/bin/tail'
        'readonly OD=/usr/bin/od'
        'readonly GZIP=/usr/bin/gzip'
        'readonly THREATFOX_KEYED_URL=https://threatfox-api.abuse.ch/v2/files/exports/@KEY@/full.csv.zip'
        "readonly THREATFOX_HEADER_LINE='# \"first_seen_utc\",\"ioc_id\",\"ioc_value\",\"ioc_type\",\"threat_type\",\"fk_malware\",\"malware_alias\",\"malware_printable\",\"last_seen_utc\",\"confidence_level\",\"is_compromised\",\"reference\",\"tags\",\"anonymous\",\"reporter\"'"
        'readonly ZIP_START_BYTES=4'
        'readonly ZIP_START_HEX=504b0304'
        'readonly ZIP_END_BYTES=22'
        "readonly ZIP_END_RE='^504b05060000000001000100[0-9a-f]{16}0000\$'"
        'readonly THREATFOX_ZIP_CAP_BYTES=67108864'
        'readonly THREATFOX_CAP_BYTES=134217728'
        'readonly THREATFOX_MAX_TIME_SECONDS=600'
        'readonly SMALL_MAX_TIME_SECONDS=300'
        '    start="$("$HEAD" -c "$ZIP_START_BYTES" -- "$file" | hex_text)" || return 1'
        '    end="$("$TAIL" -c "$ZIP_END_BYTES" -- "$file" | hex_text)" || return 1'
        '    [[ "$start" == "$ZIP_START_HEX" && "$end" =~ $ZIP_END_RE ]] || { complain "$label: the download is not a whole zip archive of exactly one member: the old file stays"; return 1; }'
        '    run_capped "$SMALL_MAX_TIME_SECONDS" "$zip_copy" "$own_copy" "$THREATFOX_CAP_BYTES" "$GZIP" -dc || status=1'
        '        if (( size > THREATFOX_CAP_BYTES )); then'
    )
    local ordered=(
        '    polite_skip threatfox && return 0'
        '    load_key_or_skip threatfox.csv "$ABUSECH_KEY_FILE" || status=$?'
        '    refuse_unsafe_destination "$INTEL_DIR/threatfox.csv" && refuse_unsafe_destination "$INTEL_DIR/threatfox.pin" || return 1'
        '    stage_fetch_keyed "$display_url" "$THREATFOX_ZIP_CAP_BYTES" "$THREATFOX_MAX_TIME_SECONDS" "$zip_copy" abusech "$THREATFOX_KEYED_URL" || return 1'
        '    require_status 200 threatfox.csv || return 1'
        '    require_single_member_zip threatfox.csv "$zip_copy" || return 1'
        '    unpack_threatfox "$zip_copy" "$own_copy" || return 1'
        '    require_header_line threatfox.csv "$own_copy" "$THREATFOX_HEADER_LINE" || return 1'
        '    publish_intel threatfox.csv threatfox.pin "$own_copy" || return 1'
        '    stamp_success threatfox'
        'run_feed fetch_urlhaus'
        'run_feed fetch_threatfox'
        'run_feed fetch_otx'
    )
    for line in "${pinned[@]}"; do
        [[ "$(grep -c -xF -e "$line" "$file")" -eq 1 ]] || return 1
    done
    for line in "${ordered[@]}"; do
        [[ "$(grep -c -xF -e "$line" "$file")" -eq 1 ]] || return 1
        current="$(grep -n -xF -e "$line" "$file" | cut -d: -f1)"
        (( current > previous )) || return 1
        previous="$current"
    done
    [[ "$(grep -c -F -e '@KEY@/' "$file")" -eq 5 && "$(grep -c -F -e '"$GZIP" -' "$file")" -eq 2 ]]
}

fetch_feeds_is_pinned() {
    local file="$COMPOSE_DIR/fetch-feeds.sh"
    [[ -f "$file" ]] && ! grep -qE -e 'sh -c' -e ' -k( |$)' -e '--insecure' -e '--max-redirs [1-9]' -e '--location' "$file" \
        && grep -qF -e '--disable' "$file" && grep -qF -e '--proto =https --tlsv1.2 --max-redirs 0' "$file" \
        && grep -qF -e '"$OPENSSL" md5 -binary' "$file" && grep -qF -e 'differs from x-goog-hash' "$file" && grep -qF -e 'no x-goog-hash header' "$file" \
        && grep -qF -e '"$FLOCK" -n' "$file" && grep -qF -e '--reuid="$FETCH_UID"' "$file" && grep -qF -e 'mv -fT' "$file" \
        && [[ "$(grep -c '^readonly [A-Z_]*URL=https://' "$file")" -eq 9 ]] && fetch_feeds_intel_is_pinned "$file" \
        && grep -qF -e '--max-time "$max_time"' "$file" && grep -qF -e '"$TIMEOUT" -s KILL "$seconds" "$UNSHARE" --mount --ipc --propagation private -- "$BASH_BIN" -p "$SELF" "$SANDBOX_MODE" --' "$file" \
        && grep -qF -e '"$SETSID" "$SETPRIV" --reuid="$FETCH_UID"' "$file" && fetch_feeds_sandbox_is_pinned "$file" \
        && grep -qF -e 'ulimit -u "$FETCH_PROCESS_LIMIT" -f "$HEADER_FSIZE_BLOCKS"' "$file" \
        && [[ "$(grep -c -e '--no-new-privs' "$file")" -eq 1 ]] && grep -qxF 'readonly HEADER_CAP_BYTES=4096' "$file" \
        && [[ "$(grep -A1 -xF '    if reap_leaf; then' "$file" | grep -c 'rm -rf --one-file-system -- "$STAGE_DIR"')" -eq 1 ]] \
        && fetch_feeds_cgroup_is_pinned "$file" \
        && [[ "$(grep -F 'STAGE_DIR' "$file" | grep -vF -e 'readonly STAGE_DIR=' -e 'rm -rf --one-file-system -- "$STAGE_DIR"' -e 'install -d -m 0700 -o "$FETCH_UID" -g "$FETCH_UID" "$STAGE_DIR"' -e '--dump-header "$STAGE_DIR/headers"' -e '"$HEAD" -c "$HEADER_CAP_BYTES" "$STAGE_DIR/headers"' \
            -e '    if [[ -d "$STAGE_DIR" && ! -L "$STAGE_DIR" ]]; then' -e '        "$MOUNT" -n --bind "$STAGE_DIR" "$STAGE_DIR" ||' -e '        "$MOUNT" -n -o remount,bind,rw,nosuid,nodev,noexec none "$STAGE_DIR" ||' -e '        writable+=("$STAGE_DIR")' | wc -l)" -eq 0 ]] \
        && [[ "$(grep -c -F -e '"$TIMEOUT" -s KILL "$reader_seconds" "$HEAD" -c' "$file")" -eq 2 ]] \
        && grep -qF -e '3>&- | "$TIMEOUT" -s KILL "$reader_seconds" "$TEE" -p "$DEV_NULL" | "$TIMEOUT" -s KILL "$reader_seconds" "$HEAD" -c "$ERROR_CAP_BYTES" >"$ERROR_FILE"; } 3>&1' "$file" \
        && grep -qxF 'readonly ERROR_CAP_BYTES=4096' "$file" && grep -qF -e '    [[ "${statuses[0]}" -eq 0 && "${statuses[1]}" -eq 0 ]] || { failed=1;' "$file" && grep -qF -e 'reader_seconds=$((seconds + READER_GRACE_SECONDS))' "$file" \
        && grep -qF -e '"$TIMEOUT" -s KILL "$PGREP_SECONDS" "$PGREP" -U' "$file" && grep -qF -e 'clean "$TIMEOUT" -s KILL "$RELOAD_SECONDS" "$RELOAD" vuln <"$DEV_NULL")' "$file" \
        && grep -qxF '        cgroup_kill || true' "$file" \
        && grep -qF -e 'run_capped "$HEADER_TIMEOUT_SECONDS" "$DEV_NULL" "$HEADERS_FILE" "$HEADER_CAP_BYTES" "$HEAD" -c' "$file" \
        && ! grep -qE -e '(^|[^$A-Za-z_-])(cat|head|tail|grep|sed|awk|cmp|od)[^|;&]*\$\{?STAGE_DIR' "$file" && grep -qF -e 'exec {lock_descriptor}>&-' "$file" && grep -qF -e 'refuse_shared_uid || exit 1' "$file" \
        && grep -qF -e "readonly EPSS_LOCATION_RE='^epss_scores-[0-9]{4}-[0-9]{2}-[0-9]{2}\\.csv\\.gz\$'" "$file" \
        && ! grep -qE -e '<[ ]*"?\$\{?STAGE_DIR' -e '(-f|-r|-L|-e) +"?\$\{?STAGE_DIR' <(grep -vxF '    if [[ -d "$STAGE_DIR" && ! -L "$STAGE_DIR" ]]; then' "$file") \
        && [[ "$(grep -n -m1 -F -e 'publish "$own_copy" "$archive"' "$file" | cut -d: -f1)" -lt "$(grep -n -m1 -F -e 'publish "$pin_temp" "$pin"' "$file" | cut -d: -f1)" ]] \
        && ! grep -v -e '^readonly [A-Z_]*URL=' -e '^#' "$file" | grep -q 'https://'
}

vuln_files_are_plain_ascii() {
    local name
    for name in vuln.yaml vuln-pg.yaml vuln-ch.yaml; do
        [[ -f "$CONFIG_DIR/$name" ]] && ! LC_ALL=C grep -q -e '[^ -~]' -e '[!&*|>%@`]' -e '^ *#' "$CONFIG_DIR/$name" || return 1
    done
}

init_makes_the_vuln_secrets_and_feeds_directory() {
    grep -qx 'readonly VULN_UID=61178' "$CH_INIT_FILE" \
        && grep -qF 'vuln_pg_password | vuln_clickhouse_password) printf '"'"'%s:%s'"'"' "$VULN_UID" "$VULN_UID" ;;' "$CH_INIT_FILE" \
        && grep -qF '| sla_clickhouse_password | vuln_pg_password | vuln_clickhouse_password) printf '"'"'400'"'"' ;;' "$CH_INIT_FILE" \
        && grep -qx 'make_copy_file vuln_pg_password pg_service_password' "$CH_INIT_FILE" && grep -qx 'make_copy_file vuln_clickhouse_password clickhouse_events_password' "$CH_INIT_FILE" \
        && grep -qx 'readonly FEEDS_DIR="$COMPOSE_DIR/feeds"' "$CH_INIT_FILE" && grep -qxF 'install -d -m 0755 -o 0 -g 0 "$FEEDS_DIR"' "$CH_INIT_FILE" \
        && grep -qx 'readonly INTEL_DIR="$COMPOSE_DIR/intel-feeds"' "$CH_INIT_FILE" && grep -qxF 'install -d -m 0755 -o 0 -g 0 "$INTEL_DIR"' "$CH_INIT_FILE" \
        && grep -qxF 'if [[ -L "$INTEL_DIR" || (-e "$INTEL_DIR" && ! -d "$INTEL_DIR") ]]; then' "$CH_INIT_FILE" && [[ "$(grep -c 'INTEL_DIR' "$CH_INIT_FILE")" -eq 4 ]] \
        && grep -qxF 'intel-feeds/' "$COMPOSE_DIR/.gitignore" \
        && grep -qxF 'if [[ -L "$FEEDS_DIR" || (-e "$FEEDS_DIR" && ! -d "$FEEDS_DIR") ]]; then' "$CH_INIT_FILE" \
        && [[ "$(grep -c 'FEEDS_DIR' "$CH_INIT_FILE")" -eq 4 ]] && grep -qxF 'feeds/' "$COMPOSE_DIR/.gitignore" && grep -qxF 'secrets/' "$COMPOSE_DIR/.gitignore"
}

build_makes_the_vuln_state_private() {
    grep -qx 'mkdir -p "\$OUT_DIR/vuln-state/inventory"' "$BUILD_FILE" && grep -qx 'chmod 0700 "\$OUT_DIR/vuln-state" "\$OUT_DIR/vuln-state/inventory"' "$BUILD_FILE" \
        && grep -qx 'chmod 0600 "\$OUT_DIR/vuln-state/.keep" "\$OUT_DIR/vuln-state/inventory/.keep"' "$BUILD_FILE" \
        && grep -qx 'COPY --chown=61178:61178 vuln-state/ /var/lib/ostyr-vuln/' "$DOCKERFILE" \
        && grep -qF -- '-p vuln-match --bin ostyr-vuln' "$BUILD_FILE" && grep -qx '!ostyr-vuln' "$DOCKERIGNORE_FILE" && grep -qx '!vuln-state' "$DOCKERIGNORE_FILE"
}

readonly INTEL_UID=61170
readonly INTEL_ROUND_BOUND_SECONDS=1200
readonly INTEL_CRATE_MARGIN_SECONDS=300
readonly INTEL_FEED_WORK_SECONDS=960
readonly INTEL_STOP_GRACE=1500
readonly INTEL_FEEDS_MOUNT='./intel-feeds:/var/lib/ostyr-intel-feeds:ro'
readonly INTEL_FEEDS_FILE="$CONFIG_DIR/intel-feeds.yaml"

intel_load_seconds() {
    local timeout_ms
    timeout_ms="$(sed -n 's/^  timeout_ms: \([0-9]*\)$/\1/p' "$INTEL_FEEDS_FILE")" && [[ "$timeout_ms" =~ ^[0-9]+$ ]] || return 1
    printf '%s' $((INTEL_FEED_WORK_SECONDS + 2 * timeout_ms / MILLIS_PER_SECOND))
}

intel_round_bound() {
    local load_seconds
    load_seconds="$(intel_load_seconds)" || return 1
    [[ "$INTEL_ROUND_BOUND_SECONDS" -ge "$load_seconds" ]] && printf '%s' "$INTEL_ROUND_BOUND_SECONDS"
}

intel_max_age_is_the_round_rule() {
    local interval_seconds round
    interval_seconds="$(setting_number "$CONFIG_DIR/intel.yaml" interval_seconds)" && round="$(intel_round_bound)" || return 1
    [[ "$1" -eq $((interval_seconds + round + INTEL_CRATE_MARGIN_SECONDS)) ]]
}

intel_stop_grace_covers_the_rounds() {
    local grace load_seconds reader_ms store_seconds
    grace="$(stop_grace_seconds intel)" && load_seconds="$(intel_load_seconds)" && store_seconds="$(crate_number intel-feeds/src/limits.rs RETRO_STORE_SECONDS)" || return 1
    reader_ms="$(sed -n 's/^    timeout_ms: \([0-9]*\)$/\1/p' "$INTEL_FEEDS_FILE")"
    [[ "$reader_ms" =~ ^[0-9]+$ && "$grace" == "$INTEL_STOP_GRACE" && "$grace" -ge $((load_seconds + reader_ms / MILLIS_PER_SECOND + store_seconds)) ]]
}

intel_is_hardened() {
    local block
    block="$(named_service intel)"
    consumer_is_hardened intel "$INTEL_UID" 'pg_ca, intel_pg_password, clickhouse_intelload_password, clickhouse_intelread_password' '"/usr/local/bin/ostyr-intel", "/etc/ostyr/intel.yaml"' \
        intelstate:/var/lib/ostyr-intel "$INTEL_FEEDS_MOUNT" \
        && ! service_has_key intel networks && [[ "$(service_items intel sysctls)" == '      - net.ipv4.ip_forward=0' ]] \
        && [[ "$(grep -A1 -x '      postgres:' <<<"$block" | tail -n 1)" == '        condition: service_healthy' ]] \
        && [[ "$(grep -A1 -x '      clickhouse:' <<<"$block" | tail -n 1)" == '        condition: service_healthy' ]] \
        && [[ "$(grep -A1 -x '      chschema:' <<<"$block" | tail -n 1)" == '        condition: service_completed_successfully' ]]
}

intel_memory_is_1g() {
    [[ "$(count_lines 'mem_limit')" -eq 1 && "$(grep -cx '    mem_limit: 1g' <<<"$(named_service intel)")" -eq 1 ]]
}

intel_files_are_pinned() {
    local module_tenant
    module_tenant="$(sed -n 's/^tenant: //p' "$CONFIG_DIR/module.yaml")"
    [[ -n "$module_tenant" && "$module_tenant" == "$(sed -n 's/^readonly EVENTS_TENANT=//p' "$CH_INIT_FILE")" ]] \
        && [[ "$(cat "$CONFIG_DIR/intel.yaml")" == "$(printf '%s\n' 'feeds_file: /etc/ostyr/intel-feeds.yaml' 'audit_file: /var/lib/ostyr-intel/audit.log' 'interval_seconds: 3600' \
            'heartbeat_file: /run/ostyr-heartbeat/intel' 'retro_state_file: /var/lib/ostyr-intel/retro.state')" ]] \
        && [[ "$(cat "$INTEL_FEEDS_FILE")" == "$(printf '%s\n' 'feeds:' \
            '  - name: threatfox' '    format: abuse_ch_threatfox' '    path: /var/lib/ostyr-intel-feeds/threatfox.csv' '    tlp: green' '    ttl_seconds: 604800' \
            '  - name: feodo' '    format: abuse_ch_feodo' '    path: /var/lib/ostyr-intel-feeds/feodo.csv' '    default_confidence: 90' '    tlp: green' '    ttl_seconds: 604800' \
            'clickhouse:' '  url: "https://clickhouse:8443"' '  user: intelload' '  password_file: /run/secrets/clickhouse_intelload_password' '  ca_file: /run/secrets/pg_ca' \
            '  database: ostyr' '  table: iocs' '  dictionary: ioc_trie' '  timeout_ms: 120000' "  tenant: $module_tenant" \
            'retro:' '  reader:' '    url: "https://clickhouse:8443"' '    user: intelread' '    password_file: /run/secrets/clickhouse_intelread_password' '    ca_file: /run/secrets/pg_ca' \
            '    database: ostyr' '    table: iocs' '    dictionary: ioc_trie' '    timeout_ms: 60000' "    tenant: $module_tenant" \
            '  events_database: ostyr' '  events_table: events' '  interval_seconds: 3600' '  window_seconds: 86400' '  pg_settings: /etc/ostyr/intel-pg.yaml')" ]] \
        && [[ "$(cat "$CONFIG_DIR/intel-pg.yaml")" == "$(printf '%s\n' 'host: postgres' 'database: ostyr' 'user: ostyr_service' 'password_file: /run/secrets/intel_pg_password' \
            'ca_file: /run/secrets/pg_ca' 'connect_timeout_secs: 5' 'statement_timeout_secs: 60')" ]]
}

intel_leaves_otx_out() {
    [[ "$(grep -c '^  - name: ' "$INTEL_FEEDS_FILE")" -ge 1 ]] && ! grep -qiE 'otx|alienvault' "$INTEL_FEEDS_FILE"
}

intel_files_are_plain_ascii() {
    local name
    for name in intel.yaml intel-feeds.yaml intel-pg.yaml; do
        [[ -f "$CONFIG_DIR/$name" ]] && ! LC_ALL=C grep -q -e '[^ -~]' -e '[!&*|>%@`#]' "$CONFIG_DIR/$name" || return 1
    done
}

init_makes_the_intel_secrets() {
    local names='    intel_pg_password | clickhouse_intelload_password | clickhouse_intelread_password) printf '
    grep -qx 'readonly INTEL_UID=61170' "$CH_INIT_FILE" && grep -qxF "$names'%s:%s' \"\$INTEL_UID\" \"\$INTEL_UID\" ;;" "$CH_INIT_FILE" \
        && grep -qxF "$names'400' ;;" "$CH_INIT_FILE" && grep -qx 'make_copy_file intel_pg_password pg_service_password' "$CH_INIT_FILE" \
        && [[ "$(grep -c 'intel_pg_password' "$CH_INIT_FILE")" -eq 3 ]]
}

build_makes_the_intel_state_private() {
    grep -qx 'mkdir -p "\$OUT_DIR/intel-state"' "$BUILD_FILE" && grep -qx 'chmod 0700 "\$OUT_DIR/intel-state"' "$BUILD_FILE" \
        && grep -qx 'chmod 0600 "\$OUT_DIR/intel-state/.keep"' "$BUILD_FILE" && grep -qx 'COPY --chown=61170:61170 intel-state/ /var/lib/ostyr-intel/' "$DOCKERFILE" \
        && grep -qF -- '-p intel-feeds --bin ostyr-intel' "$BUILD_FILE" && grep -qx '!ostyr-intel' "$DOCKERIGNORE_FILE" && grep -qx '!intel-state' "$DOCKERIGNORE_FILE"
}

expect "compose.yaml uses only the allowed YAML shapes" shapes_are_allowed
expect "the entrypoint script lines appear once, right after its -ec line" entrypoint_block_in_place
expect "no other compose file or .env is in the project directory" no_other_compose_input
expect "compose.yaml interpolates no variable outside the entrypoint script" no_interpolation
expect "compose.yaml holds only allowlisted characters outside the entrypoint" only_allowlisted_bytes
expect "compose.yaml holds no backslash escape" no_backslash
expect "compose.yaml has no environment entry without a value" no_environment_passthrough
if [[ "$failures" -ne 0 ]]; then
    unknown_shapes | head -n 5 >&2
    printf 'an early check failed: nothing else was checked\n' >&2
    exit 1
fi
expect "the synthetic service is hardened, runs as 61181, joins only default and relay_edge, starts after platform and relay and holds only the CA, its PostgreSQL copy and its ClickHouse password" synthetic_is_hardened
expect "the statuspage service is hardened, runs as 61180, joins only default and waf_status, publishes no port and holds only the CA, its PostgreSQL copy and its ClickHouse password" statuspage_is_hardened
expect "the pinned addresses of the status page, the WAF, the platform and the relay agree with the files that name them" status_networks_are_pinned
expect "the synthetic service files are exactly the shipped ones: module tenant, own password files, location compose, the heartbeat file on its own tmpfs" synthetic_files_are_pinned
expect "the checks file is its golden: two checks, an allowlist of two fixed targets, the public CA, no connect override, no wider kind" synthetic_checks_file_is_pinned
expect "the checks scope is the two probed addresses as /32 and nothing else" synthetic_scope_is_the_probed_addresses_only
expect "the status page files are exactly the shipped ones: one tenant, own password files, no trusted proxy, the heartbeat file on its own tmpfs" statuspage_files_are_pinned
expect "the page checks and locations are the checks and the runner location of the synthetic files" status_page_names_the_checks_and_location_of_the_runner
expect "the status files hold no byte outside printable ASCII, no comment and no YAML tag, anchor, alias or block scalar character" status_files_are_plain_ascii
expect "the public status page is one hosts-only WAF route on its own port 9446 to statuspage:8081 and no route has a path prefix" status_route_is_its_own_port
expect "init.sh hands the synthetic and status page secrets to 61181 and 61180 and makes the two ClickHouse users" init_makes_the_status_secrets
expect "the synthetic ClickHouse user may only INSERT into metric_samples and the status page user only SELECT from it for the module tenant under the reader profile" clickhouse_status_users_are_least_privilege
expect "build.sh, the Dockerfile and .dockerignore ship the two binaries and their private state directories" build_makes_the_status_state_private
expect "the sla service is hardened, runs as 61179, joins no network but default, waits for postgres, clickhouse and chschema and holds only the CA, its PostgreSQL copy and its ClickHouse copy" sla_is_hardened
expect "the sla stop grace period is the store call deadline plus the ClickHouse timeout plus 30 seconds" sla_stop_grace_is_the_call_bound
expect "the sla service files are exactly the shipped ones: module tenant, own password files, user slametrics, the heartbeat file on its own tmpfs" sla_files_are_pinned
expect "the sla report definition is one monthly report of the module tenant over exactly the synthetic check names" sla_reports_name_the_synthetic_checks
expect "the sla files hold no byte outside printable ASCII, no comment and no YAML tag, anchor, alias or block scalar character" sla_files_are_plain_ascii
expect "init.sh hands the sla secrets to 61179, mode 0400, and makes the slametrics ClickHouse user" init_makes_the_sla_secrets
expect "the slametrics ClickHouse user may only SELECT from the four metric tables, each under a tenant filter for the module tenant, with the reader profile" clickhouse_slametrics_user_is_least_privilege
expect "build.sh, the Dockerfile and .dockerignore ship the sla binary and its private state directory" build_makes_the_sla_state_private
expect "the vuln service is hardened, runs as 61178, joins no network but default, holds only the CA and its two password copies and mounts the feeds directory read-only" vuln_is_hardened
expect "the vuln stop grace period is the scan deadline plus the ClickHouse read timeout plus 30 seconds" vuln_stop_grace_is_the_scan_bound
expect "the vuln service files are exactly the shipped ones: module tenant, user events, two pin files, the six releases, statement timeout 60, heartbeat on its own tmpfs" vuln_files_are_pinned
expect "every vuln pin file lies under the read-only feeds mount and no inline sha256 is shipped" vuln_pins_lie_under_the_read_only_feeds_mount
expect "fetch-feeds.sh checks the md5, follows no redirect, takes no -k and no sh -c, runs curl as its own uid, locks, takes its nine keyed or plain URLs as consts, checks and caps the ThreatFox archive, reads its two keys through one checked descriptor and fetches the intel feeds with no SIGHUP" fetch_feeds_is_pinned
expect "the vuln files hold no byte outside printable ASCII, no comment and no YAML tag, anchor, alias or block scalar character" vuln_files_are_plain_ascii
expect "init.sh hands the vuln secrets to 61178, mode 0400, and makes the feeds directory root 0755 and refuses a symlink there" init_makes_the_vuln_secrets_and_feeds_directory
expect "build.sh, the Dockerfile and .dockerignore ship the vuln binary and its private state directory" build_makes_the_vuln_state_private
expect "the intel service is hardened, runs as 61170, joins no network but default, waits for postgres, clickhouse and chschema, holds only the CA and its three passwords and mounts the intel feeds directory read-only" intel_is_hardened
expect "the intel stop grace period is 1500 seconds and covers a feed round and a retro round of the shipped settings" intel_stop_grace_covers_the_rounds
expect "the intel service is capped at 1 GiB of memory and no other service has a memory limit" intel_memory_is_1g
expect "the intel service files are exactly the shipped ones: threatfox then feodo, seven days of life for both, the loader and the reader of the module tenant, the day-long window, heartbeat on its own tmpfs" intel_files_are_pinned
expect "the shipped intel feeds never name otx, by name, format or file: it is fetched, not loaded, until the program caps the stored rows of one feed" intel_leaves_otx_out
expect "the intel files hold no byte outside printable ASCII, no comment and no YAML tag, anchor, alias or block scalar character" intel_files_are_plain_ascii
expect "init.sh hands the three intel secrets to 61170, mode 0400, the PostgreSQL one a copy of the service password" init_makes_the_intel_secrets
expect "build.sh, the Dockerfile and .dockerignore ship the intel binary and its private state directory" build_makes_the_intel_state_private

expect "reload.sh is executable, starts with bash -p and keeps its paths and its time limits" reload_script_is_pinned
expect "reload.sh knows exactly the long-running services whose code takes a SIGHUP, and every other one is named as not reloaded" reload_list_is_what_the_code_reloads
expect "no text sends the SIGHUP of a reload through Docker, but for the listed tests" no_reload_goes_through_docker
expect "the search for a SIGHUP through Docker reads every kind of product text and every quoting" reload_scan_reads_every_text
expect "the stack watch expects exactly the services of compose.yaml that restart unless stopped" watch_expects_every_service
expect "every service of compose.yaml restarts unless stopped, but for the seven one-shots" long_running_services_restart
expect "the four times of the stack watch are 600, 2100, 1800 and 86400, and a service gets more than the start period and its failed checks" watch_times_are_pinned
expect "the stack watch settings ignore nothing and name no CA file and no other key" watch_file_holds_nothing_else
expect "the stack watch tells the disk of Docker's data at twice what ClickHouse keeps, calls it full no lower, and restarts the bus for that very disk" watch_tells_the_data_disk
expect "nats has no health check, no published port and no monitoring page" nats_has_no_health_and_no_door
expect "the unit of the stack watch outlasts the longest run, and stack-watch.sh outwaits the unit" watch_unit_outlasts_a_run
expect "the stack watch does not run while a restore is unfinished, and the three scripts name the same marker" watch_stays_out_of_a_restore
expect "the stack watch units order themselves after nothing and never name Docker" watch_units_wait_for_nothing
expect "the stack watch runs every minute for at most 150 seconds and keeps its state between two runs" watch_runs_every_minute_and_keeps_its_state
expect "stack-watch.sh judges directories and files with the same text as install.sh" watch_judges_files_like_the_installer
expect "backup.sh is executable, starts with bash -p, and keeps its paths, its limits and its settings" backup_script_is_pinned
expect "every volume of compose.yaml is saved by backup.sh or left out by name" backup_knows_every_volume
expect "backup.sh judges directories, files and the clone with the same text as stack-watch.sh" backup_judges_files_like_the_watch
expect "backup.sh keeps the key of the backups to the terminal, with the text and the limits of restore.sh" backup_keeps_the_key_to_the_terminal
expect "backup.sh and feeds-timer.sh install their units with the same text as stack-watch.sh" timer_scripts_agree
expect "the units of the backup and of the feeds give the scripts more time than they may take" unit_limits_leave_the_scripts_theirs
expect "install.sh gives the key first, makes the first backup once the installation is marked, and shows the link last" install_keeps_its_order
expect "the stack watch reads the date of the last backup and of the last feeds where the scripts write it" watch_reads_the_stamps
expect "upgrade.sh pins its limits, its places and one down, and removes nothing by force" upgrade_is_pinned
expect "the README tells one command for an update, and holds every heading and sentence of upgrade.sh that it needs" readme_upgrade_is_one_command
expect "take-images.sh pins the registry, the limits and the files that may differ, forces nothing, and images.digests names the four images" take_images_is_pinned
expect "every lock of the platform is in a place that only root can open, and cargo finds its own in one" locks_are_out_of_reach
expect "the guides copy and install only a stage of the version of the clone, and say who chooses the program" published_stage_is_compared_first
expect "the Windows guide looks at Smart App Control first, copies only a stage of the version of the clone, and has the installer compared before it runs" windows_guide_is_safe
expect "build.sh of the platform ends by naming the build of the agent, which the guide describes" build_names_the_agent
expect "restore.sh is executable, starts with bash -p, keeps its limits, gives tar one constant command and takes the key at the terminal only" restore_script_is_pinned
expect "server-agent.sh keeps its calls, its limits and the shared checks, and gives the agent no release key and no shell" server_agent_is_pinned
expect "the installer of the agent writes no isolation section" agent_installer_writes_no_isolation
expect "the guide removes the agent of the server without the platform's file in /etc/ostyr" server_agent_removal_is_in_the_guide
expect "the relay admits 64 connections from one address" relay_admits_a_house_from_one_address
expect "restore.sh judges files and waits with the text, the lists and the limits of backup.sh and install.sh" restore_copies_agree
expect "the repair of a restore is one bounded transaction of the service role" restore_repair_is_pinned
expect "build.sh builds the stack watch for the host and never into an image" build_makes_the_watch
expect "the compose project is named ostyr, the name the stack watch asks Docker for" test "$(grep -n '^name:' "$COMPOSE_FILE")" = "1:name: ostyr"
expect "no service gets the Docker socket" absent grep -niE 'docker\.sock|/run/docker|/var/run' "$COMPOSE_FILE"

if command -v docker >/dev/null && docker compose version >/dev/null 2>&1; then
    mkdir -p "$COMPOSE_DIR/../../target"
    expect "docker compose config accepts compose.yaml" compose_config_accepts
    expect "the parsed configuration equals the committed projection" parsed_config_passes
else
    printf 'info docker compose is NOT installed on this host: the compose config check was SKIPPED\n'
fi
if command -v shellcheck >/dev/null; then
    expect "shellcheck accepts the scripts" shellcheck --severity=warning "$COMPOSE_DIR/init.sh" "$COMPOSE_DIR/upgrade.sh" "$TESTS_DIR/upgrade-test.sh" "$COMPOSE_DIR/server-agent.sh" "$TESTS_DIR/server-agent-test.sh" "$TESTS_DIR/certs-proof.sh" "$TESTS_DIR/grc-attack-proof.sh" "$TESTS_DIR/hunt-oncall-proof.sh" "$TESTS_DIR/intel-proof.sh" "$TESTS_DIR/status-proof.sh" "$TESTS_DIR/heartbeat-proof.sh" "$TESTS_DIR/bus-heartbeat-proof.sh" "$COMPOSE_DIR/issue-agent.sh" "$COMPOSE_DIR/install.sh" "$COMPOSE_DIR/take-images.sh" "$TESTS_DIR/take-images-test.sh" "$COMPOSE_DIR/stack-watch.sh" "$TESTS_DIR/stack-watch-test.sh" "$COMPOSE_DIR/reload.sh" "$TESTS_DIR/reload-test.sh" "$TESTS_DIR/reload-proof.sh" "$COMPOSE_DIR/fetch-feeds.sh" "$TESTS_DIR/fetch-feeds-test.sh" "$TESTS_DIR/fetch-feeds-static-mutants.sh" "$TESTS_DIR/fetch-feeds-intel-proof.sh" "$TESTS_DIR/fetch-feeds-cgroup-proof.sh" "$TESTS_DIR/fetch-feeds-sandbox-proof.sh" "$TESTS_DIR/fetch-feeds-threatfox-proof.sh" "$COMPOSE_DIR/build.sh" "$COMPOSE_DIR/config/pg-init-service-role.sh" "$COMPOSE_DIR/config/clickhouse-apply.sh" "$COMPOSE_DIR/config/zitadel-init.sh" "$COMPOSE_DIR/config/zitadel-admin.sh" "$TESTS_DIR/zitadel-proof.sh" "$TESTS_DIR/zitadel-attacks.sh" "$TESTS_DIR/zitadel-tarpit.sh" "$TESTS_DIR/zitadel-readback.sh" "$TESTS_DIR/zitadel-enrol-proof.sh" "$TESTS_DIR/zitadel-enrol-inner.sh" "$TESTS_DIR/zitadel-enrol-mutate.sh" "$TESTS_DIR/static-test.sh" "$TESTS_DIR/orders-e2e-proof.sh" "$TESTS_DIR/compose-lab.sh" "$TESTS_DIR/pg-proofs.sh" "$TESTS_DIR/stage-file-test.sh" "$TESTS_DIR/agent-proof.sh" "$TESTS_DIR/clickhouse-proof.sh" "$TESTS_DIR/intel-clickhouse-proof.sh" "$TESTS_DIR/ingest-proof.sh" "$TESTS_DIR/relay-isolation-proof.sh" "$TESTS_DIR/mutation-test.sh" "$TESTS_DIR/issue-agent-test.sh" "$TESTS_DIR/install-test.sh" "$TESTS_DIR/install-proof.sh" "$TESTS_DIR/install-proof-probe.sh" "$TESTS_DIR/zitadel-users.sh" "$TESTS_DIR/zitadel-decoy.sh" "$TESTS_DIR/lab-enrol.sh" "$TESTS_DIR/passkey-login-proof.sh" "$TESTS_DIR/lab-login.sh" "$TESTS_DIR/login-proof.sh" "$TESTS_DIR/module-proof.sh" "$TESTS_DIR/web-proof.sh" "$TESTS_DIR/crowdsec-lab.sh" "$CONFIG_DIR/crowdsec-init.sh" "$CONFIG_DIR/crowdsec-health.sh" "$CONFIG_DIR/waflog-keep.sh" "$TESTS_DIR/spool-attack-proof.sh" "$TESTS_DIR/spool-restart-proof.sh" "$COMPOSE_DIR/backup.sh" "$TESTS_DIR/backup-test.sh" "$TESTS_DIR/backup-key-test.sh" "$COMPOSE_DIR/feeds-timer.sh" "$TESTS_DIR/feeds-timer-test.sh" "$TESTS_DIR/backup-proof.sh" "$COMPOSE_DIR/restore.sh" "$TESTS_DIR/restore-test.sh" "$TESTS_DIR/restore-run-test.sh" "$TESTS_DIR/restore-run-mutants.sh" "$TESTS_DIR/restore-sql-test.sh" "$TESTS_DIR/at-terminal.sh"
else
    printf 'info shellcheck is not installed: skipped\n'
fi

expect "no PostgreSQL port is published" absent grep -e '5432' "$COMPOSE_FILE"
expect "only the WAF entry ports, the relay and passkey enrolment ports are published on every interface, the platform and web on 127.0.0.1 only" entry_ports_are_pinned
expect "the web service mounts exactly its settings directory and its state volume" web_mounts_only_settings_and_state
expect "the platform publishes 127.0.0.1:18443, web 127.0.0.1:19443, the waf 8443, 9443 and 9445, postgres, playbooks and wafapply nothing" each_service_publishes_only_its_port
expect "only the relay publishes 7443; nats and the gateway publish nothing" only_the_relay_publishes_the_agent_port
expect "every service mounts only its own volumes and binds" every_service_mounts_only_its_volumes
expect "only postgres adds capabilities" only_postgres_adds_capabilities
expect "the volume and secret definitions are exactly the expected ones" definitions_are_pinned
expect "the web service is hardened, publishes 127.0.0.1:19443 only and holds three secrets" web_is_hardened
for refused_secret in pg_password pg_service_password pg_server store_key; do
    expect "the web service holds no $refused_secret secret" web_lacks "$refused_secret"
done
expect "the web service runs ostyr-web-ui on its own settings file" web_has 'command: \["/usr/local/bin/ostyr-web-ui", "/etc/ostyr/web-ui.yaml"\]'
expect "the platform trusts the web and WAF addresses only as forwarders, the web UI and passkey enrolment the WAF address only" forwarders_agree_with_addresses
expect "the platform admits 600 requests a minute per address, 30 without a session, and passkey enrolment keeps the default" request_limits_are_the_platforms_only
expect "the module file selects the twenty modules the compose stack serves" grep -qx '  modules: alerts, cases, cmdb, risk, hunts, certificates, oncall, dhcp, compliance, vulnerabilities, remote_shell, posture, status, grc, attack_paths, playbooks, events, commands, sla, metrics' "$CONFIG_DIR/module.yaml"
expect "the module file names the events settings file" grep -qx '  events.settings_file: /etc/ostyr/events-fetch.yaml' "$CONFIG_DIR/module.yaml"
expect "the events settings are the events user over the compose CA and database ostyr" events_settings_are_exact
expect "the events row policy tenant is the module file tenant" test "$(sed -n 's/^readonly EVENTS_TENANT=//p' "$CH_INIT_FILE")" = "$(sed -n 's/^tenant: //p' "$COMPOSE_DIR/config/module.yaml")"
expect "the module file names the metrics settings file" grep -qx '  metrics.fetch_settings: /etc/ostyr/metrics-fetch.yaml' "$CONFIG_DIR/module.yaml"
expect "the metrics settings are the metricsread user over the compose CA and database ostyr, never the sla file" metrics_settings_are_exact
expect "the metricsread password is made for the platform uid, mode 0400, and only the platform mounts it" metricsread_secret_is_private
expect "the metricsread ClickHouse user is read-only on the four metric tables under the module tenant filter" metricsread_user_is_read_only_on_the_metric_tables
expect "the platform holds only the events ClickHouse password" platform_holds_only_the_events_password
expect "the module file names the status page file" grep -qx '  status.page_file: /etc/ostyr/status-page.yaml' "$COMPOSE_DIR/config/module.yaml"
expect "the status page belongs to the module file tenant" test "$(sed -n 's/^tenant: //p' "$COMPOSE_DIR/config/status-page.yaml")" = "$(sed -n 's/^tenant: //p' "$COMPOSE_DIR/config/module.yaml")"
expect "the playbooks service is hardened, runs as 65533 and holds only its password copy and the CA" playbooks_is_hardened
expect "init.sh compares an existing password copy with its source and refuses a difference by name" \
    grep -qF 'cmp -s "$SECRETS_DIR/$name" "$SECRETS_DIR/$source"' "$COMPOSE_DIR/init.sh"
expect "the playbooks service reads the compose tenant" test "$(sed -n 's/^tenant: //p' "$COMPOSE_DIR/config/playbooks.yaml")" = "$(sed -n 's/^tenant: //p' "$COMPOSE_DIR/config/module.yaml")"
expect "the playbooks database settings name its own password file" grep -qx 'password_file: /run/secrets/playbooks_pg_password' "$COMPOSE_DIR/config/playbooks-pg.yaml"
expect "the nats service is hardened, pinned by digest, publishes no port and holds only its three secrets" nats_is_hardened
expect "the gateway service is hardened, runs as 65534 and holds only its five secrets" gateway_is_hardened
expect "the relay service is hardened, runs as 65531 and holds no secret" relay_is_hardened
expect "the gateway, relay and channel settings name the same addresses and ports" agent_path_addresses_agree
expect "the relay joins exactly relay_edge and the internal relay_net it shares with the gateway, and only the synthetic prober joins relay_edge besides it" relay_networks_are_isolated
expect "the gateway files name only its own secrets and state" gateway_files_use_only_its_secrets_and_state
expect "the gateway has no staged command directory and the only mount of its state volume is its own" gateway_has_no_command_directory_and_shares_no_volume
expect "desktop.claim appears only in the GATEWAY and PLATFORM stanzas of the rendered nats.conf, answers limited to one in 10s" nats_claim_subject_only_in_gateway_and_platform
expect "the NATS user gateway publishes events.* only and subscribes to its own inbox" \
    grep -qF 'permissions: { publish: { allow: ["events.*", "$NATS_JS_PREFIX.DIRECT.GET.orders", "$NATS_CLAIM_SUBJECT"] }, subscribe: { allow: ["_INBOX_gateway.>"] } }' "$COMPOSE_DIR/init.sh"
expect "the gateway certificate names DNS:gateway only" grep -qF 'make_leaf gateway_tls ostyr-gateway DNS:gateway "$scratch"' "$CH_INIT_FILE"
expect "init.sh refuses every compose service name as the public host name" \
    grep -qF 'readonly SERVICE_NAMES=(postgres platform web playbooks nats gateway relay clickhouse chschema siem metrics metricalerts detection natsinit certs grc attackpaths hunt oncall zitadel zitadelschema zitadelsetup zitadelinit zitadeladmin passkeyenrol waf wafapply waflogkeep wafownlogkeep crowdsecinit crowdsec synthetic statuspage sla vuln intel)' "$CH_INIT_FILE"
expect "init.sh lists exactly the services of compose.yaml" init_lists_compose_services
expect "init.sh warns by name about a gateway certificate with more names, and changes no file" init_warnings_behave
expect "init.sh warns by name about a gateway certificate with more names" init_warns_on_old_files
expect "the certs service is hardened, runs as 65524 and holds only certificate files by absolute target, never a key, and its own password copy" certs_is_hardened
expect "the certs settings name only the certificate directory, the CA copy, its own password and state, the module file tenant" certs_file_uses_only_its_inputs
expect "init.sh hands the certs password copy to 65524 mode 0400" init_makes_the_certs_secret
expect "the grc service is hardened, runs as 65523, waits for postgres and holds only the CA and its password copy" grc_is_hardened
expect "the attackpaths service is hardened, runs as 65522, waits for postgres and holds only the CA and its password copy" attackpaths_is_hardened
expect "the grc stop grace period is the round bound of its shipped settings plus 30 seconds" grc_stop_grace_is_the_round_bound
expect "the attackpaths stop grace period is the round bound of its shipped settings plus 30 seconds" attackpaths_stop_grace_is_the_round_bound
expect "every compose uid is unique except the 65532 group, new uids lie in 65520 to 65534 and a platform image service without user is platform or web" compose_uids_are_unique_and_in_range
expect "the grc and attack-paths settings files are exactly the shipped ones: own tenant, own password file, state, empty manual evidence" grc_and_attackpaths_settings_are_pinned
expect "the attack-paths tag file is the 82-byte trailer sealing an empty body" attackpaths_tags_file_is_the_sealed_empty_file
expect "the grc and attack-paths files hold no byte outside printable ASCII and no YAML tag, anchor, alias or block scalar character" grc_and_attackpaths_files_are_plain_ascii
expect "init.sh hands the grc and attack-paths password copies to 65523 and 65522 mode 0400" init_makes_the_grc_and_attackpaths_secrets
expect "build.sh and the Dockerfile make the grc and attack-paths state directories private and owned by their uids" build_makes_the_grc_and_attackpaths_state_private
expect "the hunt service is hardened, runs as 65521, waits for postgres, clickhouse and chschema and holds only the CA and its two password copies" hunt_is_hardened
expect "the oncall service is hardened, runs as 65520, waits for postgres and holds only the CA, its password copy and the read-only webhook secret mounted at /run/secrets/oncall-channels/discord" oncall_is_hardened
expect "the oncall notify section ships disabled" oncall_notify_ships_disabled
expect "a notify section that is enabled needs the discord webhook secret entry" oncall_enabled_needs_the_secret
expect "the discord channel file is the fixed target, the tenant and the secret file name, with no token and no secret key" oncall_discord_channel_is_pinned
expect "no webhook secret sits under config" oncall_secret_is_outside_config
expect "init.sh refuses a full webhook URL or a malformed id and token, writes an empty, then the owner's 0400 file owned by 65520, and keeps it when unset" init_handles_the_discord_webhook
expect "the hunt stop grace period is the stop bound of its shipped settings plus 30 seconds" hunt_stop_grace_is_the_stop_bound
expect "the oncall stop grace period is the statement timeout plus 30 seconds" oncall_stop_grace_is_the_statement_bound
expect "the detection stop grace period is the statement timeout plus 30 seconds" detection_stop_grace_is_the_statement_bound
expect "the hunt and oncall settings files are exactly the shipped ones: module tenant, events user, own password files, no stat hunt or intel trigger, the heartbeat file on its own tmpfs" hunt_and_oncall_settings_are_pinned
expect "the hunt ClickHouse deadline covers the largest shipped pack cost.max_seconds plus 5 seconds" hunt_timeout_covers_the_largest_pack_cost
expect "the hunt packs directory holds byte copies of the two shipped ClickHouse example packs and nothing else" hunt_packs_are_the_shipped_examples
expect "the hunt and oncall files hold no byte outside printable ASCII and no YAML tag, anchor, alias or block scalar character" hunt_and_oncall_files_are_plain_ascii
expect "init.sh hands the hunt and oncall password copies to 65521 and 65520 mode 0400" init_makes_the_hunt_and_oncall_secrets
expect "build.sh and the Dockerfile make the hunt and oncall state directories private and owned by their uids" build_makes_the_hunt_and_oncall_state_private
expect "the platform image takes prlimit from a first Debian stage pinned by digest, with no RUN, ADD or package manager" platform_image_debian_stage_is_pinned
expect "the platform image copies /usr/bin/prlimit and libsmartcols.so.1 from that stage and nothing else" platform_image_ships_prlimit
expect "the prlimit copies carry no --chown or --chmod, so root owns them and the service uids cannot write them" platform_image_prlimit_copies_keep_root_ownership
expect "the siem service is hardened, runs as 65529 and holds only the CA and its two passwords" siem_is_hardened
expect "the metrics service is hardened, runs as 65528 and holds only the CA, its two passwords and its database password copy" metrics_is_hardened
expect "metrics reads the CMDB with a database password copy it owns and never waits for postgres" metrics_cmdb_is_wired
expect "the metricalerts service is hardened, runs as 65527 and holds only the CA and its two password copies" metricalerts_is_hardened
expect "the detection service is hardened, runs as 65526 and holds only the CA, its password copy and its NATS password" detection_is_hardened
expect "the natsinit service is hardened, runs as 65525 and holds only the CA and its admin password copy" natsinit_is_hardened
expect "siem, metrics, detection and gateway start only after natsinit completed successfully" services_wait_for_natsinit
expect "siem starts only after chschema completed successfully" siem_waits_for_chschema
expect "the natsinit script reads the password from the secret file, never changes or deletes, and compares every field" natsinit_script_is_pinned
expect "init.sh makes the natsinit password copy for 65525" init_makes_the_natsinit_secret
expect "the detection settings file names only its own secrets and state directory" detection_file_uses_only_its_secrets
expect "the detection settings file names its own NATS user, durable and the postgres sink" detection_file_uses_its_own_nats_user
expect "the detection mapping is a byte copy of the ECS mapping and the rules hold the correlation" detection_mapping_is_the_ecs_mapping
expect "no exceptions file is shipped and no detection file names one" detection_has_no_exceptions
expect "every healthcheck is a one-line CMD list of an absolute program, and none is a shell" healthchecks_start_no_shell
expect "postgres, clickhouse, zitadel, the two log holders and crowdsec are probed every 5 s in their first 300 s, then every 30 s with three retries, and every other check every 30 s" fast_services_share_one_rhythm
expect "the crowdsec health script is executable: its healthcheck starts it by its own name" crowdsec_health_is_executable
expect "every service has its container log capped at three files of 10 MB" every_service_log_is_capped
expect "siem, metrics and the gateway log at info, and no other service sets the level" chatty_services_log_at_info
expect "hunt starts only after platform is healthy" hunt_waits_for_platform
expect "ostyr-netdev-sync is built, copied, admitted in the build context and in the platform image" netdev_sync_is_in_the_image
expect "every step of install.sh has its words in the table of causes, and no other name has" installer_steps_have_words
expect "every README heading that install.sh and stack-watch.sh name exists" installer_headings_exist
expect "the README tells what a way back costs before its first step, and starts an upgrade with a backup that was opened" readme_tells_the_loss_first
expect "a failure of init.sh or take-images.sh in the block of Upgrade starts no container" readme_upgrade_stops_at_a_failure
expect "the four lines of Upgrade that update the clone end on the last release from deploy/compose, and keep a changed setting" readme_upgrade_finds_the_release
expect "the block of the first update brings the script of the last release, only where the version has none, and stops at a failure" readme_first_update_brings_one_file
expect "the minutes of the administrator link are written from LINK_TTL_MINUTES" installer_minutes_are_the_constant
expect "the menu of the web interface hides exactly the pages whose module is off" menu_agrees_with_modules
expect "the thirty-nine rules that fold repeats have the keys and the windows named here" detection_dedupes_are_the_thirty_nine_named
expect "only the ten rules named here fold for longer than an hour" only_ten_folds_last_a_day
expect "each system of the vulnerability feeds has its row in the shipped table of end dates, which the settings of vuln name" each_judged_system_has_its_end_date
expect "the detection rules are the forty-three named ones, forty-one of them grouped, and none is a demonstration" detection_has_the_named_rules
expect "every service is either in the closed list of its form in the rule of a refused setting, or named here as one that has no such line" refused_setting_names_every_service
expect "the playbook of the first alert names its rule" first_alert_plays_the_playbook
expect "init.sh hands the detection secrets to 65526 and copies the service password" init_makes_the_detection_secrets
expect "every binary a compose command starts is in the image COPY line and both build lists" every_command_binary_is_in_the_image
expect "the platform image copies ostyr-healthcheck on its own root-owned COPY line, build.sh builds it and the build context admits it, and the image runs nothing" platform_image_ships_the_healthcheck
expect "the twelve round services carry the exact heartbeat tmpfs of their own uid, the exec-form file-age healthcheck with a max age no lower than the shipped-settings bound and the exact tail, and the heartbeat setting" heartbeat_services_are_pinned
expect "each of the fourteen services that wait at start for a migration or a first feed round has the one start period, and no start period is longer" migrating_services_share_one_start_period
expect "the heartbeat directory is named by exactly one tmpfs and one healthcheck of each round, bus and gateway service, in no secret, bind, volume or other tmpfs" heartbeat_directory_is_named_only_there
expect "no service depends on a round service with a heartbeat healthcheck" nobody_depends_on_a_heartbeat_service
expect "the five bus and gateway services carry the exact heartbeat tmpfs of their own uid, the exec-form file-age healthcheck with a max age and start period no lower than the shipped-settings bounds, and the heartbeat setting in the right file or argument" bus_services_are_pinned
expect "no service depends on a bus or gateway service with a service_healthy condition" nobody_depends_on_a_bus_service_healthy
expect "platform, web and passkeyenrol run the https probe on their own loopback port with server name platform, the public CA secret as the only trust input, the exact mount lists, the exact deadline and healthcheck tail" https_services_are_pinned
expect "the waf runs a tcp probe on its own loopback port with the exact deadline and healthcheck tail" waf_probe_is_pinned
expect "only hunt waits for an https service or the waf with a service_healthy condition, and only for platform" only_hunt_waits_for_an_https_service_healthy
expect "the waf image copies ostyr-healthcheck on its own root-owned COPY line and build.sh stages it 0755" waf_image_ships_the_probe
expect "build.sh makes every staged binary 0755 whatever the umask and the mode cargo left" build_makes_the_binaries_executable
expect "build.sh makes the detection state directories 0700 and their files 0600 whatever the umask" build_makes_the_detection_state_private
expect "build.sh puts an empty account store, mode 0600, in the state image directory (the Zitadel login refuses a start without it)" build_makes_the_empty_account_store
expect "the ingest settings files name only their own secrets and state directory" ingest_files_use_only_their_secrets
expect "the relay spool is a kernel-capped tmpfs, read-write for the relay only, read-only for metrics, and both settings files agree on its directory and the relay name" relay_spool_is_capped_and_agrees
expect "the ingest settings files name their own ClickHouse and NATS users" ingest_files_use_their_own_clickhouse_user
expect "the NATS consumer accounts are scoped to one durable each and have no create or purge subject" nats_consumer_accounts_are_scoped
expect "the nats.conf written by the real init.sh equals the committed golden file" nats_conf_matches_golden
expect "init.sh refuses an existing nats.conf that is not its own rendering, by name" nats_init_refuses_other_conf
expect "the platform NATS password is mounted only into the platform service and init.sh makes it" nats_platform_password_is_platform_only
expect "the routine public key derivation matches RFC 8032 vectors 1 to 3 and takes the seed from the checked text" routine_derivation_matches_rfc8032
expect "a routine public key derivation failure stops the real init.sh before any routine file is linked" routine_derivation_failure_stops_init
expect "the real init.sh makes the six seeds and the keys file once and refuses every altered, missing or foreign one, untouched, with the advice of its cause" routine_pair_is_checked_on_rerun
expect "an upgrade from 7 or 19 lines keeps every old row and seed, adds the missing ones, names only the ids it made and changes nothing on the next run" routine_upgrade_is_checked
expect "a set of command files with one missing is refused by a message whose two ways work: the files of the backup, or the seven files removed, the platform recreated and new bundles" command_recovery_message_works
expect "a command file with a wrong owner or mode is refused with the two commands that mend it, and nothing is made again" command_mend_text_works
expect "init.sh, issue-agent.sh and both installers hold the same six keys" command_tables_agree
expect "the scan, deploy and shell seeds reach no service, and the update and policy seeds the platform only" command_seeds_reach_the_platform_only
expect "each key id of the module file is the one the real init.sh writes for the seed mounted beside it" command_key_ids_are_those_init_writes
expect "the package store is mounted read-only in the gateway alone, where its settings look for it" package_store_is_wired
expect "init.sh makes the package store root 0755, refuses a link or a file there and keeps what it holds" init_makes_the_package_store
expect "the approval files are the shipped ones: from critical on, the tenant of the module file, one example without a class, no policy" approval_files_are_exact
expect "backup.sh asks for the command keys init.sh makes" backup_asks_for_the_keys_of_init
expect "backup.sh says that the packages are not saved" backup_names_the_packages
expect "the upgrade of the README recreates every service that stays up and mounts one file of config" upgrade_recreates_single_files
expect "the routine seed and keys file reach only the platform and the module file and NATS settings name them" routine_pair_wiring_is_exact
expect "natsinit refuses a stored stream that drifts on any field, creates orders with every flag, and changes nothing" natsinit_checks_every_stream_field
if [[ "${STATIC_TEST_SKIP_PLANTED:-0}" == 1 ]]; then
    printf 'skipped init.sh refuses a planted password file (STATIC_TEST_SKIP_PLANTED=1)\n'
else
    expect "init.sh refuses a planted password file whose text is not the generated format, by name, and renders nothing" init_refuses_planted_secrets
fi
expect "make_nats_conf and make_clickhouse_users render from the text check_base64_text checked, never a second read" init_renders_from_checked_text
expect "mark-nats-passwords.sh refuses a password that is not the generated format" mark_refuses_planted_password
expect "the clickhouse service is hardened, pinned by digest, publishes no port and holds only its four secrets" clickhouse_is_hardened
expect "the chschema service is hardened, runs as 65530 and holds only the CA and its password" chschema_is_hardened
expect "both ClickHouse services use one pinned image" clickhouse_one_image
expect "ClickHouse serves HTTPS 8443 and one loopback TLS port only, with its own certificate and users file" clickhouse_serves_https_only
expect "ClickHouse listens for the dictionary on 127.0.0.1 port 9440 with TLS and nowhere else" clickhouse_dictionary_listener_is_loopback
expect "the ClickHouse client checks the certificate chain against the compose CA only" clickhouse_client_verifies_the_chain
expect "the ClickHouse remote_url_allow_hosts list names its own loopback TLS port only" clickhouse_allow_list_is_loopback
expect "ClickHouse masks the searched text of the events page in every query it logs or lists" clickhouse_masks_the_searched_text
expect "the ClickHouse settings file is byte for byte tests/expected/clickhouse-config.xml" clickhouse_config_is_golden
render_clickhouse_users
expect "every rendered ClickHouse user has its pinned profile" rendered_profiles_are_pinned
expect "the rendered users file holds the twelve named users and three profiles only" rendered_users_are_the_twelve
expect "the rendered intelload user is exactly the feed loader: its indicator tables and dictionary, nothing on events" rendered_intelload_is_exact
expect "the rendered intelread user is exactly the match reader: events of the module tenant, the indicators, the dictionary" rendered_intelread_is_exact
expect "the rendered ostyr_dict user has no password, two loopback addresses, readonly 1 and the indicator table only" rendered_ostyr_dict_is_exact
expect "the two intel passwords are made for uid 61170 with mode 0400, each its own and the one its user is checked against" rendered_intel_passwords_are_private
expect "a second init.sh run changes no secret and a users file without the intel users is refused and kept" rendered_users_rerun_is_checked
expect "ClickHouse bounds its memory and keeps free disk space" clickhouse_is_bounded
expect "compose never lowers max_partitions_per_insert_block, which siem-ingest PARTITION_CHUNK relies on" absent grep -n max_partitions_per_insert_block "$CH_CONFIG_FILE" "$CH_INIT_FILE" "$CH_SCHEMA_FILE" "$COMPOSE_FILE"
expect "ClickHouse has no default user, eleven hashed users on the compose subnet, one loopback user without a password and a readonly=2 reader" clickhouse_users_are_least_privilege
expect "the ClickHouse schema file creates every object with IF NOT EXISTS" clickhouse_schema_is_idempotent
expect "the ClickHouse materialised views run as schema, so the metrics writer needs no SELECT" clickhouse_views_run_as_schema
expect "ClickHouse answers only POST / and GET /ping, no web page" clickhouse_serves_no_web_page
expect "the chschema script sets the deduplication window and the two merge settings of events, each with its value" clickhouse_apply_names_the_events_settings
expect "chschema stops, naming the setting, when a setting of events is missing, different or refused" clickhouse_apply_stops_on_a_setting
expect "init.sh refuses a users file that differs from the rendered one" clickhouse_init_refuses_other_users
expect "the chschema service keeps its data and log directories on tmpfs" chschema_has '^      - /var/lib/clickhouse$'
expect "the ClickHouse certificate names DNS:clickhouse only" grep -qF 'make_leaf clickhouse_server clickhouse DNS:clickhouse "$scratch"' "$COMPOSE_DIR/init.sh"
expect "compose.yaml never names the agent CA key" absent grep -F 'agent_ca.key' "$COMPOSE_FILE"
expect "init.sh keeps the agent CA key in the TLS set, root 0600, with pathlen 0 on the CA" grep -qF 'stage_file agent_ca.key 0600 root:root' "$CH_INIT_FILE"
if [[ "${STATIC_TEST_SKIP_PLANTED:-0}" == 1 ]]; then
    printf 'skipped the behaviour checks of the scripts (STATIC_TEST_SKIP_PLANTED=1)\n'
else
    expect "issue-agent.sh and init.sh pass their behaviour checks (bundle, refusals, old stack)" "$TESTS_DIR/issue-agent-test.sh"
    expect "stack-watch.sh passes its behaviour checks (units, refusals, results, rerun)" "$TESTS_DIR/stack-watch-test.sh"
    expect "reload.sh passes its behaviour checks (names, states, process id, cgroup, silent Docker, changed state)" "$TESTS_DIR/reload-test.sh"
    if [[ "$(id -u)" -eq 0 ]] && command -v age >/dev/null && systemd-detect-virt --quiet --vm; then
        expect "backup.sh passes its behaviour checks (order, failures, pause, signals, space, refusals)" "$TESTS_DIR/backup-test.sh"
    else
        printf 'skipped backup.sh behaviour checks: tests/backup-test.sh runs as root in a lab VM with age only\n'
    fi
    if [[ "$(id -u)" -eq 0 ]] && systemd-detect-virt --quiet --vm; then
        expect "take-images.sh passes its behaviour checks (file, commits, pulls, power cuts, links, words)" "$TESTS_DIR/take-images-test.sh"
    else
        printf 'skipped take-images.sh behaviour checks: tests/take-images-test.sh runs as root in a lab VM only\n'
    fi
    if [[ "$(id -u)" -eq 0 ]] && command -v age >/dev/null && python3 -c 'import pexpect' 2>/dev/null && systemd-detect-virt --quiet --vm; then
        expect "install.sh passes its behaviour checks (host grammar, steps, bootstrap, rerun, failures)" "$TESTS_DIR/install-test.sh" "$TESTS_DIR/install-proof.sh"
        expect "backup.sh passes its behaviour checks (key at the terminal, first backup, timer)" "$TESTS_DIR/backup-key-test.sh"
        expect "feeds-timer.sh passes its behaviour checks (units, refusals, first run, rerun)" "$TESTS_DIR/feeds-timer-test.sh"
        expect "restore.sh --check passes its behaviour checks (key, paste, signals, damage, hostile archives, nothing written)" "$TESTS_DIR/restore-test.sh"
        expect "upgrade.sh passes its behaviour checks (order, failures, kills, changes, state, locks, signals, words)" "$TESTS_DIR/upgrade-test.sh"
        expect "restore.sh passes its behaviour checks (refusals, order of the calls, failures, start, discard)" "$TESTS_DIR/restore-run-test.sh"
        expect "server-agent.sh passes its behaviour checks (names, refusals, order, failures, store, lock)" "$TESTS_DIR/server-agent-test.sh"
    else
        printf 'skipped install.sh, restore.sh, feeds-timer.sh, server-agent.sh and backup key behaviour checks: their tests run as root in a lab VM with age and python3-pexpect only\n'
    fi
fi
expect "install-proof.sh reads the administrator back before and after the enrolment, in that order, and exits non-zero unless it is active with no method, then exactly one passkey" proof_reads_the_administrator_back
expect "install-proof.sh exits non-zero unless a used, a superseded and a wrong-tenant link are refused and the newest link starts" proof_asserts_statuses
expect "install-proof.sh exits non-zero unless the inspect, log, volume and compose directory scans can see text, find no enrolment code, and the lockout policy is the expected one" proof_asserts_leaks_and_policy
expect "install-proof.sh never expands an enrolment link or its code as an argument of an external command" proof_keeps_secrets_off_argv
expect "init.sh bounds the JetStream file store" grep -qF 'max_file_store: $NATS_MAX_FILE_STORE' "$COMPOSE_DIR/init.sh"
expect "the web address is pinned to that address" web_has 'ipv4_address: 172.29.63.10$'
expect "web-ui.yaml serves TLS and verifies the API against the CA" web_yaml_serves_tls_and_verifies_api
expect "every image is pinned by digest or built locally" images_are_pinned
expect "every service is read-only, drops capabilities and sets no-new-privileges" all_services_hardened
expect "no YAML file has a comment" absent grep -n '#' "$COMPOSE_FILE" "$COMPOSE_DIR"/config/*.yaml "$COMPOSE_DIR"/config/relay/*.yaml
expect "pg_hba accepts hostssl only" absent grep -E '^host ' "$COMPOSE_DIR/config/pg_hba.conf"
expect "the only local pg_hba line is the in-container socket" test "$(grep -c '^local ' "$COMPOSE_DIR/config/pg_hba.conf")" -eq 1
expect "the zitadel schema, setup and server services are pinned, hardened and hold only their own secrets and mounts" zitadel_services_are_pinned
expect "the zitadelinit service is hardened, on zitadel_net only, and mounts only its script, provisioning file and two directories" zitadelinit_is_pinned
expect "the waf service is hardened: uid 61183, read-only, no capability, one volume, the XDG directories on a private tmpfs, no secret, the two entry ports" waf_is_hardened
expect "the wafapply service is hardened: uid 61183, 150 second grace, the routes read-only, no port, no secret" wafapply_is_hardened
expect "the waf joins waf_edge and the internal waf_api, waf_web and waf_passkey only, wafapply the internal waf_ctl alone, nothing else joins them, ip_forward is 0 in all four" waf_networks_are_isolated
expect "zitadel_net holds only platform, zitadel and zitadelinit, zitadel_pg only postgres and the zitadel services, both internal" zitadel_networks_are_isolated
expect "only zitadelsetup and zitadelinit mount the instance key directory, and only platform mounts the login token" zitadel_key_directory_is_mounted_only_by_setup_and_init
expect "the zitadel authorisation override is the shipped list with only IAM_LOGIN_CLIENT cut to four session permissions" zitadel_authz_override_is_the_shipped_list_but_one_role
expect "the zitadel runtime and steps files pin the domain, TLS, tarpit off, no first password and the key paths" zitadel_runtime_pins
expect "the zitadel provisioning file names exactly the five core-auth roles" zitadel_provisioning_names_the_five_roles
expect "the zitadelinit script keeps the key, the token and the bodies out of argv and removes the key copy" zitadelinit_script_keeps_secrets_out_of_argv
expect "the zitadelinit script refuses unknown keys and roles, live disagreement, and forces the login policy" zitadelinit_script_refuses_what_it_does_not_know
expect "the zitadelinit script validates before its first write, stages its three outputs, and gives the decoy no password and no TOTP" zitadelinit_validates_before_writing
expect "the zitadelinit validation refuses a missing final newline, two role words, a bad or reserved tenant, and passes the real file" zitadelinit_validation_runs
expect "the zitadeladmin service is in the admin profile only, hardened, on zitadel_net only, and mounts its script, the machine key file read-only, the settings read-only and its work directory" zitadeladmin_is_pinned
expect "the zitadeladmin script keeps the bodies out of argv, sets no password and no TOTP, writes pending before the user and finished last with the user id" zitadeladmin_script_keeps_secrets_out_of_argv
expect "the zitadeladmin script cuts a long or non-printable message with an omitted-byte count" zitadeladmin_cuts_what_it_prints
expect "the zitadeladmin token helpers are byte-identical to the zitadelinit ones" zitadeladmin_helpers_are_the_init_ones
expect "the zitadeladmin ids and TOTP secret are tested as whole values (a second line is refused) at every call site" zitadeladmin_checks_whole_values
expect "the zitadeladmin call names a request that got no answer" zitadeladmin_names_a_dead_connection
expect "a new enrolment token that zitadel shows late is read again ten times, a second apart, before the failure" enrol_token_read_back_waits
expect "no compose file line names the enrolment token, only zitadelinit (read-write) and passkeyenrol (read-only) bind zitadel-passkey, only zitadelinit binds passkey-rp, and only zitadelsetup and zitadelinit bind the key directory" zitadel_enrol_token_is_mounted_by_nobody
expect "the passkeyenrol service is hardened, in the passkey profile, on passkey_pg, zitadel_net and the internal waf_passkey only, publishes nothing and trusts the WAF address alone" passkeyenrol_is_hardened
expect "zitadelinit sets the tenant organisation login policy to passkey-only, writing nothing when it already is, and refuses a live factor list" org_login_policy_behaves
expect "the oidc file names the mfa amr, the platform file the relying party of the one passkey-rp read, web-ui the passkey login and the module file no webauthn" passkey_login_files_agree
expect "zitadelinit reads the relying party file and writes the token, ids and settings of the enrolment service as designed (loaded functions, planted files)" passkey_scripts_behave
expect "init.sh renders the relying party file and the store key once, refuses another host and an IPv4 host that has a leftover" init_renders_the_passkey_files
expect "the zitadelinit script turns on permissionCheckV2 in the feature PUT and reads it back, refusing by name when it did not stick" zitadelinit_sets_permission_check_v2
expect "the zitadelinit script provisions the enrolment user, role, token and pins as written (checks before any write, token off argv and out of the settings directory, expiry read back)" zitadelinit_provisions_the_enrolment_user
expect "the WAF bootstrap file is exactly the pinned Caddy admin socket configuration with persistence off" bootstrap_is_pinned
expect "the WAF image builds the pinned Caddy from source, holds ostyr-waf, the bootstrap file and private directories for uid 61183 only, and the platform image holds none of it" waf_image_is_pinned
expect "the shared Caddy build source pins its environment, versions, go.sum and Go toolchain row, and holds no other file" caddy_build_is_pinned
expect "the go line of the Caddy go.mod names the pinned Go toolchain, once" caddy_go_line_is_pinned
expect "the Caddy go.mod replaces no module" caddy_go_mod_replaces_nothing
expect "the committed caddy list-modules output is the pinned one and holds the CrowdSec bouncer and AppSec modules (layer4 is a named residual)" caddy_modules_listed
expect "build.sh refuses a Go toolchain whose SHA-256 differs from the pins.tsv row, names and deletes the file" fetch_go_enforces_the_pinned_digest
expect "build.sh makes the WAF state directories 0700 and bootstrap.json 0644 under umask 022 and 077 (the real staging function run in scratch)" waf_state_dirs_are_private
expect "the real init.sh writes secrets/waf with the golden routes and settings, a P-256 front certificate for the host alone, exact owners, modes and links, and refuses each deviation" waf_files_match_golden
expect "the uid pin admits the waf group at 61183 and nothing else in 60706 to 61183" uid_pin_handles_the_waf_range
expect "every file the CrowdSec image copies into /etc/crowdsec gets an explicit chmod 0644 after the last COPY (the legacy builder has no --chmod), so a build under umask 077 keeps the configs readable" crowdsec_copies_have_a_mode
expect "the CrowdSec image is pinned: Ubuntu digest, package and hub index digests, no package source, no console, hub baseline and data manifest checked at build" crowdsec_image_is_pinned
expect "the per-source connection cap is one forward-hook table at priority -10 for exactly the published WAF ports and the waf_edge subnet, 8 per IPv4 source and per IPv6 /64, a rate-limited log and an RST, installed as a copy and bound to the Docker start by a drop-in whose ExecStartPre loads it, by install.sh before any other step" waf_conncap_is_pinned
expect "the CrowdSec configuration is offline: no online client, no console, no hub update at start, Prometheus off, stdout, LAPI and AppSec on 172.29.75.11, no decisions" crowdsec_offline
expect "the uid pin admits 61150 to 61181 for the listed names at their own uid only, each uid once, and refuses 61149, 61182 and every other uid" uid_pin_handles_the_new_block
expect "the crowdsec service is hardened: uid 61182, read-only, no capability, one subpath volume, the healthcheck pinned, no port, no secret, no environment" crowdsec_is_hardened
expect "the crowdsecinit one-shot is hardened: uid 61182, no network, its script and the whole state volume only, no restart" crowdsecinit_is_hardened
expect "the crowdsec service joins waf_cs alone, waf_cs is internal and holds only the waf and crowdsec, nothing is published" crowdsec_network_is_isolated
expect "the bouncer key reaches the waf through one read-only subpath mount, wafapply holds a stand-in file, no variable names a key" bouncer_key_mounts
expect "the AppSec mode is a bind-mounted file: detection (allow) ships, the blocking file differs by the remediation only, ostyr/mode is the last AppSec config" crowdsec_mode_files_are_pinned
expect "the crowdsec init and health scripts are pinned: key under umask 0277 into a file, nothing printed, a missing bouncer is refused" crowdsec_scripts_are_pinned
expect "the waflogkeep holder is hardened: uid 61183, no network, its script and the waflog volume only, healthy once the log exists, the script creates the log under umask 0137 and holds the volume" waflogkeep_is_hardened
expect "the waflog volume reaches exactly the waf, the waflogkeep holder and the crowdsec service, the waf container log is capped, crowdsec holds one extra group" waflog_is_pinned
expect "the CrowdSec image holds the Caddy acquisition for the WAF log path and the non-syslog parser, installs no whitelist, and its hub baseline is the compose one" crowdsec_reads_the_access_log
expect "the CrowdSec uid 61182 joins the 60706 to 61183 range for crowdsec and crowdsecinit only and is the only uid of the image" crowdsec_uid_pinned
expect "init.sh makes the zitadel certificate, masterkey, database password, database file and placeholders" zitadel_init_secrets_are_made
expect "the zitadel PostgreSQL role has no privilege, a connection limit, its own database and one hba line on its own network" zitadel_postgres_role_is_least_privilege
expect "PostgreSQL max_connections is 200, once, above the sum of every client budget (the table names every client of compose.yaml, the platform and zitadel rows are read from their files)" postgres_connections_are_sized
expect "pg_hba admits one role on one database" test "$(grep -c '^hostssl ostyr ostyr_service all scram-sha-256$' "$COMPOSE_DIR/config/pg_hba.conf")" -eq 1
expect "the platform does not log in as the superuser" absent grep -e 'user: postgres' -e 'pg_password' "$COMPOSE_DIR/config/pg.yaml"
expect "no image is named by a tag alone in the README" absent grep -E 'busybox( |$)' "$COMPOSE_DIR/README.md"
expect "secrets are ignored by Git" grep -qx 'secrets/' "$COMPOSE_DIR/.gitignore"
expect "no secret is written in an environment value" absent grep -E '^      [A-Z_]*(PASSWORD|KEY):' "$COMPOSE_FILE"
if ! compgen -e STATIC_TEST_ >/dev/null; then
    expect "the proof scripts follow the files they check (mutation-test.sh drift)" "$TESTS_DIR/mutation-test.sh" drift
fi

if [[ "$failures" -ne 0 ]]; then
    printf '%s check(s) failed\n' "$failures" >&2
    exit 1
fi
printf 'all checks passed\n'
