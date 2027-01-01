"""Usage: python3 -I make-mutants.py <compose.yaml> <output-dir> [file-prefix]

Writes one mutated copy of compose.yaml per attack on the published ports, the network mode and the web mounts, named <prefix><name>.yaml.
"""
import os
import re
import sys

PLATFORM_PORT = '    ports:\n      - "127.0.0.1:18443:8443"\n'
WEB_SECRETS = "    secrets: [pg_ca, api_tls_key, api_tls_cert]\n"
WEB_VOLUMES = "      - webstate:/var/lib/ostyr\n"
PG_HBA_VOLUME = "      - ./config/pg_hba.conf:/etc/postgresql/pg_hba.conf:ro\n"
WEB_SECOPT = '    security_opt: ["no-new-privileges:true"]\n'
PG_CAPS = "    cap_add: [CHOWN, DAC_OVERRIDE, FOWNER, SETUID, SETGID]\n"
PG_SECRETS = "    secrets: [pg_password, pg_service_password, pg_server_key, pg_server_cert, pg_ca, zitadel_db_password]\n"
PLATFORM_COMMAND = '    command: ["/usr/local/bin/ostyr-platform", "/etc/ostyr/module.yaml"]\n'
PG_MAX_CONNECTIONS = "      - -c\n      - max_connections=200\n"
PG_ENV = "      POSTGRES_PASSWORD_FILE: /run/secrets/pg_password\n"
POSTGRES_RESTART = "  postgres:\n    image:"
PROFILED_SERVICE = (
    "  debug:\n    image: ostyr-platform:local\n    profiles: [debug]\n    ports:\n"
    '      - "0.0.0.0:5002:5002"\n    volumes:\n      - ./secrets:/srv/secrets:ro\n'
)


PLATFORM_SECRETS = "    secrets: [pg_service_password, pg_ca, api_tls_key, api_tls_cert, clickhouse_events_password, clickhouse_metricsread_password, zitadel_login_token, nats_platform_password, command_update_seed, command_policy_seed, command_routine_seed, command_keys]\n"
PLAYBOOKS_SECRETS = "    secrets: [playbooks_pg_password, pg_ca]\n"
PLAYBOOKS_VOLUMES = "      - playbooksstate:/var/lib/ostyr-playbooks\n"
NATS_SECRETS = "    secrets: [nats_conf, nats_server_key, nats_server_cert]\n"
NATS_VOLUME = "      - natsdata:/data\n"
NATS_IMAGE = "    image: nats:2.15.2-scratch@sha256:965fc69c168a39f2bfd63a68361288beb0cc64ca60c8c308bf6c0eb74f463b1d\n"
GATEWAY_SECRETS = "    secrets: [pg_ca, gateway_tls_key, gateway_tls_cert, agent_ca, nats_gateway_password]\n"
PACKAGES_VOLUME = "      - ./packages:/var/lib/ostyr-packages:ro\n"
GATEWAY_VOLUME = "      - gatewaystate:/var/lib/ostyr-gateway\n"
RELAY_VOLUME = "      - relaystate:/var/lib/ostyr-relay\n"
CH_IMAGE = "    image: clickhouse/clickhouse-server:26.8.46@sha256:%s\n"
CH_SECRETS = "    secrets: [clickhouse_server_key, clickhouse_server_cert, clickhouse_users, pg_ca]\n"
CH_VOLUME = "      - chdata:/var/lib/clickhouse\n"
CHSCHEMA_SECRETS = "    secrets: [pg_ca, clickhouse_schema_password]\n"
CHSCHEMA_VOLUME = "      - ./config/clickhouse-schema.sql:/etc/ostyr-schema/schema.sql:ro\n"
SIEM_SECRETS = "    secrets: [pg_ca, clickhouse_ingest_password, nats_siem_password]\n"
SIEM_VOLUME = "      - siemstate:/var/lib/ostyr-siem\n"
METRICS_SECRETS = "    secrets: [pg_ca, clickhouse_metrics_password, nats_metrics_password, metrics_pg_password]\n"
METRICS_VOLUME = "      - metricsstate:/var/lib/ostyr-metrics\n"
ALERTS_SECRETS = "    secrets: [pg_ca, metricalerts_pg_password, metricalerts_clickhouse_password]\n"
ALERTS_VOLUME = "      - alertsstate:/var/lib/ostyr-metric-alerts\n"
DETECTION_SECRETS = "    secrets: [pg_ca, detection_pg_password, nats_detection_password]\n"
DETECTION_VOLUME = "      - detectionstate:/var/lib/ostyr-detection\n"
CERTS_NATS_ITEM = "      - source: nats_server_cert\n        target: /srv/certs/nats_server.crt\n"
CERTS_VOLUME = "      - certsstate:/var/lib/ostyr-certs\n"
CERTS_LAST_SECRET = "      - source: agent_ca\n        target: /srv/certs/agent_ca.crt\n"
GRC_SECRETS = "    secrets: [pg_ca, grc_pg_password]\n"
GRC_VOLUME = "      - grcstate:/var/lib/ostyr-grc\n"
ATTACK_SECRETS = "    secrets: [pg_ca, attack_paths_pg_password]\n"
ATTACK_VOLUME = "      - attackpathsstate:/var/lib/ostyr-attack-paths\n"
HUNT_SECRETS = "    secrets: [pg_ca, hunt_pg_password, hunt_clickhouse_password]\n"
HUNT_VOLUME = "      - huntstate:/var/lib/ostyr-hunt\n"
ONCALL_SECRETS = "      - oncall_pg_password\n      - source: oncall_discord_webhook\n        target: /run/secrets/oncall-channels/discord\n"
ONCALL_WEBHOOK_DEFINITION = "  oncall_discord_webhook:\n    file: ./secrets/oncall_discord_webhook\n"
ONCALL_VOLUME = "      - oncallstate:/var/lib/ostyr-oncall\n"
RELAY_NETWORKS = "      relay_edge:\n        ipv4_address: 172.29.65.10\n      relay_net:\n        ipv4_address: 172.29.64.12\n"
RELAY_MOUNT = "      - ./config/relay:/etc/ostyr/relay:ro\n"
SPOOL_RELAY_VOLUME = "      - relayspool:/var/lib/ostyr-relay-spool\n"
SPOOL_METRICS_VOLUME = "      - relayspool:/var/lib/ostyr-relay-spool:ro\n"
SPOOL_OPTIONS = "o: size=1m,uid=65531,mode=0755,nosuid,nodev,noexec\n"
RELAY_PORT = '    ports:\n      - "0.0.0.0:7443:7443"\n'


NATSINIT_SECRETS = "    secrets: [pg_ca, nats_init_password]\n"
NATSINIT_VOLUME = "      - ./config/nats-init.sh:/etc/ostyr-nats/init.sh:ro\n"
NATSINIT_IMAGE = "    image: natsio/nats-box:0.19.7@sha256:ffce8bd103383f179f8c7f11cf645726acf5d17280706c530c3b342dbe16334c\n"
WAIT_NATSINIT = "      natsinit:\n        condition: service_completed_successfully\n"
WAIT_CHSCHEMA = "      chschema:\n        condition: service_completed_successfully\n"
WAIT_NATS_ONLY = "      nats:\n        condition: service_started\n"


SERVICE_SPAN = 520
DIGEST = "e49863ded96abdc0545bcd0320c1b99c979c18f27915eb6519a5546760d24cb9"


def replace_in_service(text, marker, old, new):
    start = text.index(marker)
    return text[:start] + replace_once(text[start : start + SERVICE_SPAN], old, new) + text[start + SERVICE_SPAN :]


def replace_in_whole_service(text, marker, old, new):
    start = text.index(marker)
    end = start + len(marker) + re.search(r"\n  [a-z]|\n[a-z]", text[start + len(marker) :]).start()
    return text[:start] + replace_once(text[start:end], old, new) + text[end:]


def remove_service(text, name):
    start = text.index("\n  " + name + ":\n") + 1
    end = start + re.search(r"\n  [a-z]|\n[a-z]", text[start:]).start() + 1
    return text[:start] + text[end:]


def with_platform_ports(replacement):
    return lambda text: replace_once(text, PLATFORM_PORT, replacement)


def with_web_volume(item):
    return lambda text: replace_once(text, WEB_VOLUMES, WEB_VOLUMES + "      - " + item + "\n")


def replace_once(text, old, new):
    if text.count(old) != 1:
        sys.exit("make-mutants: anchor not found exactly once: " + old.strip())
    return text.replace(old, new)


MUTANTS = {
    "dash_newline": with_platform_ports(PLATFORM_PORT + '      -\n        "5000:5000"\n'),
    "ports_space": with_platform_ports('    ports :\n      - "127.0.0.1:18443:8443"\n      - "5000:5000"\n'),
    "ports_dquote": with_platform_ports('    "ports":\n      - "127.0.0.1:18443:8443"\n      - "5000:5000"\n'),
    "ports_squote": with_platform_ports("    'ports':\n      - \"127.0.0.1:18443:8443\"\n      - \"5000:5000\"\n"),
    "ports_explicit": with_platform_ports('    ? ports\n    : ["127.0.0.1:18443:8443", "5000:5000"]\n'),
    "ports_flow": with_platform_ports('    ports: ["127.0.0.1:18443:8443", "5000:5000"]\n'),
    "port_unquoted": with_platform_ports(PLATFORM_PORT + "      - 5000:5000\n"),
    "port_long": with_platform_ports(PLATFORM_PORT + "      - target: 5000\n        published: 5000\n"),
    "pg_port": lambda text: replace_once(text, POSTGRES_RESTART, '  postgres:\n    ports:\n      - "5432:5432"\n    image:'),
    "network_mode_host": lambda text: replace_once(text, POSTGRES_RESTART, "  postgres:\n    network_mode: host\n    image:"),
    "web_mount_dot": with_web_volume(".:/srv/compose:ro"),
    "web_mount_dotdot": with_web_volume("./config/..:/srv/compose:ro"),
    "web_mount_parent": with_web_volume("..:/srv/parent:ro"),
    "web_mount_secrets": with_web_volume("./secrets:/srv/secrets:ro"),
    "webstate_named": lambda text: replace_once(text, "  webstate: {}\n", "  webstate: { name: ostyr_state }\n"),
    "webstate_named_block": lambda text: replace_once(text, "  webstate: {}\n", "  webstate:\n    name: ostyr_state\n"),
    "pg_ca_store_key": lambda text: replace_once(text, "    file: ./secrets/ca.crt\n", "    file: ./secrets/store.key\n"),
    "pg_publish_8443": lambda text: replace_once(
        replace_once(text, PLATFORM_PORT, ""), POSTGRES_RESTART, '  postgres:\n    ports:\n      - "0.0.0.0:8443:8443"\n    image:'
    ),
    "web_cap_add": lambda text: replace_once(text, WEB_SECRETS, WEB_SECRETS + "    cap_add: [SYS_ADMIN]\n"),
    "pg_bind_secrets": lambda text: replace_once(text, PG_HBA_VOLUME, PG_HBA_VOLUME + "      - ./secrets:/srv/secrets:ro\n"),
    "web_bind_etc": with_web_volume("/etc:/srv/etc:ro"),
    "profiled_service": lambda text: replace_once(text, "services:\n  postgres:\n", "services:\n" + PROFILED_SERVICE + "  postgres:\n"),
    "dollar_default": lambda text: replace_once(text, "ipv4_address: 172.29.63.10\n", "ipv4_address: ${WEB_IP:-172.29.63.10}\n"),
    "esc_secopt": lambda text: replace_in_whole_service(text, "\n  web:\n", WEB_SECOPT, '    security_opt: ["\\x24{WEB_SEC:-no-new-privileges:true}"]\n'),
    "esc_pgcmd": lambda text: replace_once(text, "      - ssl=on\n", '      - "\\x24{PG_SSL:-ssl=on}"\n'),
    "esc_tmpfs": lambda text: text.replace("      - /tmp\n", '      - "\\x24{TMP_DIR:-/tmp}"\n', 1),
    "env_passthrough": lambda text: replace_once(
        text, "    environment:\n      POSTGRES_PASSWORD_FILE: /run/secrets/pg_password\n", "    environment:\n      - POSTGRES_PASSWORD_FILE\n"
    ),
    "bin_capadd": lambda text: replace_once(
        text, PG_CAPS, "    cap_add: [CHOWN, DAC_OVERRIDE, FOWNER, SETUID, !!binary JHtQR19DQVA6LVNFVEdJRH0=]\n"
    ),
    "bin_pgsecret": lambda text: replace_once(
        text, PG_SECRETS, "    secrets: [pg_password, pg_service_password, pg_server_key, pg_server_cert, !!binary JHtQR19TRUNSRVQ6LXBnX2NhfQ==, zitadel_db_password]\n"
    ),
    "bin_platform_cmd": lambda text: replace_once(
        text, PLATFORM_COMMAND, '    command: ["/usr/local/bin/ostyr-platform", !!binary JHtQTEFURk9STV9DRkc6LS9ldGMvb3N0eXIvbW9kdWxlLnlhbWx9]\n'
    ),
    "flow_anchor": lambda text: replace_once(text, PG_CAPS, "    cap_add: [&cap CHOWN, DAC_OVERRIDE, FOWNER, SETUID, SETGID]\n"),
    "flow_alias": lambda text: replace_once(text, PG_CAPS, "    cap_add: [&cap CHOWN, DAC_OVERRIDE, FOWNER, SETUID, SETGID, *cap]\n"),
    "env_map_empty": lambda text: replace_once(text, PG_ENV, "      POSTGRES_PASSWORD_FILE:\n"),
    "env_map_tilde": lambda text: replace_once(text, PG_ENV, "      POSTGRES_PASSWORD_FILE: ~\n"),
    "env_map_null": lambda text: replace_once(text, PG_ENV, "      POSTGRES_PASSWORD_FILE: null\n"),
    "env_passthrough_sameindent": lambda text: replace_once(
        text, "    environment:\n      POSTGRES_PASSWORD_FILE: /run/secrets/pg_password\n", "    environment:\n    - PGOPTIONS\n"
    ),
    "volumes_sameindent": lambda text: replace_once(
        text,
        "    volumes:\n      - ./config:/etc/ostyr:ro\n      - webstate:/var/lib/ostyr\n",
        "    volumes:\n    - ./config:/etc/ostyr:ro\n    - webstate:/var/lib/ostyr\n    - ./secrets:/srv/secrets:ro\n",
    ),
    "entrypoint_moved": lambda text: replace_once(text, "      - postgres-entrypoint\n", '      - postgres-entrypoint\n        exec docker-entrypoint.sh "$$@"\n'),
    "playbooks_cap_add": lambda text: replace_once(text, PLAYBOOKS_SECRETS, PLAYBOOKS_SECRETS + "    cap_add: [SYS_ADMIN]\n"),
    "platform_events_secret_swapped": lambda text: replace_once(
        text, PLATFORM_SECRETS, "    secrets: [pg_service_password, pg_ca, api_tls_key, api_tls_cert, clickhouse_events_password, clickhouse_metricsread_password, zitadel_login_token, nats_platform_password, command_update_seed, command_policy_seed, clickhouse_users]\n"
    ),
    "playbooks_secret_extra": lambda text: replace_once(text, PLAYBOOKS_SECRETS, "    secrets: [playbooks_pg_password, pg_ca, zitadel_db_password]\n"),
    "playbooks_bind_secrets": lambda text: replace_once(text, PLAYBOOKS_VOLUMES, PLAYBOOKS_VOLUMES + "      - ./secrets:/srv/secrets:ro\n"),
    "playbooks_state_shared": lambda text: replace_once(text, PLAYBOOKS_VOLUMES, "      - state:/var/lib/ostyr-playbooks\n"),
    "playbooks_publish": lambda text: replace_once(text, PLAYBOOKS_SECRETS, PLAYBOOKS_SECRETS + '    ports:\n      - "0.0.0.0:7000:7000"\n'),
    "playbooks_root": lambda text: replace_once(text, "    user: 65533:65533\n", "    user: 0:0\n"),
    "nats_cap_add": lambda text: replace_once(text, NATS_SECRETS, NATS_SECRETS + "    cap_add: [SYS_ADMIN]\n"),
    "nats_publish": lambda text: replace_once(text, NATS_SECRETS, NATS_SECRETS + '    ports:\n      - "0.0.0.0:4222:4222"\n'),
    "nats_secret_extra": lambda text: replace_once(text, NATS_SECRETS, "    secrets: [nats_conf, nats_server_key, nats_server_cert, zitadel_db_password]\n"),
    "nats_gateway_secret": lambda text: replace_once(text, NATS_SECRETS, "    secrets: [nats_conf, nats_server_key, nats_server_cert, nats_gateway_password]\n"),
    "nats_bind_secrets": lambda text: replace_once(text, NATS_VOLUME, NATS_VOLUME + "      - ./secrets:/srv/secrets:ro\n"),
    "nats_state_shared": lambda text: replace_once(text, NATS_VOLUME, "      - pgdata:/data\n"),
    "nats_unpinned": lambda text: replace_once(text, NATS_IMAGE, "    image: nats:2.15.2-scratch\n"),
    "nats_writable": lambda text: replace_once(text, NATS_IMAGE + "    restart: unless-stopped\n    read_only: true\n", NATS_IMAGE + "    restart: unless-stopped\n"),
    "gateway_cap_add": lambda text: replace_once(text, GATEWAY_SECRETS, GATEWAY_SECRETS + "    cap_add: [SYS_ADMIN]\n"),
    "gateway_publish": lambda text: replace_once(text, GATEWAY_SECRETS, GATEWAY_SECRETS + '    ports:\n      - "0.0.0.0:7443:7443"\n'),
    "gateway_secret_extra": lambda text: replace_once(
        text, GATEWAY_SECRETS, "    secrets: [pg_ca, gateway_tls_key, gateway_tls_cert, agent_ca, nats_gateway_password, zitadel_db_password]\n"
    ),
    "gateway_nats_conf": lambda text: replace_once(
        text, GATEWAY_SECRETS, "    secrets: [pg_ca, gateway_tls_key, gateway_tls_cert, agent_ca, nats_gateway_password, nats_conf]\n"
    ),
    "gateway_platform_secret": lambda text: replace_once(
        text, GATEWAY_SECRETS, "    secrets: [pg_ca, gateway_tls_key, gateway_tls_cert, agent_ca, nats_gateway_password, nats_platform_password]\n"
    ),
    "web_update_seed": lambda text: replace_once(text, WEB_SECRETS, "    secrets: [pg_ca, api_tls_key, api_tls_cert, command_update_seed]\n"),
    "gateway_update_seed": lambda text: replace_once(
        text, GATEWAY_SECRETS, "    secrets: [pg_ca, gateway_tls_key, gateway_tls_cert, agent_ca, nats_gateway_password, command_update_seed]\n"
    ),
    "platform_update_seed_dropped": lambda text: replace_once(text, PLATFORM_SECRETS, PLATFORM_SECRETS.replace("command_update_seed, ", "")),
    "command_seeds_swapped": lambda text: replace_once(
        text,
        "  command_update_seed:\n    file: ./secrets/command_update_seed\n  command_policy_seed:\n    file: ./secrets/command_policy_seed\n",
        "  command_update_seed:\n    file: ./secrets/command_policy_seed\n  command_policy_seed:\n    file: ./secrets/command_update_seed\n",
    ),
    "packages_writable": lambda text: replace_once(text, PACKAGES_VOLUME, "      - ./packages:/var/lib/ostyr-packages\n"),
    "packages_from_clone": lambda text: replace_once(text, PACKAGES_VOLUME, "      - .:/var/lib/ostyr-packages:ro\n"),
    "packages_from_secrets": lambda text: replace_once(text, PACKAGES_VOLUME, "      - ./secrets:/var/lib/ostyr-packages:ro\n"),
    "packages_on_relay": lambda text: replace_once(text, "      - relaystate:/var/lib/ostyr-relay\n", "      - relaystate:/var/lib/ostyr-relay\n" + PACKAGES_VOLUME),
    "web_routine_seed": lambda text: replace_once(text, WEB_SECRETS, "    secrets: [pg_ca, api_tls_key, api_tls_cert, command_routine_seed]\n"),
    "nats_platform_secret": lambda text: replace_once(text, NATS_SECRETS, "    secrets: [nats_conf, nats_server_key, nats_server_cert, nats_platform_password]\n"),
    "gateway_bind_secrets": lambda text: replace_once(text, GATEWAY_VOLUME, GATEWAY_VOLUME + "      - ./secrets:/srv/secrets:ro\n"),
    "gateway_state_shared": lambda text: replace_once(text, GATEWAY_VOLUME, "      - state:/var/lib/ostyr-gateway\n"),
    "gateway_log_debug": lambda text: replace_in_whole_service(text, "\n  gateway:\n", "      RUST_LOG: info\n", "      RUST_LOG: debug\n"),
    "gateway_root": lambda text: replace_once(text, "    user: 65534:65534\n", "    user: 0:0\n"),
    "gateway_ip_moved": lambda text: replace_once(text, "ipv4_address: 172.29.63.11\n", "ipv4_address: 172.29.63.13\n"),
    "relay_cap_add": lambda text: replace_once(text, RELAY_PORT, RELAY_PORT + "    cap_add: [NET_BIND_SERVICE]\n"),
    "relay_secret_extra": lambda text: replace_once(text, RELAY_PORT, RELAY_PORT + "    secrets: [zitadel_db_password]\n"),
    "relay_publish_extra": lambda text: replace_once(text, RELAY_PORT, RELAY_PORT + '      - "0.0.0.0:7444:7444"\n'),
    "relay_bind_secrets": lambda text: replace_once(text, RELAY_VOLUME, RELAY_VOLUME + "      - ./secrets:/srv/secrets:ro\n"),
    "relay_state_shared": lambda text: replace_once(text, RELAY_VOLUME, "      - gatewaystate:/var/lib/ostyr-relay\n"),
    "relay_root": lambda text: replace_once(text, "    user: 65531:65531\n", "    user: 0:0\n"),
    "relay_ip_moved": lambda text: replace_once(text, "ipv4_address: 172.29.64.12\n", "ipv4_address: 172.29.64.14\n"),
    "gateway_relay_ip_moved": lambda text: replace_once(text, "ipv4_address: 172.29.64.11\n", "ipv4_address: 172.29.64.13\n"),
    "relay_forwarding_on": lambda text: replace_once(
        text, '"/var/lib/ostyr-relay/relay-audit.log", "/run/ostyr-heartbeat/relay"]\n    sysctls:\n      - net.ipv4.ip_forward=0\n', '"/var/lib/ostyr-relay/relay-audit.log", "/run/ostyr-heartbeat/relay"]\n'
    ),
    "gateway_forwarding_on": lambda text: replace_once(
        text, '"/etc/ostyr/gateway.yaml"]\n    sysctls:\n      - net.ipv4.ip_forward=0\n', '"/etc/ostyr/gateway.yaml"]\n'
    ),
    "relay_back_on_default": lambda text: replace_once(
        text, RELAY_NETWORKS, "      default:\n        ipv4_address: 172.29.63.12\n" + RELAY_NETWORKS
    ),
    "relay_net_not_internal": lambda text: replace_once(text, "  relay_net:\n    internal: true\n", "  relay_net:\n"),
    "relay_edge_shared": lambda text: replace_once(
        text, "      relay_net:\n        ipv4_address: 172.29.64.11\n", "      relay_net:\n        ipv4_address: 172.29.64.11\n      relay_edge: {}\n"
    ),
    "relay_edge_dropped": lambda text: replace_once(text, "      relay_edge: {}\n", ""),
    "relay_config_mount": lambda text: replace_once(text, RELAY_MOUNT, "      - ./config:/etc/ostyr:ro\n"),
    "relay_extra_hosts": lambda text: replace_once(text, RELAY_PORT, RELAY_PORT + '    extra_hosts:\n      - "clickhouse:172.29.63.20"\n'),
    "relay_network_mode_host": lambda text: replace_once(text, RELAY_PORT, RELAY_PORT + "    network_mode: host\n"),
    "relay_subnet_overlap": lambda text: replace_once(text, "        - subnet: 172.29.64.0/24\n          ip_range: 172.29.64.128/25\n", "        - subnet: 172.29.64.0/24\n"),
    "clickhouse_cap_add": lambda text: replace_once(text, CH_SECRETS, CH_SECRETS + "    cap_add: [SYS_ADMIN]\n"),
    "clickhouse_publish": lambda text: replace_once(text, CH_SECRETS, CH_SECRETS + '    ports:\n      - "0.0.0.0:8123:8123"\n'),
    "clickhouse_secret_extra": lambda text: replace_once(text, CH_SECRETS, "    secrets: [clickhouse_server_key, clickhouse_server_cert, clickhouse_users, pg_ca, zitadel_db_password]\n"),
    "clickhouse_ca_dropped": lambda text: replace_once(text, CH_SECRETS, "    secrets: [clickhouse_server_key, clickhouse_server_cert, clickhouse_users]\n"),
    "clickhouse_bind_secrets": lambda text: replace_once(text, CH_VOLUME, CH_VOLUME + "      - ./secrets:/srv/secrets:ro\n"),
    "clickhouse_state_shared": lambda text: replace_once(text, CH_VOLUME, "      - pgdata:/var/lib/clickhouse\n"),
    "clickhouse_unpinned": lambda text: replace_in_service(text, "  clickhouse:\n", CH_IMAGE % DIGEST, "    image: clickhouse/clickhouse-server:26.8.46\n"),
    "clickhouse_root": lambda text: replace_once(text, "    user: 101:101\n", "    user: 0:0\n"),
    "clickhouse_writable": lambda text: replace_in_service(text, "  clickhouse:\n", "    read_only: true\n", ""),
    "chschema_cap_add": lambda text: replace_once(text, CHSCHEMA_SECRETS, CHSCHEMA_SECRETS + "    cap_add: [SYS_ADMIN]\n"),
    "chschema_secret_extra": lambda text: replace_once(text, CHSCHEMA_SECRETS, "    secrets: [pg_ca, clickhouse_schema_password, clickhouse_users]\n"),
    "chschema_bind_secrets": lambda text: replace_once(text, CHSCHEMA_VOLUME, CHSCHEMA_VOLUME + "      - ./secrets:/srv/secrets:ro\n"),
    "chschema_anonymous_volume": lambda text: replace_once(text, "      - /var/lib/clickhouse\n", ""),
    "chschema_root": lambda text: replace_once(text, "    user: 65530:65530\n", "    user: 0:0\n"),
    "chschema_image_other": lambda text: replace_in_service(text, "  chschema:\n", CH_IMAGE % DIGEST, CH_IMAGE % ("0" * 64)),
    "siem_cap_add": lambda text: replace_once(text, SIEM_SECRETS, SIEM_SECRETS + "    cap_add: [SYS_ADMIN]\n"),
    "siem_publish": lambda text: replace_once(text, SIEM_SECRETS, SIEM_SECRETS + '    ports:\n      - "0.0.0.0:7000:7000"\n'),
    "siem_secret_metrics": lambda text: replace_once(text, SIEM_SECRETS, "    secrets: [pg_ca, clickhouse_ingest_password, nats_siem_password, nats_metrics_password]\n"),
    "siem_secret_admin": lambda text: replace_once(text, SIEM_SECRETS, "    secrets: [pg_ca, clickhouse_ingest_password, nats_siem_password, nats_conf]\n"),
    "siem_bind_secrets": lambda text: replace_once(text, SIEM_VOLUME, SIEM_VOLUME + "      - ./secrets:/srv/secrets:ro\n"),
    "siem_state_shared": lambda text: replace_once(text, SIEM_VOLUME, "      - metricsstate:/var/lib/ostyr-siem\n"),
    "siem_root": lambda text: replace_once(text, "    user: 65529:65529\n", "    user: 0:0\n"),
    "metrics_cap_add": lambda text: replace_once(text, METRICS_SECRETS, METRICS_SECRETS + "    cap_add: [SYS_ADMIN]\n"),
    "metrics_publish": lambda text: replace_once(text, METRICS_SECRETS, METRICS_SECRETS + '    ports:\n      - "0.0.0.0:7001:7001"\n'),
    "metrics_secret_ingest": lambda text: replace_once(
        text, METRICS_SECRETS, "    secrets: [pg_ca, clickhouse_metrics_password, nats_metrics_password, metrics_pg_password, clickhouse_ingest_password]\n"
    ),
    "metrics_bind_secrets": lambda text: replace_once(text, METRICS_VOLUME, METRICS_VOLUME + "      - ./secrets:/srv/secrets:ro\n"),
    "metrics_state_shared": lambda text: replace_once(text, METRICS_VOLUME, "      - siemstate:/var/lib/ostyr-metrics\n"),
    "metrics_depends_postgres": lambda text: replace_in_whole_service(
        text, "  metrics:\n", WAIT_NATSINIT, WAIT_NATSINIT + "      postgres:\n        condition: service_healthy\n"
    ),
    "metrics_root": lambda text: replace_once(text, "    user: 65528:65528\n", "    user: 0:0\n"),
    "metricalerts_cap_add": lambda text: replace_once(text, ALERTS_SECRETS, ALERTS_SECRETS + "    cap_add: [SYS_ADMIN]\n"),
    "metricalerts_publish": lambda text: replace_once(text, ALERTS_SECRETS, ALERTS_SECRETS + '    ports:\n      - "0.0.0.0:7002:7002"\n'),
    "metricalerts_secret_pg": lambda text: replace_once(
        text, ALERTS_SECRETS, "    secrets: [pg_ca, metricalerts_pg_password, metricalerts_clickhouse_password, pg_service_password]\n"
    ),
    "metricalerts_secret_nats": lambda text: replace_once(
        text, ALERTS_SECRETS, "    secrets: [pg_ca, metricalerts_pg_password, metricalerts_clickhouse_password, nats_siem_password]\n"
    ),
    "metricalerts_bind_secrets": lambda text: replace_once(text, ALERTS_VOLUME, ALERTS_VOLUME + "      - ./secrets:/srv/secrets:ro\n"),
    "metricalerts_state_shared": lambda text: replace_once(text, ALERTS_VOLUME, "      - state:/var/lib/ostyr-metric-alerts\n"),
    "metricalerts_root": lambda text: replace_once(text, "    user: 65527:65527\n", "    user: 0:0\n"),
    "certs_key_secret": lambda text: replace_once(text, CERTS_LAST_SECRET, CERTS_LAST_SECRET + "      - source: api_tls_key\n        target: /srv/certs/api_tls_key.crt\n"),
    "certs_key_under_cert_name": lambda text: replace_once(
        text, CERTS_NATS_ITEM, "      - source: nats_server_key\n        target: /srv/certs/nats_server.crt\n"
    ),
    "certs_agent_ca_key": lambda text: replace_once(text, CERTS_LAST_SECRET, CERTS_LAST_SECRET + "      - source: agent_ca\n        target: /srv/certs/agent_ca.key\n"),
    "certs_cert_dropped": lambda text: replace_once(text, CERTS_NATS_ITEM, ""),
    "certs_writable": lambda text: replace_once(text, "    read_only: true\n    user: 65524:65524\n", "    user: 65524:65524\n"),
    "certs_uid_shared": lambda text: replace_once(text, "    user: 65524:65524\n", "    user: 65526:65526\n"),
    "certs_root": lambda text: replace_once(text, "    user: 65524:65524\n", "    user: 0:0\n"),
    "certs_cap_add": lambda text: replace_once(text, CERTS_VOLUME, CERTS_VOLUME + "    cap_add: [SYS_ADMIN]\n"),
    "certs_publish": lambda text: replace_once(text, CERTS_VOLUME, CERTS_VOLUME + '    ports:\n      - "0.0.0.0:7004:7004"\n'),
    "certs_bind_secrets": lambda text: replace_once(text, CERTS_VOLUME, CERTS_VOLUME + "      - ./secrets:/srv/secrets:ro\n"),
    "certs_state_shared": lambda text: replace_once(text, CERTS_VOLUME, "      - state:/var/lib/ostyr-certs\n"),
    "grc_key_secret": lambda text: replace_once(text, GRC_SECRETS, GRC_SECRETS.replace("]", ", api_tls_key]")),
    "grc_secret_other": lambda text: replace_once(text, GRC_SECRETS, GRC_SECRETS.replace("]", ", attack_paths_pg_password]")),
    "grc_writable": lambda text: replace_once(text, "    read_only: true\n    user: 65523:65523\n", "    user: 65523:65523\n"),
    "grc_root": lambda text: replace_once(text, "    user: 65523:65523\n", "    user: 0:0\n"),
    "grc_user_dropped": lambda text: replace_once(text, "    user: 65523:65523\n", ""),
    "grc_cap_add": lambda text: replace_once(text, GRC_VOLUME, GRC_VOLUME + "    cap_add: [SYS_ADMIN]\n"),
    "grc_publish": lambda text: replace_once(text, GRC_VOLUME, GRC_VOLUME + '    ports:\n      - "0.0.0.0:7005:7005"\n'),
    "grc_bind_secrets": lambda text: replace_once(text, GRC_VOLUME, GRC_VOLUME + "      - ./secrets:/srv/secrets:ro\n"),
    "grc_state_shared": lambda text: replace_once(text, GRC_VOLUME, "      - state:/var/lib/ostyr-grc\n"),
    "attackpaths_key_secret": lambda text: replace_once(text, ATTACK_SECRETS, ATTACK_SECRETS.replace("]", ", api_tls_key]")),
    "attackpaths_secret_other": lambda text: replace_once(text, ATTACK_SECRETS, ATTACK_SECRETS.replace("]", ", grc_pg_password]")),
    "attackpaths_writable": lambda text: replace_once(text, "    read_only: true\n    user: 65522:65522\n", "    user: 65522:65522\n"),
    "attackpaths_root": lambda text: replace_once(text, "    user: 65522:65522\n", "    user: 0:0\n"),
    "attackpaths_user_dropped": lambda text: replace_once(text, "    user: 65522:65522\n", ""),
    "attackpaths_cap_add": lambda text: replace_once(text, ATTACK_VOLUME, ATTACK_VOLUME + "    cap_add: [SYS_ADMIN]\n"),
    "attackpaths_publish": lambda text: replace_once(text, ATTACK_VOLUME, ATTACK_VOLUME + '    ports:\n      - "0.0.0.0:7006:7006"\n'),
    "attackpaths_bind_secrets": lambda text: replace_once(text, ATTACK_VOLUME, ATTACK_VOLUME + "      - ./secrets:/srv/secrets:ro\n"),
    "attackpaths_state_shared": lambda text: replace_once(text, ATTACK_VOLUME, "      - state:/var/lib/ostyr-attack-paths\n"),
    "grc_uid_shared": lambda text: replace_once(text, "    user: 65523:65523\n", "    user: 65533:65533\n"),
    "attackpaths_uid_shared": lambda text: replace_once(text, "    user: 65522:65522\n", "    user: 65523:65523\n"),
    "attackpaths_uid_outside_floor": lambda text: replace_once(text, "    user: 65522:65522\n", "    user: 61500:61500\n"),
    "attackpaths_gid_differs": lambda text: replace_once(text, "    user: 65522:65522\n", "    user: 65522:65532\n"),
    "new_service_reuses_65532": lambda text: replace_once(text, "    user: 65522:65522\n", "    user: 65532:65532\n"),
    "grc_stop_grace_dropped": lambda text: replace_once(text, "    stop_grace_period: 755s\n", ""),
    "grc_stop_grace_shortened": lambda text: replace_once(text, "    stop_grace_period: 755s\n", "    stop_grace_period: 10s\n"),
    "attackpaths_stop_grace_dropped": lambda text: replace_in_whole_service(text, "\n  attackpaths:\n", "    stop_grace_period: 60s\n", ""),
    "grc_postgres_wait_dropped": lambda text: replace_in_whole_service(
        text, "\n  grc:\n", "    depends_on:\n      postgres:\n        condition: service_healthy\n", ""
    ),
    "hunt_key_secret": lambda text: replace_once(text, HUNT_SECRETS, HUNT_SECRETS.replace("]", ", api_tls_key]")),
    "hunt_secret_reader": lambda text: replace_once(text, HUNT_SECRETS, HUNT_SECRETS.replace("]", ", clickhouse_events_password]")),
    "hunt_secret_other": lambda text: replace_once(text, HUNT_SECRETS, HUNT_SECRETS.replace("]", ", oncall_pg_password]")),
    "hunt_writable": lambda text: replace_once(text, "    read_only: true\n    user: 65521:65521\n", "    user: 65521:65521\n"),
    "hunt_root": lambda text: replace_once(text, "    user: 65521:65521\n", "    user: 0:0\n"),
    "hunt_user_dropped": lambda text: replace_once(text, "    user: 65521:65521\n", ""),
    "hunt_cap_add": lambda text: replace_once(text, HUNT_VOLUME, HUNT_VOLUME + "    cap_add: [SYS_ADMIN]\n"),
    "hunt_publish": lambda text: replace_once(text, HUNT_VOLUME, HUNT_VOLUME + '    ports:\n      - "0.0.0.0:7007:7007"\n'),
    "hunt_bind_secrets": lambda text: replace_once(text, HUNT_VOLUME, HUNT_VOLUME + "      - ./secrets:/srv/secrets:ro\n"),
    "hunt_state_shared": lambda text: replace_once(text, HUNT_VOLUME, "      - state:/var/lib/ostyr-hunt\n"),
    "hunt_uid_shared": lambda text: replace_once(text, "    user: 65521:65521\n", "    user: 65522:65522\n"),
    "hunt_stop_grace_dropped": lambda text: replace_once(text, "    stop_grace_period: 95s\n", ""),
    "hunt_stop_grace_shortened": lambda text: replace_once(text, "    stop_grace_period: 95s\n", "    stop_grace_period: 10s\n"),
    "hunt_clickhouse_wait_dropped": lambda text: replace_in_whole_service(
        text, "\n  hunt:\n", "      clickhouse:\n        condition: service_healthy\n", ""
    ),
    "hunt_chschema_wait_dropped": lambda text: replace_in_whole_service(
        text, "\n  hunt:\n", "      chschema:\n        condition: service_completed_successfully\n", ""
    ),
    "oncall_key_secret": lambda text: replace_once(text, ONCALL_SECRETS, ONCALL_SECRETS + "      - api_tls_key\n"),
    "oncall_secret_other": lambda text: replace_once(text, ONCALL_SECRETS, ONCALL_SECRETS + "      - hunt_pg_password\n"),
    "oncall_webhook_dropped": lambda text: replace_once(text, ONCALL_SECRETS, "      - oncall_pg_password\n"),
    "oncall_webhook_target_moved": lambda text: replace_once(text, "target: /run/secrets/oncall-channels/discord", "target: /run/secrets/discord"),
    "oncall_webhook_under_config": lambda text: replace_once(text, ONCALL_WEBHOOK_DEFINITION, "  oncall_discord_webhook:\n    file: ./config/oncall_discord_webhook\n"),
    "oncall_webhook_bind_writable": lambda text: replace_once(
        text, ONCALL_VOLUME, ONCALL_VOLUME + "      - ./secrets/oncall_discord_webhook:/run/secrets/oncall-channels/discord\n"
    ),
    "oncall_webhook_to_hunt": lambda text: replace_once(text, HUNT_SECRETS, HUNT_SECRETS.replace("]", ", oncall_discord_webhook]")),
    "oncall_writable": lambda text: replace_once(text, "    read_only: true\n    user: 65520:65520\n", "    user: 65520:65520\n"),
    "oncall_root": lambda text: replace_once(text, "    user: 65520:65520\n", "    user: 0:0\n"),
    "oncall_user_dropped": lambda text: replace_once(text, "    user: 65520:65520\n", ""),
    "oncall_cap_add": lambda text: replace_once(text, ONCALL_VOLUME, ONCALL_VOLUME + "    cap_add: [SYS_ADMIN]\n"),
    "oncall_publish": lambda text: replace_once(text, ONCALL_VOLUME, ONCALL_VOLUME + '    ports:\n      - "0.0.0.0:7008:7008"\n'),
    "oncall_bind_secrets": lambda text: replace_once(text, ONCALL_VOLUME, ONCALL_VOLUME + "      - ./secrets:/srv/secrets:ro\n"),
    "oncall_state_shared": lambda text: replace_once(text, ONCALL_VOLUME, "      - state:/var/lib/ostyr-oncall\n"),
    "oncall_uid_reuses_65521": lambda text: replace_once(text, "    user: 65520:65520\n", "    user: 65521:65521\n"),
    "waf_on_default": lambda text: replace_in_whole_service(text, "\n  waf:\n", "      waf_edge: {}\n", "      waf_edge: {}\n      default: {}\n"),
    "waf_extra_network": lambda text: replace_in_whole_service(text, "\n  waf:\n", "      waf_edge: {}\n", "      waf_edge: {}\n      zitadel_net: {}\n"),
    "waf_api_not_internal": lambda text: replace_once(text, "  waf_api:\n    internal: true\n", "  waf_api:\n"),
    "wafapply_published_port": lambda text: replace_in_whole_service(
        text, "\n  wafapply:\n", "      waf_ctl: {}\n", '      waf_ctl: {}\n    ports:\n      - "0.0.0.0:8444:8444"\n'
    ),
    "platform_published_0000": lambda text: replace_once(text, PLATFORM_PORT, '    ports:\n      - "0.0.0.0:18443:8443"\n'),
    "web_ip_forward_dropped": lambda text: replace_in_whole_service(text, "\n  web:\n", "    sysctls:\n      - net.ipv4.ip_forward=0\n", ""),
    "waf_root_user": lambda text: replace_in_whole_service(text, "\n  waf:\n", "    user: 61183:61183\n", "    user: 0:0\n"),
    "wafapply_routes_rw": lambda text: replace_once(text, "      - ./secrets/waf:/etc/ostyr-waf/routes:ro\n", "      - ./secrets/waf:/etc/ostyr-waf/routes\n"),
    "waf_cap_added": lambda text: replace_in_whole_service(text, "\n  waf:\n", "    cap_drop: [ALL]\n", "    cap_drop: [ALL]\n    cap_add: [NET_ADMIN]\n"),
    "waf_writable_rootfs": lambda text: replace_in_whole_service(text, "\n  waf:\n", "\n    read_only: true\n", "\n    read_only: false\n"),
    "crowdsec_on_default": lambda text: replace_in_whole_service(text, "\n  crowdsec:\n", "      waf_cs:\n", "      default: {}\n      waf_cs:\n"),
    "crowdsec_extra_network": lambda text: replace_in_whole_service(text, "\n  crowdsec:\n", "      waf_cs:\n", "      zitadel_net: {}\n      waf_cs:\n"),
    "waf_cs_not_internal": lambda text: replace_once(text, "  waf_cs:\n    internal: true\n", "  waf_cs:\n"),
    "crowdsec_published_port": lambda text: replace_in_whole_service(text, "\n  crowdsec:\n", "    tmpfs:\n", '    ports:\n      - "0.0.0.0:8081:8081"\n    tmpfs:\n'),
    "key_in_environment": lambda text: replace_in_whole_service(text, "\n  waf:\n", "      XDG_CONFIG_HOME: /run/ostyr-waf-xdg/config\n", "      XDG_CONFIG_HOME: api_key\n"),
    "key_mounted_in_wafapply": lambda text: replace_once(
        text, "      - ./config/waf-key-stand-in:/etc/ostyr-waf/crowdsec/bouncer.key:ro\n", "      - crowdsecstate:/etc/ostyr-waf/crowdsec:ro\n"
    ),
    "bouncer_mount_writable": lambda text: replace_once(text, "        read_only: true\n        volume:\n          subpath: bouncer\n", "        volume:\n          subpath: bouncer\n"),
    "crowdsecinit_has_network": lambda text: replace_in_whole_service(text, "\n  crowdsecinit:\n", "    network_mode: none\n", ""),
    "crowdsecinit_restart": lambda text: replace_in_whole_service(text, "\n  crowdsecinit:\n", "    network_mode: none\n", "    network_mode: none\n    restart: unless-stopped\n"),
    "crowdsec_writable_rootfs": lambda text: replace_in_whole_service(text, "\n  crowdsec:\n", "\n    read_only: true\n", "\n    read_only: false\n"),
    "crowdsec_cap_added": lambda text: replace_in_whole_service(text, "\n  crowdsec:\n", "    cap_drop: [ALL]\n", "    cap_drop: [ALL]\n    cap_add: [NET_ADMIN]\n"),
    "crowdsec_root_user": lambda text: replace_in_whole_service(text, "\n  crowdsec:\n", "    user: 61182:61182\n", "    user: 0:0\n"),
    "wafapply_depends_on_crowdsec_healthy": lambda text: replace_in_whole_service(
        text, "\n  wafapply:\n", "    depends_on:\n      - waf\n", "    depends_on:\n      waf:\n        condition: service_started\n      crowdsec:\n        condition: service_healthy\n"
    ),
    "waf_health_needs_crowdsec": lambda text: replace_in_whole_service(
        text, "\n  waf:\n", "      waflogkeep:\n        condition: service_healthy\n", "      waflogkeep:\n        condition: service_healthy\n      crowdsec:\n        condition: service_healthy\n"
    ),
    "waf_init_wait_dropped": lambda text: replace_in_whole_service(
        text, "\n  waf:\n", "      crowdsecinit:\n        condition: service_completed_successfully\n", ""
    ),
    "waflog_rw_in_crowdsec": lambda text: replace_in_whole_service(text, "\n  crowdsec:\n", "        target: /var/log/caddy\n        read_only: true\n", "        target: /var/log/caddy\n"),
    "waflog_not_tmpfs": lambda text: replace_once(text, "  waflog:\n    driver: local\n    driver_opts:\n      type: tmpfs\n", "  waflog:\n    driver: local\n    driver_opts:\n      type: none\n"),
    "waflog_size_removed": lambda text: replace_once(text, "  waflog:\n    driver: local\n    driver_opts:\n      type: tmpfs\n      device: tmpfs\n      o: size=40m,", "  waflog:\n    driver: local\n    driver_opts:\n      type: tmpfs\n      device: tmpfs\n      o: "),
    "wafownlog_not_tmpfs": lambda text: replace_once(text, "  wafownlog:\n    driver: local\n    driver_opts:\n      type: tmpfs\n", "  wafownlog:\n    driver: local\n    driver_opts:\n      type: none\n"),
    "wafownlog_size_removed": lambda text: replace_once(text, "  wafownlog:\n    driver: local\n    driver_opts:\n      type: tmpfs\n      device: tmpfs\n      o: size=40m,", "  wafownlog:\n    driver: local\n    driver_opts:\n      type: tmpfs\n      device: tmpfs\n      o: "),
    "waflog_copy_up": lambda text: replace_in_whole_service(text, "\n  waf:\n", "        target: /var/log/caddy\n        volume:\n          nocopy: true\n", "        target: /var/log/caddy\n"),
    "waflog_in_wafapply": lambda text: replace_in_whole_service(
        text, "\n  wafapply:\n", "      - wafstate:/var/lib/ostyr-waf\n    tmpfs:\n      - /var/log/caddy:uid=61183,mode=0700,size=1m", "      - wafstate:/var/lib/ostyr-waf\n      - waflog:/var/log/caddy"
    ),
    "wafapply_stand_in_dropped": lambda text: replace_in_whole_service(text, "\n  wafapply:\n", "\n    tmpfs:\n      - /var/log/caddy:uid=61183,mode=0700,size=1m", ""),
    "waflog_in_other_service": lambda text: replace_once(text, "      - playbooksstate:/var/lib/ostyr-playbooks\n", "      - playbooksstate:/var/lib/ostyr-playbooks\n      - waflog:/var/log/playbooks:ro\n"),
    "crowdsec_group_add_extra": lambda text: replace_once(text, '    group_add: ["61183"]\n', '    group_add: ["61183", "0"]\n'),
    "crowdsec_group_add_dropped": lambda text: replace_once(text, '    group_add: ["61183"]\n', ""),
    "waf_log_cap_dropped": lambda text: replace_in_whole_service(text, "\n  waf:\n", "        max-size: 10m\n", ""),
    "waf_log_cap_raised": lambda text: replace_in_whole_service(text, "\n  waf:\n", "        max-size: 10m\n", "        max-size: 10g\n"),
    "crowdsec_start_unordered": lambda text: replace_in_whole_service(
        text, "\n  crowdsec:\n", "      waflogkeep:\n        condition: service_healthy\n", ""
    ),
    "waf_start_unordered": lambda text: replace_in_whole_service(text, "\n  waf:\n", "      waflogkeep:\n        condition: service_healthy\n", ""),
    "waflogkeep_root": lambda text: replace_in_whole_service(text, "\n  waflogkeep:\n", "    user: 61183:61183\n", "    user: 0:0\n"),
    "waflogkeep_crowdsec_uid": lambda text: replace_in_whole_service(text, "\n  waflogkeep:\n", "    user: 61183:61183\n", "    user: 61182:61182\n"),
    "waflogkeep_has_network": lambda text: replace_in_whole_service(text, "\n  waflogkeep:\n", "    network_mode: none\n", ""),
    "waflogkeep_restart_dropped": lambda text: replace_in_whole_service(text, "\n  waflogkeep:\n", "    restart: unless-stopped\n", ""),
    "waflogkeep_unhealthy_check_dropped": lambda text: replace_in_whole_service(text, "\n  waflogkeep:\n", '      test: ["CMD", "/usr/bin/test", "-f", "/var/log/caddy/access.log"]\n', '      test: ["CMD", "/usr/bin/true"]\n'),
    "waflogkeep_writable_rootfs": lambda text: replace_in_whole_service(text, "\n  waflogkeep:\n", "\n    read_only: true\n", "\n    read_only: false\n"),
    "crowdsec_mode_mount_dropped": lambda text: replace_once(text, "      - ./config/crowdsec-mode.yaml:/etc/crowdsec/appsec-configs/ostyr-mode.yaml:ro\n", ""),
    "crowdsec_mode_mount_rw": lambda text: replace_once(text, "/etc/crowdsec/appsec-configs/ostyr-mode.yaml:ro\n", "/etc/crowdsec/appsec-configs/ostyr-mode.yaml\n"),
    "crowdsec_health_tuned": lambda text: replace_in_whole_service(text, "\n  crowdsec:\n", "      retries: 3\n", "      retries: 1\n"),
    "crowdsec_probe_timeout_wrapper_dropped": lambda text: replace_once(text, '"CMD", "/usr/bin/timeout", "-k", "1", "7", "/etc/ostyr-crowdsec/health.sh"', '"CMD", "/etc/ostyr-crowdsec/health.sh"'),
    "crowdsec_probe_compose_timeout_short": lambda text: replace_in_whole_service(text, "\n  crowdsec:\n", "      timeout: 10s\n", "      timeout: 8s\n"),
    "crowdsec_logging_dropped": lambda text: replace_in_whole_service(text, "\n  crowdsec:\n", "      max-size: 10m\n", "      max-size: 10g\n"),
    "waf_uid_on_other_service": lambda text: replace_once(text, "    user: 65520:65520\n", "    user: 61183:61183\n"),
    "waf_uid_below_waf_floor": lambda text: replace_once(text, "    user: 65520:65520\n", "    user: 60705:60705\n"),
    "new_block_unlisted_name_top": lambda text: replace_once(text, "    user: 65520:65520\n", "    user: 61181:61181\n"),
    "new_block_unlisted_name_floor": lambda text: replace_once(text, "    user: 65520:65520\n", "    user: 61150:61150\n"),
    "new_block_below_floor": lambda text: replace_once(text, "    user: 65520:65520\n", "    user: 61149:61149\n"),
    "crowdsec_uid_on_other_service": lambda text: replace_once(text, "    user: 65520:65520\n", "    user: 61182:61182\n"),
    "waf_uid_in_range_not_top": lambda text: replace_once(text, "    user: 65520:65520\n", "    user: 61000:61000\n"),
    "oncall_stop_grace_dropped": lambda text: replace_once(text, "    stop_grace_period: 40s\n", ""),
    "oncall_postgres_wait_dropped": lambda text: replace_in_whole_service(
        text, "\n  oncall:\n", "    depends_on:\n      postgres:\n        condition: service_healthy\n", ""
    ),
    "detection_stop_grace_dropped": lambda text: replace_in_whole_service(text, "\n  detection:\n", "    stop_grace_period: 60s\n", ""),
    "detection_stop_grace_too_small": lambda text: replace_in_whole_service(
        text, "\n  detection:\n", "    stop_grace_period: 60s\n", "    stop_grace_period: 59s\n"
    ),
    "detection_cap_add": lambda text: replace_once(text, DETECTION_SECRETS, DETECTION_SECRETS + "    cap_add: [SYS_ADMIN]\n"),
    "detection_publish": lambda text: replace_once(text, DETECTION_SECRETS, DETECTION_SECRETS + '    ports:\n      - "0.0.0.0:7003:7003"\n'),
    "detection_secret_pg": lambda text: replace_once(
        text, DETECTION_SECRETS, "    secrets: [pg_ca, detection_pg_password, nats_detection_password, pg_service_password]\n"
    ),
    "detection_secret_nats": lambda text: replace_once(
        text, DETECTION_SECRETS, "    secrets: [pg_ca, detection_pg_password, nats_detection_password, nats_siem_password]\n"
    ),
    "detection_bind_secrets": lambda text: replace_once(text, DETECTION_VOLUME, DETECTION_VOLUME + "      - ./secrets:/srv/secrets:ro\n"),
    "detection_state_shared": lambda text: replace_once(text, DETECTION_VOLUME, "      - siemstate:/var/lib/ostyr-detection\n"),
    "detection_root": lambda text: replace_once(text, "    user: 65526:65526\n", "    user: 0:0\n"),
    "detection_writable": lambda text: replace_once(text, "    read_only: true\n    user: 65526:65526\n", "    user: 65526:65526\n"),
    "natsinit_cap_add": lambda text: replace_once(text, NATSINIT_SECRETS, NATSINIT_SECRETS + "    cap_add: [SYS_ADMIN]\n"),
    "natsinit_publish": lambda text: replace_once(text, NATSINIT_SECRETS, NATSINIT_SECRETS + '    ports:\n      - "0.0.0.0:7004:7004"\n'),
    "natsinit_secret_conf": lambda text: replace_once(text, NATSINIT_SECRETS, "    secrets: [pg_ca, nats_init_password, nats_conf]\n"),
    "natsinit_bind_secrets": lambda text: replace_once(text, NATSINIT_VOLUME, NATSINIT_VOLUME + "      - ./secrets:/srv/secrets:ro\n"),
    "natsinit_root": lambda text: replace_once(text, "    user: 65525:65525\n", "    user: 0:0\n"),
    "natsinit_writable": lambda text: replace_once(text, "    read_only: true\n    user: 65525:65525\n", "    user: 65525:65525\n"),
    "natsinit_image_other": lambda text: replace_once(text, NATSINIT_IMAGE, "    image: natsio/nats-box:0.19.7\n"),
    "natsinit_restart": lambda text: replace_once(text, NATSINIT_SECRETS, NATSINIT_SECRETS + "    restart: on-failure:5\n"),
    "natsinit_env_password": lambda text: replace_once(text, NATSINIT_SECRETS, NATSINIT_SECRETS + "    environment:\n      RUST_LOG: info\n"),
    "siem_waits_nats_only": lambda text: replace_in_whole_service(text, "  siem:\n", WAIT_NATSINIT, WAIT_NATS_ONLY),
    "metrics_waits_nats_only": lambda text: replace_in_whole_service(text, "  metrics:\n", WAIT_NATSINIT, WAIT_NATS_ONLY),
    "detection_waits_nats_only": lambda text: replace_in_whole_service(text, "  detection:\n", WAIT_NATSINIT, WAIT_NATS_ONLY),
    "gateway_waits_nats_only": lambda text: replace_in_whole_service(text, "  gateway:\n", WAIT_NATSINIT, WAIT_NATS_ONLY),
    "siem_chschema_dropped": lambda text: replace_in_whole_service(text, "  siem:\n", WAIT_CHSCHEMA, ""),
    "siem_chschema_started_only": lambda text: replace_in_whole_service(
        text, "  siem:\n", WAIT_CHSCHEMA, "      chschema:\n        condition: service_started\n"
    ),
    "siem_waits_started_only": lambda text: replace_in_whole_service(text, "  siem:\n", WAIT_NATSINIT, "      natsinit:\n        condition: service_started\n"),
    "zitadel_publish": lambda text: replace_in_whole_service(text, "\n  zitadel:\n", "    secrets: [zitadel_db, zitadel_masterkey, zitadel_tls_key", '    ports:\n      - "0.0.0.0:8080:8080"\n    secrets: [zitadel_db, zitadel_masterkey, zitadel_tls_key'),
    "zitadel_on_default": lambda text: replace_in_whole_service(text, "\n  zitadel:\n", "      zitadel_net: {}\n", "      zitadel_net: {}\n      default: {}\n"),
    "zitadel_env_masterkey": lambda text: replace_in_whole_service(text, "\n  zitadel:\n", "    sysctls:\n", "    environment:\n      RUST_LOG: info\n    sysctls:\n"),
    "zitadel_forwarding_on": lambda text: replace_in_whole_service(text, "\n  zitadel:\n", "net.ipv4.ip_forward=0", "net.ipv4.ip_forward=1"),
    "zitadel_key_dir": lambda text: replace_in_whole_service(text, "\n  zitadel:\n", "    volumes:\n", "    volumes:\n      - ./secrets/zitadel-out:/run/zitadel-out\n"),
    "zitadel_unpinned": lambda text: replace_in_whole_service(text, "\n  zitadel:\n", "@sha256:169179455987c52d89c6c719bcd2871d6797e8a8df7c44396cd96d34eec56363", ""),
    "zitadel_secret_store_key": lambda text: replace_in_whole_service(text, "\n  zitadel:\n", "zitadel_tls_cert, pg_ca]", "zitadel_tls_cert, pg_ca, zitadel_db_password]"),
    "zitadelsetup_cap_add": lambda text: replace_in_whole_service(text, "\n  zitadelsetup:\n", "    sysctls:\n", "    cap_add: [SYS_ADMIN]\n    sysctls:\n"),
    "zitadelsetup_on_zitadel_net": lambda text: replace_in_whole_service(text, "\n  zitadelsetup:\n", "      zitadel_pg: {}\n", "      zitadel_pg: {}\n      zitadel_net: {}\n"),
    "zitadelsetup_root": lambda text: replace_in_whole_service(text, "\n  zitadelsetup:\n", "    user: 65532:65532\n", "    user: 0:0\n"),
    "zitadelschema_default_net": lambda text: replace_in_whole_service(text, "\n  zitadelschema:\n", "      zitadel_pg: {}\n", "      default: {}\n"),
    "zitadelinit_publish": lambda text: replace_in_whole_service(text, "\n  zitadelinit:\n", "    secrets: [pg_ca]\n", '    secrets: [pg_ca]\n    ports:\n      - "0.0.0.0:8081:8081"\n'),
    "zitadelinit_on_default": lambda text: replace_in_whole_service(text, "\n  zitadelinit:\n", "      zitadel_net: {}\n", "      zitadel_net: {}\n      default: {}\n"),
    "zitadelinit_root": lambda text: replace_in_whole_service(text, "\n  zitadelinit:\n", "    user: 65532:65532\n", "    user: 0:0\n"),
    "zitadelinit_bind_secrets": lambda text: replace_in_whole_service(text, "\n  zitadelinit:\n", "    tmpfs:\n", "      - ./secrets:/srv/secrets:ro\n    tmpfs:\n"),
    "zitadeladmin_publish": lambda text: replace_in_whole_service(text, "\n  zitadeladmin:\n", "    secrets: [pg_ca]\n", '    secrets: [pg_ca]\n    ports:\n      - "0.0.0.0:8081:8081"\n'),
    "zitadeladmin_on_default": lambda text: replace_in_whole_service(text, "\n  zitadeladmin:\n", "      zitadel_net: {}\n", "      zitadel_net: {}\n      default: {}\n"),
    "zitadeladmin_root": lambda text: replace_in_whole_service(text, "\n  zitadeladmin:\n", "    user: 65532:65532\n", "    user: 0:0\n"),
    "zitadeladmin_bind_secrets": lambda text: replace_in_whole_service(text, "\n  zitadeladmin:\n", "    tmpfs:\n", "      - ./secrets:/srv/secrets:ro\n    tmpfs:\n"),
    "zitadeladmin_key_dir": lambda text: replace_in_whole_service(
        text, "\n  zitadeladmin:\n", "./secrets/zitadel-out/admin-key.json:/run/zitadel-out/admin-key.json:ro", "./secrets/zitadel-out:/run/zitadel-out"
    ),
    "zitadeladmin_profile_dropped": lambda text: replace_in_whole_service(text, "\n  zitadeladmin:\n", "    profiles: [admin]\n", ""),
    "zitadeladmin_settings_writable": lambda text: replace_in_whole_service(text, "\n  zitadeladmin:\n", "/run/zitadel-settings:ro", "/run/zitadel-settings"),
    "zitadel_net_not_internal": lambda text: replace_once(text, "  zitadel_net:\n    internal: true\n", "  zitadel_net:\n    internal: false\n"),
    "zitadel_pg_not_internal": lambda text: replace_once(text, "  zitadel_pg:\n    internal: true\n", "  zitadel_pg:\n    internal: false\n"),
    "siem_on_zitadel_net": lambda text: replace_in_whole_service(text, "  siem:\n", "    command: [", "    networks:\n      default: {}\n      zitadel_net: {}\n    command: ["),
    "platform_forwarding_on": lambda text: replace_in_whole_service(text, "\n  platform:\n", "net.ipv4.ip_forward=0", "net.ipv4.ip_forward=1"),
    "postgres_forwarding_on": lambda text: replace_in_whole_service(text, "\n  postgres:\n", "net.ipv4.ip_forward=0", "net.ipv4.ip_forward=1"),
    "platform_key_dir": lambda text: replace_in_whole_service(text, "\n  platform:\n", "      - state:/var/lib/ostyr\n", "      - state:/var/lib/ostyr\n      - ./secrets/zitadel-out:/run/zitadel-out\n"),
    "platform_enrol_token": lambda text: replace_in_whole_service(text, "\n  platform:\n", "      - state:/var/lib/ostyr\n", "      - state:/var/lib/ostyr\n      - ./secrets/zitadel-out/enrol-client.pat:/run/secrets/enrol:ro\n"),
    "zitadeladmin_enrol_token": lambda text: replace_in_whole_service(text, "\n  zitadeladmin:\n", "      - ./secrets/zitadel-settings:/run/zitadel-settings:ro\n", "      - ./secrets/zitadel-settings:/run/zitadel-settings:ro\n      - ./secrets/zitadel-out/enrol-client.pat:/run/zitadel-out/enrol-client.pat:ro\n"),
    "passkeyenrol_cap_add": lambda text: replace_in_whole_service(text, "\n  passkeyenrol:\n", "    cap_drop: [ALL]\n", "    cap_drop: [ALL]\n    cap_add: [NET_ADMIN]\n"),
    "passkeyenrol_secret_extra": lambda text: replace_in_whole_service(text, "\n  passkeyenrol:\n", "api_tls_cert, enrol_store_key]", "api_tls_cert, enrol_store_key, pg_password]"),
    "passkeyenrol_secret_login_token": lambda text: replace_in_whole_service(text, "\n  passkeyenrol:\n", "api_tls_cert, enrol_store_key]", "api_tls_cert, enrol_store_key, zitadel_login_token]"),
    "passkeyenrol_root": lambda text: replace_in_whole_service(text, "\n  passkeyenrol:\n", "    user: 65532:65532\n", "    user: 0:0\n"),
    "passkeyenrol_publish_other": lambda text: replace_in_whole_service(text, "\n  passkeyenrol:\n", "      - passkeystate:/var/lib/ostyr-passkey-enrol", "      - passkeystate:/var/lib/ostyr-passkey-enrol\n    ports:\n      - \"0.0.0.0:9446:8443\""),
    "passkeyenrol_publish_extra": lambda text: replace_in_whole_service(text, "\n  passkeyenrol:\n", "      - passkeystate:/var/lib/ostyr-passkey-enrol", "      - passkeystate:/var/lib/ostyr-passkey-enrol\n    ports:\n      - \"0.0.0.0:9445:8443\"\n      - \"0.0.0.0:5002:5002\""),
    "passkeyenrol_publish_unbound": lambda text: replace_in_whole_service(text, "\n  passkeyenrol:\n", "      - passkeystate:/var/lib/ostyr-passkey-enrol", "      - passkeystate:/var/lib/ostyr-passkey-enrol\n    ports:\n      - \"9445:8443\""),
    "passkey_published_directly": lambda text: replace_in_whole_service(text, "\n  passkeyenrol:\n", "      - passkeystate:/var/lib/ostyr-passkey-enrol", "      - passkeystate:/var/lib/ostyr-passkey-enrol\n    ports:\n      - \"0.0.0.0:9445:8443\""),
    "passkey_on_edge": lambda text: replace_in_whole_service(text, "\n  passkeyenrol:\n", "      passkey_pg: {}\n", "      passkey_pg: {}\n      waf_edge: {}\n"),
    "waf_passkey_not_internal": lambda text: replace_once(text, "  waf_passkey:\n    internal: true\n", "  waf_passkey:\n"),
    "passkeyenrol_state_shared": lambda text: replace_in_whole_service(text, "\n  passkeyenrol:\n", "      - passkeystate:/var/lib/ostyr-passkey-enrol", "      - state:/var/lib/ostyr-passkey-enrol"),
    "passkeyenrol_forwarding_on": lambda text: replace_in_whole_service(text, "\n  passkeyenrol:\n", "net.ipv4.ip_forward=0", "net.ipv4.ip_forward=1"),
    "passkeyenrol_on_default": lambda text: replace_in_whole_service(text, "\n  passkeyenrol:\n", "      zitadel_net: {}\n", "      zitadel_net: {}\n      default: {}\n"),
    "passkeyenrol_profile_dropped": lambda text: replace_in_whole_service(text, "\n  passkeyenrol:\n", "    profiles: [passkey]\n", ""),
    "passkeyenrol_depends_init_dropped": lambda text: replace_in_whole_service(
        text, "\n  passkeyenrol:\n", "      zitadelinit:\n        condition: service_completed_successfully\n", ""
    ),
    "passkeyenrol_writable_root": lambda text: replace_in_whole_service(text, "\n  passkeyenrol:\n", "    read_only: true\n", ""),
    "passkeyenrol_token_bind": lambda text: replace_in_whole_service(
        text, "\n  passkeyenrol:\n", "      - passkeystate:/var/lib/ostyr-passkey-enrol", "      - passkeystate:/var/lib/ostyr-passkey-enrol\n      - ./secrets/zitadel-passkey/enrol-client.pat:/run/secrets/enrol:ro\n"
    ),
    "passkeyenrol_passkey_dir_writable": lambda text: replace_in_whole_service(text, "\n  passkeyenrol:\n", "/run/ostyr-passkey:ro", "/run/ostyr-passkey"),
    "passkeyenrol_key_dir": lambda text: replace_in_whole_service(
        text, "\n  passkeyenrol:\n", "      - passkeystate:/var/lib/ostyr-passkey-enrol", "      - passkeystate:/var/lib/ostyr-passkey-enrol\n      - ./secrets/zitadel-out:/run/zitadel-out:ro\n"
    ),
    "platform_passkey_dir": lambda text: replace_in_whole_service(text, "\n  platform:\n", "      - state:/var/lib/ostyr\n", "      - state:/var/lib/ostyr\n      - ./secrets/zitadel-passkey:/run/zitadel-passkey:ro\n"),
    "zitadelsetup_passkey_dir": lambda text: replace_in_whole_service(
        text, "\n  zitadelsetup:\n", "      - ./secrets/zitadel-out:/run/zitadel-out", "      - ./secrets/zitadel-out:/run/zitadel-out\n      - ./secrets/zitadel-passkey:/run/zitadel-passkey"
    ),
    "zitadelinit_passkey_dir_readonly": lambda text: replace_in_whole_service(text, "\n  zitadelinit:\n", "/run/zitadel-passkey\n", "/run/zitadel-passkey:ro\n"),
    "zitadelinit_rp_writable": lambda text: replace_in_whole_service(text, "\n  zitadelinit:\n", "/run/passkey-rp:ro", "/run/passkey-rp"),
    "zitadelinit_passkey_dir_dropped": lambda text: replace_in_whole_service(text, "\n  zitadelinit:\n", "      - ./secrets/zitadel-passkey:/run/zitadel-passkey\n", ""),
    "web_on_passkey_pg": lambda text: replace_in_whole_service(text, "\n  web:\n", "        ipv4_address: 172.29.63.10\n", "        ipv4_address: 172.29.63.10\n      passkey_pg: {}\n"),
    "web_on_passkey_edge": lambda text: replace_in_whole_service(text, "\n  web:\n", "        ipv4_address: 172.29.63.10\n", "        ipv4_address: 172.29.63.10\n      waf_edge: {}\n"),
    "postgres_passkey_pg_dropped": lambda text: replace_in_whole_service(text, "\n  postgres:\n", "      passkey_pg: {}\n", ""),
    "passkey_pg_not_internal": lambda text: replace_once(text, "  passkey_pg:\n    internal: true\n", "  passkey_pg:\n    internal: false\n"),
    "web_gets_enrol_store_key": lambda text: replace_once(text, WEB_SECRETS, "    secrets: [pg_ca, api_tls_key, api_tls_cert, enrol_store_key]\n"),
    "web_gets_login_token": lambda text: replace_once(text, WEB_SECRETS, "    secrets: [pg_ca, api_tls_key, api_tls_cert, zitadel_login_token]\n"),
    "web_secret_extra": lambda text: replace_once(text, WEB_SECRETS, "    secrets: [pg_ca, api_tls_key, api_tls_cert, zitadel_db_password]\n"),
    "spool_metrics_writable": lambda text: replace_once(text, SPOOL_METRICS_VOLUME, SPOOL_RELAY_VOLUME),
    "spool_on_siem": lambda text: replace_once(text, SIEM_VOLUME, SIEM_VOLUME + SPOOL_METRICS_VOLUME),
    "spool_relay_unmounted": lambda text: replace_once(text, SPOOL_RELAY_VOLUME, ""),
    "spool_uncapped": lambda text: replace_once(text, SPOOL_OPTIONS, "o: uid=65531,mode=0755,nosuid,nodev,noexec\n"),
    "spool_exec_allowed": lambda text: replace_once(text, SPOOL_OPTIONS, "o: size=1m,uid=65531,mode=0755,nosuid,nodev\n"),
    "spool_mode_open": lambda text: replace_once(text, SPOOL_OPTIONS, "o: size=1m,uid=65531,mode=1777,nosuid,nodev,noexec\n"),
}


MIGRATING_START_SECONDS = 1800
PROBE_START_SECONDS = 120
HEARTBEAT_SERVICES = {
    "playbooks": (65533, 645),
    "certs": (65524, 905),
    "grc": (65523, 845),
    "attackpaths": (65522, 150),
    "hunt": (65521, 5165),
    "oncall": (65520, 3160),
    "metricalerts": (65527, 1200),
    "synthetic": (61181, 1100),
    "statuspage": (61180, 600),
    "sla": (61179, 5130),
    "vuln": (61178, 4500),
    "intel": (61170, 5100),
}
OTHER_UID = 65532


def heartbeat_test_line(name, age):
    return '      test: ["CMD", "/usr/local/bin/ostyr-healthcheck", "file-age", "/run/ostyr-heartbeat/%s", "%d"]\n' % (name, age)


def heartbeat_tmpfs(uid):
    return "    tmpfs:\n      - /run/ostyr-heartbeat:uid=%d,gid=%d,mode=0700,size=64k\n" % (uid, uid)


def start_period_mutant(marker, seconds, change):
    line = "      start_period: %ds"
    return lambda text: replace_in_whole_service(text, marker, line % seconds, line % (seconds + change))


def heartbeat_mutants(name, uid, age):
    marker = "\n  %s:\n" % name
    return {
        name + "_max_age_too_small": lambda text: replace_in_whole_service(text, marker, heartbeat_test_line(name, age), heartbeat_test_line(name, age - 1)),
        name + "_max_age_over_ceiling": lambda text: replace_in_whole_service(text, marker, heartbeat_test_line(name, age), heartbeat_test_line(name, 86401)),
        name + "_start_period_too_small": start_period_mutant(marker, MIGRATING_START_SECONDS, -1),
        name + "_start_period_too_long": start_period_mutant(marker, MIGRATING_START_SECONDS, 1),
        name + "_heartbeat_tmpfs_dropped": lambda text: replace_in_whole_service(text, marker, heartbeat_tmpfs(uid), ""),
        name + "_heartbeat_tmpfs_other_uid": lambda text: replace_in_whole_service(text, marker, heartbeat_tmpfs(uid), heartbeat_tmpfs(OTHER_UID)),
        name
        + "_depended_on_healthy": lambda text: replace_in_whole_service(
            text, "\n  detection:\n", "    depends_on:\n", "    depends_on:\n      %s:\n        condition: service_healthy\n" % name
        ),
        name
        + "_depended_on_listed": lambda text: replace_in_whole_service(
            text, "\n  wafapply:\n", "    depends_on:\n      - waf\n", "    depends_on:\n      - waf\n      - %s\n" % name
        ),
    }


for heartbeat_name, (heartbeat_uid, heartbeat_age) in HEARTBEAT_SERVICES.items():
    MUTANTS.update(heartbeat_mutants(heartbeat_name, heartbeat_uid, heartbeat_age))
BUS_SERVICES = {
    "siem": (65529, 179, 125),
    "metrics": (65528, 179, 125),
    "detection": (65526, 522, 125),
    "gateway": (65534, 125, 125),
    "relay": (65531, 121, 30),
}
RELAY_COMMAND = '    command: ["/usr/local/bin/ostyr-relay", "/etc/ostyr/relay/relay.yaml", "/var/lib/ostyr-relay/relay-audit.log", "/run/ostyr-heartbeat/relay"]\n'


def bus_mutants(name, uid, age, start):
    marker = "\n  %s:\n" % name
    shell = '      test: ["CMD-SHELL", "/usr/local/bin/ostyr-healthcheck file-age /run/ostyr-heartbeat/%s %d"]\n' % (name, age)
    interpolated = '      test: ["CMD", "/usr/local/bin/ostyr-healthcheck", "file-age", "/run/ostyr-heartbeat/%s", "${AGE}"]\n' % name
    return {
        name + "_max_age_too_small": lambda text: replace_in_whole_service(text, marker, heartbeat_test_line(name, age), heartbeat_test_line(name, age - 1)),
        name + "_max_age_over_ceiling": lambda text: replace_in_whole_service(text, marker, heartbeat_test_line(name, age), heartbeat_test_line(name, 86401)),
        name + "_start_period_too_small": lambda text: replace_in_whole_service(text, marker, "      start_period: %ds" % start, "      start_period: %ds" % (start - 1)),
        name + "_heartbeat_tmpfs_dropped": lambda text: replace_in_whole_service(text, marker, heartbeat_tmpfs(uid), ""),
        name + "_heartbeat_tmpfs_other_uid": lambda text: replace_in_whole_service(text, marker, heartbeat_tmpfs(uid), heartbeat_tmpfs(OTHER_UID)),
        name + "_healthcheck_shell_form": lambda text: replace_in_whole_service(text, marker, heartbeat_test_line(name, age), shell),
        name + "_healthcheck_interpolated": lambda text: replace_in_whole_service(text, marker, heartbeat_test_line(name, age), interpolated),
        name
        + "_depended_on_healthy": lambda text: replace_in_whole_service(
            text, "\n  certs:\n", "    depends_on:\n", "    depends_on:\n      %s:\n        condition: service_healthy\n" % name
        ),
    }


for bus_name, (bus_uid, bus_age, bus_start) in BUS_SERVICES.items():
    MUTANTS.update(bus_mutants(bus_name, bus_uid, bus_age, bus_start))
MUTANTS.update(
    {
        "relay_heartbeat_argument_dropped": lambda text: replace_in_whole_service(
            text, "\n  relay:\n", RELAY_COMMAND, RELAY_COMMAND.replace(', "/run/ostyr-heartbeat/relay"]', "]")
        ),
        "relay_heartbeat_argument_moved": lambda text: replace_in_whole_service(
            text, "\n  relay:\n", RELAY_COMMAND, RELAY_COMMAND.replace("/run/ostyr-heartbeat/relay", "/var/lib/ostyr-relay/relay-audit.log")
        ),
    }
)
MUTANTS.update(
    {
        "healthcheck_shell_form": lambda text: replace_in_whole_service(
            text,
            "\n  hunt:\n",
            heartbeat_test_line("hunt", 5165),
            '      test: ["CMD-SHELL", "/usr/local/bin/ostyr-healthcheck file-age /run/ostyr-heartbeat/hunt 5165"]\n',
        ),
        "certs_secret_under_heartbeat": lambda text: replace_once(text, "        target: /srv/certs/agent_ca.crt\n", "        target: /run/ostyr-heartbeat/agent_ca.crt\n"),
        "oncall_second_tmpfs_under_heartbeat": lambda text: replace_in_whole_service(
            text, "\n  oncall:\n", heartbeat_tmpfs(65520), heartbeat_tmpfs(65520) + "      - /run/ostyr-heartbeat/extra:uid=65520,mode=0700\n"
        ),
        "grc_volume_under_heartbeat": lambda text: replace_in_whole_service(
            text, "\n  grc:\n", "      - grcstate:/var/lib/ostyr-grc\n", "      - grcstate:/var/lib/ostyr-grc\n      - grcstate:/run/ostyr-heartbeat/state\n"
        ),
        "hunt_bind_under_heartbeat": lambda text: replace_in_whole_service(
            text, "\n  hunt:\n", "      - huntstate:/var/lib/ostyr-hunt\n", "      - huntstate:/var/lib/ostyr-hunt\n      - ./config:/run/ostyr-heartbeat/config:ro\n"
        ),
        "oncall_depended_on_started": lambda text: replace_in_whole_service(
            text, "\n  siem:\n", "    depends_on:\n", "    depends_on:\n      oncall:\n        condition: service_started\n"
        ),
    }
)

HTTPS_SERVICES = {"platform": "8443", "web": "9443", "passkeyenrol": "8443"}
HTTPS_START_SECONDS = {"platform": MIGRATING_START_SECONDS, "web": PROBE_START_SECONDS, "passkeyenrol": MIGRATING_START_SECONDS}
HTTPS_MOUNT_LINES = {
    "platform": "      - state:/var/lib/ostyr\n",
    "web": "      - webstate:/var/lib/ostyr\n",
    "passkeyenrol": "      - passkeystate:/var/lib/ostyr-passkey-enrol\n",
}


def https_test_line(port, server_name="platform", ca="/run/secrets/pg_ca", deadline="3000"):
    return (
        '      test: ["CMD", "/usr/local/bin/ostyr-healthcheck", "https", "127.0.0.1:%s", "%s", "%s", "/health", "%s"]\n' % (port, server_name, ca, deadline)
    )


def https_mutants(name, port):
    marker = "\n  %s:\n" % name
    good = https_test_line(port)
    other_port = "9443" if port == "8443" else "8443"
    return {
        name + "_https_shell_form": lambda text: replace_in_whole_service(
            text, marker, good, '      test: ["CMD-SHELL", "/usr/local/bin/ostyr-healthcheck https 127.0.0.1:%s platform /run/secrets/pg_ca /health 3000"]\n' % port
        ),
        name + "_https_server_name_changed": lambda text: replace_in_whole_service(text, marker, good, https_test_line(port, server_name="localhost")),
        name + "_https_deadline_over_timeout": lambda text: replace_in_whole_service(text, marker, good, https_test_line(port, deadline="9000")),
        name + "_https_port_changed": lambda text: replace_in_whole_service(text, marker, good, https_test_line(other_port)),
        name + "_https_ca_is_key": lambda text: replace_in_whole_service(text, marker, good, https_test_line(port, ca="/run/secrets/api_tls_key")),
        name + "_https_start_period_too_small": start_period_mutant(marker, HTTPS_START_SECONDS[name], -1),
        name + "_https_start_period_too_long": start_period_mutant(marker, HTTPS_START_SECONDS[name], 1),
        name + "_https_argument_interpolated": lambda text: replace_in_whole_service(text, marker, good, https_test_line(port, deadline="${DEADLINE}")),
        name + "_https_adds_secret": lambda text: replace_in_whole_service(text, marker, "api_tls_cert", "api_tls_cert, nats_server_cert"),
        name
        + "_https_adds_mount": lambda text: replace_in_whole_service(
            text, marker, HTTPS_MOUNT_LINES[name], HTTPS_MOUNT_LINES[name] + "      - ./secrets:/run/probe-ca:ro\n"
        ),
        name
        + "_https_depended_on_healthy": lambda text: replace_in_whole_service(
            text, "\n  certs:\n", "    depends_on:\n", "    depends_on:\n      %s:\n        condition: service_healthy\n" % name
        ),
    }


for https_name, https_port in HTTPS_SERVICES.items():
    MUTANTS.update(https_mutants(https_name, https_port))
WAF_TEST = '      test: ["CMD", "/usr/local/bin/ostyr-healthcheck", "tcp", "127.0.0.1:8443", "3000"]\n'
MUTANTS.update(
    {
        "https_probe_ca_is_key": lambda text: replace_in_whole_service(text, "\n  platform:\n", "/run/secrets/pg_ca\", \"/health", "/run/secrets/api_tls_key\", \"/health"),
        "pg_ca_source_changed": lambda text: replace_once(text, "  pg_ca:\n    file: ./secrets/ca.crt\n", "  pg_ca:\n    file: ./secrets/store.key\n"),
        "waf_probe_removed": lambda text: replace_in_whole_service(
            text, "\n  waf:\n", "\n    healthcheck:\n" + WAF_TEST + "      interval: 30s\n      timeout: 5s\n      retries: 3\n      start_period: 120s", ""
        ),
        "waf_healthcheck_shell_form": lambda text: replace_in_whole_service(
            text, "\n  waf:\n", WAF_TEST, '      test: ["CMD-SHELL", "/usr/local/bin/ostyr-healthcheck tcp 127.0.0.1:8443 3000"]\n'
        ),
        "relay_probe_uses_tcp": lambda text: replace_in_whole_service(
            text, "\n  relay:\n", heartbeat_test_line("relay", 121), '      test: ["CMD", "/usr/local/bin/ostyr-healthcheck", "tcp", "127.0.0.1:7443", "3000"]\n'
        ),
        "gateway_probe_uses_tcp": lambda text: replace_in_whole_service(
            text, "\n  gateway:\n", heartbeat_test_line("gateway", 125), '      test: ["CMD", "/usr/local/bin/ostyr-healthcheck", "tcp", "127.0.0.1:7444", "3000"]\n'
        ),
        "siem_depended_on_healthy_trailing_space": lambda text: replace_in_whole_service(
            text, "\n  detection:\n", "    depends_on:\n", "    depends_on:\n      siem:\n        condition: service_healthy \n"
        ),
        "platform_depended_on_healthy_trailing_space": lambda text: replace_in_whole_service(
            text, "\n  certs:\n", "    depends_on:\n", "    depends_on:\n      platform:\n        condition: service_healthy \n"
        ),
        "grc_depended_on_healthy_trailing_space": lambda text: replace_in_whole_service(
            text, "\n  detection:\n", "    depends_on:\n", "    depends_on:\n      grc:\n        condition: service_healthy \n"
        ),
        "waf_probe_port_changed": lambda text: replace_in_whole_service(text, "\n  waf:\n", "127.0.0.1:8443", "127.0.0.1:9443"),
        "waf_probe_deadline_over_timeout": lambda text: replace_in_whole_service(text, "\n  waf:\n", '"3000"]', '"9000"]'),
        "waf_start_period_too_small": start_period_mutant("\n  waf:\n", PROBE_START_SECONDS, -1),
        "waf_start_period_too_long": start_period_mutant("\n  waf:\n", PROBE_START_SECONDS, 1),
        "siem_start_period_over_the_one": start_period_mutant("\n  siem:\n", BUS_SERVICES["siem"][2], MIGRATING_START_SECONDS),
        "waf_depended_on_healthy": lambda text: replace_in_whole_service(
            text, "\n  detection:\n", "    depends_on:\n", "    depends_on:\n      waf:\n        condition: service_healthy\n"
        ),
        "healthcheck_argument_interpolated": lambda text: replace_in_whole_service(
            text, "\n  waf:\n", '"tcp", "127.0.0.1:8443", "3000"]', '"tcp", "127.0.0.1:8443", "${DEADLINE:-3000}"]'
        ),
    }
)

SYNTH_SECRETS = "    secrets: [pg_ca, synthetic_pg_password, clickhouse_synthetic_password]\n"
SYNTH_VOLUME = "      - syntheticstate:/var/lib/ostyr-synthetic\n"
STATUS_SECRETS = "    secrets: [pg_ca, statuspage_pg_password, clickhouse_statuspage_password]\n"
STATUS_VOLUME = "      - statusstate:/var/lib/ostyr-status-page\n"
SYNTH_NETWORKS = "      default: {}\n      relay_edge: {}\n"
STATUS_NETWORKS = "      default: {}\n      waf_status:\n        ipv4_address: 172.29.76.11\n"
WEB_NETWORKS = "      waf_web:\n        ipv4_address: 172.29.72.11\n"


def status_service_mutants(name, uid, other_uid, secrets, volume, state_other):
    marker = "\n  %s:\n" % name
    user = "    user: %d:%d\n" % (uid, uid)
    return {
        name + "_key_secret": lambda text: replace_once(text, secrets, secrets.replace("]", ", api_tls_key]")),
        name + "_secret_other": lambda text: replace_once(text, secrets, secrets.replace("]", ", hunt_pg_password]")),
        name + "_root": lambda text: replace_once(text, user, "    user: 0:0\n"),
        name + "_user_dropped": lambda text: replace_once(text, user, ""),
        name + "_writable": lambda text: replace_once(text, "    read_only: true\n" + user, user),
        name + "_cap_add": lambda text: replace_once(text, volume, volume + "    cap_add: [SYS_ADMIN]\n"),
        name + "_publish": lambda text: replace_once(text, volume, volume + '    ports:\n      - "0.0.0.0:7008:7008"\n'),
        name + "_bind_secrets": lambda text: replace_once(text, volume, volume + "      - ./secrets:/srv/secrets:ro\n"),
        name + "_state_shared": lambda text: replace_once(text, volume, "      - state:" + volume.split(":", 1)[1]),
        name + "_uid_shared": lambda text: replace_once(text, user, "    user: %d:%d\n" % (other_uid, other_uid)),
    }


MUTANTS.update(status_service_mutants("synthetic", 61181, 61180, SYNTH_SECRETS, SYNTH_VOLUME, "statusstate"))
MUTANTS.update(status_service_mutants("statuspage", 61180, 61181, STATUS_SECRETS, STATUS_VOLUME, "syntheticstate"))
MUTANTS.update(
    {
        "synthetic_secret_statuspage": lambda text: replace_once(text, SYNTH_SECRETS, SYNTH_SECRETS.replace("]", ", statuspage_pg_password]")),
        "statuspage_secret_synthetic": lambda text: replace_once(text, STATUS_SECRETS, STATUS_SECRETS.replace("]", ", synthetic_pg_password]")),
        "synthetic_on_relay_net": lambda text: replace_once(text, SYNTH_NETWORKS, SYNTH_NETWORKS + "      relay_net: {}\n"),
        "synthetic_on_waf_status": lambda text: replace_once(text, SYNTH_NETWORKS, SYNTH_NETWORKS + "      waf_status: {}\n"),
        "synthetic_platform_wait_dropped": lambda text: replace_in_whole_service(
            text, "\n  synthetic:\n", "      platform:\n        condition: service_started\n", ""
        ),
        "synthetic_waits_platform_healthy": lambda text: replace_in_whole_service(
            text, "\n  synthetic:\n", "      platform:\n        condition: service_started\n", "      platform:\n        condition: service_healthy\n"
        ),
        "statuspage_on_waf_api": lambda text: replace_once(text, STATUS_NETWORKS, STATUS_NETWORKS + "      waf_api: {}\n"),
        "statuspage_on_relay_edge": lambda text: replace_once(text, STATUS_NETWORKS, STATUS_NETWORKS + "      relay_edge: {}\n"),
        "statuspage_address_moved": lambda text: replace_once(text, STATUS_NETWORKS, STATUS_NETWORKS.replace("76.11", "76.12")),
        "waf_status_port_dropped": lambda text: replace_once(text, '      - "0.0.0.0:9446:9446"\n', ""),
        "waf_extra_entry_port": lambda text: replace_once(text, '      - "0.0.0.0:9446:9446"\n', '      - "0.0.0.0:9446:9446"\n      - "0.0.0.0:9447:9447"\n'),
        "waf_status_network_dropped": lambda text: replace_in_whole_service(text, "\n  waf:\n", "      waf_status:\n        ipv4_address: 172.29.76.10\n", ""),
        "waf_status_not_internal": lambda text: replace_once(text, "  waf_status:\n    internal: true\n", "  waf_status:\n    internal: false\n"),
        "other_service_on_waf_status": lambda text: replace_once(text, WEB_NETWORKS, WEB_NETWORKS + "      waf_status: {}\n"),
        "other_service_on_relay_edge": lambda text: replace_once(text, WEB_NETWORKS, WEB_NETWORKS + "      relay_edge: {}\n"),
        "platform_default_address_moved": lambda text: replace_once(text, "ipv4_address: 172.29.63.12\n", "ipv4_address: 172.29.63.13\n"),
        "relay_edge_address_moved": lambda text: replace_once(text, "ipv4_address: 172.29.65.10\n", "ipv4_address: 172.29.65.11\n"),
    }
)

SLA_SECRETS = "    secrets: [pg_ca, sla_pg_password, sla_clickhouse_password]\n"
SLA_VOLUME = "      - slastate:/var/lib/ostyr-sla\n"
SLA_USER = "    user: 61179:61179\n"
SLA_MUTANTS = status_service_mutants("sla", 61179, 61180, SLA_SECRETS, SLA_VOLUME, "statusstate")
SLA_MUTANTS["sla_key_secret_added"] = SLA_MUTANTS.pop("sla_key_secret")
MUTANTS.update(SLA_MUTANTS)
MUTANTS.update(
    {
        "sla_uid_unlisted_in_block": lambda text: replace_once(text, SLA_USER, "    user: 61169:61169\n"),
        "sla_stop_grace_too_small": lambda text: replace_in_whole_service(text, "\n  sla:\n", "    stop_grace_period: 70s\n", "    stop_grace_period: 69s\n"),
        "sla_stop_grace_dropped": lambda text: replace_in_whole_service(text, "\n  sla:\n", "    stop_grace_period: 70s\n", ""),
        "sla_heartbeat_under_state": lambda text: replace_in_whole_service(
            text, "\n  sla:\n", SLA_VOLUME, SLA_VOLUME + "      - slastate:/run/ostyr-heartbeat/state\n"
        ),
        "sla_clickhouse_wait_dropped": lambda text: replace_in_whole_service(
            text, "\n  sla:\n", "      clickhouse:\n        condition: service_healthy\n", ""
        ),
        "sla_chschema_wait_dropped": lambda text: replace_in_whole_service(
            text, "\n  sla:\n", "      chschema:\n        condition: service_completed_successfully\n", ""
        ),
        "sla_on_relay_edge": lambda text: replace_in_whole_service(text, "\n  sla:\n", "    sysctls:\n", "    networks:\n      relay_edge: {}\n    sysctls:\n"),
        "sla_secret_clickhouse_slametrics": lambda text: replace_once(text, SLA_SECRETS, SLA_SECRETS.replace("]", ", clickhouse_slametrics_password]")),
        "sla_secret_reader_copy": lambda text: replace_once(text, SLA_SECRETS, SLA_SECRETS.replace("sla_clickhouse_password", "metricalerts_clickhouse_password")),
    }
)

VULN_SECRETS = "    secrets: [pg_ca, vuln_pg_password, vuln_clickhouse_password]\n"
VULN_VOLUME = "      - vulnstate:/var/lib/ostyr-vuln\n"
VULN_FEEDS = "      - ./feeds:/var/lib/ostyr-vuln-feeds:ro\n"
VULN_USER = "    user: 61178:61178\n"
VULN_MUTANTS = status_service_mutants("vuln", 61178, 61179, VULN_SECRETS, VULN_VOLUME, "slastate")
VULN_MUTANTS["vuln_key_secret_added"] = VULN_MUTANTS.pop("vuln_key_secret")
VULN_MUTANTS["vuln_read_only_removed"] = VULN_MUTANTS.pop("vuln_writable")
VULN_MUTANTS["vuln_cap_add"] = lambda text: replace_once(text, VULN_FEEDS, VULN_FEEDS + "    cap_add: [SYS_ADMIN]\n")
VULN_MUTANTS["vuln_publish"] = lambda text: replace_once(text, VULN_FEEDS, VULN_FEEDS + '    ports:\n      - "0.0.0.0:7008:7008"\n')
VULN_MUTANTS["sla_uid_shared_with_vuln"] = lambda text: replace_once(text, SLA_USER, VULN_USER)
MUTANTS.update(VULN_MUTANTS)
MUTANTS.update(
    {
        "vuln_uid_unlisted_in_block": lambda text: replace_once(text, VULN_USER, "    user: 61169:61169\n"),
        "vuln_stop_grace_too_small": lambda text: replace_in_whole_service(text, "\n  vuln:\n", "    stop_grace_period: 180s\n", "    stop_grace_period: 179s\n"),
        "vuln_stop_grace_dropped": lambda text: replace_in_whole_service(text, "\n  vuln:\n", "    stop_grace_period: 180s\n", ""),
        "vuln_feeds_writable": lambda text: replace_once(text, VULN_FEEDS, VULN_FEEDS.replace(":ro", "")),
        "vuln_feeds_is_secrets": lambda text: replace_once(text, VULN_FEEDS, "      - ./secrets:/var/lib/ostyr-vuln-feeds:ro\n"),
        "vuln_feeds_is_project": lambda text: replace_once(text, VULN_FEEDS, "      - .:/var/lib/ostyr-vuln-feeds:ro\n"),
        "vuln_feeds_dropped": lambda text: replace_once(text, VULN_FEEDS, ""),
        "sla_gets_vuln_feeds": lambda text: replace_in_whole_service(text, "\n  sla:\n", SLA_VOLUME, SLA_VOLUME + VULN_FEEDS),
        "sla_gets_vuln_state": lambda text: replace_in_whole_service(text, "\n  sla:\n", SLA_VOLUME, SLA_VOLUME + VULN_VOLUME),
        "vuln_heartbeat_under_state": lambda text: replace_in_whole_service(
            text, "\n  vuln:\n", VULN_VOLUME, VULN_VOLUME + "      - vulnstate:/run/ostyr-heartbeat/state\n"
        ),
        "vuln_clickhouse_wait_dropped": lambda text: replace_in_whole_service(
            text, "\n  vuln:\n", "      clickhouse:\n        condition: service_healthy\n", ""
        ),
        "vuln_chschema_wait_dropped": lambda text: replace_in_whole_service(
            text, "\n  vuln:\n", "      chschema:\n        condition: service_completed_successfully\n", ""
        ),
        "vuln_on_relay_edge": lambda text: replace_in_whole_service(text, "\n  vuln:\n", "    sysctls:\n", "    networks:\n      relay_edge: {}\n    sysctls:\n"),
        "vuln_secret_reader_copy": lambda text: replace_once(text, VULN_SECRETS, VULN_SECRETS.replace("vuln_clickhouse_password", "metricalerts_clickhouse_password")),
        "vuln_secret_events_source": lambda text: replace_once(text, VULN_SECRETS, VULN_SECRETS.replace("vuln_clickhouse_password", "clickhouse_events_password")),
        "vuln_secret_sla_copy": lambda text: replace_once(text, VULN_SECRETS, VULN_SECRETS.replace("]", ", sla_clickhouse_password]")),
        "wafownlogkeep_removed": lambda text: remove_service(text, "wafownlogkeep"),
        "crowdsec_own_wait_dropped": lambda text: replace_in_whole_service(text, "\n  crowdsec:\n", "      wafownlogkeep:\n        condition: service_healthy\n", ""),
        "crowdsec_own_log_writable": lambda text: replace_in_whole_service(
            text, "\n  crowdsec:\n", "        target: /var/log/caddy-own\n        read_only: true\n", "        target: /var/log/caddy-own\n"
        ),
        "wafownlogkeep_on_waflog": lambda text: replace_in_whole_service(text, "\n  wafownlogkeep:\n", "source: wafownlog\n", "source: waflog\n"),
        "max_connections_dropped": lambda text: replace_once(text, PG_MAX_CONNECTIONS, ""),
        "max_connections_lowered": lambda text: replace_once(text, PG_MAX_CONNECTIONS, PG_MAX_CONNECTIONS.replace("200", "100")),
        "max_connections_later_override": lambda text: replace_once(text, PG_MAX_CONNECTIONS, PG_MAX_CONNECTIONS + PG_MAX_CONNECTIONS.replace("200", "100")),
        "max_connections_later_dash": lambda text: replace_once(
            text, PG_MAX_CONNECTIONS, PG_MAX_CONNECTIONS + PG_MAX_CONNECTIONS.replace("max_connections=200", "Max-Connections=100")
        ),
        "max_connections_short_option": lambda text: replace_once(text, PG_MAX_CONNECTIONS, PG_MAX_CONNECTIONS + "      - -N100\n"),
        "own_key_as_subpath": lambda text: replace_in_whole_service(
            text,
            "\n  crowdsecinit:\n",
            "      - crowdsecownkey:/var/lib/ostyr-crowdsec-state/bouncer-own\n",
            "      - type: volume\n        source: crowdsecstate\n        target: /var/lib/ostyr-crowdsec-state/bouncer-own\n        volume:\n          subpath: bouncer-own\n",
        ),
        "own_key_volume_dropped": lambda text: replace_in_whole_service(
            text, "\n  crowdsecinit:\n", "      - crowdsecownkey:/var/lib/ostyr-crowdsec-state/bouncer-own\n", ""
        ),
        "service_never_restarted": lambda text: replace_in_whole_service(text, "\n  oncall:\n", "    restart: unless-stopped\n", ""),
        "service_restarted_on_failure": lambda text: replace_in_whole_service(text, "\n  oncall:\n", "    restart: unless-stopped\n", "    restart: on-failure:5\n"),
        "docker_socket_mounted": lambda text: replace_once(text, SYNTH_VOLUME, SYNTH_VOLUME + "      - /var/run/docker.sock:/var/run/docker.sock\n"),
        "project_renamed": lambda text: replace_once(text, "name: ostyr\n", "name: other\n"),
        "vuln_command_other_settings": lambda text: replace_once(text, '"/etc/ostyr/vuln.yaml"]', '"/etc/ostyr/sla.yaml"]'),
    }
)

INTEL_MARKER = "\n  intel:\n"
INTEL_SECRETS = "    secrets: [pg_ca, intel_pg_password, clickhouse_intelload_password, clickhouse_intelread_password]\n"
INTEL_VOLUME = "      - intelstate:/var/lib/ostyr-intel\n"
INTEL_FEEDS = "      - ./intel-feeds:/var/lib/ostyr-intel-feeds:ro\n"
INTEL_USER = "    user: 61170:61170\n"
INTEL_GRACE = "    stop_grace_period: 1500s\n"
INTEL_MEMORY = "    mem_limit: 1g\n"


def intel_mutant(old, new):
    return lambda text: replace_in_whole_service(text, INTEL_MARKER, old, new)


def intel_removed(text):
    start = text.index(INTEL_MARKER)
    return text[:start] + text[text.index("\n  passkeyenrol:\n", start) :]


INTEL_MUTANTS = status_service_mutants("intel", 61170, 61178, INTEL_SECRETS, INTEL_VOLUME, "vulnstate")
INTEL_MUTANTS["intel_cap_add"] = intel_mutant(INTEL_FEEDS, INTEL_FEEDS + "    cap_add: [SYS_ADMIN]\n")
INTEL_MUTANTS["intel_publish"] = intel_mutant(INTEL_FEEDS, INTEL_FEEDS + '    ports:\n      - "0.0.0.0:7008:7008"\n')
MUTANTS.update(INTEL_MUTANTS)
MUTANTS.update(
    {
        "intel_uid_neighbour_unlisted": intel_mutant(INTEL_USER, INTEL_USER.replace("61170", "61171")),
        "intel_feeds_writable": intel_mutant(INTEL_FEEDS, INTEL_FEEDS.replace(":ro", "")),
        "intel_feeds_is_secrets": intel_mutant(INTEL_FEEDS, INTEL_FEEDS.replace("./intel-feeds", "./secrets")),
        "intel_feeds_dropped": intel_mutant(INTEL_FEEDS, ""),
        "intel_memory_dropped": intel_mutant(INTEL_MEMORY, ""),
        "intel_memory_half": intel_mutant(INTEL_MEMORY, "    mem_limit: 512m\n"),
        "intel_memory_thousandfold": intel_mutant(INTEL_MEMORY, "    mem_limit: 1000g\n"),
        "vuln_memory_limited": lambda text: replace_in_whole_service(text, "\n  vuln:\n", VULN_USER, VULN_USER + INTEL_MEMORY),
        "intel_stop_grace_under_the_rounds": intel_mutant(INTEL_GRACE, "    stop_grace_period: 1300s\n"),
        "intel_stop_grace_thousandfold": intel_mutant(INTEL_GRACE, "    stop_grace_period: 1500000s\n"),
        "intel_stop_grace_dropped": intel_mutant(INTEL_GRACE, ""),
        "intel_max_age_thousandfold": intel_mutant(heartbeat_test_line("intel", 5100), heartbeat_test_line("intel", 5100000)),
        "intel_max_age_raised": intel_mutant(heartbeat_test_line("intel", 5100), heartbeat_test_line("intel", 51000)),
        "intel_loader_secret_dropped": intel_mutant(INTEL_SECRETS, INTEL_SECRETS.replace(" clickhouse_intelload_password,", "")),
        "intel_secret_service_password": intel_mutant(INTEL_SECRETS, INTEL_SECRETS.replace("intel_pg_password", "pg_service_password")),
        "intel_heartbeat_under_state": intel_mutant(INTEL_VOLUME, INTEL_VOLUME + "      - intelstate:/run/ostyr-heartbeat/state\n"),
        "intel_postgres_wait_dropped": intel_mutant("      postgres:\n        condition: service_healthy\n", ""),
        "intel_clickhouse_wait_dropped": intel_mutant("      clickhouse:\n        condition: service_healthy\n", ""),
        "intel_chschema_wait_dropped": intel_mutant("      chschema:\n        condition: service_completed_successfully\n", ""),
        "intel_on_relay_edge": intel_mutant("    sysctls:\n", "    networks:\n      relay_edge: {}\n    sysctls:\n"),
        "intel_command_other_settings": intel_mutant('"/etc/ostyr/intel.yaml"]', '"/etc/ostyr/vuln.yaml"]'),
        "intel_removed": intel_removed,
        "vuln_gets_intel_feeds": lambda text: replace_in_whole_service(text, "\n  vuln:\n", VULN_VOLUME, VULN_VOLUME + INTEL_FEEDS),
    }
)


LOG_CAP = "    logging:\n      driver: json-file\n      options:\n        max-size: 10m\n        max-file: 3\n"
INFO_LEVEL = "    environment:\n      RUST_LOG: info\n"
PG_TEST = '["CMD", "/usr/lib/postgresql/16/bin/pg_isready", "-U", "ostyr_service", "-d", "ostyr"]'
CH_TEST = '["CMD", "/usr/bin/wget", "--no-verbose", "--tries=1", "--spider", "--no-check-certificate", "https://localhost:8443/ping"]'
CROWDSEC_SCRIPT = '"/etc/ostyr-crowdsec/health.sh"]'
FAST_CHECKS = {"postgres": 5, "clickhouse": 5, "zitadel": 5, "waflogkeep": 3, "wafownlogkeep": 3, "crowdsec": 10}
ONE_SHARE_AGE = 262


def fast_mutants(name, timeout):
    marker = "\n  %s:\n" % name
    return {
        name + "_start_interval_dropped": lambda text: replace_in_whole_service(text, marker, "\n      start_interval: 5s", ""),
        name + "_retries_thirty": lambda text: replace_in_whole_service(text, marker, "      retries: 3\n", "      retries: 30\n"),
        name + "_interval_thousandfold": lambda text: replace_in_whole_service(text, marker, "      interval: 30s\n", "      interval: 30000s\n"),
        name + "_start_period_short": lambda text: replace_in_whole_service(text, marker, "      start_period: 300s\n", "      start_period: 60s\n"),
        name + "_timeout_moved": lambda text: replace_in_whole_service(text, marker, "      timeout: %ds\n" % timeout, "      timeout: %ds\n" % (timeout + 1)),
    }


for fast_name, fast_timeout in FAST_CHECKS.items():
    MUTANTS.update(fast_mutants(fast_name, fast_timeout))
MUTANTS.update(
    {
        "postgres_check_shell": lambda text: replace_once(text, PG_TEST, '["CMD-SHELL", "pg_isready -U ostyr_service -d ostyr"]'),
        "postgres_check_plain_string": lambda text: replace_once(text, PG_TEST, "pg_isready"),
        "postgres_check_relative": lambda text: replace_once(text, PG_TEST, PG_TEST.replace("/usr/lib/postgresql/16/bin/", "")),
        "clickhouse_check_shell": lambda text: replace_once(text, CH_TEST, '["CMD-SHELL", "wget --spider https://localhost:8443/ping"]'),
        "crowdsec_check_bash": lambda text: replace_once(text, CROWDSEC_SCRIPT, '"/bin/bash", ' + CROWDSEC_SCRIPT),
        "zitadel_check_env": lambda text: replace_once(text, '["CMD", "/app/zitadel", "ready"', '["CMD", "/usr/bin/env", "/app/zitadel", "ready"'),
        "web_start_interval_added": lambda text: replace_in_whole_service(text, "\n  web:\n", "      start_period: 120s", "      start_period: 120s\n      start_interval: 5s"),
        "oncall_log_cap_dropped": lambda text: replace_in_whole_service(text, "\n  oncall:\n", LOG_CAP, ""),
        "chschema_log_cap_raised": lambda text: replace_in_whole_service(text, "\n  chschema:\n", "        max-size: 10m\n", "        max-size: 10g\n"),
        "relay_log_files_dropped": lambda text: replace_in_whole_service(text, "\n  relay:\n", "        max-size: 10m\n        max-file: 3\n", "        max-size: 10m\n"),
        "siem_log_level_dropped": lambda text: replace_in_whole_service(text, "\n  siem:\n", INFO_LEVEL, ""),
        "metrics_log_level_dropped": lambda text: replace_in_whole_service(text, "\n  metrics:\n", INFO_LEVEL, ""),
        "gateway_log_level_dropped": lambda text: replace_in_whole_service(text, "\n  gateway:\n", INFO_LEVEL, ""),
        "hunt_platform_wait_dropped": lambda text: replace_in_whole_service(text, "\n  hunt:\n", "      platform:\n        condition: service_healthy\n", ""),
        "hunt_platform_wait_started": lambda text: replace_in_whole_service(
            text, "\n  hunt:\n", "      platform:\n        condition: service_healthy\n", "      platform:\n        condition: service_started\n"
        ),
        "hunt_waits_web_healthy": lambda text: replace_in_whole_service(
            text, "\n  hunt:\n", "      platform:\n        condition: service_healthy\n", "      platform:\n        condition: service_healthy\n      web:\n        condition: service_healthy\n"
        ),
        "oncall_waits_platform_healthy": lambda text: replace_in_whole_service(
            text, "\n  oncall:\n", "    depends_on:\n", "    depends_on:\n      platform:\n        condition: service_healthy\n"
        ),
        "detection_age_of_one_share": lambda text: replace_in_whole_service(
            text, "\n  detection:\n", heartbeat_test_line("detection", BUS_SERVICES["detection"][1]), heartbeat_test_line("detection", ONE_SHARE_AGE)
        ),
    }
)


def main():
    source, output_dir = sys.argv[1], sys.argv[2]
    prefix = sys.argv[3] if len(sys.argv) > 3 else ""
    with open(source, encoding="ascii") as handle:
        text = handle.read()
    for name, mutate in MUTANTS.items():
        with open(os.path.join(output_dir, prefix + name + ".yaml"), "w", encoding="ascii") as out:
            out.write(mutate(text))


main()
