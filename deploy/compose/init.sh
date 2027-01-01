#!/usr/bin/env bash
# Usage: sudo deploy/compose/init.sh <public-host-name>
# Creates deploy/compose/secrets/ once: a throwaway CA (its key is deleted after signing), the PostgreSQL, API, gateway, NATS and ClickHouse certificates, a throwaway
# agent CA with one proof agent certificate, the PostgreSQL superuser and service passwords, the NATS passwords and configuration, the ClickHouse user passwords and users file and the account store key. A file that exists is never touched, so a rerun changes nothing. Runs as root: the files the platform
# container reads are handed to uid 65532, the owner the service demands of a secret.
set -euo pipefail
export LC_ALL=C
ulimit -c 0

COMPOSE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
readonly COMPOSE_DIR
readonly SECRETS_DIR="$COMPOSE_DIR/secrets"
readonly SERVICE_UID=65532
readonly PLAYBOOKS_UID=65533
readonly GATEWAY_UID=65534
readonly CLICKHOUSE_UID=101
readonly SCHEMA_UID=65530
readonly SIEM_UID=65529
readonly METRICS_UID=65528
readonly ALERTS_UID=65527
readonly DETECTION_UID=65526
readonly NATSINIT_UID=65525
readonly CERTS_UID=65524
readonly GRC_UID=65523
readonly ATTACK_PATHS_UID=65522
readonly HUNT_UID=65521
readonly ONCALL_UID=65520
readonly SLA_UID=61179
readonly VULN_UID=61178
readonly INTEL_UID=61170
readonly FEEDS_DIR="$COMPOSE_DIR/feeds"
readonly INTEL_DIR="$COMPOSE_DIR/intel-feeds"
readonly PACKAGES_DIR="$COMPOSE_DIR/packages"
readonly SYNTHETIC_UID=61181
readonly STATUSPAGE_UID=61180
readonly WAF_UID=61183
readonly CERT_DAYS=825
readonly ROUTINE_KEY_DAYS=825
readonly SECONDS_PER_DAY=86400
readonly ROUTINE_SEED_NAME=command_routine_seed
readonly ROUTINE_KEYS_NAME=command-keys.yaml
readonly ROUTINE_ACTIONS='[ping, collect_status]'
readonly ROUTINE_SEED_SIZE=65
readonly COMMAND_KEY_IDS=(routine-1 update-1 policy-1 scan-1 deploy-1 shell-1)
readonly COMMAND_KEY_CLASSES=(routine sensitive sensitive sensitive sensitive sensitive)
readonly COMMAND_KEY_ACTIONS=("$ROUTINE_ACTIONS" '[update]' '[change_policy]' '[av_scan]' '[deploy_package]' '[open_shell]')
readonly COMMAND_SEED_NAMES=("$ROUTINE_SEED_NAME" command_update_seed command_policy_seed command_av_scan_seed command_deploy_seed command_shell_seed)
readonly COMMAND_KEY_COUNT=6
readonly COMMAND_KEY_LINES=37
readonly FIRST_KEY_COUNT=3
readonly FIRST_KEY_LINES=19
readonly LEGACY_KEY_COUNT=1
readonly LEGACY_KEY_LINES=7
readonly MAX_COMMAND_KEYS_BYTES=2048
readonly COMMAND_KEY_LINE_COUNT=6
readonly OPENSSL_BINARY=/usr/bin/openssl
readonly ED25519_PKCS8_PREFIX=302e020100300506032b657004220420
readonly PUBLIC_KEY_BYTES=32
readonly HEX_KEY_PATTERN='^[0123456789abcdef]{64}$'
readonly ROUTINE_SEED_PATTERN=$'^[0123456789abcdef]{64}\n$'
readonly ROUTINE_TIME_PATTERN='[123456789][0123456789]{0,11}'
readonly KEY_BYTES=32
readonly ALNUM='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
readonly LABEL_PATTERN="[$ALNUM]([$ALNUM-]{0,61}[$ALNUM])?"
readonly NAME_PATTERN="^${LABEL_PATTERN}(\\.${LABEL_PATTERN})*\$"
readonly NAME_MAX=253
readonly TLS_FILES=(ca.crt pg_server.key pg_server.crt api_tls.key api_tls.crt gateway_tls.key gateway_tls.crt nats_server.key nats_server.crt clickhouse_server.key clickhouse_server.crt zitadel_server.key zitadel_server.crt agent_ca.crt agent_ca.key agent.key agent.crt)
readonly NON_AGENT_FILES=(ca.crt pg_server.key pg_server.crt api_tls.key api_tls.crt gateway_tls.key gateway_tls.crt nats_server.key nats_server.crt clickhouse_server.key clickhouse_server.crt zitadel_server.key zitadel_server.crt)
readonly AGENT_FILES=(agent_ca.crt agent_ca.key agent.key agent.crt)
readonly WAF_DIR=waf
readonly WAF_FRONT_FILES=(waf/front.key waf/front.crt)
readonly WAF_ROUTES_DIR=/etc/ostyr-waf/routes
readonly STATUS_PORT=9446
readonly STATUS_BACKEND=statuspage:8081
readonly AGENT_TENANT=default
readonly AGENT_ID=lab-agent
readonly ADDRESS_PATTERN='^[0123456789]+(\.[0123456789]+){3}$'
readonly OCTET_PATTERN='^(25[012345]|2[01234][0123456789]|1[0123456789][0123456789]|[123456789]?[0123456789])$'
readonly HEX_LABEL_PATTERN='^0[xX][0123456789abcdefABCDEF]+$'
readonly DIGITS_PATTERN='^[0123456789]+$'
readonly BASE64_LENGTH=44
readonly MASTERKEY_BYTES=24
readonly MASTERKEY_LENGTH=32
readonly ZITADEL_DATABASE=zitadel
readonly ZITADEL_OUT_DIR=zitadel-out
readonly ZITADEL_SETTINGS_DIR=zitadel-settings
readonly ZITADEL_PASSKEY_DIR=zitadel-passkey
readonly PASSKEY_RP_DIR=passkey-rp
readonly PASSKEY_RP_FILE=passkey-rp.yaml
readonly ZITADEL_PLACEHOLDERS=(zitadel-out/login-client.pat zitadel-settings/oidc-client-secret)
readonly PLATFORM_CN=ostyr-platform
readonly NATS_PORT=4222
readonly NATS_MAX_FILE_STORE=2G
readonly NATS_STREAM=events
readonly NATS_JS_PREFIX=JS.EVENTS.API
readonly NATS_DEAD_SUBJECT='dead.events.*'
readonly NATS_ORDERS_SUBJECT='orders.*.*'
readonly NATS_CLAIM_SUBJECT='desktop.claim.*.*'
readonly NATS_ORDERS_DIRECT_GET='$JS.API.DIRECT.GET.orders'
readonly NATS_PULL_THRESHOLD=60s
readonly NATS_CONSUMERS=(SIEM:siem_ingest:siem-ingest METRICS:metrics_ingest:metrics-ingest DETECTION:detection:detection)
readonly SERVICE_NAMES=(postgres platform web playbooks nats gateway relay clickhouse chschema siem metrics metricalerts detection natsinit certs grc attackpaths hunt oncall zitadel zitadelschema zitadelsetup zitadelinit zitadeladmin passkeyenrol waf wafapply waflogkeep wafownlogkeep crowdsecinit crowdsec synthetic statuspage sla vuln intel)
readonly CLICKHOUSE_USERS=(schema ingest reader metrics events synthetic statuspage slametrics metricsread intelload intelread)
readonly CLICKHOUSE_SUBNET=172.29.63.0/24
readonly CLICKHOUSE_DATABASE=ostyr
readonly EVENTS_TENANT=default
readonly CURVE=prime256v1
readonly LOCK_FILE="$SECRETS_DIR/.lock"
readonly LOCK_WAIT_DEFAULT=30
readonly LOCK_WAIT_SECONDS="${INIT_LOCK_WAIT_SECONDS:-$LOCK_WAIT_DEFAULT}"
readonly LOCK_FD=9
readonly UNSAFE_MODE_BITS=022
readonly PRIVATE_MODE_BITS=077
readonly STICKY_BIT=1000
readonly NON_PRINTABLE_PATTERN='[^[:print:]]'

host_name="${1:?usage: init.sh <public-host-name>}"
readonly host_name
if [[ "${#host_name}" -gt "$NAME_MAX" || ! "$host_name" =~ $NAME_PATTERN ]]; then
    printf 'error: the host name must be DNS labels of 1 to 63 letters, digits or inner dashes, 253 characters at most\n' >&2
    exit 1
fi
for service_name in "${SERVICE_NAMES[@]}"; do
    if [[ "${host_name,,}" == "$service_name" ]]; then
        printf 'error: %s is a compose service name, it cannot be the public host name\n' "$service_name" >&2
        exit 1
    fi
done
if [[ "$host_name" =~ $ADDRESS_PATTERN ]]; then
    IFS=. read -r -a octets <<<"$host_name"
    for octet in "${octets[@]}"; do
        if [[ ! "$octet" =~ $OCTET_PATTERN ]]; then
            printf 'error: %s is not an IPv4 address (each octet is 0 to 255, no leading zero)\n' "$host_name" >&2
            exit 1
        fi
    done
fi
if [[ ! "$host_name" =~ $ADDRESS_PATTERN ]]; then
    IFS=. read -r -a labels <<<"$host_name"
    for label in "${labels[@]}"; do
        if [[ "$label" =~ $HEX_LABEL_PATTERN ]]; then
            printf 'error: the label %s reads as a hexadecimal IPv4 part, refused\n' "$label" >&2
            exit 1
        fi
    done
    if [[ "${labels[-1]}" =~ $DIGITS_PATTERN ]]; then
        printf 'error: a name whose last label is all digits must be a dotted-quad IPv4 address, refused\n' >&2
        exit 1
    fi
fi
if [[ "$(id -u)" -ne 0 ]]; then
    printf 'error: run as root (the platform secrets must be owned by uid %s)\n' "$SERVICE_UID" >&2
    exit 1
fi

if [[ ! "$LOCK_WAIT_SECONDS" =~ $DIGITS_PATTERN ]]; then
    printf 'error: INIT_LOCK_WAIT_SECONDS must be a whole number of seconds\n' >&2
    exit 1
fi

check_ancestor() {
    local component="$1" mode
    mode="$(stat -c %a "$component")"
    if [[ "$(stat -c %u "$component")" != 0 ]]; then
        printf 'error: %s must be owned by root\n' "$component" >&2
        exit 1
    fi
    if [[ $((8#$mode & 8#$UNSAFE_MODE_BITS)) -ne 0 ]]; then
        if [[ "$component" == "$COMPOSE_DIR" || $((8#$mode & 8#$STICKY_BIT)) -eq 0 ]]; then
            printf 'error: %s must not be writable by group or others\n' "$component" >&2
            exit 1
        fi
    fi
}

check_ancestors() {
    local component="" part
    local -a parts
    if [[ "$COMPOSE_DIR" =~ $NON_PRINTABLE_PATTERN ]]; then
        printf 'error: the directory of init.sh must hold printable ASCII only (no control character, newline or non-ASCII byte)\n' >&2
        exit 1
    fi
    check_ancestor /
    readarray -d / -t parts < <(printf '%s' "${COMPOSE_DIR#/}")
    for part in "${parts[@]}"; do
        component="$component/$part"
        check_ancestor "$component"
    done
}

readonly DISCORD_WEBHOOK_NAME=oncall_discord_webhook
readonly DISCORD_WEBHOOK_PATTERN='^[0123456789]{1,32}/[ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-]{1,128}$'

check_discord_webhook() {
    if [[ -n "${DISCORD_WEBHOOK:-}" && ! "$DISCORD_WEBHOOK" =~ $DISCORD_WEBHOOK_PATTERN ]]; then
        printf 'error: DISCORD_WEBHOOK must be only the <id>/<token> part of the webhook address (digits, a slash, then letters, digits, - and _), not the whole URL; nothing was written\n' >&2
        exit 1
    fi
}

check_discord_webhook
umask 077
check_ancestors
mkdir -p "$SECRETS_DIR"
if [[ -L "$SECRETS_DIR" || ! -d "$SECRETS_DIR" || "$(stat -c %u "$SECRETS_DIR")" != 0 ]]; then
    printf 'error: %s must be a directory owned by root, not a symlink\n' "$SECRETS_DIR" >&2
    exit 1
fi
if [[ $((8#$(stat -c %a "$SECRETS_DIR") & 8#$PRIVATE_MODE_BITS)) -ne 0 ]]; then
    printf 'error: %s must have no group or other permission bits (chmod 0700 it, check what is inside)\n' "$SECRETS_DIR" >&2
    exit 1
fi
if [[ -e "$LOCK_FILE" || -L "$LOCK_FILE" ]]; then
    if [[ -L "$LOCK_FILE" || ! -f "$LOCK_FILE" || "$(stat -c %u "$LOCK_FILE")" != 0 ]]; then
        printf 'error: %s must be a regular file owned by root, not a link\n' "$LOCK_FILE" >&2
        exit 1
    fi
fi
if [[ -L "$FEEDS_DIR" || (-e "$FEEDS_DIR" && ! -d "$FEEDS_DIR") ]]; then
    printf 'error: %s must be a directory, not a symlink or a file\n' "$FEEDS_DIR" >&2
    exit 1
fi
install -d -m 0755 -o 0 -g 0 "$FEEDS_DIR"
if [[ -L "$INTEL_DIR" || (-e "$INTEL_DIR" && ! -d "$INTEL_DIR") ]]; then
    printf 'error: %s must be a directory, not a symlink or a file\n' "$INTEL_DIR" >&2
    exit 1
fi
install -d -m 0755 -o 0 -g 0 "$INTEL_DIR"
if [[ -L "$PACKAGES_DIR" || (-e "$PACKAGES_DIR" && ! -d "$PACKAGES_DIR") ]]; then
    printf 'error: %s must be a directory, not a symlink or a file\n' "$PACKAGES_DIR" >&2
    exit 1
fi
install -d -m 0755 -o 0 -g 0 "$PACKAGES_DIR"
exec 9>>"$LOCK_FILE"
if ! flock -w "$LOCK_WAIT_SECONDS" "$LOCK_FD"; then
    printf 'error: another init.sh holds the lock on %s, wait for it and rerun\n' "$SECRETS_DIR" >&2
    exit 1
fi

is_present() {
    [[ -e "$1" || -L "$1" ]]
}

expected_owner() {
    case "$1" in
    api_tls.key | pg_service_password | store.key | enrol_store.key | nats_platform_password | command_update_seed | command_policy_seed | command_routine_seed | command_av_scan_seed | command_deploy_seed | command_shell_seed) printf '%s:%s' "$SERVICE_UID" "$SERVICE_UID" ;;
    clickhouse_events_password | clickhouse_metricsread_password) printf '%s:%s' "$SERVICE_UID" "$SERVICE_UID" ;;
    gateway_tls.key | nats_gateway_password) printf '%s:%s' "$GATEWAY_UID" "$GATEWAY_UID" ;;
    playbooks_pg_password) printf '%s:%s' "$PLAYBOOKS_UID" "$PLAYBOOKS_UID" ;;
    clickhouse_server.key | clickhouse_users) printf '%s:%s' "$CLICKHOUSE_UID" "$CLICKHOUSE_UID" ;;
    clickhouse_schema_password) printf '%s:%s' "$SCHEMA_UID" "$SCHEMA_UID" ;;
    clickhouse_ingest_password | nats_siem_password) printf '%s:%s' "$SIEM_UID" "$SIEM_UID" ;;
    clickhouse_metrics_password | nats_metrics_password | metrics_pg_password) printf '%s:%s' "$METRICS_UID" "$METRICS_UID" ;;
    metricalerts_pg_password | metricalerts_clickhouse_password) printf '%s:%s' "$ALERTS_UID" "$ALERTS_UID" ;;
    detection_pg_password | nats_detection_password) printf '%s:%s' "$DETECTION_UID" "$DETECTION_UID" ;;
    nats_init_password) printf '%s:%s' "$NATSINIT_UID" "$NATSINIT_UID" ;;
    certs_pg_password) printf '%s:%s' "$CERTS_UID" "$CERTS_UID" ;;
    grc_pg_password) printf '%s:%s' "$GRC_UID" "$GRC_UID" ;;
    attack_paths_pg_password) printf '%s:%s' "$ATTACK_PATHS_UID" "$ATTACK_PATHS_UID" ;;
    hunt_pg_password | hunt_clickhouse_password) printf '%s:%s' "$HUNT_UID" "$HUNT_UID" ;;
    oncall_pg_password | oncall_discord_webhook) printf '%s:%s' "$ONCALL_UID" "$ONCALL_UID" ;;
    synthetic_pg_password | clickhouse_synthetic_password) printf '%s:%s' "$SYNTHETIC_UID" "$SYNTHETIC_UID" ;;
    statuspage_pg_password | clickhouse_statuspage_password) printf '%s:%s' "$STATUSPAGE_UID" "$STATUSPAGE_UID" ;;
    sla_pg_password | sla_clickhouse_password) printf '%s:%s' "$SLA_UID" "$SLA_UID" ;;
    vuln_pg_password | vuln_clickhouse_password) printf '%s:%s' "$VULN_UID" "$VULN_UID" ;;
    intel_pg_password | clickhouse_intelload_password | clickhouse_intelread_password) printf '%s:%s' "$INTEL_UID" "$INTEL_UID" ;;
    waf/front.key) printf '%s:%s' "$WAF_UID" "$WAF_UID" ;;
    zitadel_server.key | zitadel_masterkey | zitadel_db.yaml | zitadel-out/login-client.pat | zitadel-settings/oidc-client-secret) printf '%s:%s' "$SERVICE_UID" "$SERVICE_UID" ;;
    *) printf '0:0' ;;
    esac
}

expected_mode() {
    case "$1" in
    *.crt | waf/routes.yaml | waf/settings.yaml | command-keys.yaml) printf '644' ;;
    playbooks_pg_password | metrics_pg_password | metricalerts_pg_password | metricalerts_clickhouse_password | detection_pg_password | nats_init_password | certs_pg_password | grc_pg_password | attack_paths_pg_password | hunt_pg_password | hunt_clickhouse_password | oncall_pg_password | oncall_discord_webhook | synthetic_pg_password | statuspage_pg_password | sla_pg_password | sla_clickhouse_password | vuln_pg_password | vuln_clickhouse_password) printf '400' ;;
    clickhouse_events_password | clickhouse_metricsread_password | enrol_store.key | command_update_seed | command_policy_seed | command_routine_seed | command_av_scan_seed | command_deploy_seed | command_shell_seed) printf '400' ;;
    intel_pg_password | clickhouse_intelload_password | clickhouse_intelread_password) printf '400' ;;
    *) printf '600' ;;
    esac
}

check_present() {
    local name="$1" size="${2:-}" path="$SECRETS_DIR/$1"
    if [[ -L "$path" || ! -f "$path" || "$(stat -c %u:%g "$path")" != "$(expected_owner "$name")" ]]; then
        printf 'error: %s must be a regular file owned by %s, remove it and rerun\n' "$path" "$(expected_owner "$name")" >&2
        exit 1
    fi
    if [[ "$(stat -c %a "$path")" != "$(expected_mode "$name")" ]]; then
        printf 'error: %s must have mode %s, remove it and rerun\n' "$path" "$(expected_mode "$name")" >&2
        exit 1
    fi
    if [[ -n "$size" && "$(stat -c %s "$path")" != "$size" ]]; then
        printf 'error: %s is not %s bytes long, remove it and rerun\n' "$path" "$size" >&2
        exit 1
    fi
    if [[ "$(stat -c %h "$path")" != 1 ]]; then
        printf 'error: %s has more than one hard link, remove it and rerun\n' "$path" >&2
        exit 1
    fi
}

declare -A secret_text=()
declare -a command_seeds=() command_seed_temporaries=() command_not_before=() command_not_after=() command_seed_kept=()
command_keys_held=0

check_base64_text() {
    local name="$1" content
    content="$(cat "$SECRETS_DIR/$name"; printf x)"
    content="${content%x}"
    if [[ ! "$content" =~ ^[A-Za-z0-9+/]{43}=$ ]]; then
        printf 'error: %s is not the 44 base64 characters init.sh writes, remove it and rerun\n' "$SECRETS_DIR/$name" >&2
        exit 1
    fi
    secret_text[$name]="$content"
}

make_random_file() {
    local name="$1" encoding="$2" size="$KEY_BYTES" temporary
    if [[ "$encoding" == base64 ]]; then
        size="$BASE64_LENGTH"
    fi
    if is_present "$SECRETS_DIR/$name"; then
        check_present "$name" "$size"
    else
        temporary="$(mktemp "$scratch/$name.XXXXXX")"
        if [[ "$encoding" == base64 ]]; then
            head -c "$KEY_BYTES" /dev/urandom | base64 -w 0 >"$temporary"
        else
            head -c "$KEY_BYTES" /dev/urandom >"$temporary"
        fi
        chown -h "$(expected_owner "$name")" "$temporary"
        chmod "$(expected_mode "$name")" "$temporary"
        ln "$temporary" "$SECRETS_DIR/$name"
    fi
    if [[ "$encoding" == base64 ]]; then
        check_base64_text "$name"
    fi
}

warn_gateway_san() {
    local expected=$'X509v3 Subject Alternative Name: \n    DNS:gateway' actual
    actual="$(openssl x509 -in "$SECRETS_DIR/gateway_tls.crt" -noout -ext subjectAltName)"
    if [[ "$actual" != "$expected" ]]; then
        printf 'warning: gateway_tls.crt names more than DNS:gateway, so the API key could stand in for the gateway\n' >&2
        printf 'to fix it, remove every TLS file (%s) from %s and rerun init.sh; nothing was changed\n' "${TLS_FILES[*]}" "$SECRETS_DIR" >&2
    fi
}

nats_consumer_exports() {
    local entry account durable
    for entry in "${NATS_CONSUMERS[@]}"; do
        IFS=: read -r account _ durable <<<"$entry"
        cat <<EXPORTS
        { service: "\$JS.API.CONSUMER.INFO.$NATS_STREAM.$durable", accounts: [$account] }
        { service: "\$JS.API.CONSUMER.MSG.NEXT.$NATS_STREAM.$durable", accounts: [$account], response_type: stream, response_threshold: "$NATS_PULL_THRESHOLD" }
        { service: "\$JS.ACK.$NATS_STREAM.$durable.>", accounts: [$account] }
EXPORTS
    done
}

nats_consumer_account() {
    local account="$1" user="$2" password="$3" durable="$4"
    cat <<ACCOUNT
    $account {
        users: [{
            user: $user
            password: "$password"
            permissions: {
                publish: {
                    allow: [
                        "$NATS_JS_PREFIX.CONSUMER.INFO.$NATS_STREAM.$durable"
                        "$NATS_JS_PREFIX.CONSUMER.MSG.NEXT.$NATS_STREAM.$durable"
                        "\$JS.ACK.$NATS_STREAM.$durable.>"
                        "$NATS_DEAD_SUBJECT"
                    ]
                }
                subscribe: { allow: ["_INBOX_$user.>"] }
            }
        }]
        imports: [
            { service: { account: EVENTS, subject: "\$JS.API.CONSUMER.INFO.$NATS_STREAM.$durable" }, to: "$NATS_JS_PREFIX.CONSUMER.INFO.$NATS_STREAM.$durable" }
            { service: { account: EVENTS, subject: "\$JS.API.CONSUMER.MSG.NEXT.$NATS_STREAM.$durable" }, to: "$NATS_JS_PREFIX.CONSUMER.MSG.NEXT.$NATS_STREAM.$durable" }
            { service: { account: EVENTS, subject: "\$JS.ACK.$NATS_STREAM.$durable.>" } }
            { service: { account: EVENTS, subject: "$NATS_DEAD_SUBJECT" } }
        ]
    }
ACCOUNT
}

nats_accounts() {
    local admin_password="$1" gateway_password="$2" siem_password="$3" metrics_password="$4" detection_password="$5" platform_password="$6"
    cat <<ACCOUNTS
accounts {
    EVENTS {
        jetstream: enabled
        users: [{ user: admin, password: "$admin_password" }]
        exports: [
            { service: "events.*", accounts: [GATEWAY] }
            { service: "$NATS_ORDERS_SUBJECT", accounts: [PLATFORM] }
            { service: "$NATS_ORDERS_DIRECT_GET", accounts: [GATEWAY], response_type: stream }
            { service: "$NATS_DEAD_SUBJECT", accounts: [SIEM, METRICS, DETECTION] }
$(nats_consumer_exports)
        ]
    }
    GATEWAY {
        users: [{
            user: gateway
            password: "$gateway_password"
            permissions: { publish: { allow: ["events.*", "$NATS_JS_PREFIX.DIRECT.GET.orders", "$NATS_CLAIM_SUBJECT"] }, subscribe: { allow: ["_INBOX_gateway.>"] } }
        }]
        imports: [
            { service: { account: EVENTS, subject: "events.*" } }
            { service: { account: EVENTS, subject: "$NATS_ORDERS_DIRECT_GET" }, to: "$NATS_JS_PREFIX.DIRECT.GET.orders" }
            { service: { account: PLATFORM, subject: "$NATS_CLAIM_SUBJECT" } }
        ]
    }
    PLATFORM {
        exports: [{ service: "$NATS_CLAIM_SUBJECT", accounts: [GATEWAY] }]
        users: [{
            user: platform
            password: "$platform_password"
            permissions: {
                publish: { allow: ["$NATS_ORDERS_SUBJECT"] }
                subscribe: { allow: ["_INBOX_platform.>", "$NATS_CLAIM_SUBJECT"] }
                allow_responses: { max: 1, expires: "10s" }
            }
        }]
        imports: [{ service: { account: EVENTS, subject: "$NATS_ORDERS_SUBJECT" } }]
    }
$(nats_consumer_account SIEM siem_ingest "$siem_password" siem-ingest)
$(nats_consumer_account METRICS metrics_ingest "$metrics_password" metrics-ingest)
$(nats_consumer_account DETECTION detection "$detection_password" detection)
}
ACCOUNTS
}

make_nats_conf() {
    local name=nats.conf temporary gateway_password admin_password siem_password metrics_password detection_password platform_password
    gateway_password="${secret_text[nats_gateway_password]}"
    admin_password="${secret_text[nats_admin_password]}"
    siem_password="${secret_text[nats_siem_password]}"
    metrics_password="${secret_text[nats_metrics_password]}"
    detection_password="${secret_text[nats_detection_password]}"
    platform_password="${secret_text[nats_platform_password]}"
    temporary="$(mktemp "$scratch/$name.XXXXXX")"
    cat >"$temporary" <<CONF
server_name: ostyr-nats
host: 0.0.0.0
port: $NATS_PORT
jetstream {
    store_dir: /data
    max_file_store: $NATS_MAX_FILE_STORE
}
tls {
    cert_file: /run/secrets/nats_server_cert
    key_file: /run/secrets/nats_server_key
    handshake_first: true
}
$(nats_accounts "$admin_password" "$gateway_password" "$siem_password" "$metrics_password" "$detection_password" "$platform_password")
CONF
    if is_present "$SECRETS_DIR/$name"; then
        check_present "$name"
        if ! cmp -s "$SECRETS_DIR/$name" "$temporary"; then
            printf 'error: %s is not the file init.sh renders from the six NATS password files, delete it and run init again\n' "$name" >&2
            exit 1
        fi
    else
        chown -h 0:0 "$temporary"
        chmod 0600 "$temporary"
        ln "$temporary" "$SECRETS_DIR/$name"
    fi
}

make_clickhouse_users() {
    local name=clickhouse_users temporary user
    local -A hashes=()
    for user in "${CLICKHOUSE_USERS[@]}"; do
        hashes[$user]="$(printf '%s' "${secret_text[clickhouse_${user}_password]}" | sha256sum | cut -d' ' -f1)"
    done
    temporary="$(mktemp "$scratch/$name.XXXXXX")"
    cat >"$temporary" <<CONF
<clickhouse>
    <profiles>
        <readwrite>
            <readonly>0</readonly>
        </readwrite>
        <reader>
            <readonly>2</readonly>
        </reader>
        <dictionary>
            <readonly>1</readonly>
        </dictionary>
    </profiles>
    <users>
        <schema>
            <password_sha256_hex>${hashes[schema]}</password_sha256_hex>
            <networks><ip>$CLICKHOUSE_SUBNET</ip></networks>
            <profile>readwrite</profile>
            <grants>
                <query>GRANT CREATE DATABASE, CREATE TABLE, CREATE VIEW, SELECT, INSERT ON $CLICKHOUSE_DATABASE.*</query>
                <query>GRANT ALTER MODIFY SETTING ON $CLICKHOUSE_DATABASE.events</query>
                <query>GRANT ALTER ADD COLUMN ON $CLICKHOUSE_DATABASE.events</query>
            </grants>
        </schema>
        <ingest>
            <password_sha256_hex>${hashes[ingest]}</password_sha256_hex>
            <networks><ip>$CLICKHOUSE_SUBNET</ip></networks>
            <profile>readwrite</profile>
            <grants>
                <query>GRANT INSERT ON $CLICKHOUSE_DATABASE.events</query>
            </grants>
        </ingest>
        <reader>
            <password_sha256_hex>${hashes[reader]}</password_sha256_hex>
            <networks><ip>$CLICKHOUSE_SUBNET</ip></networks>
            <profile>reader</profile>
            <grants>
                <query>GRANT SELECT ON $CLICKHOUSE_DATABASE.*</query>
            </grants>
        </reader>
        <metrics>
            <password_sha256_hex>${hashes[metrics]}</password_sha256_hex>
            <networks><ip>$CLICKHOUSE_SUBNET</ip></networks>
            <profile>readwrite</profile>
            <grants>
                <query>GRANT INSERT ON $CLICKHOUSE_DATABASE.metric_samples</query>
            </grants>
        </metrics>
        <events>
            <password_sha256_hex>${hashes[events]}</password_sha256_hex>
            <networks><ip>$CLICKHOUSE_SUBNET</ip></networks>
            <profile>reader</profile>
            <grants>
                <query>GRANT SELECT ON $CLICKHOUSE_DATABASE.events</query>
            </grants>
            <databases>
                <$CLICKHOUSE_DATABASE>
                    <events>
                        <filter>tenant = '$EVENTS_TENANT'</filter>
                    </events>
                </$CLICKHOUSE_DATABASE>
            </databases>
        </events>
        <synthetic>
            <password_sha256_hex>${hashes[synthetic]}</password_sha256_hex>
            <networks><ip>$CLICKHOUSE_SUBNET</ip></networks>
            <profile>readwrite</profile>
            <grants>
                <query>GRANT INSERT ON $CLICKHOUSE_DATABASE.metric_samples</query>
            </grants>
        </synthetic>
        <statuspage>
            <password_sha256_hex>${hashes[statuspage]}</password_sha256_hex>
            <networks><ip>$CLICKHOUSE_SUBNET</ip></networks>
            <profile>reader</profile>
            <grants>
                <query>GRANT SELECT ON $CLICKHOUSE_DATABASE.metric_samples</query>
            </grants>
            <databases>
                <$CLICKHOUSE_DATABASE>
                    <metric_samples>
                        <filter>tenant = '$EVENTS_TENANT'</filter>
                    </metric_samples>
                </$CLICKHOUSE_DATABASE>
            </databases>
        </statuspage>
        <slametrics>
            <password_sha256_hex>${hashes[slametrics]}</password_sha256_hex>
            <networks><ip>$CLICKHOUSE_SUBNET</ip></networks>
            <profile>reader</profile>
            <grants>
                <query>GRANT SELECT ON $CLICKHOUSE_DATABASE.metric_samples</query>
                <query>GRANT SELECT ON $CLICKHOUSE_DATABASE.metric_rollup_1m</query>
                <query>GRANT SELECT ON $CLICKHOUSE_DATABASE.metric_rollup_1h</query>
                <query>GRANT SELECT ON $CLICKHOUSE_DATABASE.metric_rollup_1d</query>
            </grants>
            <databases>
                <$CLICKHOUSE_DATABASE>
                    <metric_samples>
                        <filter>tenant = '$EVENTS_TENANT'</filter>
                    </metric_samples>
                    <metric_rollup_1m>
                        <filter>tenant = '$EVENTS_TENANT'</filter>
                    </metric_rollup_1m>
                    <metric_rollup_1h>
                        <filter>tenant = '$EVENTS_TENANT'</filter>
                    </metric_rollup_1h>
                    <metric_rollup_1d>
                        <filter>tenant = '$EVENTS_TENANT'</filter>
                    </metric_rollup_1d>
                </$CLICKHOUSE_DATABASE>
            </databases>
        </slametrics>
        <metricsread>
            <password_sha256_hex>${hashes[metricsread]}</password_sha256_hex>
            <networks><ip>$CLICKHOUSE_SUBNET</ip></networks>
            <profile>reader</profile>
            <grants>
                <query>GRANT SELECT ON $CLICKHOUSE_DATABASE.metric_samples</query>
                <query>GRANT SELECT ON $CLICKHOUSE_DATABASE.metric_rollup_1m</query>
                <query>GRANT SELECT ON $CLICKHOUSE_DATABASE.metric_rollup_1h</query>
                <query>GRANT SELECT ON $CLICKHOUSE_DATABASE.metric_rollup_1d</query>
            </grants>
            <databases>
                <$CLICKHOUSE_DATABASE>
                    <metric_samples>
                        <filter>tenant = '$EVENTS_TENANT'</filter>
                    </metric_samples>
                    <metric_rollup_1m>
                        <filter>tenant = '$EVENTS_TENANT'</filter>
                    </metric_rollup_1m>
                    <metric_rollup_1h>
                        <filter>tenant = '$EVENTS_TENANT'</filter>
                    </metric_rollup_1h>
                    <metric_rollup_1d>
                        <filter>tenant = '$EVENTS_TENANT'</filter>
                    </metric_rollup_1d>
                </$CLICKHOUSE_DATABASE>
            </databases>
        </metricsread>
        <intelload>
            <password_sha256_hex>${hashes[intelload]}</password_sha256_hex>
            <networks><ip>$CLICKHOUSE_SUBNET</ip></networks>
            <profile>readwrite</profile>
            <grants>
                <query>GRANT CREATE DATABASE ON $CLICKHOUSE_DATABASE.*</query>
                <query>GRANT SELECT, CREATE TABLE, ALTER ADD COLUMN ON $CLICKHOUSE_DATABASE.iocs</query>
                <query>GRANT SELECT, INSERT, CREATE TABLE, DROP TABLE ON $CLICKHOUSE_DATABASE.iocs_v2_staging_*</query>
                <query>GRANT SELECT, INSERT, CREATE TABLE ON $CLICKHOUSE_DATABASE.iocs_v2</query>
                <query>GRANT CREATE DICTIONARY, DROP DICTIONARY ON $CLICKHOUSE_DATABASE.ioc_trie</query>
            </grants>
        </intelload>
        <intelread>
            <password_sha256_hex>${hashes[intelread]}</password_sha256_hex>
            <networks><ip>$CLICKHOUSE_SUBNET</ip></networks>
            <profile>reader</profile>
            <grants>
                <query>GRANT SELECT ON $CLICKHOUSE_DATABASE.events</query>
                <query>GRANT SELECT ON $CLICKHOUSE_DATABASE.iocs_v2</query>
                <query>GRANT dictGet ON $CLICKHOUSE_DATABASE.ioc_trie</query>
            </grants>
            <databases>
                <$CLICKHOUSE_DATABASE>
                    <events>
                        <filter>tenant = '$EVENTS_TENANT'</filter>
                    </events>
                </$CLICKHOUSE_DATABASE>
            </databases>
        </intelread>
        <ostyr_dict>
            <no_password/>
            <networks><ip>127.0.0.1</ip><ip>::1</ip></networks>
            <profile>dictionary</profile>
            <grants>
                <query>GRANT SELECT ON $CLICKHOUSE_DATABASE.iocs_v2</query>
            </grants>
        </ostyr_dict>
    </users>
</clickhouse>
CONF
    if is_present "$SECRETS_DIR/$name"; then
        check_present "$name"
        if ! cmp -s "$SECRETS_DIR/$name" "$temporary"; then
            printf 'error: %s is not the file init.sh renders from the eleven password files, delete it and run init again\n' "$name" >&2
            exit 1
        fi
    else
        chown -h "$(expected_owner "$name")" "$temporary"
        chmod 0600 "$temporary"
        ln "$temporary" "$SECRETS_DIR/$name"
    fi
}

make_webhook_file() {
    local name="$DISCORD_WEBHOOK_NAME" path="$SECRETS_DIR/$DISCORD_WEBHOOK_NAME" wanted="${DISCORD_WEBHOOK:-}" temporary current
    if is_present "$path"; then
        check_present "$name"
        current="$(cat "$path"; printf x)"
        current="${current%x}"
    else
        current=""
        temporary="$(mktemp "$scratch/$name.XXXXXX")"
        chown -h "$(expected_owner "$name")" "$temporary"
        chmod 0400 "$temporary"
        ln "$temporary" "$path"
    fi
    if [[ -n "$wanted" && "$wanted" != "$current" ]]; then
        temporary="$(mktemp "$scratch/$name.XXXXXX")"
        printf '%s' "$wanted" >"$temporary"
        chown -h "$(expected_owner "$name")" "$temporary"
        chmod 0400 "$temporary"
        mv -f "$temporary" "$path"
    fi
}

make_copy_file() {
    local name="$1" source="$2" temporary
    if is_present "$SECRETS_DIR/$name"; then
        check_present "$name" "$BASE64_LENGTH"
        if ! cmp -s "$SECRETS_DIR/$name" "$SECRETS_DIR/$source"; then
            printf 'error: %s differs from %s, refused: delete %s and run init again\n' "$name" "$source" "$name" >&2
            exit 1
        fi
    else
        temporary="$(mktemp "$scratch/$name.XXXXXX")"
        cat "$SECRETS_DIR/$source" >"$temporary"
        chown -h "$(expected_owner "$name")" "$temporary"
        chmod 0400 "$temporary"
        ln "$temporary" "$SECRETS_DIR/$name"
    fi
}

derive_public_key() {
    local seed="$1" derived
    derived="$({ printf '%s' "$ED25519_PKCS8_PREFIX"; printf '%s' "$seed"; } | tr abcdef ABCDEF | basenc --base16 -d \
        | "$OPENSSL_BINARY" pkey -inform DER -pubout -outform DER | tail -c "$PUBLIC_KEY_BYTES" | od -An -v -tx1 | tr -d ' \n')"
    if [[ ! "$derived" =~ $HEX_KEY_PATTERN ]]; then
        printf 'error: a command public key could not be derived from its seed\n' >&2
        exit 1
    fi
    printf '%s' "$derived"
}

render_command_keys() {
    local count="$1" j
    local -a derived_keys=()
    for ((j = 0; j < count; j++)); do
        derived_keys[j]="$(derive_public_key "${command_seeds[j]}")"
    done
    printf 'keys:\n'
    for ((j = 0; j < count; j++)); do
        printf '  - id: %s\n    class: %s\n    public_key: %s\n    not_before: %s\n    not_after: %s\n    actions: %s\n' \
            "${COMMAND_KEY_IDS[j]}" "${COMMAND_KEY_CLASSES[j]}" "${derived_keys[j]}" "${command_not_before[j]}" "${command_not_after[j]}" "${COMMAND_KEY_ACTIONS[j]}"
    done
}

# The backup comes first: a seed that is drawn again is refused by every machine that holds the old key.
refuse_command_files() {
    printf 'error: %s: restore secrets/ from the backup ("A lost or damaged command key" in deploy/compose/README.md). Only without a backup, or after a leak of a key: in deploy/compose run rm -f%s, run init.sh again, then run docker compose --profile passkey up -d --force-recreate platform (until then the platform keeps the old keys), then issue and install every agent bundle again (until then an agent accepts the old keys and refuses every new order, and so does an agent whose installer warns that it kept its keys file)\n' \
        "$1" "$(printf ' secrets/%s' "${COMMAND_SEED_NAMES[@]}" "$ROUTINE_KEYS_NAME")" >&2
    exit 1
}

# A wrong owner or mode names the commands that mend it; everything else sends to the backup.
check_command_file() {
    local name="$1" size="${2:-}" path="$SECRETS_DIR/$1" owner mode
    owner="$(expected_owner "$name")"
    mode="$(expected_mode "$name")"
    if [[ -L "$path" || ! -f "$path" ]]; then refuse_command_files "secrets/$name is not a regular file"; fi
    if [[ "$(stat -c %h "$path")" != 1 ]]; then refuse_command_files "secrets/$name has more than one hard link"; fi
    if [[ "$(stat -c %u:%g:%a "$path")" != "$owner:$mode" ]]; then
        printf 'error: secrets/%s must belong to %s with mode %s: in deploy/compose run chown %s secrets/%s && chmod 0%s secrets/%s and then init.sh again, nothing was changed\n' \
            "$name" "$owner" "$mode" "$owner" "$name" "$mode" "$name" >&2
        exit 1
    fi
    if [[ -n "$size" && "$(stat -c %s "$path")" != "$size" ]]; then refuse_command_files "secrets/$name is not $size bytes long"; fi
}

check_command_seed() {
    local index="$1" name content
    name="${COMMAND_SEED_NAMES[index]}"
    check_command_file "$name" "$ROUTINE_SEED_SIZE"
    content="$(cat "$SECRETS_DIR/$name"; printf x)"
    content="${content%x}"
    if [[ ! "$content" =~ $ROUTINE_SEED_PATTERN ]]; then refuse_command_files "secrets/$name is not the 64 lowercase hex characters and one newline init.sh writes"; fi
    command_seeds[index]="${content%$'\n'}"
}

check_distinct_seeds() {
    local i j
    for ((i = 0; i < COMMAND_KEY_COUNT; i++)); do
        for ((j = i + 1; j < COMMAND_KEY_COUNT; j++)); do
            if [[ -n "${command_seeds[i]:-}" && "${command_seeds[i]}" == "${command_seeds[j]:-}" ]]; then
                refuse_command_files "secrets/${COMMAND_SEED_NAMES[i]} and secrets/${COMMAND_SEED_NAMES[j]} hold the same seed"
            fi
        done
    done
}

# The file is compared whole with what init.sh writes for the seeds of its own rows: 1, 3 or 6.
check_held_keys() {
    local keys_file="$SECRETS_DIR/$ROUTINE_KEYS_NAME" j base rendered cause
    local -a lines
    cause="secrets/$ROUTINE_KEYS_NAME is not the file init.sh writes for the seeds of its keys"
    mapfile -t lines <"$keys_file"
    for ((j = 0; j < command_keys_held; j++)); do
        base=$((1 + j * COMMAND_KEY_LINE_COUNT))
        if [[ ! "${lines[base + 3]:-}" =~ ^'    not_before: '($ROUTINE_TIME_PATTERN)$ ]]; then refuse_command_files "$cause"; fi
        command_not_before[j]="${BASH_REMATCH[1]}"
        if [[ ! "${lines[base + 4]:-}" =~ ^'    not_after: '($ROUTINE_TIME_PATTERN)$ ]]; then refuse_command_files "$cause"; fi
        command_not_after[j]="${BASH_REMATCH[1]}"
        if [[ "${command_not_after[j]}" -ne $((command_not_before[j] + ROUTINE_KEY_DAYS * SECONDS_PER_DAY)) ]]; then
            refuse_command_files "$cause (${COMMAND_KEY_IDS[j]} does not last $ROUTINE_KEY_DAYS days)"
        fi
    done
    rendered="$(mktemp "$scratch/$ROUTINE_KEYS_NAME.XXXXXX")"
    render_command_keys "$command_keys_held" >"$rendered"
    if ! cmp -s "$keys_file" "$rendered"; then refuse_command_files "$cause"; fi
}

make_command_seed_temporary() {
    local index="$1" name temporary
    name="${COMMAND_SEED_NAMES[index]}"
    temporary="$(mktemp "$scratch/$name.XXXXXX")"
    "$OPENSSL_BINARY" rand -hex "$KEY_BYTES" >"$temporary"
    chown -h "$(expected_owner "$name")" "$temporary"
    chmod "$(expected_mode "$name")" "$temporary"
    command_seed_temporaries[index]="$temporary"
    command_seeds[index]="$(head -c "$((ROUTINE_SEED_SIZE - 1))" "$temporary")"
}

# Sets command_keys_held (0 without any of the seven files, else 1, 3 or 6 keys) and refuses a set with a hole.
check_command_keys_state() {
    local keys_file="$SECRETS_DIR/$ROUTINE_KEYS_NAME" j line_count=0
    local -a present=() lost=()
    for ((j = 0; j < COMMAND_KEY_COUNT; j++)); do
        if is_present "$SECRETS_DIR/${COMMAND_SEED_NAMES[j]}"; then present+=("secrets/${COMMAND_SEED_NAMES[j]}"); fi
    done
    if is_present "$keys_file"; then
        check_command_file "$ROUTINE_KEYS_NAME"
        if [[ "$(stat -c %s "$keys_file")" -le "$MAX_COMMAND_KEYS_BYTES" ]]; then line_count="$(wc -l <"$keys_file")"; fi
        case "$line_count" in
        "$LEGACY_KEY_LINES") command_keys_held="$LEGACY_KEY_COUNT" ;;
        "$FIRST_KEY_LINES") command_keys_held="$FIRST_KEY_COUNT" ;;
        "$COMMAND_KEY_LINES") command_keys_held="$COMMAND_KEY_COUNT" ;;
        *) refuse_command_files "secrets/$ROUTINE_KEYS_NAME is not a file init.sh writes ($LEGACY_KEY_LINES, $FIRST_KEY_LINES or $COMMAND_KEY_LINES lines, $MAX_COMMAND_KEYS_BYTES bytes at most)" ;;
        esac
        for ((j = 0; j < command_keys_held; j++)); do
            if ! is_present "$SECRETS_DIR/${COMMAND_SEED_NAMES[j]}"; then lost+=("secrets/${COMMAND_SEED_NAMES[j]}"); fi
        done
        if [[ "${#lost[@]}" -gt 0 ]]; then
            refuse_command_files "secrets/$ROUTINE_KEYS_NAME names a key of each seed, and these are missing: ${lost[*]} (a lost seed is never drawn again by itself)"
        fi
    elif [[ "${#present[@]}" -gt 0 ]]; then
        refuse_command_files "secrets/$ROUTINE_KEYS_NAME is missing, and these are there: ${present[*]} (a first installation that was cut leaves this: then no machine has a key and there is no backup)"
    fi
}

list_with_commas() {
    local text
    text="$(printf ', %s' "$@")"
    printf '%s' "${text#, }"
}

say_added_keys() {
    local j
    local -a made=()
    for ((j = command_keys_held; j < COMMAND_KEY_COUNT; j++)); do
        if [[ "${command_seed_kept[j]}" -eq 1 ]]; then
            printf 'command key %s: secrets/%s was made by an earlier run that was cut, it is kept\n' "${COMMAND_KEY_IDS[j]}" "${COMMAND_SEED_NAMES[j]}"
        else
            made+=("${COMMAND_KEY_IDS[j]}")
        fi
    done
    if [[ "${#made[@]}" -gt 0 ]]; then
        printf 'new command keys: %s\n' "$(list_with_commas "${made[@]}")"
        printf 'a machine that already holds another key under one of these ids refuses its orders: give every machine a new bundle\n'
    fi
    printf 'a machine needs an agent of this release first, then the new bundle\n'
    if [[ "$command_keys_held" -gt 0 ]]; then
        printf 'the older keys go on working meanwhile: %s\n' "$(list_with_commas "${COMMAND_KEY_IDS[@]:0:command_keys_held}")"
        printf 'command keys upgraded: run docker compose --profile passkey up -d --force-recreate platform (a plain up -d keeps the old file; the block of "Upgrade" in README.md does it), then issue a new bundle for every machine\n'
    else
        printf 'if a platform runs here already: run docker compose --profile passkey up -d --force-recreate platform (a first installation needs nothing more)\n'
    fi
}

make_command_keys() {
    local keys_file="$SECRETS_DIR/$ROUTINE_KEYS_NAME" keys_temporary not_before j
    check_command_keys_state
    for ((j = 0; j < COMMAND_KEY_COUNT; j++)); do
        command_seed_kept[j]=0
        if is_present "$SECRETS_DIR/${COMMAND_SEED_NAMES[j]}"; then
            check_command_seed "$j"
            command_seed_kept[j]=1
        fi
    done
    check_distinct_seeds
    if [[ "$command_keys_held" -gt 0 ]]; then check_held_keys; fi
    if [[ "$command_keys_held" -lt "$COMMAND_KEY_COUNT" ]]; then
        not_before="$(date +%s)"
        for ((j = command_keys_held; j < COMMAND_KEY_COUNT; j++)); do
            if [[ "${command_seed_kept[j]}" -eq 0 ]]; then make_command_seed_temporary "$j"; fi
            command_not_before[j]="$not_before"
            command_not_after[j]="$((not_before + ROUTINE_KEY_DAYS * SECONDS_PER_DAY))"
        done
        check_distinct_seeds
        keys_temporary="$(mktemp "$scratch/$ROUTINE_KEYS_NAME.XXXXXX")"
        render_command_keys "$COMMAND_KEY_COUNT" >"$keys_temporary"
        chown -h "$(expected_owner "$ROUTINE_KEYS_NAME")" "$keys_temporary"
        chmod "$(expected_mode "$ROUTINE_KEYS_NAME")" "$keys_temporary"
        for ((j = command_keys_held; j < COMMAND_KEY_COUNT; j++)); do
            if [[ "${command_seed_kept[j]}" -eq 0 ]]; then ln "${command_seed_temporaries[j]}" "$SECRETS_DIR/${COMMAND_SEED_NAMES[j]}"; fi
        done
        mv -fT "$keys_temporary" "$keys_file"
    fi
    for ((j = 0; j < COMMAND_KEY_COUNT; j++)); do
        printf 'command key %s expires on %s: after that the platform refuses every order signed by it\n' "${COMMAND_KEY_IDS[j]}" \
            "$(date -u -d "@${command_not_after[j]}" +%Y-%m-%d)"
    done
    if [[ "$command_keys_held" -lt "$COMMAND_KEY_COUNT" ]]; then say_added_keys; fi
}

make_masterkey() {
    local name=zitadel_masterkey temporary
    if is_present "$SECRETS_DIR/$name"; then
        check_present "$name" "$MASTERKEY_LENGTH"
        if [[ ! "$(cat "$SECRETS_DIR/$name"; printf x)" =~ ^[A-Za-z0-9+/]{32}x$ ]]; then
            printf 'error: %s is not the 32 base64 characters init.sh writes, remove it and rerun\n' "$SECRETS_DIR/$name" >&2
            exit 1
        fi
    else
        temporary="$(mktemp "$scratch/$name.XXXXXX")"
        head -c "$MASTERKEY_BYTES" /dev/urandom | base64 -w 0 >"$temporary"
        chown -h "$(expected_owner "$name")" "$temporary"
        chmod "$(expected_mode "$name")" "$temporary"
        ln "$temporary" "$SECRETS_DIR/$name"
    fi
}

make_zitadel_db_yaml() {
    local name=zitadel_db.yaml temporary
    temporary="$(mktemp "$scratch/$name.XXXXXX")"
    cat >"$temporary" <<CONF
Database:
  postgres:
    Host: postgres
    Port: 5432
    Database: $ZITADEL_DATABASE
    MaxOpenConns: 10
    MaxIdleConns: 5
    MaxConnLifetime: 30m
    MaxConnIdleTime: 5m
    User:
      Username: $ZITADEL_DATABASE
      Password: "${secret_text[zitadel_db_password]}"
      SSL:
        Mode: verify-full
        RootCert: /run/secrets/pg_ca
    Admin:
      ExistingDatabase: $ZITADEL_DATABASE
      Username: $ZITADEL_DATABASE
      Password: "${secret_text[zitadel_db_password]}"
      SSL:
        Mode: verify-full
        RootCert: /run/secrets/pg_ca
CONF
    if is_present "$SECRETS_DIR/$name"; then
        check_present "$name"
        if ! cmp -s "$SECRETS_DIR/$name" "$temporary"; then
            printf 'error: %s is not the file init.sh renders from zitadel_db_password, delete it and run init again\n' "$name" >&2
            exit 1
        fi
    else
        chown -h "$(expected_owner "$name")" "$temporary"
        chmod 0600 "$temporary"
        ln "$temporary" "$SECRETS_DIR/$name"
    fi
}

make_zitadel_placeholders() {
    local directory name temporary
    for directory in "$ZITADEL_OUT_DIR" "$ZITADEL_SETTINGS_DIR" "$ZITADEL_PASSKEY_DIR"; do
        if [[ -L "$SECRETS_DIR/$directory" ]]; then
            printf 'error: %s is a symlink, refused\n' "$SECRETS_DIR/$directory" >&2
            exit 1
        fi
        mkdir -p "$SECRETS_DIR/$directory"
        if [[ ! -d "$SECRETS_DIR/$directory" || "$(stat -c %u:%g:%a "$SECRETS_DIR/$directory")" != "$SERVICE_UID:$SERVICE_UID:700" ]]; then
            chown -h "$SERVICE_UID:$SERVICE_UID" "$SECRETS_DIR/$directory"
            chmod 0700 "$SECRETS_DIR/$directory"
        fi
    done
    for name in "${ZITADEL_PLACEHOLDERS[@]}"; do
        if is_present "$SECRETS_DIR/$name"; then
            check_present "$name"
        else
            temporary="$(mktemp "$scratch/placeholder.XXXXXX")"
            chown -h "$(expected_owner "$name")" "$temporary"
            chmod 0600 "$temporary"
            ln "$temporary" "$SECRETS_DIR/$name"
        fi
    done
}

make_passkey_rp() {
    local directory="$SECRETS_DIR/$PASSKEY_RP_DIR" path temporary expected content
    if [[ "$host_name" =~ $ADDRESS_PATTERN ]]; then
        if is_present "$directory" && [[ -n "$(ls -A "$directory")" ]]; then
            printf 'error: %s is not empty but the host %s is an IPv4 address, which has no WebAuthn relying party id: remove it and rerun\n' "$directory" "$host_name" >&2
            exit 1
        fi
    else
        path="$directory/$PASSKEY_RP_FILE"
        expected="rp_id: ${host_name,,}"
        if [[ -L "$directory" ]]; then
            printf 'error: %s is a symlink, refused\n' "$directory" >&2
            exit 1
        fi
        mkdir -p "$directory"
        if [[ "$(stat -c %u:%g:%a "$directory")" != 0:0:755 ]]; then
            chown -h 0:0 "$directory"
            chmod 0755 "$directory"
        fi
        if is_present "$path"; then
            content="$(cat "$path"; printf x)"
            if [[ -L "$path" || ! -f "$path" || "$(stat -c %u:%g:%a:%h "$path")" != 0:0:644:1 || "$content" != "$expected"$'\n'x ]]; then
                printf 'error: %s must be the root-owned 0644 file holding exactly "%s" (another public host was given): remove it and rerun\n' "$path" "$expected" >&2
                exit 1
            fi
        else
            temporary="$(mktemp "$scratch/passkey-rp.XXXXXX")"
            printf '%s\n' "$expected" >"$temporary"
            chown -h 0:0 "$temporary"
            chmod 0644 "$temporary"
            ln "$temporary" "$path"
        fi
    fi
}

make_leaf() {
    local name="$1" common_name="$2" alt_names="$3" scratch="$4" issuer="${5:-ca}" usage="${6:-serverAuth}"
    printf 'subjectAltName=%s\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=%s\n' "$alt_names" "$usage" >"$scratch/$name.ext"
    openssl req -newkey ec -pkeyopt "ec_paramgen_curve:$CURVE" -nodes -subj "/CN=$common_name" -keyout "$scratch/$name.key" -out "$scratch/$name.csr"
    openssl x509 -req -in "$scratch/$name.csr" -CA "$scratch/$issuer.crt" -CAkey "$scratch/$issuer.key" -CAserial "$scratch/$issuer.srl" -CAcreateserial \
        -days "$CERT_DAYS" -extfile "$scratch/$name.ext" -out "$scratch/$name.crt"
}

stage_file() {
    local name="$1" mode="$2" owner="$3" staged_fd
    if [[ -L "$scratch/$name" ]]; then
        printf 'error: %s is a symlink, refused\n' "$scratch/$name" >&2
        exit 1
    fi
    exec {staged_fd}<"$scratch/$name"
    if [[ -L "$scratch/$name" || "$(stat -c %d:%i "$scratch/$name")" != "$(stat -L -c %d:%i "/proc/self/fd/$staged_fd")" ]]; then
        printf 'error: %s changed while it was staged, refused\n' "$scratch/$name" >&2
        exit 1
    fi
    chown "${owner%%:*}:${owner##*:}" "/proc/self/fd/$staged_fd"
    chmod "$mode" "/proc/self/fd/$staged_fd"
    staged_inode[$name]="$(stat -L -c %d:%i "/proc/self/fd/$staged_fd")"
    staged_descriptors+=("$staged_fd")
}

close_staged() {
    local descriptor
    for descriptor in "${staged_descriptors[@]}"; do
        exec {descriptor}<&-
    done
    staged_descriptors=()
}

link_set() {
    local name
    for name in "${publish_names[@]}"; do
        if [[ -L "$scratch/$name" || "$(stat -c %d:%i "$scratch/$name")" != "${staged_inode[$name]}" ]]; then
            return 1
        fi
        ln "$scratch/$name" "$SECRETS_DIR/$name" || return 1
        linked_names+=("$name")
    done
}

unlink_published() {
    local name
    for name in "${linked_names[@]}"; do
        if [[ ! -L "$SECRETS_DIR/$name" && "$(stat -c %d:%i "$SECRETS_DIR/$name")" == "${staged_inode[$name]}" ]]; then
            rm -f "$SECRETS_DIR/$name"
        fi
    done
}

publish_set() {
    trap '' INT TERM HUP QUIT
    if ! link_set; then
        unlink_published
        printf 'error: a name appeared in %s during the publish, this run removed what it had published\n' "$SECRETS_DIR" >&2
        exit 1
    fi
    close_staged
    trap 'rm -rf "$scratch"; exit 1' INT TERM HUP QUIT
}

make_certificates() {
    local api_names
    if [[ "$host_name" =~ $ADDRESS_PATTERN ]]; then
        api_names="IP:$host_name,DNS:platform,DNS:localhost,IP:127.0.0.1"
    else
        api_names="DNS:$host_name,DNS:platform,DNS:localhost,IP:127.0.0.1"
    fi
    openssl req -x509 -newkey ec -pkeyopt "ec_paramgen_curve:$CURVE" -nodes -days "$CERT_DAYS" -subj "/CN=Ostyr compose CA" \
        -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign -keyout "$scratch/ca.key" -out "$scratch/ca.crt"
    make_leaf pg_server postgres DNS:postgres "$scratch"
    make_leaf api_tls "$PLATFORM_CN" "$api_names" "$scratch"
    make_leaf gateway_tls ostyr-gateway DNS:gateway "$scratch"
    make_leaf nats_server nats DNS:nats "$scratch"
    make_leaf clickhouse_server clickhouse DNS:clickhouse "$scratch"
    make_leaf zitadel_server zitadel DNS:zitadel "$scratch"
    if is_waf_host; then
        make_leaf waf_front ostyr-waf "DNS:${host_name,,}" "$scratch"
        mkdir "$scratch/$WAF_DIR"
        mv "$scratch/waf_front.key" "$scratch/waf/front.key"
        mv "$scratch/waf_front.crt" "$scratch/waf/front.crt"
    fi
    make_agent_files
    verify_scratch
    stage_agent_files
    stage_file ca.crt 0644 root:root
    stage_file pg_server.key 0600 root:root
    stage_file pg_server.crt 0644 root:root
    stage_file api_tls.key 0600 "$SERVICE_UID:$SERVICE_UID"
    stage_file api_tls.crt 0644 root:root
    stage_file gateway_tls.key 0600 "$GATEWAY_UID:$GATEWAY_UID"
    stage_file gateway_tls.crt 0644 root:root
    stage_file nats_server.key 0600 root:root
    stage_file nats_server.crt 0644 root:root
    stage_file clickhouse_server.key 0600 "$CLICKHOUSE_UID:$CLICKHOUSE_UID"
    stage_file clickhouse_server.crt 0644 root:root
    stage_file zitadel_server.key 0600 "$SERVICE_UID:$SERVICE_UID"
    stage_file zitadel_server.crt 0644 root:root
    if is_waf_host; then
        stage_file waf/front.key 0600 "$WAF_UID:$WAF_UID"
        stage_file waf/front.crt 0644 root:root
        publish_names+=("${WAF_FRONT_FILES[@]}")
        make_waf_directory
    fi
    publish_set
}

make_agent_files() {
    openssl req -x509 -newkey ec -pkeyopt "ec_paramgen_curve:$CURVE" -nodes -days "$CERT_DAYS" -subj "/CN=Ostyr compose agent CA" \
        -addext basicConstraints=critical,CA:TRUE,pathlen:0 -addext keyUsage=critical,keyCertSign -keyout "$scratch/agent_ca.key" -out "$scratch/agent_ca.crt"
    make_leaf agent "$AGENT_ID" "URI:urn:ostyr:agent:$AGENT_TENANT:$AGENT_ID" "$scratch" agent_ca clientAuth
    openssl verify -CAfile "$scratch/agent_ca.crt" "$scratch/agent.crt" >/dev/null
}

stage_agent_files() {
    stage_file agent_ca.crt 0644 root:root
    stage_file agent_ca.key 0600 root:root
    stage_file agent.key 0600 root:root
    stage_file agent.crt 0644 root:root
}

make_agent_set() {
    local name
    for name in "${NON_AGENT_FILES[@]}"; do
        check_present "$name"
    done
    make_agent_files
    stage_agent_files
    publish_names=("${AGENT_FILES[@]}")
    publish_set
}

verify_scratch() {
    openssl verify -CAfile "$scratch/ca.crt" "$scratch/pg_server.crt" "$scratch/api_tls.crt" "$scratch/gateway_tls.crt" "$scratch/nats_server.crt" "$scratch/clickhouse_server.crt" "$scratch/zitadel_server.crt" >/dev/null
    if is_waf_host; then
        openssl verify -CAfile "$scratch/ca.crt" "$scratch/waf/front.crt" >/dev/null
    fi
}

is_waf_host() {
    [[ ! "$host_name" =~ $ADDRESS_PATTERN ]]
}

make_waf_directory() {
    local directory="$SECRETS_DIR/$WAF_DIR"
    if [[ -L "$directory" ]]; then
        printf 'error: %s is a symlink, refused\n' "$directory" >&2
        exit 1
    fi
    mkdir -p "$directory"
    chown -h "$WAF_UID:$WAF_UID" "$directory"
    chmod 0700 "$directory"
}

check_waf_directory() {
    local directory="$SECRETS_DIR/$WAF_DIR"
    if [[ -L "$directory" || ! -d "$directory" || "$(stat -c %u:%g:%a "$directory")" != "$WAF_UID:$WAF_UID:700" ]]; then
        printf 'error: %s must be a directory owned by %s with mode 700, not a link, remove it and rerun\n' "$directory" "$WAF_UID" >&2
        exit 1
    fi
}

require_waf_front() {
    local name absent=0
    if is_waf_host; then
        for name in "${WAF_FRONT_FILES[@]}"; do
            if ! is_present "$SECRETS_DIR/$name"; then
                absent=$((absent + 1))
            fi
        done
        if [[ "$absent" -eq "${#WAF_FRONT_FILES[@]}" ]]; then
            printf 'error: %s and %s are missing: this TLS set was made before the WAF front pair\n' "${WAF_FRONT_FILES[@]}" >&2
            printf 'the front pair is signed by the compose CA, whose key is deleted: the only fix is to remove every TLS file (%s) from %s and rerun init.sh, which reissues the whole set and breaks every agent bundle platform-ca.pem and every enrolled agent\n' "${TLS_FILES[*]}" "$SECRETS_DIR" >&2
            exit 1
        fi
        if [[ "$absent" -ne 0 ]]; then
            printf 'error: the WAF front pair is incomplete (%s and %s must both exist): remove both and see the message of a set without them\n' "${WAF_FRONT_FILES[@]}" >&2
            exit 1
        fi
        check_waf_directory
        for name in "${WAF_FRONT_FILES[@]}"; do
            check_present "$name"
        done
    fi
}

refuse_waf_front_without_set() {
    local name
    for name in "${WAF_FRONT_FILES[@]}"; do
        if is_waf_host && is_present "$SECRETS_DIR/$name"; then
            printf 'error: %s exists but the TLS set is missing: remove %s/%s and rerun\n' "$SECRETS_DIR/$name" "$SECRETS_DIR" "$WAF_DIR" >&2
            exit 1
        fi
    done
}

make_waf_text_file() {
    local name="$WAF_DIR/$1" source="$2" temporary
    if is_present "$SECRETS_DIR/$name"; then
        check_present "$name"
    else
        temporary="$(mktemp "$scratch/waf-$1.XXXXXX")"
        cat "$source" >"$temporary"
        chown -h 0:0 "$temporary"
        chmod 0644 "$temporary"
        ln "$temporary" "$SECRETS_DIR/$name"
    fi
}

waf_routes_text() {
    local host="${host_name,,}" port upstream
    printf 'tls:\n  issuer: file\n  certificate_file: %s/front.crt\n  key_file: %s/front.key\ncrowdsec:\n  enabled: true\nroutes:\n' "$WAF_ROUTES_DIR" "$WAF_ROUTES_DIR"
    for upstream in 8443:platform:8443 9443:web:9443 9445:passkeyenrol:8443; do
        port="${upstream%%:*}"
        printf '  - hosts: [%s]\n    listen_port: %s\n    backends: ["%s"]\n' "$host" "$port" "${upstream#*:}"
        printf '    upstream_tls:\n      ca_file: %s/upstream-ca.crt\n      server_name: platform\n' "$WAF_ROUTES_DIR"
        printf '    health:\n      path: /health\n      interval_seconds: 10\n'
    done
    printf '  - hosts: [%s]\n    listen_port: %s\n    backends: ["%s"]\n' "$host" "$STATUS_PORT" "$STATUS_BACKEND"
    printf '    health:\n      path: /\n      interval_seconds: 10\n'
}

waf_settings_text() {
    printf 'routes_file: %s/routes.yaml\nout_dir: /var/lib/ostyr-waf/out\n' "$WAF_ROUTES_DIR"
    printf 'admin_socket: /var/lib/ostyr-waf-admin/admin/caddy-admin.sock\naudit_file: /var/lib/ostyr-waf/audit/waf-audit.log\ndeadline_seconds: 30\n'
}

make_waf_files() {
    local source
    if is_waf_host; then
        check_waf_directory
        if is_present "$SECRETS_DIR/$WAF_DIR/upstream-ca.crt" && ! cmp -s "$SECRETS_DIR/$WAF_DIR/upstream-ca.crt" "$SECRETS_DIR/ca.crt"; then
            printf 'error: %s differs from ca.crt, refused: remove it and rerun\n' "$SECRETS_DIR/$WAF_DIR/upstream-ca.crt" >&2
            exit 1
        fi
        make_waf_text_file upstream-ca.crt "$SECRETS_DIR/ca.crt"
        source="$(mktemp "$scratch/waf-text.XXXXXX")"
        waf_routes_text >"$source"
        make_waf_text_file routes.yaml "$source"
        waf_settings_text >"$source"
        make_waf_text_file settings.yaml "$source"
    else
        printf 'note: the host %s is an IPv4 address, which has no name for the WAF front certificate: secrets/waf is not made\n' "$host_name" >&2
    fi
}

missing_tls_files() {
    local name
    for name in "${TLS_FILES[@]}"; do
        if ! is_present "$SECRETS_DIR/$name"; then
            printf '%s\n' "$name"
        fi
    done
}

declare -A staged_inode=()
linked_names=()
publish_names=("${TLS_FILES[@]}")
staged_descriptors=()
rm -rf "$SECRETS_DIR"/.tls.*
scratch=""
trap 'rm -rf "$scratch"' EXIT
trap 'rm -rf "$scratch"; exit 1' INT TERM HUP QUIT
scratch="$(mktemp -d "$SECRETS_DIR/.tls.XXXXXX")"
missing="$(missing_tls_files | tr '\n' ' ')"
if [[ -n "$missing" ]]; then
    if [[ "$missing" == "${TLS_FILES[*]} " ]]; then
        refuse_waf_front_without_set
        make_certificates
    elif [[ "$missing" == "${AGENT_FILES[*]} " ]]; then
        require_waf_front
        make_agent_set
    elif [[ "$missing" == "agent_ca.key " ]]; then
        printf 'error: agent_ca.key is missing: this secrets directory was made before agent enrolment kept the agent CA key\n' >&2
        printf 'to enrol agents, remove agent_ca.crt, agent.key and agent.crt from %s and rerun init.sh; every agent already enrolled stops working\n' "$SECRETS_DIR" >&2
        exit 1
    else
        printf 'error: the TLS set is incomplete, missing: %s\n' "$missing" >&2
        printf 'remove every TLS file (%s) from %s to regenerate the set\n' "${TLS_FILES[*]}" "$SECRETS_DIR" >&2
        exit 1
    fi
else
    for tls_name in "${TLS_FILES[@]}"; do
        check_present "$tls_name"
    done
    require_waf_front
fi
if ! openssl x509 -in "$SECRETS_DIR/api_tls.crt" -noout -ext subjectAltName | grep -Eq 'DNS:platform(,|$)'; then
    printf 'warning: api_tls.crt has no DNS:platform name, so the web service cannot verify the API\n' >&2
    printf 'to fix it, remove every TLS file (%s) from %s and rerun init.sh; nothing was changed\n' "${TLS_FILES[*]}" "$SECRETS_DIR" >&2
fi
warn_gateway_san
make_random_file pg_password base64
make_random_file pg_service_password base64
make_random_file store.key raw
make_random_file enrol_store.key raw
make_copy_file playbooks_pg_password pg_service_password
make_random_file nats_gateway_password base64
make_random_file nats_admin_password base64
make_random_file nats_siem_password base64
make_random_file nats_metrics_password base64
make_random_file nats_detection_password base64
make_random_file nats_platform_password base64
make_nats_conf
make_command_keys
for clickhouse_user in "${CLICKHOUSE_USERS[@]}"; do
    make_random_file "clickhouse_${clickhouse_user}_password" base64
done
make_clickhouse_users
make_copy_file metricalerts_pg_password pg_service_password
make_copy_file metricalerts_clickhouse_password clickhouse_reader_password
make_copy_file metrics_pg_password pg_service_password
make_copy_file detection_pg_password pg_service_password
make_copy_file nats_init_password nats_admin_password
make_copy_file certs_pg_password pg_service_password
make_copy_file grc_pg_password pg_service_password
make_copy_file attack_paths_pg_password pg_service_password
make_copy_file hunt_pg_password pg_service_password
make_copy_file hunt_clickhouse_password clickhouse_events_password
make_copy_file oncall_pg_password pg_service_password
make_webhook_file
make_copy_file synthetic_pg_password pg_service_password
make_copy_file statuspage_pg_password pg_service_password
make_copy_file sla_pg_password pg_service_password
make_copy_file sla_clickhouse_password clickhouse_slametrics_password
make_copy_file vuln_pg_password pg_service_password
make_copy_file vuln_clickhouse_password clickhouse_events_password
make_copy_file intel_pg_password pg_service_password
make_masterkey
make_random_file zitadel_db_password base64
make_zitadel_db_yaml
make_zitadel_placeholders
make_passkey_rp
make_waf_files
printf 'secrets ready in %s\n' "$SECRETS_DIR"
