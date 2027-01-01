#!/usr/bin/env bash
# Runs as root in a lab VM only, never on the host: what `large_transfers: true` changes for its route, and that nothing moves for the others.
# Usage: live-large-transfers.sh <directory> <part>...
# Lab `waf-crowdsec`, VM `waf`; the directory (open to the user caddy, so not under /root) holds ostyr-waf (musl release),
# live-large-transfers.py, appsec.yaml (deploy/compose/config/crowdsec) and crowdsec-mode-block.yaml.
# Parts: bounds (6 min), big (3 min), cap (2 min), withdrawn (1 min), reloads (8 min).
# LIVE_LARGE_MUTATE=bare|norate loads the 2 h without the idle bounds, or without their rates: `bounds` must then fail.
# Exits 1 when a result differs from the crate notes, section "Long transfers". A new version of Caddy or of the bouncer: run every part and
# both mutants again, then move the two versions below; a test of the crate compares them with deploy/compose/image/caddy/modules.env.
set -uo pipefail
readonly CADDY_PROVED=v2.11.9
readonly BOUNCER_PROVED=v0.15.1
WORK=$(cd "${1:?usage: live-large-transfers.sh <directory> <part>...}" && pwd)
shift
readonly WORK
readonly OUT="$WORK/large"
readonly PY="$WORK/live-large-transfers.py"
readonly ROUTES_DIR=/etc/ostyr-waf/routes
readonly DATA=/var/lib/ostyr-waf
readonly SETTINGS="$DATA/etc/settings.yaml"
readonly SOCKET=/var/lib/ostyr-waf-admin/admin/caddy-admin.sock
readonly LIFE=3600
readonly AS_CADDY=(setpriv --reuid caddy --regid caddy --init-groups --inh-caps +net_bind_service --ambient-caps +net_bind_service
    env "HOME=$DATA/data" "XDG_DATA_HOME=$DATA/data" "XDG_CONFIG_HOME=$DATA/config")
pids=()

finish() {
    local pid
    for pid in "${pids[@]}"; do
        kill "$pid" 2>/dev/null || echo "process $pid already gone"
        timeout 30 tail --pid="$pid" -f /dev/null || echo "process $pid is still there"
    done
}

check_versions() {
    local version modules
    version=$("${AS_CADDY[@]}" /usr/bin/caddy version)
    modules=$("${AS_CADDY[@]}" /usr/bin/caddy list-modules --versions)
    echo "caddy $version, $(sha256sum /usr/bin/caddy)"
    if [[ "$version" != "$CADDY_PROVED "* || "$modules" != *"http.handlers.appsec $BOUNCER_PROVED"* ]]; then
        echo "FAIL this script was proved on Caddy $CADDY_PROVED and bouncer $BOUNCER_PROVED: read every result again, then move both versions"
        exit 1
    fi
}

certificates() {
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj /CN=labca -keyout "$OUT/ca.key" -out "$OUT/ca.pem" 2>/dev/null
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=auth.internal -keyout "$OUT/auth.key" -out "$OUT/auth.csr" 2>/dev/null
    printf 'subjectAltName=DNS:auth.internal\n' >"$OUT/auth.ext"
    openssl x509 -req -in "$OUT/auth.csr" -CA "$OUT/ca.pem" -CAkey "$OUT/ca.key" -CAcreateserial -days 30 -extfile "$OUT/auth.ext" \
        -out "$OUT/auth.pem" 2>/dev/null
    install -m 644 -o caddy -g caddy "$OUT/ca.pem" "$ROUTES_DIR/auth-ca.pem"
}

routes() {
    cat <<YAML
tls:
  issuer: internal
crowdsec:
  enabled: true
forward_auth:
  backend: "127.0.0.1:18443"
  ca_file: $ROUTES_DIR/auth-ca.pem
  server_name: auth.internal
routes:
  - hosts: [site.example]
    backends: ["127.0.0.1:18001"]
    health: {path: /health, interval_seconds: 10}
    large_transfers: true
  - hosts: [other.example]
    backends: ["127.0.0.1:18002"]
    health: {path: /health, interval_seconds: 10}
  - hosts: [signed.example]
    backends: ["127.0.0.1:18003"]
    health: {path: /health, interval_seconds: 10}
    forward_auth: true
    large_transfers: true
YAML
}

settings() {
    cat <<YAML
routes_file: $ROUTES_DIR/routes.yaml
out_dir: $DATA/out
admin_socket: $SOCKET
audit_file: $DATA/audit/waf-audit.log
deadline_seconds: 30
open_hosts: [site.example, other.example]
YAML
}

setup() {
    local port
    mkdir -p "$OUT"
    chmod 755 "$WORK" "$OUT"
    rm -f "$SOCKET" "${OUT:?}"/*.log
    install -d -m 755 -o caddy -g caddy "$ROUTES_DIR" "$DATA" "$DATA/etc" "$DATA/out" "$DATA/audit" "$DATA/data" "$DATA/config" /var/lib/ostyr-waf-admin
    install -d -m 700 -o caddy -g caddy /var/lib/ostyr-waf-admin/admin
    certificates
    routes >"$OUT/routes.yaml"
    settings >"$OUT/settings.yaml"
    install -m 644 -o caddy -g caddy "$OUT/routes.yaml" "$ROUTES_DIR/routes.yaml"
    install -m 644 -o caddy -g caddy "$OUT/settings.yaml" "$SETTINGS"
    install -m 644 "$WORK/appsec.yaml" /etc/crowdsec/acquis.d/appsec.yaml
    install -m 644 "$WORK/crowdsec-mode-block.yaml" /etc/crowdsec/appsec-configs/ostyr-mode.yaml
    systemctl restart crowdsec
    printf '{"admin":{"listen":"unix/%s","config":{"persist":false}}}' "$SOCKET" >"$OUT/bootstrap.json"
    for port in 18001 18002 18003; do
        timeout "$LIFE" python3 "$PY" upstream "$port" "$OUT/$port.log" &
        pids+=($!)
    done
    timeout "$LIFE" python3 "$PY" auth 18443 "$OUT/auth.pem" "$OUT/auth.key" &
    pids+=($!)
    "${AS_CADDY[@]}" timeout "$LIFE" /usr/bin/caddy run --config "$OUT/bootstrap.json" >"$OUT/caddy.log" 2>&1 &
    pids+=($!)
    sleep 2
    "${AS_CADDY[@]}" timeout "$LIFE" "$WORK/ostyr-waf" "$SETTINGS" >"$OUT/ostyr-waf.log" 2>&1 &
    pids+=($!)
}

trap finish EXIT
trap 'exit 143' INT TERM
check_versions
setup
python3 "$PY" prove "$OUT" "$SETTINGS" "$SOCKET" "${LIVE_LARGE_MUTATE:-none}" "$@"
