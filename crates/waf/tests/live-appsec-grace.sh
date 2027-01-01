#!/usr/bin/env bash
# Runs as root in a lab VM only, never on the host: what a visitor gets while CrowdSec is away, and what counts as AppSec's word.
# Usage: live-appsec-grace.sh <directory> <part>...
# Lab `waf-crowdsec`, VM `waf`; the directory (open to the user caddy, so not under /root) holds ostyr-waf (musl release), live-appsec-grace.py,
# expected-waf-settings.yaml, appsec.yaml (deploy/compose/config/crowdsec), crowdsec-mode-block.yaml and crowdsec-mode.yaml.
# Parts: verdicts detection restart stopped frozen unguarded bans[:seconds]. A terminal opened first must outlive every part before `unguarded`.
# Exits 1 when a result differs from the crate notes, section "CrowdSec".
set -uo pipefail
WORK=$(cd "${1:?usage: live-appsec-grace.sh <directory> <part>...}" && pwd)
shift
readonly WORK
readonly OUT="$WORK/grace"
readonly PY="$WORK/live-appsec-grace.py"
readonly ROUTES_DIR=/etc/ostyr-waf/routes
readonly SETTINGS=/var/lib/ostyr-waf/etc/settings.yaml
readonly SOCKET=/var/lib/ostyr-waf-admin/admin/caddy-admin.sock
readonly LIFE=5400
readonly AS_CADDY=(setpriv --reuid caddy --regid caddy --init-groups env HOME=/var/lib/ostyr-waf/data XDG_DATA_HOME=/var/lib/ostyr-waf/data
    XDG_CONFIG_HOME=/var/lib/ostyr-waf/config)
pids=()

finish() {
    local pid
    systemctl kill -s CONT crowdsec
    systemctl start crowdsec
    for pid in "${pids[@]}"; do
        kill "$pid" 2>/dev/null || echo "process $pid already gone"
        timeout 30 tail --pid="$pid" -f /dev/null || echo "process $pid is still there"
    done
}

setup() {
    mkdir -p "$OUT"
    chmod 755 "$WORK" "$OUT"
    rm -f "$SOCKET" "$OUT/upstream.log"
    install -d -m 755 -o caddy -g caddy "$ROUTES_DIR" /var/lib/ostyr-waf /var/lib/ostyr-waf/etc /var/lib/ostyr-waf/out /var/lib/ostyr-waf/audit \
        /var/lib/ostyr-waf/data /var/lib/ostyr-waf/config /var/lib/ostyr-waf-admin
    install -d -m 700 -o caddy -g caddy /var/lib/ostyr-waf-admin/admin
    printf 'crowdsec:\n  enabled: true\nroutes:\n  - hosts: [lab.example]\n    backends: ["127.0.0.1:18001"]\n    health:\n      path: /health\n      interval_seconds: 10\n' \
        >"$OUT/routes.yaml"
    install -m 644 -o caddy -g caddy "$OUT/routes.yaml" "$ROUTES_DIR/routes.yaml"
    install -m 644 -o caddy -g caddy "$WORK/expected-waf-settings.yaml" "$SETTINGS"
    install -m 644 "$WORK/appsec.yaml" /etc/crowdsec/acquis.d/appsec.yaml
    install -m 644 "$WORK/crowdsec-mode-block.yaml" /etc/crowdsec/appsec-configs/ostyr-mode.yaml
    systemctl restart crowdsec
    printf '{"admin":{"listen":"unix/%s","config":{"persist":false}}}' "$SOCKET" >"$OUT/bootstrap.json"
    timeout "$LIFE" python3 "$PY" upstream 18001 "$OUT/upstream.log" &
    pids+=($!)
    "${AS_CADDY[@]}" timeout "$LIFE" /usr/bin/caddy run --config "$OUT/bootstrap.json" >"$OUT/caddy.log" 2>&1 &
    pids+=($!)
    sleep 2
    "${AS_CADDY[@]}" timeout "$LIFE" "$WORK/ostyr-waf" "$SETTINGS" >"$OUT/ostyr-waf.log" 2>&1 &
    pids+=($!)
}

trap finish EXIT
trap 'exit 143' INT TERM
setup
"${AS_CADDY[@]}" /usr/bin/caddy version
python3 "$PY" prove "$WORK" "$OUT" "$ROUTES_DIR/routes.yaml" "$SOCKET" "$@"
