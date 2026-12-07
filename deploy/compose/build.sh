#!/usr/bin/env bash
# Usage: deploy/compose/build.sh
# Builds ostyr-platform, ostyr-web-ui, ostyr-playbooks, ostyr-event-gateway, ostyr-relay, ostyr-siem-ingest, ostyr-metrics-ingest, ostyr-metric-alerts, ostyr-detect, ostyr-certs, ostyr-grc, ostyr-attack-paths, ostyr-hunt, ostyr-oncall and ostyr-passkey-enrol and the container build context under target/deploy-compose/image; then, when Docker is here, the image
# ostyr-platform:local. Without Docker the context is left for a host that has it (the lab copies it).
set -euo pipefail

COMPOSE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(dirname "$(dirname "$COMPOSE_DIR")")"
OUT_DIR="$REPO_DIR/target/deploy-compose/image"
DOWNLOAD_DIR="$REPO_DIR/target/deploy-compose/downloads"
readonly COMPOSE_DIR REPO_DIR OUT_DIR DOWNLOAD_DIR
readonly CADDY_DEB=caddy_2.6.2-6ubuntu0.24.04.3_amd64.deb
readonly CADDY_DEB_URL="https://launchpad.net/ubuntu/+archive/primary/+files/$CADDY_DEB"
readonly CADDY_DEB_SHA256=3a71aa97c7d85ea7a285717601306bf45d6f701073875ab689e893fabf6a819c
readonly CADDY_BINARY_SHA256=9681d054b6e5137d53f6d027188b349e0603fd12ea6334bd0d49da6755432f1b
export PATH="$HOME/.cargo/bin:$PATH"
cd "$REPO_DIR"

digest_of() {
    sha256sum "$1" | cut -d' ' -f1
}

fetch_caddy() {
    local deb="$DOWNLOAD_DIR/$CADDY_DEB" private binary="$OUT_DIR/waf/caddy"
    mkdir -p "$DOWNLOAD_DIR"
    if [[ ! -f "$deb" ]]; then
        curl --fail --silent --show-error --location --output "$deb.part" "$CADDY_DEB_URL"
        mv "$deb.part" "$deb"
    fi
    private="$(mktemp "$OUT_DIR/waf/caddy-deb.XXXXXX")"
    cp "$deb" "$private"
    if [[ "$(digest_of "$private")" != "$CADDY_DEB_SHA256" ]]; then
        rm -f "$private" "$deb"
        printf 'error: %s is not the Caddy package pinned in build.sh (SHA-256 mismatch), deleted\n' "$deb" >&2
        exit 1
    fi
    dpkg-deb --fsys-tarfile "$private" | tar -xOf - ./usr/bin/caddy >"$binary"
    rm -f "$private"
    if [[ "$(digest_of "$binary")" != "$CADDY_BINARY_SHA256" ]]; then
        rm -f "$binary" "$deb"
        printf 'error: the caddy binary of %s is not the one pinned in build.sh (SHA-256 mismatch), deleted with the package\n' "$deb" >&2
        exit 1
    fi
    chmod 0755 "$binary"
}

build_waf_context() {
    mkdir -p "$OUT_DIR/waf/admin-state/admin" "$OUT_DIR/waf/waf-state/out" "$OUT_DIR/waf/waf-state/audit"
    chmod 0700 "$OUT_DIR/waf/admin-state" "$OUT_DIR/waf/admin-state/admin" "$OUT_DIR/waf/waf-state" "$OUT_DIR/waf/waf-state/out" "$OUT_DIR/waf/waf-state/audit"
    fetch_caddy
    cp target/release/ostyr-waf "$OUT_DIR/waf/ostyr-waf"
    chmod 0755 "$OUT_DIR/waf/ostyr-waf"
    cp "$COMPOSE_DIR/image/waf.Dockerfile" "$OUT_DIR/waf/Dockerfile"
    cp "$COMPOSE_DIR/image/waf-bootstrap.json" "$OUT_DIR/waf/bootstrap.json"
}

cargo build --release --locked -p platform --bin ostyr-platform -p web-ui --bin ostyr-web-ui -p response-playbooks --bin ostyr-playbooks \
    -p event-gateway --bin ostyr-event-gateway -p relay --bin ostyr-relay -p siem-ingest --bin ostyr-siem-ingest -p metrics-ingest --bin ostyr-metrics-ingest \
    -p metric-alerts --bin ostyr-metric-alerts -p detection --bin ostyr-detect -p cert-inventory --bin ostyr-certs -p grc --bin ostyr-grc -p attack-paths --bin ostyr-attack-paths -p hunt-packs --bin ostyr-hunt -p oncall --bin ostyr-oncall -p passkey-enrol --bin ostyr-passkey-enrol \
    -p waf --bin ostyr-waf

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR/state"
touch "$OUT_DIR/state/.keep"
printf '{"version":2,"accounts":[],"credentials":[]}\n' >"$OUT_DIR/state/accounts.json"
chmod 0600 "$OUT_DIR/state/accounts.json"
mkdir -p "$OUT_DIR/playbooks-state"
touch "$OUT_DIR/playbooks-state/.keep"
mkdir -p "$OUT_DIR/gateway-state/commands"
touch "$OUT_DIR/gateway-state/commands/.keep"
mkdir -p "$OUT_DIR/relay-state"
touch "$OUT_DIR/relay-state/.keep"
for state_dir in siem-state metrics-state metric-alerts-state certs-state passkey-state; do
    mkdir -p "$OUT_DIR/$state_dir"
    touch "$OUT_DIR/$state_dir/.keep"
done
mkdir -p "$OUT_DIR/grc-state/indicators" "$OUT_DIR/attack-paths-state/default"
touch "$OUT_DIR/grc-state/.keep" "$OUT_DIR/grc-state/indicators/.keep" "$OUT_DIR/attack-paths-state/.keep" "$OUT_DIR/attack-paths-state/default/.keep"
chmod 0700 "$OUT_DIR/grc-state" "$OUT_DIR/grc-state/indicators" "$OUT_DIR/attack-paths-state" "$OUT_DIR/attack-paths-state/default"
chmod 0600 "$OUT_DIR/grc-state/.keep" "$OUT_DIR/grc-state/indicators/.keep" "$OUT_DIR/attack-paths-state/.keep" "$OUT_DIR/attack-paths-state/default/.keep"
mkdir -p "$OUT_DIR/hunt-state" "$OUT_DIR/oncall-state"
touch "$OUT_DIR/hunt-state/.keep" "$OUT_DIR/oncall-state/.keep"
chmod 0700 "$OUT_DIR/hunt-state" "$OUT_DIR/oncall-state"
chmod 0600 "$OUT_DIR/hunt-state/.keep" "$OUT_DIR/oncall-state/.keep"
mkdir -p "$OUT_DIR/detection-state/checkpoints"
touch "$OUT_DIR/detection-state/.keep" "$OUT_DIR/detection-state/checkpoints/.keep"
chmod 0700 "$OUT_DIR/detection-state" "$OUT_DIR/detection-state/checkpoints"
chmod 0600 "$OUT_DIR/detection-state/.keep" "$OUT_DIR/detection-state/checkpoints/.keep"
cp target/release/ostyr-platform target/release/ostyr-web-ui target/release/ostyr-playbooks target/release/ostyr-event-gateway target/release/ostyr-relay target/release/ostyr-siem-ingest target/release/ostyr-metrics-ingest target/release/ostyr-metric-alerts target/release/ostyr-detect target/release/ostyr-certs target/release/ostyr-grc target/release/ostyr-attack-paths target/release/ostyr-hunt target/release/ostyr-oncall target/release/ostyr-passkey-enrol "$OUT_DIR/"
chmod 0755 "$OUT_DIR"/ostyr-*
cp "$COMPOSE_DIR/image/Dockerfile" "$COMPOSE_DIR/image/.dockerignore" "$OUT_DIR/"
mkdir -p "$OUT_DIR/zitadel-init"
cp "$COMPOSE_DIR/image/zitadel-init.Dockerfile" "$OUT_DIR/zitadel-init/Dockerfile"
build_waf_context

if command -v docker >/dev/null; then
    docker build -t ostyr-platform:local "$OUT_DIR"
    docker build -t ostyr-waf:local "$OUT_DIR/waf"
    docker build -t ostyr-zitadel-init:local "$OUT_DIR/zitadel-init"
else
    printf 'docker is not installed here: build the image from %s\n' "$OUT_DIR" >&2
fi
printf '%s\n' "$OUT_DIR"
