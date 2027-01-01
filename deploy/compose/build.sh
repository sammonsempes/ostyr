#!/usr/bin/env bash
# Usage: deploy/compose/build.sh [crowdsec]
# `crowdsec` builds only the image ostyr-crowdsec:local (the CrowdSec package is downloaded and checked against lab/images/pins.tsv; the hub index, items and data files come from the committed config/crowdsec/hub-tree.tar, checked by digest).
# Builds ostyr-platform, ostyr-web-ui, ostyr-playbooks, ostyr-event-gateway, ostyr-relay, ostyr-siem-ingest, ostyr-metrics-ingest, ostyr-metric-alerts, ostyr-detect, ostyr-certs, ostyr-grc, ostyr-attack-paths, ostyr-hunt, ostyr-oncall, ostyr-passkey-enrol, ostyr-synthetic, ostyr-status-page, ostyr-sla-report, ostyr-vuln, ostyr-intel, ostyr-netdev-sync and ostyr-healthcheck and the container build context under target/deploy-compose/image; then, when Docker is here, the image
# ostyr-platform:local. Without Docker the context is left for a host that has it (the lab copies it).
# ostyr-stack-watch is built too, outside every image: target/deploy-compose/host/ostyr-stack-watch, which stack-watch.sh installs on this host.
set -euo pipefail

COMPOSE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(dirname "$(dirname "$COMPOSE_DIR")")"
OUT_DIR="$REPO_DIR/target/deploy-compose/image"
DOWNLOAD_DIR="$REPO_DIR/target/deploy-compose/downloads"
HOST_DIR="$REPO_DIR/target/deploy-compose/host"
readonly COMPOSE_DIR REPO_DIR OUT_DIR DOWNLOAD_DIR HOST_DIR
readonly PINS_FILE="$REPO_DIR/lab/images/pins.tsv"
readonly GO_PIN_ROW=waf-go
readonly CROWDSEC_DEB_PIN_ROW=waf-crowdsec-deb
readonly CROWDSEC_HUB_TREE_SHA256=5c1160c656454c03a1c61152de5e8313af76bacb009c37d8e72203c1da6b660a
export PATH="$HOME/.cargo/bin:$PATH"
cd "$REPO_DIR"

digest_of() {
    sha256sum "$1" | cut -d' ' -f1
}

pin_field() {
    awk -F'\t' -v row="$1" -v field="$2" '$1 == row {print $field}' "$PINS_FILE"
}

fetch_go() {
    local url sha256 name tarball private="$OUT_DIR/waf/go.tar.gz"
    sha256="$(pin_field "$GO_PIN_ROW" 2)"
    name="$(pin_field "$GO_PIN_ROW" 3)"
    url="$(pin_field "$GO_PIN_ROW" 5)"
    mkdir -p "$DOWNLOAD_DIR"
    if [[ ! -f "$DOWNLOAD_DIR/$name" ]]; then
        curl --fail --silent --show-error --location --output "$DOWNLOAD_DIR/$name.part" "$url"
        mv "$DOWNLOAD_DIR/$name.part" "$DOWNLOAD_DIR/$name"
    fi
    tarball="$DOWNLOAD_DIR/$name"
    cp "$tarball" "$private"
    if [[ "$(digest_of "$private")" != "$sha256" ]]; then
        rm -f "$private" "$tarball"
        printf 'error: %s is not the Go toolchain pinned in lab/images/pins.tsv (SHA-256 mismatch), deleted\n' "$tarball" >&2
        exit 1
    fi
}

fetch_crowdsec_deb() {
    local url sha256 name private="$OUT_DIR/crowdsec/crowdsec.deb"
    sha256="$(pin_field "$CROWDSEC_DEB_PIN_ROW" 2)"
    name="$(pin_field "$CROWDSEC_DEB_PIN_ROW" 3)"
    url="$(pin_field "$CROWDSEC_DEB_PIN_ROW" 5)"
    mkdir -p "$DOWNLOAD_DIR"
    if [[ ! -f "$DOWNLOAD_DIR/$name" ]]; then
        curl --fail --silent --show-error --location --output "$DOWNLOAD_DIR/$name.part" "$url"
        mv "$DOWNLOAD_DIR/$name.part" "$DOWNLOAD_DIR/$name"
    fi
    cp "$DOWNLOAD_DIR/$name" "$private"
    if [[ "$(digest_of "$private")" != "$sha256" ]]; then
        rm -f "$private" "$DOWNLOAD_DIR/$name"
        printf 'error: %s is not the CrowdSec package pinned in lab/images/pins.tsv (SHA-256 mismatch), deleted\n' "$DOWNLOAD_DIR/$name" >&2
        exit 1
    fi
}

check_crowdsec_hub_tree() {
    if [[ "$(digest_of "$COMPOSE_DIR/config/crowdsec/hub-tree.tar")" != "$CROWDSEC_HUB_TREE_SHA256" ]]; then
        printf 'error: config/crowdsec/hub-tree.tar is not the pinned CrowdSec hub tree (SHA-256 mismatch)\n' >&2
        exit 1
    fi
}

build_crowdsec_context() {
    check_crowdsec_hub_tree
    rm -rf "$OUT_DIR/crowdsec"
    mkdir -p "$OUT_DIR/crowdsec/config"
    fetch_crowdsec_deb
    cp "$COMPOSE_DIR/config/crowdsec/data-files.sha256" "$OUT_DIR/crowdsec/data-files.sha256"
    cp "$COMPOSE_DIR/config/crowdsec/hub-baseline.raw" "$OUT_DIR/crowdsec/hub-baseline.raw"
    cp "$COMPOSE_DIR/config/crowdsec/hub-tree.tar" "$OUT_DIR/crowdsec/hub-tree.tar"
    cp "$COMPOSE_DIR"/config/crowdsec/*.yaml "$OUT_DIR/crowdsec/config/"
    cp "$COMPOSE_DIR/image/crowdsec.Dockerfile" "$OUT_DIR/crowdsec/Dockerfile"
}

build_waf_context() {
    mkdir -p "$OUT_DIR/waf/admin-state/admin" "$OUT_DIR/waf/waf-state/out" "$OUT_DIR/waf/waf-state/audit"
    chmod 0700 "$OUT_DIR/waf/admin-state" "$OUT_DIR/waf/admin-state/admin" "$OUT_DIR/waf/waf-state" "$OUT_DIR/waf/waf-state/out" "$OUT_DIR/waf/waf-state/audit"
    fetch_go
    cp -R "$COMPOSE_DIR/image/caddy" "$OUT_DIR/waf/caddy-build"
    cp target/release/ostyr-waf "$OUT_DIR/waf/ostyr-waf"
    chmod 0755 "$OUT_DIR/waf/ostyr-waf"
    cp target/release/ostyr-healthcheck "$OUT_DIR/waf/ostyr-healthcheck"
    chmod 0755 "$OUT_DIR/waf/ostyr-healthcheck"
    cp "$COMPOSE_DIR/image/waf.Dockerfile" "$OUT_DIR/waf/Dockerfile"
    cp "$COMPOSE_DIR/image/waf-bootstrap.json" "$OUT_DIR/waf/bootstrap.json"
    chmod 0644 "$OUT_DIR/waf/bootstrap.json"
}

if [[ "${1:-}" == crowdsec ]]; then
    mkdir -p "$OUT_DIR"
    build_crowdsec_context
    docker build -t ostyr-crowdsec:local "$OUT_DIR/crowdsec"
    printf '%s\n' "$OUT_DIR"
    exit 0
fi

# Cargo waits without a limit for the locks of its files here, which everyone could open, and so hold: closed, and new files, because who holds one keeps it.
mkdir -p target/release
[[ "$(stat -c %a target/release)" == 700 ]] || { chmod 0700 target/release && rm -f target/release/.cargo*lock; }
cargo build --release --locked -p platform --bin ostyr-platform -p web-ui --bin ostyr-web-ui -p response-playbooks --bin ostyr-playbooks \
    -p event-gateway --bin ostyr-event-gateway -p relay --bin ostyr-relay -p siem-ingest --bin ostyr-siem-ingest -p metrics-ingest --bin ostyr-metrics-ingest \
    -p metric-alerts --bin ostyr-metric-alerts -p detection --bin ostyr-detect -p cert-inventory --bin ostyr-certs -p grc --bin ostyr-grc -p attack-paths --bin ostyr-attack-paths -p hunt-packs --bin ostyr-hunt -p oncall --bin ostyr-oncall --bin ostyr-stack-watch -p passkey-enrol --bin ostyr-passkey-enrol -p healthcheck --bin ostyr-healthcheck \
    -p synthetic-checks --bin ostyr-synthetic -p status-page --bin ostyr-status-page -p sla-report --bin ostyr-sla-report -p vuln-match --bin ostyr-vuln -p intel-feeds --bin ostyr-intel -p network-devices --bin ostyr-netdev-sync \
    -p waf --bin ostyr-waf

mkdir -p "$HOST_DIR"
install -m 0755 target/release/ostyr-stack-watch "$HOST_DIR/ostyr-stack-watch"

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR/state"
touch "$OUT_DIR/state/.keep"
printf '{"version":2,"accounts":[],"credentials":[]}\n' >"$OUT_DIR/state/accounts.json"
chmod 0600 "$OUT_DIR/state/accounts.json"
mkdir -p "$OUT_DIR/playbooks-state"
touch "$OUT_DIR/playbooks-state/.keep"
mkdir -p "$OUT_DIR/gateway-state"
touch "$OUT_DIR/gateway-state/.keep"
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
mkdir -p "$OUT_DIR/synthetic-state" "$OUT_DIR/status-state"
touch "$OUT_DIR/synthetic-state/.keep" "$OUT_DIR/status-state/.keep"
chmod 0700 "$OUT_DIR/synthetic-state" "$OUT_DIR/status-state"
chmod 0600 "$OUT_DIR/synthetic-state/.keep" "$OUT_DIR/status-state/.keep"
mkdir -p "$OUT_DIR/sla-state/reports"
touch "$OUT_DIR/sla-state/.keep" "$OUT_DIR/sla-state/reports/.keep"
chmod 0700 "$OUT_DIR/sla-state" "$OUT_DIR/sla-state/reports"
chmod 0600 "$OUT_DIR/sla-state/.keep" "$OUT_DIR/sla-state/reports/.keep"
mkdir -p "$OUT_DIR/vuln-state/inventory"
touch "$OUT_DIR/vuln-state/.keep" "$OUT_DIR/vuln-state/inventory/.keep"
chmod 0700 "$OUT_DIR/vuln-state" "$OUT_DIR/vuln-state/inventory"
chmod 0600 "$OUT_DIR/vuln-state/.keep" "$OUT_DIR/vuln-state/inventory/.keep"
mkdir -p "$OUT_DIR/intel-state"
touch "$OUT_DIR/intel-state/.keep"
chmod 0700 "$OUT_DIR/intel-state"
chmod 0600 "$OUT_DIR/intel-state/.keep"
mkdir -p "$OUT_DIR/detection-state/checkpoints"
touch "$OUT_DIR/detection-state/.keep" "$OUT_DIR/detection-state/checkpoints/.keep"
chmod 0700 "$OUT_DIR/detection-state" "$OUT_DIR/detection-state/checkpoints"
chmod 0600 "$OUT_DIR/detection-state/.keep" "$OUT_DIR/detection-state/checkpoints/.keep"
cp target/release/ostyr-platform target/release/ostyr-web-ui target/release/ostyr-playbooks target/release/ostyr-event-gateway target/release/ostyr-relay target/release/ostyr-siem-ingest target/release/ostyr-metrics-ingest target/release/ostyr-metric-alerts target/release/ostyr-detect target/release/ostyr-certs target/release/ostyr-grc target/release/ostyr-attack-paths target/release/ostyr-hunt target/release/ostyr-oncall target/release/ostyr-passkey-enrol target/release/ostyr-healthcheck target/release/ostyr-synthetic target/release/ostyr-status-page target/release/ostyr-sla-report target/release/ostyr-vuln target/release/ostyr-intel target/release/ostyr-netdev-sync "$OUT_DIR/"
chmod 0755 "$OUT_DIR"/ostyr-*
cp "$COMPOSE_DIR/image/Dockerfile" "$COMPOSE_DIR/image/.dockerignore" "$OUT_DIR/"
mkdir -p "$OUT_DIR/zitadel-init"
cp "$COMPOSE_DIR/image/zitadel-init.Dockerfile" "$OUT_DIR/zitadel-init/Dockerfile"
build_waf_context
build_crowdsec_context

if command -v docker >/dev/null; then
    docker build -t ostyr-platform:local "$OUT_DIR"
    docker build -t ostyr-waf:local "$OUT_DIR/waf"
    docker build -t ostyr-zitadel-init:local "$OUT_DIR/zitadel-init"
    docker build -t ostyr-crowdsec:local "$OUT_DIR/crowdsec"
else
    printf 'docker is not installed here: build the image from %s\n' "$OUT_DIR" >&2
fi
printf '%s\n' "$OUT_DIR"
printf 'The Linux agent is not in this build: deploy/agent-linux/build.sh makes it, see "Build host" in docs/quickstart.md.\n' >&2
