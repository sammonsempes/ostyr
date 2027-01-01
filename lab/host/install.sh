#!/usr/bin/env bash
# Usage: sudo lab/host/install.sh
# Installs, idempotently, the lab firewall (nft rule set + unit), the reaper system unit and timer, the restart after a kernel panic and rasdaemon, then reloads systemd.
set -euo pipefail

HOST_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly HOST_DIR
readonly LAB_ROOT="${HOST_DIR%/*}"
readonly UNIT_DIR="/etc/systemd/system"
readonly NFT_DIR="/etc/nftables.d"
readonly SYSCTL_FILE="/etc/sysctl.d/60-ostyr-lab-panic.conf"
readonly BOOT_UNIT_PATH="/run/systemd/generator.early:/run/systemd/generator:/run/systemd/generator.late:"
LAB_ROOT_ESCAPED="$(printf "%s" "$LAB_ROOT" | sed 's/[\\&|]/\\&/g')"
readonly LAB_ROOT_ESCAPED

if [[ "$(id -u)" -ne 0 ]]; then
    echo "install.sh must run as root (try: sudo $0)" >&2
    exit 1
fi

"$HOST_DIR/check-units.sh" "$HOST_DIR"/*.service "$LAB_ROOT"/systemd/*

NEEDRESTART_SUSPEND=1 apt-get install -y tinyproxy-bin rasdaemon >/dev/null
install -m 0755 /usr/bin/tinyproxy /usr/local/bin/ostyr-tinyproxy
install -d -m 0755 "$NFT_DIR"
install -m 0644 "$HOST_DIR/ostyr-lab.nft" "$NFT_DIR/ostyr-lab.nft"
install -m 0644 "$HOST_DIR/ostyr-lab-firewall.service" "$UNIT_DIR/ostyr-lab-firewall.service"
sed "s|^ExecStart=.*|ExecStart=${LAB_ROOT_ESCAPED}/reaper.sh|" "$LAB_ROOT/systemd/ostyr-lab-reaper.service" >"$UNIT_DIR/ostyr-lab-reaper.service"
install -m 0644 "$LAB_ROOT/systemd/ostyr-lab-reaper.timer" "$UNIT_DIR/ostyr-lab-reaper.timer"
chmod 0644 "$UNIT_DIR/ostyr-lab-reaper.service"
install -m 0644 "$HOST_DIR/60-ostyr-lab-panic.conf" "$SYSCTL_FILE"
sysctl -q -p "$SYSCTL_FILE"

systemctl daemon-reload
systemctl enable ostyr-lab-firewall.service ostyr-lab-reaper.timer
verified="$(SYSTEMD_UNIT_PATH="$BOOT_UNIT_PATH" systemd-analyze verify --man=no default.target 2>&1)" ||
    printf 'warning: systemd-analyze verify ended with an error:\n%s\n' "$verified" >&2
cycles="$(grep -E "ordering cycle|Found dependency" <<<"$verified" || true)"
if [[ "$cycles" == *ostyr* ]]; then
    printf 'error: one of our units is in an ordering cycle, do not reboot before it is repaired:\n%s\n' "$cycles" >&2
    exit 1
fi
systemctl restart ostyr-lab-firewall.service
systemctl start ostyr-lab-reaper.timer
systemctl enable --now rasdaemon.service
