#!/usr/bin/env bash
# Runs as root inside the Packer build VM (the build VM has Internet, labs do not). Every download is checked against a SHA-256 pin passed in the
# environment by waf-crowdsec.pkr.hcl (values from lab/images/pins.tsv): GO_URL GO_SHA256 KEY_URL KEY_SHA256 DEB_SHA256 HUB_TREE_SHA256, plus
# KEY_FINGERPRINT and CROWDSEC_VERSION from the template.
set -euo pipefail

readonly SRC=/tmp/waf-crowdsec
readonly CADDY_SRC=/tmp/caddy
readonly GO_ROOT=/opt/ostyr-build/go
readonly BUILD_DIR=/opt/ostyr-build/work
readonly KEYRING=/usr/share/keyrings/crowdsec-build.gpg
readonly COLLECTIONS=(
    crowdsecurity/appsec-generic-rules
    crowdsecurity/appsec-crs-inband
    crowdsecurity/appsec-virtual-patching
    crowdsecurity/base-http-scenarios
    crowdsecurity/http-cve
    crowdsecurity/http-dos
    crowdsecurity/http-extended-context
    crowdsecurity/caddy
)

check_sha256() {
    echo "$1  $2" | sha256sum --check -
}

check_data_manifest() {
    local actual=/tmp/waf-crowdsec-actual.sha256
    find /var/lib/crowdsec/data /etc/crowdsec/hub -type f ! -name 'crowdsec.db*' ! -name .index.json ! -name '*.yaml' ! -name '*.yml' -print0 |
        sort -z | xargs -0 sha256sum >"$actual"
    if ! diff -u "$SRC/data-files.sha256" "$actual"; then
        echo "data files differ from the committed manifest data-files.sha256 (diff above names each file)" >&2
        return 1
    fi
}

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get -y dist-upgrade
apt-get -y install qemu-guest-agent nftables iproute2 curl ca-certificates gnupg

install -d -m 755 /opt/ostyr-build
curl --fail --silent --show-error --location --output /opt/ostyr-build/go.tar.gz "$GO_URL"
check_sha256 "$GO_SHA256" /opt/ostyr-build/go.tar.gz
mkdir -p "$GO_ROOT.extract"
tar -xzf /opt/ostyr-build/go.tar.gz -C "$GO_ROOT.extract"
mv "$GO_ROOT.extract/go" "$GO_ROOT"
mkdir -p "$BUILD_DIR"
bash "$CADDY_SRC/build-caddy.sh" "$GO_ROOT" "$BUILD_DIR" /tmp/caddy-built
install -m 755 -o root -g root /tmp/caddy-built /usr/bin/caddy
rm -rf /opt/ostyr-build /tmp/caddy-built

curl --fail --silent --show-error --location --output /tmp/crowdsec.asc "$KEY_URL"
check_sha256 "$KEY_SHA256" /tmp/crowdsec.asc
gpg --show-keys --with-colons /tmp/crowdsec.asc | awk -F: '$1 == "fpr" {print $10}' | grep -qx "$KEY_FINGERPRINT"
gpg --dearmor </tmp/crowdsec.asc >"$KEYRING"
echo "deb [signed-by=$KEYRING] https://packagecloud.io/crowdsec/crowdsec/ubuntu noble main" >/etc/apt/sources.list.d/crowdsec-build.list
apt-get update
mkdir -p /tmp/crowdsec-deb
(cd /tmp/crowdsec-deb && apt-get download "crowdsec=$CROWDSEC_VERSION")
check_sha256 "$DEB_SHA256" "/tmp/crowdsec-deb/crowdsec_${CROWDSEC_VERSION}_amd64.deb"
echo "crowdsec crowdsec/lapi boolean true" | debconf-set-selections
echo "crowdsec crowdsec/capi boolean false" | debconf-set-selections
rm -f /etc/apt/sources.list.d/crowdsec-build.list "$KEYRING" /tmp/crowdsec.asc
apt-get -y install "/tmp/crowdsec-deb/crowdsec_${CROWDSEC_VERSION}_amd64.deb"
rm -rf /tmp/crowdsec-deb
systemctl disable --now crowdsec-hubupdate.timer || echo "hub update timer was not enabled"
systemctl mask crowdsec-hubupdate.timer crowdsec-hubupdate.service
systemctl stop crowdsec

install -m 644 "$SRC/crowdsec/config.yaml" /etc/crowdsec/config.yaml
install -m 644 "$SRC/crowdsec/profiles.yaml" /etc/crowdsec/profiles.yaml
rm -f /etc/crowdsec/online_api_credentials.yaml /etc/crowdsec/acquis.d/*.yaml
check_sha256 "$HUB_TREE_SHA256" /tmp/hub-tree.tar
find /etc/crowdsec/hub /var/lib/crowdsec/data -mindepth 1 ! -name 'crowdsec.db*' -delete
find /etc/crowdsec -xtype l -delete
tar -x -C / -f /tmp/hub-tree.tar
rm -f /tmp/hub-tree.tar
cscli collections install "${COLLECTIONS[@]}" 2>&1 | tee /tmp/collections-install.log
if grep -qi downloading /tmp/collections-install.log; then
    echo "cscli collections install downloaded from the hub, the vendored tree is incomplete" >&2
    exit 1
fi
rm -f /tmp/collections-install.log
check_data_manifest
rm -f /etc/crowdsec/acquis.yaml /etc/crowdsec/acquis.d/*.yaml
install -d -m 755 /etc/crowdsec/acquis.d
install -m 644 "$SRC/crowdsec/appsec.yaml" /etc/crowdsec/acquis.d/appsec.yaml
install -m 644 "$SRC/crowdsec/caddy.yaml" /etc/crowdsec/acquis.d/caddy.yaml

rm -f /etc/crowdsec/local_api_credentials.yaml /var/lib/crowdsec/data/crowdsec.db*
install -m 600 /dev/null /etc/crowdsec/local_api_credentials.yaml
install -d -m 755 /etc/systemd/system/crowdsec.service.d
install -m 644 "$SRC/crowdsec-init.conf" /etc/systemd/system/crowdsec.service.d/ostyr-init.conf
install -m 755 "$SRC/ostyr-crowdsec-init" /usr/local/sbin/ostyr-crowdsec-init

useradd --system --home-dir /var/lib/caddy --no-create-home --shell /usr/sbin/nologin caddy
install -d -m 755 /etc/caddy
install -d -m 750 -o root -g caddy /etc/ostyr-waf /etc/ostyr-waf/crowdsec
install -d -m 755 /etc/systemd/network
install -m 644 "$SRC/dummy0.netdev" /etc/systemd/network/10-dummy0.netdev
install -m 644 "$SRC/dummy0.network" /etc/systemd/network/10-dummy0.network
install -d -m 750 -o caddy -g caddy /var/log/caddy
install -m 640 -o caddy -g caddy /dev/null /var/log/caddy/access.log
install -m 644 "$SRC/caddy.service" /etc/systemd/system/caddy.service
install -m 644 "$SRC/ostyr-waf.nft" /etc/nftables.conf
nft --check --file /etc/nftables.conf
systemctl enable nftables crowdsec caddy qemu-guest-agent cloud-init
systemctl daemon-reload

rm -rf /tmp/waf-crowdsec /root/go /root/.cache
passwd -l ubuntu
truncate -s 0 /home/ubuntu/.ssh/authorized_keys
apt-get clean
cloud-init clean --logs --seed --machine-id
