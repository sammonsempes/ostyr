#!/usr/bin/env bash
# Usage: lab/profiles/ad-pair.setup.sh <lab-state-dir> <lab-prefix>
# Run by up.sh once both VMs answer SSH: /etc/hosts entries on both, a Samba AD DC (realm LAB.TEST) on dc with planted weaknesses, the read-only
# account ostyr-ro and the hostile user eve, an LDAPS certificate that names dc.lab.test, the CA on client, and the host-side helpers
# plant-eve.sh and dc-clock.sh in the state directory. The admin and ostyr-ro passwords are random per lab, kept in two mode-600 files and
# never printed or passed on a command line.
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

readonly DC_DOMAIN="dc.lab.test"
readonly CLIENT_DOMAIN="client.lab.test"
readonly CLIENT_CA_DIR="/usr/local/share/ostyr-lab/ad"
readonly PASSWORD_BYTES=18
PROFILES_DIR="$(dirname "${BASH_SOURCE[0]}")"
readonly PROFILES_DIR

lab_state="${1:?usage: ad-pair.setup.sh <lab-state-dir> <lab-prefix>}"
key="$lab_state/id_ed25519"
read -r _ dc_user dc_address < <(awk '$1 == "dc"' "$lab_state/vms.txt" || true)
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt" || true)
[[ -n "${dc_address:-}" && -n "${client_address:-}" ]] || die "vms.txt lacks the dc and client VMs"

ssh_options=(-i "$key" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
on_dc() { ssh -n "${ssh_options[@]}" "$dc_user@$dc_address" "$@"; }
on_client() { ssh -n "${ssh_options[@]}" "$client_user@$client_address" "$@"; }

hosts_entries="$dc_address $DC_DOMAIN dc
$client_address $CLIENT_DOMAIN client"
for target in "$dc_user@$dc_address" "$client_user@$client_address"; do
    ssh -n "${ssh_options[@]}" "$target" "grep -q '$DC_DOMAIN' /etc/hosts || printf '%s\n' '$hosts_entries' | sudo tee -a /etc/hosts >/dev/null"
done
on_dc "sudo hostnamectl set-hostname dc"

umask 077
admin_password="$(openssl rand -base64 "$PASSWORD_BYTES")Aa1!"
ro_password="$(openssl rand -base64 "$PASSWORD_BYTES")Aa1!"
eve_password="$(openssl rand -base64 "$PASSWORD_BYTES")Aa1!"
printf '%s' "$admin_password" >"$lab_state/domain_admin_password"
printf '%s' "$ro_password" >"$lab_state/ro_password"
chmod 600 "$lab_state/domain_admin_password" "$lab_state/ro_password"

scp "${ssh_options[@]}" "$PROFILES_DIR/ad-pair.dc-provision.sh" "$PROFILES_DIR/ad-pair.dc-cert.sh" "$PROFILES_DIR/ad-pair.dc-plant.sh" "$dc_user@$dc_address:/tmp/" >/dev/null
printf '%s\n%s\n%s\n' "$admin_password" "$ro_password" "$eve_password" |
    ssh "${ssh_options[@]}" "$dc_user@$dc_address" "sudo bash /tmp/ad-pair.dc-provision.sh" >/dev/null ||
    die "the Samba provisioning failed on dc"
on_dc "sudo install -m 755 /tmp/ad-pair.dc-cert.sh /usr/local/sbin/ostyr-ad-cert && sudo install -m 755 /tmp/ad-pair.dc-plant.sh /usr/local/sbin/ostyr-ad-plant && rm -f /tmp/ad-pair.dc-*.sh"
on_dc "sudo /usr/local/sbin/ostyr-ad-cert san" || die "the LDAPS certificate step failed on dc"

on_dc "sudo cat /root/ostyr-ad-ca/ca.pem" >"$lab_state/ad-ca.pem"
scp "${ssh_options[@]}" "$lab_state/ad-ca.pem" "$client_user@$client_address:/tmp/ad-ca.pem" >/dev/null
on_client "set -e
sudo install -d -m 755 $CLIENT_CA_DIR
sudo install -m 644 /tmp/ad-ca.pem $CLIENT_CA_DIR/ca.pem
rm -f /tmp/ad-ca.pem
sudo DEBIAN_FRONTEND=noninteractive apt-get update -qq -o DPkg::Lock::Timeout=600 >/dev/null
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq -o DPkg::Lock::Timeout=600 ldap-utils >/dev/null"

cat >"$lab_state/plant-eve.sh" <<EOF
#!/usr/bin/env bash
# Usage: plant-eve.sh bidi-cn|long-cn|kelvin-twin|many-memberof|many-users <count>: plants the object as eve on dc.
set -euo pipefail
exec ssh -n -i '$key' -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR '$dc_user@$dc_address' sudo /usr/local/sbin/ostyr-ad-plant "\$@"
EOF
cat >"$lab_state/dc-clock.sh" <<EOF
#!/usr/bin/env bash
# Usage: dc-clock.sh <seconds>|reset: moves the dc clock to the host clock plus that many seconds (negative allowed), or back to the host clock.
set -euo pipefail
arg="\${1:-}"
if [[ "\$arg" == "reset" ]]; then offset=0; elif [[ "\$arg" =~ ^-?[0-9]+\$ ]]; then offset="\$arg"; else echo "usage: dc-clock.sh <seconds>|reset" >&2; exit 1; fi
exec ssh -n -i '$key' -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR '$dc_user@$dc_address' \
    "sudo systemctl stop systemd-timesyncd 2>/dev/null; sudo date -u -s @\$((\$(date +%s) + offset)) >/dev/null && date -u +%s"
EOF
chmod 700 "$lab_state/plant-eve.sh" "$lab_state/dc-clock.sh"
log "ad-pair ready: ldaps://$DC_DOMAIN, CA $lab_state/ad-ca.pem, passwords in $lab_state/domain_admin_password and ro_password"
