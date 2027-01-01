#!/usr/bin/env bash
# Usage: lab/profiles/android-single.setup.sh <lab-state-dir> <lab-prefix>
# Run by up.sh once the VM answers SSH: fetches the pinned Cuttlefish artefacts on the host (lab/android-fetch.sh), copies them in by scp, installs
# cuttlefish-base, unpacks the host package and the image under ~/cf, applies the two in-VM kernel settings, boots the instance and reads adb back.
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

readonly USAGE="usage: android-single.setup.sh <lab-state-dir> <lab-prefix>"
readonly BOOT_ATTEMPTS=90
readonly BOOT_DELAY_SECONDS=5
readonly SERIAL="127.0.0.1:6520"

lab_state="${1:?$USAGE}"
: "${2:?$USAGE}"
read -r _ user address < <(awk '$1 == "android"' "$lab_state/vms.txt")
[[ -n "${address:-}" ]] || die "vms.txt lacks the android VM"

mapfile -t artefacts < <("$LAB_DIR/android-fetch.sh")
[[ "${#artefacts[@]}" -eq 3 ]] || die "android-fetch.sh printed ${#artefacts[@]} paths, expected 3"
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
scp "${ssh_options[@]}" -q "${artefacts[@]}" "$user@$address:/tmp/"

remote_script='set -euo pipefail
attempts="$1"; delay="$2"; serial="$3"
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
echo "kernel.apparmor_restrict_unprivileged_userns=0" | sudo tee /etc/sysctl.d/60-ostyr-android.conf >/dev/null
sudo modprobe vhost_vsock vhost_net
sudo apt-get update -o DPkg::Lock::Timeout=600 >/dev/null
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -o DPkg::Lock::Timeout=600 /tmp/cuttlefish-base_*.deb >/dev/null
sudo usermod -aG kvm,cvdnetwork,render "$USER"
rm -rf "$HOME/cf" && mkdir -p "$HOME/cf"
tar -xzf /tmp/cvd-host_package.tar.gz -C "$HOME/cf"
bsdtar -xf /tmp/aosp_cf_x86_64_only_phone-img-*.zip -C "$HOME/cf"
rm -f /tmp/cuttlefish-base_*.deb /tmp/cvd-host_package.tar.gz /tmp/aosp_cf_x86_64_only_phone-img-*.zip'
ssh -n "${ssh_options[@]}" "$user@$address" "bash -c $(printf '%q' "$remote_script") _ $BOOT_ATTEMPTS $BOOT_DELAY_SECONDS $SERIAL"

boot_script='set -euo pipefail
attempts="$1"; delay="$2"; serial="$3"
export ANDROID_HOST_OUT="$HOME/cf"
adb="$HOME/cf/bin/adb"
cvd create --host_path="$HOME/cf" --product_path="$HOME/cf" --daemon >/dev/null 2>&1
for ((i = 0; i < attempts; i++)); do
    [[ "$("$adb" -s "$serial" shell getprop sys.boot_completed 2>/dev/null | tr -d "\r")" == "1" ]] && break
    sleep "$delay"
done
"$adb" devices
"$adb" -s "$serial" shell getprop ro.build.version.release'
ssh -n "${ssh_options[@]}" "$user@$address" "bash -c $(printf '%q' "$boot_script") _ $BOOT_ATTEMPTS $BOOT_DELAY_SECONDS $SERIAL" | tee "$lab_state/android-boot.txt"
grep -q "^${SERIAL}[[:space:]]*device" "$lab_state/android-boot.txt" || die "adb does not list $SERIAL as a device"
log "Android (Cuttlefish 1.57.15, build 17087704) on $address: adb at ~/cf/bin/adb (-s $SERIAL); lab/android-device-owner.sh <state dir> <apk> <component>"
