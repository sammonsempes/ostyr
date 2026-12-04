#!/usr/bin/env bash
# Usage: lab/android-device-owner.sh <lab-state-dir> <apk> <component>
# Run on the host against an android-single lab: wipes the Cuttlefish instance (cvd reset, then a fresh cvd create from the image, so userdata is factory
# new), installs <apk> with adb, runs `dpm set-device-owner <component>` (package/.Receiver) and reads `dpm list-owners` back: it exits 1 unless the
# component is listed as the Device Owner, whatever the command printed.
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

readonly USAGE="usage: android-device-owner.sh <lab-state-dir> <apk> <component>"
readonly REMOTE_APK="/tmp/device-owner.apk"
readonly COMPONENT_PATTERN='^[A-Za-z][A-Za-z0-9_.]*/[A-Za-z0-9_.$]+$'
readonly ADB_ATTEMPTS=30
readonly ADB_DELAY_SECONDS=2

lab_state="${1:?$USAGE}"
apk="${2:?$USAGE}"
component="${3:?$USAGE}"
[[ -f "$apk" ]] || die "no such apk: $apk"
[[ "$component" =~ $COMPONENT_PATTERN ]] || die "invalid component '$component' (expected package/.Receiver)"
read -r _ user address < <(awk '$1 == "android"' "$lab_state/vms.txt")
[[ -n "${address:-}" ]] || die "vms.txt lacks the android VM"

ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
scp "${ssh_options[@]}" -q "$apk" "$user@$address:$REMOTE_APK"

remote_script='set -euo pipefail
apk="$1"; component="$2"; attempts="$3"; delay="$4"
export ANDROID_HOST_OUT="$HOME/cf"
adb="$HOME/cf/bin/adb"
cvd reset -y >/dev/null 2>&1 || echo "cvd reset reported no running instance" >&2
cvd create --host_path="$HOME/cf" --product_path="$HOME/cf" --daemon >/dev/null 2>&1
serial=127.0.0.1:6520
for ((i = 0; i < attempts; i++)); do
    [[ "$("$adb" -s "$serial" shell getprop sys.boot_completed 2>/dev/null | tr -d "\r")" == "1" ]] && break
    sleep "$delay"
done
[[ "$("$adb" -s "$serial" shell getprop sys.boot_completed | tr -d "\r")" == "1" ]] || { echo "instance did not boot" >&2; exit 1; }
"$adb" -s "$serial" install -r "$apk" >&2
"$adb" -s "$serial" shell dpm set-device-owner "$component" >&2 || true
owners="$("$adb" -s "$serial" shell dpm list-owners | tr -d "\r")"
printf "%s\n" "$owners"
grep -qF "admin=$component,DeviceOwner" <<<"$owners" || { echo "component is not Device Owner" >&2; exit 1; }'
ssh -n "${ssh_options[@]}" "$user@$address" "bash -c $(printf '%q' "$remote_script") _ $REMOTE_APK $(printf '%q' "$component") $ADB_ATTEMPTS $ADB_DELAY_SECONDS"
log "$component is Device Owner on $address (read back from dpm list-owners)"
