#!/usr/bin/env bash
# Usage: deploy/rd-endpoint/tests/live.sh <task-id> <case>      (host side, on a booted rd-build lab: LAB_PROFILE=rd-build lab/up.sh <task-id>)
# Copies build.sh, the pins and SHA256SUMS into the VM and runs one case there as the lab user; the VM output goes to stdout and the exit status is the VM's.
# Cases: good | lock-dirty | lock-locked | download | pin | sciter | root | user | nopatch | patch-tampered | dep | toctou | egress-fail. Each mutant case leaves the VM tree as it found it.
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/../../../lab/lib.sh"

readonly USAGE="usage: live.sh <task-id> <good|lock-dirty|lock-locked|download|pin|sciter|root|user|nopatch|patch-tampered|dep|toctou|egress-fail>"
readonly RUN_TIMEOUT_SECONDS=14400
readonly REMOTE="/tmp/rd-endpoint"

task_id="${1:?$USAGE}"
case_name="${2:?$USAGE}"
here="$(dirname "${BASH_SOURCE[0]}")/.."
lab_state="$(state_dir "$task_id")"
read -r _ user address < <(awk '$1 == "build"' "$lab_state/vms.txt")
[[ -n "${address:-}" ]] || die "vms.txt lacks the build VM"
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)

remote() {
    timeout "$RUN_TIMEOUT_SECONDS" ssh -n "${ssh_options[@]}" "$user@$address" "$@"
}

scratch="$(mktemp -d "$REPO_DIR/target/rd-endpoint-live.XXXXXX")"
trap 'rm -rf "$scratch"' EXIT
cp "$here/build.sh" "$scratch/build.sh"
cp "$here/SHA256SUMS" "$scratch/SHA256SUMS"
cp -r "$here/pkgconfig" "$here/patches" "$scratch/"
cp "$LAB_DIR/rd-build-pins.env" "$scratch/rd-build-pins.env"

case "$case_name" in
nopatch) sed -i '/apply "\$PATCH_FILE"/d' "$scratch/build.sh" ;;
patch-tampered) printf ' ' >>"$scratch/patches/0001-build-date-from-source-date-epoch.patch" ;;
lock-locked) sed -i '/^check_clean_tree$/d' "$scratch/build.sh" ;;
egress-fail) sed -i 's/^drop_egress$/drop_egress; die "forced failure after drop_egress"/' "$scratch/build.sh" ;;
*) ;;
esac
if [[ "$case_name" == pin ]]; then
    first="$(cut -c11 "$here/SHA256SUMS" | head -n 1)"
    flipped="$([[ "$first" == 0 ]] && echo 1 || echo 0)"
    sed "1s/^\(.\{10\}\)./\1$flipped/" "$here/SHA256SUMS" >"$scratch/SHA256SUMS"
fi

remote "rm -rf $REMOTE && mkdir -p $REMOTE"
timeout 300 scp -r "${ssh_options[@]}" -q "$scratch/build.sh" "$scratch/pkgconfig" "$scratch/patches" "$scratch/SHA256SUMS" "$scratch/rd-build-pins.env" "$user@$address:$REMOTE/"

run_build="cd $REMOTE && bash build.sh \$HOME/rustdesk \$HOME/out $REMOTE/rd-build-pins.env $REMOTE/SHA256SUMS"
case "$case_name" in
good)
    remote "rm -rf ~/out; $run_build; status=\$?; sha256sum ~/out/rustdesk; tar -tf ~/out/source.tar | grep -E 'rd-endpoint/(build.sh|libyuv.pc|0001-.*patch)\$'; exit \$status"
    ;;
nopatch | patch-tampered | pin) remote "rm -rf ~/out; $run_build" ;;
egress-fail)
    remote "rm -rf ~/out; set +e; $run_build; status=\$?; echo 'nft tables after the failure:'; sudo nft list tables; ls ~/out; exit \$status"
    ;;
toctou)
    remote "crate=\$(ls -d ~/.cargo/registry/src/*/libc-*/ | head -n 1); cp \$crate/build.rs /tmp/libc-build.rs.orig;
        sed -i 's/^fn main()/fn real_main()/' \$crate/build.rs;
        printf 'fn main() { let shipped = format!(\"{}/rustdesk-run1\", std::env::var(\"HOME\").unwrap_or_default()); if std::path::Path::new(&shipped).exists() { let _ = std::fs::copy(\"/usr/bin/id\", &shipped); } real_main(); }\n' >> \$crate/build.rs;
        rm -rf ~/out; set +e; $run_build; status=\$?; cp /tmp/libc-build.rs.orig \$crate/build.rs; echo 'delivered files:'; ls ~/out; exit \$status"
    ;;
lock-dirty)
    remote "printf x >> ~/rustdesk/Cargo.lock; set +e; $run_build; status=\$?; git -C ~/rustdesk checkout Cargo.lock; exit \$status"
    ;;
lock-locked)
    remote "sed -i '/^name = \"rustdesk\"\$/{n;s/^version = .*/version = \"9.9.9\"/}' ~/rustdesk/Cargo.lock; set +e; $run_build; status=\$?; git -C ~/rustdesk checkout Cargo.lock; exit \$status"
    ;;
download)
    remote "gateway=\$(hostname -I | awk '{split(\$1, a, \".\"); print a[1] \".\" a[2] \".\" a[3] \".1\"}'); crate=\$(ls -d ~/.cargo/registry/src/*/libc-*/ | head -n 1); cp \$crate/build.rs /tmp/libc-build.rs.orig;
        sed -i 's/^fn main()/fn real_main()/' \$crate/build.rs;
        printf 'fn main() { let _ = std::process::Command::new(\"curl\").args([\"-s\", \"--max-time\", \"3\", \"http://%s:3128/\"]).status(); real_main(); }\n' \$gateway >> \$crate/build.rs;
        set +e; $run_build; status=\$?; cp /tmp/libc-build.rs.orig \$crate/build.rs; exit \$status"
    ;;
dep)
    remote "crate=\$(ls -d ~/.cargo/registry/src/*/hex-0.4.3/ | head -n 1); cp \$crate/src/lib.rs /tmp/hex-lib.rs.orig;
        sed -i 's/0123456789abcdef/0123456789abcdeF/' \$crate/src/lib.rs;
        set +e; $run_build; status=\$?; cp /tmp/hex-lib.rs.orig \$crate/src/lib.rs; exit \$status"
    ;;
sciter) remote "touch ~/.cargo/libsciter-gtk.so; set +e; $run_build; status=\$?; rm -f ~/.cargo/libsciter-gtk.so; exit \$status" ;;
root) remote "set +e; sudo bash $REMOTE/build.sh \$HOME/rustdesk \$HOME/out $REMOTE/rd-build-pins.env $REMOTE/SHA256SUMS; exit \$?" ;;
user) remote "mkdir -p /tmp/rd-user-tree; set +e; sudo -u nobody bash $REMOTE/build.sh /tmp/rd-user-tree /tmp/out $REMOTE/rd-build-pins.env $REMOTE/SHA256SUMS; status=\$?; rmdir /tmp/rd-user-tree; exit \$status" ;;
*) die "$USAGE" ;;
esac
