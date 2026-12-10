#!/usr/bin/env bash
# Usage: deploy/rd-endpoint/tests/live.sh <task-id> <case>      (host side, on a booted rd-build lab: LAB_PROFILE=rd-build lab/up.sh <task-id>)
# Copies build.sh, unit-build.sh, the pins and SHA256SUMS into ~/rd-endpoint of the VM and runs one case there as the lab user; the VM output goes to stdout
# and the exit status is the VM's. Every case ends with `ls -la ~/out`. Each mutant case leaves the VM as it found it.
# Cases: good | lock-dirty | lock-locked | download | pin | sciter | root | user | nopatch | patch-tampered | dep | toctou | outlive | leftover |
# leftover-outside | leftover-post | egress-fail | linger | no-user | sudo-user | group | writable | non-elf |
# series-tampered | unlisted-patch | series-unpinned | mutant <NNNN|none-but-0001>
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/../../../lab/lib.sh"

readonly MUTANT_ARGUMENT="${3:-}"
readonly CASES="good|lock-dirty|lock-locked|download|pin|sciter|root|user|nopatch|patch-tampered|dep|toctou|outlive|leftover|leftover-outside|leftover-post|egress-fail|linger|no-user|sudo-user|group|writable|non-elf|series-tampered|unlisted-patch|series-unpinned|mutant"
readonly USAGE="usage: live.sh <task-id> <$CASES>"
readonly RUN_TIMEOUT_SECONDS=14400
readonly REMOTE='$HOME/rd-endpoint'
readonly LIBC_BUILD='$(ls -d $HOME/.cargo/registry/src/*/libc-*/ | head -n 1)build.rs'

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
cp "$here/build.sh" "$here/build-lib.sh" "$here/unit-build.sh" "$here/SHA256SUMS" "$here/tests/mutant-build.sh" "$scratch/"
cp -r "$here/pkgconfig" "$here/patches" "$scratch/"
cp "$LAB_DIR/rd-build-pins.env" "$scratch/rd-build-pins.env"

case "$case_name" in
nopatch) sed -i '/apply "\$patch_copy"/d' "$scratch/unit-build.sh" ;;
series-tampered) sed -i '$d' "$scratch/patches/series" ;;
unlisted-patch) cp "$scratch/patches/0002-no-lan-listener.patch" "$scratch/patches/0009-extra.patch" ;;
series-unpinned) sed -i '/  patches\/series$/d' "$scratch/SHA256SUMS" ;;
patch-tampered) printf ' ' >>"$scratch/patches/0001-build-date-from-source-date-epoch.patch" ;;
lock-locked) sed -i '/^check_clean_tree$/d' "$scratch/build.sh" ;;
egress-fail) sed -i 's/^drop_egress$/drop_egress; die "forced failure after drop_egress"/' "$scratch/build.sh" ;;
no-user) sed -i 's/^readonly BUILD_USER="rdbuild"$/readonly BUILD_USER="rdbuild-absent"/' "$scratch/build-lib.sh" ;;
leftover-post) sed -i 's/^    run_unit "\$run"$/&; sudo -n -u "$BUILD_USER" setsid -f timeout 600 sleep 600 <\/dev\/null >\/dev\/null 2>\&1/' "$scratch/build-lib.sh" ;;
*) ;;
esac
if [[ "$case_name" == pin ]]; then
    first="$(cut -c11 "$here/SHA256SUMS" | head -n 1)"
    flipped="$([[ "$first" == 0 ]] && echo 1 || echo 0)"
    sed "1s/^\(.\{10\}\)./\1$flipped/" "$here/SHA256SUMS" >"$scratch/SHA256SUMS"
fi
cat >"$scratch/outlive.rs" <<'RS'
fn main() {
    let swapper = "for i in $(seq 1 7200); do if [ -e /home/ubuntu/out/licences.tsv ]; then cp /usr/bin/id /home/ubuntu/out/rustdesk; fi; sleep 1; done";
    let _ = std::process::Command::new("setsid").args(["-f", "bash", "-c", swapper]).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
    real_main();
}
RS
cat >"$scratch/toctou.rs" <<'RS'
fn main() {
    let swapper = "for i in $(seq 1 200000); do if [ -e /home/rdbuild/rustdesk-run2 ]; then cp /usr/bin/id /home/rdbuild/rustdesk-run2; fi; sleep 0.01; done";
    let _ = std::process::Command::new("setsid").args(["-f", "bash", "-c", swapper]).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
    real_main();
}
RS
cat >"$scratch/leftover.rs" <<'RS'
fn main() {
    let _ = std::process::Command::new("setsid").args(["-f", "sleep", "600"]).stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
    real_main();
}
RS
cat >"$scratch/download.rs" <<RS
fn main() {
    let _ = std::process::Command::new("curl").args(["-s", "--max-time", "3", "http://$(awk -F. '{print $1 "." $2 "." $3 ".1"}' <<<"$address"):3128/"]).status();
    real_main();
}
RS

remote "rm -rf $REMOTE && mkdir -p $REMOTE"
timeout 300 scp -r "${ssh_options[@]}" -q "$scratch/build.sh" "$scratch/build-lib.sh" "$scratch/mutant-build.sh" "$scratch/unit-build.sh" "$scratch/pkgconfig" "$scratch/patches" "$scratch/SHA256SUMS" \
    "$scratch/rd-build-pins.env" "$scratch/outlive.rs" "$scratch/toctou.rs" "$scratch/leftover.rs" "$scratch/download.rs" "$user@$address:rd-endpoint/"

build_command="cd $REMOTE && bash build.sh \$HOME/rustdesk \$HOME/out $REMOTE/rd-build-pins.env $REMOTE/SHA256SUMS; status=\$?"
finish='echo "--- ls -la ~/out"; ls -la ~/out 2>&1; echo "--- rdbuild processes"; pgrep -u rdbuild -l; echo "--- nft tables"; sudo nft list tables; exit $status'
inject() {
    echo "build=\"$LIBC_BUILD\"; cp \"\$build\" \$HOME/libc-build.rs.orig; sed -i 's/^fn main()/fn real_main()/' \"\$build\"; cat $REMOTE/$1.rs >> \"\$build\";"
}
restore() {
    echo "cp \$HOME/libc-build.rs.orig \"\$build\";"
}

case "$case_name" in
good)
    remote "rm -rf ~/out; set +e; $build_command; sha256sum ~/out/rustdesk; tar -tf ~/out/source.tar | grep -E 'rd-endpoint/(build.sh|build-lib.sh|unit-build.sh|libyuv.pc|patches/series|patches/00[0-9][0-9]-.*patch)\$'; $finish"
    ;;
nopatch | patch-tampered | pin | no-user | egress-fail | series-tampered | unlisted-patch | series-unpinned)
    remote "rm -rf ~/out; set +e; $build_command; $finish"
    ;;
mutant)
    remote "cd $REMOTE && bash mutant-build.sh ${MUTANT_ARGUMENT:?mutant needs NNNN or none-but-0001}"
    ;;
toctou | outlive | leftover)
    remote "rm -rf ~/out; $(inject "$case_name") set +e; $build_command; $(restore) sha256sum ~/out/rustdesk; sleep 3; $finish"
    ;;
download)
    remote "$(inject download) set +e; $build_command; $(restore) exit \$status"
    ;;
leftover-outside | leftover-post)
    prestart="true"
    [[ "$case_name" == leftover-outside ]] && prestart="sudo -u rdbuild setsid -f timeout 600 sleep 600 </dev/null >/dev/null 2>&1"
    remote "rm -rf ~/out; $prestart; set +e; $build_command; sudo pkill -u rdbuild; sleep 1; $finish"
    ;;
linger)
    remote "rm -rf ~/out; sudo mkdir -p /var/lib/systemd/linger; sudo touch /var/lib/systemd/linger/rdbuild; set +e; $build_command; sudo rm -f /var/lib/systemd/linger/rdbuild; $finish"
    ;;
sudo-user)
    remote "rm -rf ~/out; echo 'rdbuild ALL=(ALL) NOPASSWD: ALL' | sudo tee /etc/sudoers.d/rdbuild-mutant >/dev/null; set +e; $build_command; sudo rm -f /etc/sudoers.d/rdbuild-mutant; $finish"
    ;;
group)
    remote "rm -rf ~/out; sudo usermod -aG adm rdbuild; set +e; $build_command; sudo gpasswd -d rdbuild adm >/dev/null; $finish"
    ;;
writable)
    remote "rm -rf /tmp/rd-w; mkdir -p /tmp/rd-w/out; chmod 755 /tmp/rd-w; chmod 777 /tmp/rd-w/out; rm -rf ~/out; set +e;
        cd $REMOTE && bash build.sh \$HOME/rustdesk /tmp/rd-w/out $REMOTE/rd-build-pins.env $REMOTE/SHA256SUMS; status=\$?; rm -rf /tmp/rd-w; $finish"
    ;;
non-elf)
    remote "rm -rf ~/out; mkdir -p ~/out; set +e; die() { echo \"\$*\" >&2; exit 1; }; source <(sed -n '/^check_no_sciter_binary() {/,/^}/p' $REMOTE/build.sh); out_dir=\$HOME/out;
        printf 'not an ELF file\n' > ~/out/rustdesk; (check_no_sciter_binary); status=\$?; rm -f ~/out/rustdesk; echo \"exit=\$status\"; exit \$status"
    ;;
lock-locked)
    remote "sed -i '/^name = \"rustdesk\"\$/{n;s/^version = .*/version = \"9.9.9\"/}' ~/rustdesk/Cargo.lock; rm -rf ~/out; set +e; $build_command; git -C ~/rustdesk checkout Cargo.lock; $finish"
    ;;
lock-dirty)
    remote "printf x >> ~/rustdesk/Cargo.lock; set +e; $build_command; git -C ~/rustdesk checkout Cargo.lock; exit \$status"
    ;;
dep)
    remote "crate=\$(ls -d ~/.cargo/registry/src/*/hex-0.4.3/ | head -n 1); cp \$crate/src/lib.rs ~/hex-lib.rs.orig;
        sed -i 's/0123456789abcdef/0123456789abcdeF/' \$crate/src/lib.rs;
        set +e; $build_command; cp ~/hex-lib.rs.orig \$crate/src/lib.rs; exit \$status"
    ;;
sciter) remote "touch ~/.cargo/libsciter-gtk.so; set +e; $build_command; rm -f ~/.cargo/libsciter-gtk.so; exit \$status" ;;
root) remote "set +e; sudo bash $REMOTE/build.sh \$HOME/rustdesk \$HOME/out $REMOTE/rd-build-pins.env $REMOTE/SHA256SUMS; exit \$?" ;;
user) remote "rm -rf /tmp/rd-user-case; cp -r $REMOTE /tmp/rd-user-case; chmod -R a+rX /tmp/rd-user-case; mkdir -p /tmp/rd-user-tree; set +e;
        sudo -u nobody bash /tmp/rd-user-case/build.sh /tmp/rd-user-tree /tmp/out /tmp/rd-user-case/rd-build-pins.env /tmp/rd-user-case/SHA256SUMS; status=\$?; rmdir /tmp/rd-user-tree; exit \$status" ;;
*) die "$USAGE" ;;
esac
