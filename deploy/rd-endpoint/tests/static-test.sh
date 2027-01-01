#!/usr/bin/env bash
# Usage: deploy/rd-endpoint/tests/static-test.sh      (by hand, no VM: text checks of build.sh, then each check run against a copy with its line removed)
# STATIC PRESENCE CHECK ONLY: every required line of build.sh is deleted in turn in a scratch copy and the text check must then fail. This proves the
# text check is not vacuous, not that build.sh behaves; behaviour is proved by tests/live.sh on the rd-build VM (its mutants). libyuv.pc is checked by text; pkg-config reads it for real on the VM.
set -euo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENDPOINT_DIR="$(dirname "$TESTS_DIR")"
REPO_DIR="$(dirname "$(dirname "$ENDPOINT_DIR")")"
BUILD_ONLY="${BUILD_SCRIPT:-$ENDPOINT_DIR/build.sh}"
readonly BUILD_ONLY
readonly REQUIRED=(
    'cargo build --release --locked --offline --features "$FEATURES"'
    'readonly FEATURES="linux-pkg-config"'
    'SOURCE_DATE_EPOCH="$epoch"'
    '--remap-path-prefix=$prefix'
    '-ffile-prefix-map=$prefix'
    '"$cargo_home/registry=/build/registry"'
    '"$cargo_home/git=/build/git"'
    'readonly BUILD_DIR_NAME="b"'
    'readonly BUILD_RUNS=(1 2)'
    'check_series'
    'check_toolchain_packages "before the builds"'
    'check_toolchain_packages "after the builds"'
    'is at $installed, the pin is $version'
    'git -C "$dir/$patch_dir" apply --check "$patch_copy"'
    'git -C "$dir/$patch_dir" apply "$patch_copy"'
    'readonly SERIES_LINE_PATTERN='
    '== "${BASH_REMATCH[3]}" ]]'
    'series_args+=('
    '"${series_args[@]}"'
    'is not listed in the series'
    'check_source_listing'
    'cp "$stage/patches/"* "$dir/rd-endpoint/patches/"'
    '[[ "$actual" == "$pinned" ]]'
    'CARGO_TARGET_DIR="$dir/target"'
    'dir="$HOME/$BUILD_DIR_NAME"'
    'find "$HOME" -mindepth 1 -delete'
    'meta skuid $uid counter drop'
    '[[ "$packets" == 0 ]]'
    '[[ "${digests[0]}" == "${digests[1]}" ]]'
    '[[ "${digests[0]}" == "$pinned" ]]'
    "-name 'libsciter*'"
    'grep -qi sciter'
    'cargo metadata --offline --locked'
    'cargo vendor --locked --offline'
    '[[ "$(id -u)" -ne 0 ]]'
    '[[ "$head" == "$RD_COMMIT" ]]'
    '[[ -z "$dirty" ]]'
    'offline = true'
    'PKG_CONFIG_PATH="$PKGCONFIG_DIR"'
    'trap on_exit EXIT'
    'deliver_binary'
    'delivered="$(sha256sum "$out_dir/rustdesk"'
    '"$SCRIPT_DIR/build.sh" "$SCRIPT_DIR/build-lib.sh" "$UNIT_SCRIPT" "$PKGCONFIG_DIR/libyuv.pc"'
    'systemd-run --wait --pipe --collect'
    'KillMode=control-group'
    'RuntimeMaxSec='
    'NoNewPrivileges=yes'
    'TemporaryFileSystem='
    'BindReadOnlyPaths='
    'check_no_survivors "after run $run"'
    'check_no_survivors "before run $run"'
    'is not allowed to run sudo'
    'linger enabled for'
    'sudo -n -u "$BUILD_USER" test -w'
    'supplementary group'
    'final_check'
    'readonly BUILD_USER="rdbuild"'
    'sudo -n -u "$BUILD_USER" cat'
    'sudo -n -u "$BUILD_USER" find'
    'fs.protected_hardlinks'
)
failures=0

check_text() {
    local file="$1" needle
    for needle in "${REQUIRED[@]}"; do
        grep -qF -- "$needle" "$file" || { echo "missing: $needle"; return 1; }
    done
}

check_all() {
    check_text "$1" >/dev/null && ! grep -nE 'flutter|--features[^"]*sciter|(^|[^a-z])curl( |$)' "$1" >/dev/null
}

report() {
    if "$@"; then echo "ok   $1"; else echo "FAIL $*"; failures=$((failures + 1)); fi
}

mkdir -p "$REPO_DIR/target"
scratch="$(mktemp -d "$REPO_DIR/target/rd-endpoint-static.XXXXXX")"
trap 'rm -rf "$scratch"' EXIT

SCRIPT="$scratch/all-scripts.sh"
cat "$BUILD_ONLY" "$ENDPOINT_DIR/build-lib.sh" "$ENDPOINT_DIR/unit-build.sh" >"$SCRIPT"
report check_all "$SCRIPT"
report shellcheck -x -S warning "$BUILD_ONLY" "$ENDPOINT_DIR/build-lib.sh" "$ENDPOINT_DIR/unit-build.sh" "$TESTS_DIR/live.sh" "$TESTS_DIR/static-test.sh" \
    "$TESTS_DIR/mutant-build.sh" "$TESTS_DIR/net-surface.sh" "$TESTS_DIR/net-attacks.sh" "$TESTS_DIR/net-relay-only.sh" "$TESTS_DIR/net-handoff.sh"
digest_ok() { grep -qE '^[0-9a-f]{64}  rustdesk$' "$ENDPOINT_DIR/SHA256SUMS"; }
report digest_ok
every_file_pinned() {
    local file
    for file in patches/series $(cut -d' ' -f1 "$ENDPOINT_DIR/patches/series" | sed 's|^|patches/|'); do
        [[ "$(awk -v name="$file" '$2 == name {print $1}' "$ENDPOINT_DIR/SHA256SUMS")" == "$(sha256sum "$ENDPOINT_DIR/$file" | cut -d' ' -f1)" ]] || return 1
    done
}
report every_file_pinned
every_patch_listed() {
    local file
    for file in "$ENDPOINT_DIR"/patches/*.patch; do
        grep -qxF "$(basename "$file")" <(cut -d' ' -f1 "$ENDPOINT_DIR/patches/series") || return 1
    done
}
report every_patch_listed
SWITCH_WORDS='SKIP|NO_?PIN|UNPINNED|MUTANT'
no_pin_switch() { ! grep -nE "$SWITCH_WORDS" "$ENDPOINT_DIR/build.sh" "$ENDPOINT_DIR/build-lib.sh" "$ENDPOINT_DIR/unit-build.sh"; }
report no_pin_switch
no_pin_switch_mutant() {
    { cat "$ENDPOINT_DIR/build-lib.sh"; echo 'if [[ -n "${RD_SKIP_SERIES_PIN:-}" ]]; then return; fi'; } >"$scratch/lib-switch.sh"
    grep -qE "$SWITCH_WORDS" "$scratch/lib-switch.sh"
}
report no_pin_switch_mutant

SERIES_HARNESS="$scratch/series-harness.sh"
series_case() {
    local expect="$2" case_dir="$scratch/series-$1" message
    shift 2
    rm -rf "$case_dir"
    mkdir -p "$case_dir/script/patches" "$case_dir/stage"
    cp "$ENDPOINT_DIR"/patches/* "$case_dir/script/patches/"
    cp "$ENDPOINT_DIR/SHA256SUMS" "$case_dir/sums"
    "$@" "$case_dir"
    {
        echo "SCRIPT_DIR=$case_dir/script; sums=$case_dir/sums; stage=$case_dir/stage; source_tree=/; out_dir=/; epoch=0"
        echo "source $ENDPOINT_DIR/build-lib.sh"
        echo 'check_series; printf "%s\n" "${series_args[@]}"'
    } >"$SERIES_HARNESS"
    if message="$(bash "$SERIES_HARNESS" 2>&1)"; then
        [[ "$expect" == pass ]]
    else
        [[ "$expect" != pass ]] && grep -qF -- "$expect" <<<"$message"
    fi
}
mut_none() { :; }
mut_patch_byte() { printf ' ' >>"$1/script/patches/0001-build-date-from-source-date-epoch.patch"; }
mut_series_line_removed() { sed -i '$d' "$1/script/patches/series"; }
mut_series_reordered() { tac "$1/script/patches/series" >"$1/tmp" && cp "$1/tmp" "$1/script/patches/series"; }
mut_unlisted() { cp "$1/script/patches/0001-build-date-from-source-date-epoch.patch" "$1/script/patches/0009-extra.patch"; }
mut_series_unpinned() { grep -v 'patches/series' "$1/sums" >"$1/tmp" && cp "$1/tmp" "$1/sums"; }
mut_patch_unpinned() { grep -v 'patches/0001' "$1/sums" >"$1/tmp" && cp "$1/tmp" "$1/sums"; }
mut_patch_symlink() {
    rm "$1/script/patches/0001-build-date-from-source-date-epoch.patch"
    ln -s /etc/hostname "$1/script/patches/0001-build-date-from-source-date-epoch.patch"
}
mut_subdirectory() { mkdir "$1/script/patches/sub"; }
repin_series() {
    local sum
    sum="$(sha256sum "$1/script/patches/series" | cut -d' ' -f1)"
    sed -i "s|^[0-9a-f]\{64\}  patches/series\$|$sum  patches/series|" "$1/sums"
}
mut_series_cr() { sed -i '1s/$/\r/' "$1/script/patches/series"; repin_series "$1"; }
mut_series_blank() { printf '\n' >>"$1/script/patches/series"; repin_series "$1"; }
mut_series_comment() { printf '# note\n' >>"$1/script/patches/series"; repin_series "$1"; }
mut_series_duplicate() { head -n 1 "$1/script/patches/series" >>"$1/script/patches/series"; repin_series "$1"; }
mut_series_no_lf() { printf '%s' "$(cat "$1/script/patches/series")" >"$1/tmp" && cp "$1/tmp" "$1/script/patches/series"; repin_series "$1"; }
mut_series_other_dir() { sed -i '1s/ .*/ src/' "$1/script/patches/series"; repin_series "$1"; }
mut_series_missing_file() { printf '0007-missing.patch .\n' >>"$1/script/patches/series"; repin_series "$1"; }
report series_case good pass mut_none
report series_case patch-tampered 'patches/0001-build-date-from-source-date-epoch.patch is ' mut_patch_byte
report series_case series-tampered 'patches/series is' mut_series_line_removed
report series_case series-reordered 'patches/series is' mut_series_reordered
report series_case unlisted-patch 'is not listed in the series' mut_unlisted
report series_case series-unpinned 'holds no valid SHA-256 for patches/series' mut_series_unpinned
report series_case patch-unpinned 'holds no valid SHA-256 for patches/0001' mut_patch_unpinned
report series_case patch-symlink 'not a regular file directly in patches/' mut_patch_symlink
report series_case patches-subdirectory 'is not listed in the series' mut_subdirectory
report series_case series-cr 'line refused' mut_series_cr
report series_case series-blank 'line refused' mut_series_blank
report series_case series-comment 'line refused' mut_series_comment
report series_case series-duplicate 'names a patch twice' mut_series_duplicate
report series_case series-no-lf 'does not end with a line feed' mut_series_no_lf
report series_case series-other-dir 'line refused' mut_series_other_dir
report series_case series-missing-file 'not a regular file directly in patches/' mut_series_missing_file

source_listing_case() {
    local expect="$2" case_dir="$scratch/source-$1" entry message
    shift 2
    rm -rf "$case_dir"
    mkdir -p "$case_dir/tree/rd-endpoint/patches"
    for entry in build.sh build-lib.sh unit-build.sh libyuv.pc patches/series patches/0001-a.patch patches/0002-b.patch; do
        : >"$case_dir/tree/rd-endpoint/$entry"
    done
    "$@" "$case_dir/tree"
    tar -C "$case_dir/tree" -cf "$case_dir/source.tar" rd-endpoint
    {
        echo 'die() { echo "$*" >&2; exit 1; }'
        echo "out_dir=$case_dir; series_args=(0001-a.patch:.:x 0002-b.patch:.:y)"
        sed -n '/^check_source_listing() {/,/^}/p' "$SCRIPT"
        echo 'check_source_listing'
    } >"$case_dir/harness.sh"
    if message="$(bash "$case_dir/harness.sh" 2>&1)"; then
        [[ "$expect" == pass ]]
    else
        [[ "$expect" != pass ]] && grep -qF -- "$expect" <<<"$message"
    fi
}
src_none() { :; }
src_no_series() { rm "$1/rd-endpoint/patches/series"; }
src_no_patch() { rm "$1/rd-endpoint/patches/0002-b.patch"; }
src_no_lib() { rm "$1/rd-endpoint/build-lib.sh"; }
report source_listing_case good pass src_none
report source_listing_case no-series 'lacks rd-endpoint/patches/series' src_no_series
report source_listing_case no-patch 'lacks the patch 0002-b.patch' src_no_patch
report source_listing_case no-lib 'lacks rd-endpoint/build-lib.sh' src_no_lib
patch_uses_epoch() {
    grep -q 'SOURCE_DATE_EPOCH' "$ENDPOINT_DIR/patches/0001-build-date-from-source-date-epoch.patch" &&
        ! grep -q '^+.*Local::now' "$ENDPOINT_DIR/patches/0001-build-date-from-source-date-epoch.patch"
}
report patch_uses_epoch
connect_patch_ok() {
    grep -qE '^\+.*get_ref\(\)\.connect\((\*peer|addr)\)\.await\?;' "$1" && grep -q '^+.*FramedSocket::Direct(framed)' "$1" && ! grep -q '^-.*connect(' "$1"
}
connect_patches_connect() {
    connect_patch_ok "$ENDPOINT_DIR/patches/0006-connect-registration-socket.patch" && connect_patch_ok "$ENDPOINT_DIR/patches/0007-connect-rebound-socket.patch" &&
        grep -q 'new_udp_for' "$ENDPOINT_DIR/patches/0006-connect-registration-socket.patch" && grep -q 'rebind_udp_for' "$ENDPOINT_DIR/patches/0007-connect-rebound-socket.patch"
}
report connect_patches_connect
connect_patch_without_connect_mutant() {
    grep -v 'connect(' "$ENDPOINT_DIR/patches/0006-connect-registration-socket.patch" >"$scratch/no-connect.patch"
    ! connect_patch_ok "$scratch/no-connect.patch"
}
report connect_patch_without_connect_mutant
relay_hunk_ok() {
    [[ "$(grep -c '^@@ ' "$1")" -eq 1 ]] && grep -qF -- "+$2" "$1"
}
relay_patch_table() {
    printf '%s\n' \
        '0008-no-webrtc-answer.patch|        let webrtc_viable = false;' \
        '0009-no-v6-punch.patch|        let punch_v6 = false;' \
        '0010-punch-always-relays.patch|        let relay_v4 = true;' \
        '0011-intranet-always-relays.patch|        let relay = true;' \
        '0012-pin-relay-server.patch|        if pinned_relay.is_empty() || check_port(&relay_server, config::RELAY_PORT) != check_port(&pinned_relay, config::RELAY_PORT) {' \
        '0012-pin-relay-server.patch|        let relay_server = pinned_relay;'
}
relay_patches_ok() {
    local row
    local -a rows
    mapfile -t rows < <(relay_patch_table)
    for row in "${rows[@]}"; do
        relay_hunk_ok "$ENDPOINT_DIR/patches/${row%%|*}" "${row#*|}" || return 1
    done
}
report relay_patches_ok
relay_patch_mutants() {
    local row
    local -a rows
    mapfile -t rows < <(relay_patch_table)
    for row in "${rows[@]}"; do
        grep -vF -- "+${row#*|}" "$ENDPOINT_DIR/patches/${row%%|*}" >"$scratch/relay-mutant.patch"
        ! relay_hunk_ok "$scratch/relay-mutant.patch" "${row#*|}" || return 1
    done
}
report relay_patch_mutants
relay_pin_refuses_before_io() {
    local file="$ENDPOINT_DIR/patches/0012-pin-relay-server.patch"
    grep -qF 'refused a relay: not the pinned relay-server (offered length {})' "$file" && ! grep -q '^-' <(tail -n +3 "$file")
}
report relay_pin_refuses_before_io
relay_pin_without_log_mutant() {
    grep -vF 'throttled_log!' "$ENDPOINT_DIR/patches/0012-pin-relay-server.patch" >"$scratch/pin-nolog.patch"
    ! grep -qF 'refused a relay: not the pinned relay-server' "$scratch/pin-nolog.patch"
}
report relay_pin_without_log_mutant
relay_series_order() {
    [[ "$(cut -d' ' -f1 "$ENDPOINT_DIR/patches/series" | tail -n 16 | tr '\n' ' ')" == "0009-no-v6-punch.patch 0010-punch-always-relays.patch 0011-intranet-always-relays.patch 0012-pin-relay-server.patch 0013-no-uuid-in-relay-log.patch 0014-no-uuid-in-relay-error-log.patch 0015-no-latency-connect.patch 0016-relay-setup-pool.patch 0017-handoff-reader.patch 0018-default-login-only.patch 0019-no-telegram-egress.patch 0020-keep-peer-id.patch 0021-no-cm.patch 0022-no-tray.patch 0023-service-read-only.patch 0024-no-config-push.patch " ]]
}
report relay_series_order
uuid_patch_ok() {
    [[ "$(grep -c '^@@ ' "$1")" -eq 1 ]] && grep -q '^-.*uuid' "$1" && ! grep -q '^+.*uuid' "$1"
}
uuid_log_patches_ok() {
    uuid_patch_ok "$ENDPOINT_DIR/patches/0013-no-uuid-in-relay-log.patch" && uuid_patch_ok "$ENDPOINT_DIR/patches/0014-no-uuid-in-relay-error-log.patch"
}
report uuid_log_patches_ok
uuid_log_patch_mutants() {
    local name
    for name in 0013-no-uuid-in-relay-log 0014-no-uuid-in-relay-error-log; do
        sed 's/^-\(.*\)uuid/ \1uuid/' "$ENDPOINT_DIR/patches/$name.patch" >"$scratch/uuid-keep.patch"
        ! uuid_patch_ok "$scratch/uuid-keep.patch" || return 1
        sed 's/^ \(.*secure,\)$/+            uuid,\n \1/' "$ENDPOINT_DIR/patches/$name.patch" >"$scratch/uuid-add.patch"
        printf '+            uuid,\n' >>"$scratch/uuid-add.patch"
        ! uuid_patch_ok "$scratch/uuid-add.patch" || return 1
    done
}
report uuid_log_patch_mutants
latency_patch_ok() {
    [[ "$(grep -c '^@@ ' "$1")" -eq 1 ]] && grep -q '^-.*TcpStream::connect(target)' "$1" && ! grep -q '^+.*TcpStream' "$1" && grep -q '^ *async fn test_target\|test_target' "$1"
}
report latency_patch_ok "$ENDPOINT_DIR/patches/0015-no-latency-connect.patch"
latency_patch_mutant() {
    grep -v '^-.*TcpStream::connect(target)' "$ENDPOINT_DIR/patches/0015-no-latency-connect.patch" >"$scratch/latency-keep.patch"
    ! latency_patch_ok "$scratch/latency-keep.patch"
}
report latency_patch_mutant
pool_patch_table() {
    printf '%s\n' \
        '1|+static RELAY_SETUPS: PunchPool = PunchPool::new(32);' \
        '1|+        let Some(slot) = RELAY_SETUPS.take() else {' \
        '1|+            hbb_common::throttled_log!(PUNCH_LOG_INTERVAL, warn, "declined a relay: {} relay setups already in flight", RELAY_SETUPS.max);' \
        '1|+            return Ok(());' \
        '1|+            slot,' \
        '1|+        slot,' \
        '2|+    slot: crate::rendezvous_mediator::PunchSlot,' \
        '1|+    drop(slot);'
}
pool_patch_ok() {
    local row count
    local -a rows
    mapfile -t rows < <(pool_patch_table)
    [[ "$(grep -c '^@@ ' "$1")" -eq 7 ]] || return 1
    for row in "${rows[@]}"; do
        count="$(grep -cxF -- "${row#*|}" "$1" || true)"
        [[ "$count" -eq "${row%%|*}" ]] || return 1
    done
    ! grep -q '^-[^-]' "$1"
}
report pool_patch_ok "$ENDPOINT_DIR/patches/0016-relay-setup-pool.patch"
pool_patch_mutants() {
    local row line
    local -a rows
    mapfile -t rows < <(pool_patch_table)
    for row in "${rows[@]}"; do
        line="${row#*|}"
        grep -vxF -- "$line" "$ENDPOINT_DIR/patches/0016-relay-setup-pool.patch" >"$scratch/pool-mutant.patch"
        ! pool_patch_ok "$scratch/pool-mutant.patch" || return 1
    done
}
report pool_patch_mutants
attacks_check_registration_ok() { [[ "$(grep -c '^check "attack [24]: .*registration_connected$' "$1")" -eq 2 ]]; }
attacks_check_registration() { attacks_check_registration_ok "$TESTS_DIR/net-attacks.sh"; }
report attacks_check_registration
attacks_check_registration_mutant() {
    grep -v 'registration_connected$' "$TESTS_DIR/net-attacks.sh" >"$scratch/attacks-mutant.sh"
    ! attacks_check_registration_ok "$scratch/attacks-mutant.sh"
}
report attacks_check_registration_mutant
relay_only_cases_present() {
    local case_name
    for case_name in a b c d e f g h i j; do
        grep -qF "run_case $case_name" "$TESTS_DIR/net-relay-only.sh" || return 1
    done
}
report relay_only_cases_present
relay_only_case_dropped_mutant() {
    grep -vF 'run_case g' "$TESTS_DIR/net-relay-only.sh" >"$scratch/relay-only-mutant.sh"
    ! relay_only_cases_present_in "$scratch/relay-only-mutant.sh"
}
relay_only_cases_present_in() {
    local case_name
    for case_name in a b c d e f g h i j; do
        grep -qF "run_case $case_name" "$1" || return 1
    done
}
report relay_only_case_dropped_mutant
attack7_ok() { [[ "$(grep -c '^check "attack 7: ' "$1")" -ge 4 ]] && grep -q 'fake-hbbs.py flood' "$1"; }
attack7_present() { attack7_ok "$TESTS_DIR/net-attacks.sh"; }
report attack7_present
attack7_mutant() {
    grep -v 'fake-hbbs.py flood' "$TESTS_DIR/net-attacks.sh" >"$scratch/attack7-mutant.sh"
    ! attack7_ok "$scratch/attack7-mutant.sh"
}
report attack7_mutant
fake_hbbs_flood_present() { grep -q '^def flood(argv):' "$TESTS_DIR/fake-hbbs.py" && grep -q 'argv\[1\] == "flood"' "$TESTS_DIR/fake-hbbs.py"; }
report fake_hbbs_flood_present
fake_hbbs_compiles() { python3 -I -c "import ast,sys; ast.parse(open(sys.argv[1]).read())" "$TESTS_DIR/fake-hbbs.py"; }
report fake_hbbs_compiles
fake_hbbs_mutant_refused() {
    printf 'def broken(:\n' >"$scratch/broken.py"
    ! python3 -I -c "import ast,sys; ast.parse(open(sys.argv[1]).read())" "$scratch/broken.py" 2>/dev/null
}
report fake_hbbs_mutant_refused
no_binary() { [[ -z "$(git -C "$REPO_DIR" ls-files deploy/rd-endpoint | grep -E '(^|/)rustdesk$|\.so$|source\.tar')" ]]; }
report no_binary
yuv_pc_ok() {
    grep -qx 'Name: libyuv' "$1" && grep -qx 'Libs: -lyuv' "$1" && grep -qx 'Cflags: -I/usr/include' "$1" && grep -qx 'Version: 0.0.1' "$1"
}
yuv_pc_committed() { yuv_pc_ok "$ENDPOINT_DIR/pkgconfig/libyuv.pc"; }
report yuv_pc_committed
yuv_pc_mutant() {
    sed 's/^Libs: .*/Libs: -lother/' "$ENDPOINT_DIR/pkgconfig/libyuv.pc" >"$scratch/libyuv.pc"
    ! yuv_pc_ok "$scratch/libyuv.pc"
}
report yuv_pc_mutant
toolchain_case() {
    local installed="$1" expect="$2" pins="$scratch/toolchain-pins.env" harness="$scratch/toolchain-harness.sh" message
    printf 'RD_DEBS=("gcc-13 13.3.0-6ubuntu2~24.04.1 pool/x.deb 00")\nRD_PACKAGES=(nasm=2.16.01-1build1)\n' >"$pins"
    {
        echo "source $pins; source $ENDPOINT_DIR/build-lib.sh"
        echo "dpkg-query() { [[ \"\$3\" == gcc-13 ]] && printf '%s' '$installed' || printf '%s' 2.16.01-1build1; }"
        echo 'check_toolchain_packages harness'
    } >"$harness"
    if message="$(bash "$harness" 2>&1)"; then [[ "$expect" == pass ]]; else [[ "$expect" == "fail:"* && "$message" == *"${expect#fail:}"* ]]; fi
}
toolchain_pinned_passes() { toolchain_case 13.3.0-6ubuntu2~24.04.1 pass; }
report toolchain_pinned_passes
toolchain_moved_refused_by_name() { toolchain_case 13.3.0-6ubuntu2~24.04.2 fail:'package gcc-13 is at 13.3.0-6ubuntu2~24.04.2, the pin is 13.3.0-6ubuntu2~24.04.1'; }
report toolchain_moved_refused_by_name
residuals_named() {
    grep -q 'libvpx9, libaom3, libyuv0' "$ENDPOINT_DIR/README.md" && grep -q 'unpinned' "$ENDPOINT_DIR/README.md" &&
        grep -q 'for that build path only' "$ENDPOINT_DIR/README.md" && grep -q '/home/rdbuild/b/' "$ENDPOINT_DIR/README.md"
}
report residuals_named
run_sciter_check() {
    local script="$1" harness="$scratch/sciter-harness.sh"
    {
        echo 'die() { echo "$*" >&2; exit 1; }'
        echo "out_dir=\"$scratch/sciter-out\""
        sed -n '/^check_no_sciter_binary() {/,/^}/p' "$script"
        echo 'check_no_sciter_binary'
    } >"$harness"
    bash "$harness" >/dev/null 2>&1
}
sciter_check_runs() {
    mkdir -p "$scratch/sciter-out"
    cp /bin/true "$scratch/sciter-out/rustdesk"
    run_sciter_check "$1" || return 1
    printf 'not an ELF file\n' >"$scratch/sciter-out/rustdesk"
    ! run_sciter_check "$1"
}
report sciter_check_runs "$SCRIPT"
sciter_old_form_survives() {
    printf '%s\n' 'check_no_sciter_binary() {' '    if readelf -d "$out_dir/rustdesk" | grep -qi sciter; then die x; fi' '    echo ok' '}' >"$scratch/old.sh"
    ! sciter_check_runs "$scratch/old.sh"
}
report sciter_old_form_survives
residuals_cycle2() {
    grep -q 'passwordless sudo' "$ENDPOINT_DIR/README.md" && grep -q 'hashed again before it is applied' "$ENDPOINT_DIR/README.md" &&
        grep -q 'case-sensitive' "$ENDPOINT_DIR/README.md" && grep -q 'SHA-1 gitlink' "$ENDPOINT_DIR/README.md"
}
report residuals_cycle2
residuals_cycle3() {
    grep -q 're-hashes' "$ENDPOINT_DIR/README.md" && grep -q 'kill -9' "$ENDPOINT_DIR/README.md" && grep -q 'truncated ELF' "$ENDPOINT_DIR/README.md" &&
        grep -q 'ignored file' "$ENDPOINT_DIR/README.md" && grep -q 'systemd-resolved' "$ENDPOINT_DIR/README.md"
}
report residuals_cycle3
run_survivor_check() {
    local script="$1" harness="$scratch/survivor-harness.sh" listing="$2"
    {
        echo 'die() { echo "$*" >&2; exit 1; }'
        echo 'BUILD_USER=rdbuild; SETTLE_ATTEMPTS=1'
        echo "pgrep() { printf '%s' '$listing'; [[ -z '$listing' ]] && return 1; return 0; }"
        sed -n '/^check_no_survivors() {/,/^}/p' "$script"
        echo 'check_no_survivors test'
    } >"$harness"
    bash "$harness" >/dev/null 2>"$scratch/survivor.err"
}
HANDOFF_PATCH="$ENDPOINT_DIR/patches/0017-handoff-reader.patch"
handoff_patch_table() {
    printf '%s\n' \
        'const RUNTIME_ROOT: &str = "/run/user";' \
        'const OPEN_FLAGS: i32 = libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;' \
        'static READER: Mutex<()> = Mutex::new(());' \
        'metadata.is_file() && metadata.uid() == euid && metadata.nlink() == 1 && metadata.len() > 0' \
        'file.take(MAX_HANDOFF_BYTES + 1).read_to_end(&mut bytes).ok()?;' \
        'if !same_inode(&handle, &named) {' \
        'fs::remove_file(path).ok()?;' \
        'let unchanged = TEMPORARY_PASSWORD.read().map(|current| *current == password).unwrap_or(false);' \
        'tokio::time::sleep(Duration::from_secs(UNUSED_PASSWORD_SECONDS)).await;' \
        '(euid != 0).then(|| take_from(Path::new(RUNTIME_ROOT), euid)).flatten()' \
        'let Some(token) = crate::ostyr_handoff::take() else {' \
        'hbb_common::throttled_log!(PUNCH_LOG_INTERVAL, warn, "relay request with no handoff");' \
        '        id: Config::get_id(),' \
        '        token,'
}
handoff_patch_ok() {
    local row
    local -a rows
    mapfile -t rows < <(handoff_patch_table)
    for row in "${rows[@]}"; do
        grep -qF -- "$row" <(grep '^+' "$1") || return 1
    done
    ! grep -qE '^\+.*(log::|println!|eprintln!|dbg!)' "$1"
}
report handoff_patch_ok "$HANDOFF_PATCH"
handoff_patch_mutants() {
    local row
    local -a rows
    mapfile -t rows < <(handoff_patch_table)
    for row in "${rows[@]}"; do
        grep -vF -- "$row" "$HANDOFF_PATCH" >"$scratch/handoff-mutant.patch"
        ! handoff_patch_ok "$scratch/handoff-mutant.patch" || return 1
    done
    { cat "$HANDOFF_PATCH"; echo '+        log::info!("password {}", password);'; } >"$scratch/handoff-mutant.patch"
    ! handoff_patch_ok "$scratch/handoff-mutant.patch"
}
report handoff_patch_mutants
handoff_patch_clears_the_pool_hunks() {
    local name
    for name in $(cut -d' ' -f1 "$ENDPOINT_DIR/patches/series" | grep -v '^0017-'); do
        ! grep -q 'ostyr_handoff' "$ENDPOINT_DIR/patches/$name" || return 1
    done
}
report handoff_patch_clears_the_pool_hunks
LOGIN_PATCH="$ENDPOINT_DIR/patches/0018-default-login-only.patch"
login_patch_table() {
    printf '%s\n' \
        '+            if lr.union.is_some() {' \
        '+                hbb_common::throttled_log!(std::time::Duration::from_secs(60), warn, "refused a login: not a plain remote session");' \
        '+                self.send_login_error("Only a remote control session is allowed").await;' \
        '+                sleep(1.).await;' \
        '+                return false;'
}
login_patch_ok() {
    local row
    local -a rows
    mapfile -t rows < <(login_patch_table)
    [[ "$(grep -c '^@@ ' "$1")" -eq 1 ]] || return 1
    for row in "${rows[@]}"; do
        [[ "$(grep -cxF -- "$row" "$1")" -eq 1 ]] || return 1
    done
    [[ "$(grep -c '^+ *if lr.union' "$1")" -eq 1 ]] && ! grep -q '^-[^-]' "$1" && ! grep -qE '^\+.*(my_id|my_name|username|os_login|match )' "$1"
}
report login_patch_ok "$LOGIN_PATCH"
login_patch_mutants() {
    local row
    local -a rows
    mapfile -t rows < <(login_patch_table)
    for row in "${rows[@]}"; do
        grep -vxF -- "$row" "$LOGIN_PATCH" >"$scratch/login-mutant.patch"
        ! login_patch_ok "$scratch/login-mutant.patch" || return 1
    done
    sed 's/lr.union.is_some()/lr.union.is_none()/' "$LOGIN_PATCH" >"$scratch/login-mutant.patch"
    ! login_patch_ok "$scratch/login-mutant.patch" || return 1
    { cat "$LOGIN_PATCH"; echo '+            let name = lr.my_name;'; } >"$scratch/login-mutant.patch"
    ! login_patch_ok "$scratch/login-mutant.patch"
}
report login_patch_mutants
TELEGRAM_PATCH="$ENDPOINT_DIR/patches/0019-no-telegram-egress.patch"
telegram_patch_table() {
    printf '%s\n' \
        '+    let _ = (text, bot);' \
        '+    bail!("the Telegram 2FA message is not sent")' \
        '+    let _ = bot_token;' \
        '+    bail!("the Telegram bot is not reachable")'
}
telegram_patch_ok() {
    local row
    local -a rows
    mapfile -t rows < <(telegram_patch_table)
    [[ "$(grep -c '^@@ ' "$1")" -eq 1 ]] || return 1
    for row in "${rows[@]}"; do
        [[ "$(grep -cxF -- "$row" "$1")" -eq 1 ]] || return 1
    done
    grep -qF -- 'api.telegram.org' <(grep '^-' "$1") && ! grep -qE '^\+.*(post_request|api.telegram|spawn|format!)' "$1"
}
report telegram_patch_ok "$TELEGRAM_PATCH"
telegram_patch_mutants() {
    local row
    local -a rows
    mapfile -t rows < <(telegram_patch_table)
    for row in "${rows[@]}"; do
        grep -vxF -- "$row" "$TELEGRAM_PATCH" >"$scratch/telegram-mutant.patch"
        ! telegram_patch_ok "$scratch/telegram-mutant.patch" || return 1
    done
    { cat "$TELEGRAM_PATCH"; echo '+    crate::post_request(url, String::new(), "").await?;'; } >"$scratch/telegram-mutant.patch"
    ! telegram_patch_ok "$scratch/telegram-mutant.patch"
}
report telegram_patch_mutants
KEEP_ID_PATCH="$ENDPOINT_DIR/patches/0020-keep-peer-id.patch"
keep_id_patch_table() {
    printf '%s\n' \
        '+        hbb_common::throttled_log!(PUNCH_LOG_INTERVAL, warn, "refused an id change asked by hbbs, the id is kept");' \
        '+        Config::set_key_confirmed(false);' \
        '+        let _ = socket;' \
        '+        Ok(())'
}
keep_id_patch_ok() {
    local row
    local -a rows
    mapfile -t rows < <(keep_id_patch_table)
    [[ "$(grep -c '^@@ ' "$1")" -eq 1 ]] || return 1
    for row in "${rows[@]}"; do
        [[ "$(grep -cxF -- "$row" "$1")" -eq 1 ]] || return 1
    done
    grep -qF -- 'Config::update_id();' <(grep '^-' "$1") && grep -qF -- 'self.register_pk(socket)' <(grep '^-' "$1") && ! grep -qE '^\+.*(update_id|register_pk|self\.host)' "$1"
}
report keep_id_patch_ok "$KEEP_ID_PATCH"
keep_id_patch_mutants() {
    local row
    local -a rows
    mapfile -t rows < <(keep_id_patch_table)
    for row in "${rows[@]}"; do
        grep -vxF -- "$row" "$KEEP_ID_PATCH" >"$scratch/keep-mutant.patch"
        ! keep_id_patch_ok "$scratch/keep-mutant.patch" || return 1
    done
    { cat "$KEEP_ID_PATCH"; echo '+        Config::update_id();'; } >"$scratch/keep-mutant.patch"
    ! keep_id_patch_ok "$scratch/keep-mutant.patch" || return 1
    { cat "$KEEP_ID_PATCH"; echo '+        self.register_pk(socket).await'; } >"$scratch/keep-mutant.patch"
    ! keep_id_patch_ok "$scratch/keep-mutant.patch"
}
report keep_id_patch_mutants
NO_CM_PATCH="$ENDPOINT_DIR/patches/0021-no-cm.patch"
no_cm_patch_table() {
    printf '%s\n' \
        '+        drop(self.start_cm_ipc_para.take());'
}
no_cm_patch_ok() {
    local row
    local -a rows
    mapfile -t rows < <(no_cm_patch_table)
    [[ "$(grep -c '^@@ ' "$1")" -eq 1 ]] || return 1
    for row in "${rows[@]}"; do
        [[ "$(grep -cxF -- "$row" "$1")" -eq 1 ]] || return 1
    done
    grep -qF -- 'start_ipc(p.rx_to_cm, p.tx_from_cm)' <(grep '^-' "$1") && grep -qF -- '"--tray"' <(grep '^-' "$1") &&
        ! grep -qE '^\+[^+].*(start_ipc|run_me|run_as_user|spawn|connect|send|--cm)' "$1"
}
report no_cm_patch_ok "$NO_CM_PATCH"
no_cm_patch_mutants() {
    local row
    local -a rows
    mapfile -t rows < <(no_cm_patch_table)
    for row in "${rows[@]}"; do
        grep -vxF -- "$row" "$NO_CM_PATCH" >"$scratch/no-cm-mutant.patch"
        ! no_cm_patch_ok "$scratch/no-cm-mutant.patch" || return 1
    done
    { cat "$NO_CM_PATCH"; echo '+        tokio::spawn(start_ipc(rx, tx));'; } >"$scratch/no-cm-mutant.patch"
    ! no_cm_patch_ok "$scratch/no-cm-mutant.patch"
}
report no_cm_patch_mutants
NO_TRAY_PATCH="$ENDPOINT_DIR/patches/0022-no-tray.patch"
no_tray_patch_ok() {
    [[ "$(grep -c '^@@ ' "$1")" -eq 1 ]] || return 1
    [[ "$(grep -cxF -- '                 hbb_common::allow_err!(crate::platform::check_autostart_config());' "$1")" -eq 1 ]] || return 1
    grep -qF -- 'run_me(vec!["--tray"])' <(grep '^-' "$1") && grep -qF -- '.arg("-f")' <(grep '^-' "$1") && ! grep -q '^+[^+]' "$1"
}
report no_tray_patch_ok "$NO_TRAY_PATCH"
no_tray_patch_mutants() {
    grep -vxF -- '-                hbb_common::allow_err!(crate::run_me(vec!["--tray"]));' "$NO_TRAY_PATCH" >"$scratch/no-tray-mutant.patch"
    ! no_tray_patch_ok "$scratch/no-tray-mutant.patch" || return 1
    grep -vxF -- '-                    .arg("-f")' "$NO_TRAY_PATCH" >"$scratch/no-tray-mutant.patch"
    ! no_tray_patch_ok "$scratch/no-tray-mutant.patch" || return 1
    { cat "$NO_TRAY_PATCH"; echo '+                hbb_common::allow_err!(crate::run_me(vec!["--tray"]));'; } >"$scratch/no-tray-mutant.patch"
    ! no_tray_patch_ok "$scratch/no-tray-mutant.patch"
}
report no_tray_patch_mutants
SERVICE_READ_ONLY_PATCH="$ENDPOINT_DIR/patches/0023-service-read-only.patch"
service_read_only_patch_ok() {
    [[ "$(grep -c '^@@ ' "$1")" -eq 1 ]] || return 1
    [[ "$(grep -cxF -- '-                                        if matches!(&data, Data::SyncConfig(_)) {' "$1")" -eq 1 ]] || return 1
    [[ "$(grep -cxF -- '+                                        if matches!(&data, Data::SyncConfig(None)) {' "$1")" -eq 1 ]] || return 1
    [[ "$(grep -c 'throttled_log!(std::time::Duration::from_secs(5), warn, "refused a write on the _service channel");' "$1")" -eq 1 ]] || return 1
    [[ "$(grep -c '^+[^+]' "$1")" -eq 2 ]]
}
report service_read_only_patch_ok "$SERVICE_READ_ONLY_PATCH"
service_read_only_patch_mutants() {
    sed 's/Data::SyncConfig(None)) {/Data::SyncConfig(_)) {/' "$SERVICE_READ_ONLY_PATCH" >"$scratch/service-mutant.patch"
    ! service_read_only_patch_ok "$scratch/service-mutant.patch" || return 1
    grep -v 'throttled_log!' "$SERVICE_READ_ONLY_PATCH" >"$scratch/service-mutant.patch"
    ! service_read_only_patch_ok "$scratch/service-mutant.patch" || return 1
    { cat "$SERVICE_READ_ONLY_PATCH"; echo '+                                            handle(data, &mut stream).await;'; } >"$scratch/service-mutant.patch"
    ! service_read_only_patch_ok "$scratch/service-mutant.patch"
}
report service_read_only_patch_mutants
NO_PUSH_PATCH="$ENDPOINT_DIR/patches/0024-no-config-push.patch"
no_push_patch_ok() {
    [[ "$(grep -c '^@@ ' "$1")" -eq 1 ]] || return 1
    [[ "$(grep -cxF -- '+                    let should_sync = false;' "$1")" -eq 1 ]] || return 1
    [[ "$(grep -c '^+[^+]' "$1")" -eq 1 ]] && [[ "$(grep -c '^-[^-]' "$1")" -eq 1 ]] &&
        grep -qF -- '-                    let should_sync = cfg != cfg0 || (is_root_config_empty && !cfg.0.is_empty());' "$1"
}
report no_push_patch_ok "$NO_PUSH_PATCH"
no_push_patch_mutants() {
    sed 's/let should_sync = false;/let should_sync = cfg != cfg0;/' "$NO_PUSH_PATCH" >"$scratch/push-mutant.patch"
    ! no_push_patch_ok "$scratch/push-mutant.patch" || return 1
    { cat "$NO_PUSH_PATCH"; echo '+                    let should_sync = true;'; } >"$scratch/push-mutant.patch"
    ! no_push_patch_ok "$scratch/push-mutant.patch"
}
report no_push_patch_mutants
root_cli_management_files() {
    git -C "$REPO_DIR" ls-files -- deploy lab/images crates/agent-linux/src crates/agent-windows/src crates/remote-desktop/src |
        grep -vE '^deploy/rd-endpoint/(tests|patches)/|\.md$|/tests?/' | sed "s|^|$REPO_DIR/|"
}
ROOT_CLI_WORDS='option|password|set-id|config|import-config|set-unlock-pin'
root_cli_management_refused() {
    local -a files others
    mapfile -t files < <(root_cli_management_files)
    [[ "${#files[@]}" -gt 0 ]] || return 1
    mapfile -t others < <(printf '%s\n' "${files[@]}" | grep -v '^'"$REPO_DIR"'/deploy/compose/')
    ! grep -nE 'rustdesk[^|;&]*[[:space:]]--('"$ROOT_CLI_WORDS"')( |$|")' -- "${files[@]}" "$@" &&
        ! grep -nE '"?\$\{?[A-Za-z_]+\}?"?[[:space:]]+"?--('"$ROOT_CLI_WORDS"')( |$|")|"--('"$ROOT_CLI_WORDS"')"' -- "${others[@]}" "$@"
}
report root_cli_management_refused
root_cli_management_mutants() {
    printf '%s\n' 'sudo rustdesk --option relay-server x' >"$scratch/planted-cli.sh"
    ! root_cli_management_refused "$scratch/planted-cli.sh" || return 1
    printf '%s\n' 'Command::new("rustdesk").args(["--set-id", "x"])' >"$scratch/planted-cli.rs"
    ! root_cli_management_refused "$scratch/planted-cli.rs" || return 1
    printf '%s\n' 'ExecStart=/usr/bin/rustdesk --password abc' >"$scratch/planted-cli.service"
    ! root_cli_management_refused "$scratch/planted-cli.service" || return 1
    printf '%s\n' '"$RD_BIN" --option relay-server x' >"$scratch/planted-var.sh"
    ! root_cli_management_refused "$scratch/planted-var.sh" || return 1
    printf '%s\n' 'Command::new(bin).args(["--config", "x"])' >"$scratch/planted-quoted.rs"
    ! root_cli_management_refused "$scratch/planted-quoted.rs" || return 1
    printf '%s\n' 'rustdesk --import-config /tmp/x' >"$scratch/planted-import.sh"
    ! root_cli_management_refused "$scratch/planted-import.sh"
}
report root_cli_management_mutants
VM_SCRIPT="$REPO_DIR/lab/rd-build-vm.sh"
apt_timers_masked() {
    grep -qF -- 'sudo systemctl mask --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service' "$1" &&
        grep -qF -- 'is not masked' "$1" && [[ "$(grep -c '^    stop_unattended_upgrades$' "$1")" -eq 1 ]] &&
        [[ "$(grep -n '^    stop_unattended_upgrades$' "$1" | cut -d: -f1)" -lt "$(grep -n 'apt-get update' "$1" | head -n 1 | cut -d: -f1)" ]]
}
report apt_timers_masked "$VM_SCRIPT"
apt_timers_masked_mutants() {
    grep -vF -- 'apt-daily-upgrade.timer unattended-upgrades.service' "$VM_SCRIPT" >"$scratch/vm-mutant.sh"
    ! apt_timers_masked "$scratch/vm-mutant.sh" || return 1
    grep -vF -- 'is not masked' "$VM_SCRIPT" >"$scratch/vm-mutant.sh"
    ! apt_timers_masked "$scratch/vm-mutant.sh" || return 1
    grep -v '^    stop_unattended_upgrades$' "$VM_SCRIPT" >"$scratch/vm-mutant.sh"
    ! apt_timers_masked "$scratch/vm-mutant.sh"
}
report apt_timers_masked_mutants
toolchain_pins_libc() {
    grep -q '^    "libc6-dev 2.39-0ubuntu8.13 pool/main/g/glibc/libc6-dev_.*_amd64.deb [0-9a-f]\{64\}"$' "$1" &&
        grep -q '^    "linux-libc-dev 6.8.0-155.155 pool/main/l/linux/linux-libc-dev_.*_amd64.deb [0-9a-f]\{64\}"$' "$1"
}
report toolchain_pins_libc "$REPO_DIR/lab/rd-build-pins.env"
toolchain_pins_libc_mutants() {
    grep -v '^    "libc6-dev ' "$REPO_DIR/lab/rd-build-pins.env" >"$scratch/pins-mutant.env"
    ! toolchain_pins_libc "$scratch/pins-mutant.env" || return 1
    grep -v '^    "linux-libc-dev ' "$REPO_DIR/lab/rd-build-pins.env" >"$scratch/pins-mutant.env"
    ! toolchain_pins_libc "$scratch/pins-mutant.env"
}
report toolchain_pins_libc_mutants
survivor_check_runs() {
    run_survivor_check "$1" '' || return 1
    ! run_survivor_check "$1" '123 sleep' && grep -q 'rdbuild process 123 sleep survives' "$scratch/survivor.err"
}
report survivor_check_runs "$SCRIPT"
survivor_never_fails_mutant() {
    printf '%s\n' 'check_no_survivors() {' '    pgrep -u "$BUILD_USER" -l || true' '}' >"$scratch/never.sh"
    ! survivor_check_runs "$scratch/never.sh"
}
report survivor_never_fails_mutant

mutant_refused() {
    local needle="$1" copy="$scratch/mutant.sh"
    grep -vF -- "$needle" "$SCRIPT" >"$copy"
    ! check_all "$copy"
}
for needle in "${REQUIRED[@]}"; do
    if mutant_refused "$needle"; then echo "ok   mutant refused: line with $needle removed"; else echo "FAIL mutant survives: $needle"; failures=$((failures + 1)); fi
done

planted_curl() {
    local copy="$scratch/curl.sh"
    { cat "$SCRIPT"; echo 'curl https://example.invalid/x'; } >"$copy"
    ! check_all "$copy"
}
report planted_curl

[[ "$failures" -eq 0 ]] || { echo "static-test: $failures failures" >&2; exit 1; }
echo "static-test: all checks passed"
