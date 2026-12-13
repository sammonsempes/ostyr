#!/usr/bin/env bash
# Sourced by build.sh and tests/mutant-build.sh, never run: the shared checks and the one confined build unit (run_unit). The caller sets, before
# sourcing, SCRIPT_DIR, source_tree, out_dir, stage, epoch, sums and the pins (RD_COMMIT, RD_RUST_VERSION), and later fills the array digests.
# Nothing here has a switch that skips a series, patch or binary pin check: the callers differ only in which SHA256SUMS and patches directory they pass.

# shellcheck disable=SC2154
readonly RUST_PREFIX="/opt/rust"
readonly HBB_COMMON_PATH="libs/hbb_common"
readonly NFT_TABLE="rd_build_egress"
readonly BUILD_USER="rdbuild"
readonly BUILD_HOME="/home/rdbuild"
readonly BUILD_TIMEOUT_SECONDS=10800
readonly UNIT_TIMEOUT_STOP_SECONDS=30
readonly SETTLE_ATTEMPTS=10
readonly SERIES_LINE_PATTERN='^[0-9]{4}-[a-z0-9-]+\.patch (\.|libs/hbb_common)$'
readonly SERIES_NAME="series"
readonly PATCHES_DIR_NAME="patches"
readonly UNIT_SCRIPT_NAME="unit-build.sh"

die() {
    echo "rd-endpoint-build: $*" >&2
    exit 1
}

check_user() {
    [[ "$(id -u)" -ne 0 ]] || die "refusing to build as root: run as the lab user"
    [[ "$(stat -c %u "$source_tree")" == "$(id -u)" ]] || die "$source_tree is not owned by user $(id -un)"
    [[ "$("$RUST_PREFIX/bin/rustc" --version)" == "rustc $RD_RUST_VERSION "* ]] || die "rustc is not $RD_RUST_VERSION"
    [[ "$source_tree$SCRIPT_DIR$HOME" != *[[:space:]]* ]] || die "a path holds a blank, systemd bind paths are blank separated"
}

check_toolchain_packages() {
    local when="$1"
    local entry name version installed
    for entry in "${RD_DEBS[@]}" "${RD_PACKAGES[@]}"; do
        name="${entry%%[ =]*}"
        version="${entry#*[ =]}"
        version="${version%% *}"
        installed="$(dpkg-query -W -f='${Version}' "$name" 2>/dev/null)" || die "package $name is not installed (pinned $version, checked $when)"
        [[ "$installed" == "$version" ]] || die "package $name is at $installed, the pin is $version (checked $when)"
    done
}

check_build_user() {
    local path groups
    id -u "$BUILD_USER" >/dev/null 2>&1 || die "no build user $BUILD_USER"
    groups="$(id -Gn "$BUILD_USER")"
    [[ "$groups" == "$(id -gn "$BUILD_USER")" ]] || die "$BUILD_USER has supplementary group $groups"
    sudo -n -l -U "$BUILD_USER" | grep -q 'is not allowed to run sudo' || die "$BUILD_USER may run sudo"
    [[ ! -e "/var/lib/systemd/linger/$BUILD_USER" ]] || die "linger enabled for $BUILD_USER"
    [[ "$(stat -c %a "$BUILD_HOME")" == 700 ]] || die "$BUILD_HOME is not mode 0700"
    [[ "$(sysctl -n fs.protected_hardlinks)" == 1 ]] || die "fs.protected_hardlinks is not 1"
    for path in "$out_dir" "$(dirname "$out_dir")" "$SCRIPT_DIR" "$stage"; do
        if sudo -n -u "$BUILD_USER" test -w "$path"; then
            die "$BUILD_USER can write $path"
        fi
    done
}

check_clean_tree() {
    local head gitlink actual dirty
    head="$(git -C "$source_tree" rev-parse HEAD)"
    [[ "$head" == "$RD_COMMIT" ]] || die "tree is at $head, the pin is $RD_COMMIT"
    gitlink="$(git -C "$source_tree" ls-tree HEAD "$HBB_COMMON_PATH" | awk '{print $3}')"
    actual="$(git -C "$source_tree/$HBB_COMMON_PATH" rev-parse HEAD)"
    [[ "$actual" == "$gitlink" ]] || die "$HBB_COMMON_PATH is at $actual, the gitlink is $gitlink"
    dirty="$(git -C "$source_tree" status --porcelain --untracked-files=all | head -n 1)"
    [[ -z "$dirty" ]] || die "tree is not clean, first entry: $dirty"
    echo "ok   tree at $head, $HBB_COMMON_PATH at $gitlink, no change"
}

verify_pin() {
    local name="$1" file="$2" pinned actual
    pinned="$(awk -v name="$name" '$2 == name {print $1}' "$sums")"
    [[ "$pinned" =~ ^[0-9a-f]{64}$ ]] || die "$sums holds no valid SHA-256 for $name"
    actual="$(sha256sum "$file" | cut -d' ' -f1)"
    [[ "$actual" == "$pinned" ]] || die "$name is $actual, the pin is $pinned"
    echo "ok   $name sha256 $actual"
}

check_series_grammar() {
    local file="$1" bad
    [[ -s "$file" ]] || die "$PATCHES_DIR_NAME/$SERIES_NAME is empty"
    [[ "$(tail -c 1 "$file" | od -An -tx1 | tr -d ' \n')" == 0a ]] || die "$PATCHES_DIR_NAME/$SERIES_NAME does not end with a line feed"
    bad="$(LC_ALL=C grep -a -n -v -E "$SERIES_LINE_PATTERN" "$file" | head -n 1 || true)"
    [[ -z "$bad" ]] || die "$PATCHES_DIR_NAME/$SERIES_NAME line refused (number:text): ${bad:0:80}"
    [[ -z "$(cut -d' ' -f1 "$file" | sort | uniq -d)" ]] || die "$PATCHES_DIR_NAME/$SERIES_NAME names a patch twice"
}

check_series_files() {
    local file="$1" name entry entries
    for name in $(cut -d' ' -f1 "$file"); do
        [[ -f "$SCRIPT_DIR/$PATCHES_DIR_NAME/$name" && ! -L "$SCRIPT_DIR/$PATCHES_DIR_NAME/$name" ]] ||
            die "series line names $name: not a regular file directly in $PATCHES_DIR_NAME/"
    done
    mapfile -t entries < <(find "$SCRIPT_DIR/$PATCHES_DIR_NAME" -mindepth 1 -maxdepth 1 -printf '%f\n')
    for entry in "${entries[@]}"; do
        [[ "$entry" == "$SERIES_NAME" ]] || cut -d' ' -f1 "$file" | grep -qxF -- "$entry" || die "$PATCHES_DIR_NAME/$entry is not listed in the series"
    done
}

check_series() {
    local copy="$stage/$PATCHES_DIR_NAME" line name dir
    mkdir -p "$copy"
    [[ -f "$SCRIPT_DIR/$PATCHES_DIR_NAME/$SERIES_NAME" && ! -L "$SCRIPT_DIR/$PATCHES_DIR_NAME/$SERIES_NAME" ]] ||
        die "$PATCHES_DIR_NAME/$SERIES_NAME is not a regular file"
    cp "$SCRIPT_DIR/$PATCHES_DIR_NAME/$SERIES_NAME" "$copy/$SERIES_NAME"
    verify_pin "$PATCHES_DIR_NAME/$SERIES_NAME" "$copy/$SERIES_NAME"
    check_series_grammar "$copy/$SERIES_NAME"
    check_series_files "$copy/$SERIES_NAME"
    series_args=()
    for line in $(tr ' ' ':' <"$copy/$SERIES_NAME"); do
        name="${line%%:*}"
        dir="${line#*:}"
        cp "$SCRIPT_DIR/$PATCHES_DIR_NAME/$name" "$copy/$name"
        verify_pin "$PATCHES_DIR_NAME/$name" "$copy/$name"
        series_args+=("$name:$dir:$(sha256sum "$copy/$name" | cut -d' ' -f1)")
    done
}

drop_egress() {
    local uid
    uid="$(id -u "$BUILD_USER")"
    sudo nft delete table inet "$NFT_TABLE" 2>/dev/null || true
    sudo nft -f - <<RULES
table inet $NFT_TABLE {
    chain output {
        type filter hook output priority 0; policy accept;
        meta skuid $uid counter drop
    }
}
RULES
    echo "ok   every packet of uid $uid ($BUILD_USER), loopback included, dropped"
}

dropped_packets() {
    sudo nft list chain inet "$NFT_TABLE" output | sed -n 's/.*counter packets \([0-9]*\) bytes.*drop.*/\1/p'
}

remove_egress_table() {
    sudo nft delete table inet "$NFT_TABLE" 2>/dev/null || true
}

check_cargo_readable() {
    local unreadable
    chmod -R go+rX "$HOME/.cargo/registry" "$HOME/.cargo/git" || die "cannot make $HOME/.cargo readable"
    unreadable="$(find "$HOME/.cargo/registry" "$HOME/.cargo/git" ! -perm -o=r -print -quit)" || die "find failed in $HOME/.cargo"
    [[ -z "$unreadable" ]] || die "$BUILD_USER cannot read $unreadable: run chmod -R go+rX on the registry and git checkouts"
}

check_no_survivors() {
    local found="" attempt
    for ((attempt = 0; attempt < SETTLE_ATTEMPTS; attempt++)); do
        found="$(pgrep -u "$BUILD_USER" -l || true)"
        [[ -z "$found" ]] || sleep 1
        [[ -n "$found" ]] || break
    done
    [[ -z "$found" ]] || die "$BUILD_USER process ${found%%$'\n'*} survives ($1)"
}

check_no_egress() {
    local packets
    packets="$(dropped_packets)"
    [[ "$packets" == 0 ]] || die "the build user tried $packets outbound packets (nft drop counter)"
    echo "ok   nft drop counter $packets"
}

run_unit() {
    local run="$1" unit="rd-build-$$-$1"
    sudo -n systemd-run --wait --pipe --collect --quiet --unit="$unit" --uid="$BUILD_USER" \
        -p KillMode=control-group -p "TimeoutStopSec=$UNIT_TIMEOUT_STOP_SECONDS" -p "RuntimeMaxSec=$BUILD_TIMEOUT_SECONDS" \
        -p NoNewPrivileges=yes -p PrivateTmp=yes -p RemoveIPC=yes \
        -p "TemporaryFileSystem=$HOME:ro" \
        -p "BindReadOnlyPaths=$source_tree $HOME/.cargo/registry $HOME/.cargo/git $SCRIPT_DIR" \
        --setenv="RD_LAB_CARGO_HOME=$HOME/.cargo" \
        /bin/bash "$SCRIPT_DIR/$UNIT_SCRIPT_NAME" "$source_tree" "$epoch" "rustdesk-run$run" "${series_args[@]}" >&2 || die "build unit $unit failed (status $?)"
}

fetch_run() {
    local run="$1"
    sudo -n -u "$BUILD_USER" cat "$BUILD_HOME/rustdesk-run$run" | tee "$stage/rustdesk-$run" >/dev/null || die "cannot copy the binary of run $run out of $BUILD_HOME"
    digests+=("$(sha256sum "$stage/rustdesk-$run" | cut -d' ' -f1)")
}

build_one() {
    local run="$1"
    check_build_user
    check_cargo_readable
    check_no_survivors "before run $run"
    run_unit "$run"
    check_no_survivors "after run $run"
    check_no_egress
    fetch_run "$run"
    echo "ok   build $run rustdesk sha256 ${digests[-1]}"
}

check_series_applies() {
    local tree="$1" series="$2" scratch="$3" line name dir
    rm -rf "$scratch"
    cp -a "$tree" "$scratch" || die "cannot copy $tree"
    for line in $(tr ' ' ':' <"$series"); do
        name="${line%%:*}"
        dir="${line#*:}"
        git -C "$scratch/$dir" apply --check "$SCRIPT_DIR/$PATCHES_DIR_NAME/$name" || die "$name does not apply (series $series)"
        git -C "$scratch/$dir" apply "$SCRIPT_DIR/$PATCHES_DIR_NAME/$name" || die "$name cannot be applied (series $series)"
    done
    rm -rf "$scratch"
    echo "ok   series $series applies in order"
}
