#!/bin/bash -p
# Usage: deploy/agent-linux/tests/static-test.sh [--built <stage dir>]      (by hand, as root; it is not part of the gate)
# Checks of the Linux agent release recipe (T982) by behaviour: build.sh and install.sh run in a scratch harness under target/ with a stub cargo
# and a stub lab/ebpf-build.sh (the real lab/ebpf-no-panic.sh, the pinned llvm tools and a BPF object made by llc), plus shellcheck and the e2e
# profile checks. build.sh runs inside `unshare --mount --propagation private` with a stub cargo home bind-mounted over the passwd home's .cargo for
# that process only (no user is created, nothing outlives the process). With --built, also checks a stage made by the real build.sh.
# FILE_BUILD, FILE_INSTALL and FILE_PROFILE point the checks at mutated copies, which must fail named checks.
set -euo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AGENT_DIR="$(dirname "$TESTS_DIR")"
REPO_DIR="$(dirname "$(dirname "$AGENT_DIR")")"
readonly FILE_BUILD="${FILE_BUILD:-$AGENT_DIR/build.sh}"
readonly FILE_INSTALL="${FILE_INSTALL:-$AGENT_DIR/install.sh}"
readonly FILE_ISSUE="${FILE_ISSUE:-$REPO_DIR/deploy/compose/issue-agent.sh}"
readonly FILE_INIT="${FILE_INIT:-$REPO_DIR/deploy/compose/init.sh}"
readonly FILE_PROFILE="${FILE_PROFILE:-$REPO_DIR/lab/profiles/e2e-linux.setup.sh}"
readonly PINNED_NIGHTLY=nightly-2026-11-08
readonly STAGE_MARKER=.ostyr-agent-linux-stage
readonly STAGE_FILES="$STAGE_MARKER
SHA256SUMS
usr/lib/ostyr/ebpf/LICENSE-exec.o
usr/local/bin/ostyr-agent-linux"
readonly MIT_TEXT_SHA256=783d6159681f9836e34261e6ea8605d6eebf0894b3f5a7a8d2dceddd4358efe3
export PATH="$HOME/.cargo/bin:$PATH"
failures=0

expect() {
    local description="$1"
    shift
    if "$@"; then
        printf 'ok   %s\n' "$description"
    else
        printf 'FAIL %s\n' "$description"
        if [ -f "$HARNESS/last.out" ]; then tail -n 3 "$HARNESS/last.out" | sed 's/^/     last: /'; fi
        failures=$((failures + 1))
    fi
}

negate() {
    ! "$@"
}

refused() {
    ! "$@" >"$HARNESS/last.out" 2>&1
}

refused_naming() {
    local needle="$1"
    shift
    ! "$@" >"$HARNESS/last.out" 2>&1 && grep -Fq -- "$needle" "$HARNESS/last.out"
}

absent() {
    ! grep -Eq -- "$1" "$2"
}

[ "$(id -u)" -eq 0 ] || { echo "static-test.sh needs root (install.sh checks owners, the harness mounts)" >&2; exit 1; }
mkdir -p "$REPO_DIR/target"
HARNESS="$(mktemp -d "$REPO_DIR/target/agent-linux-static.XXXXXX")"
readonly HARNESS
trap 'rm -rf "$HARNESS"' EXIT
LLVM_BIN="$(rustc "+$PINNED_NIGHTLY" --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin"
readonly LLVM_BIN
BUILDER_HOME="$(getent passwd "$(id -u)" | cut -d: -f6)"
readonly BUILDER_HOME
readonly FAKE_REPO="$HARNESS/repo"
readonly FAKE_CARGO_HOME="$HARNESS/cargohome"
readonly OBJECTS="$HARNESS/objects"
readonly NS_RUN="$HARNESS/ns-run.sh"
readonly MARKER="$HARNESS/attack-marker"

make_object() {
    local name="$1"
    local license="$2"
    local extra="$3"
    local size="$4"
    printf 'target triple = "bpf"\n@_license = global [%d x i8] c"%s\\00", section "license"\n%s\ndefine i32 @prog() section "tracepoint/x" {\n%s\n  ret i32 0\n}\n' \
        $((${#license} + 1)) "$license" "$([ -n "$extra" ] && echo 'declare void @ebpf_panic_reached()')" "$extra" >"$OBJECTS/$name.ll"
    "$LLVM_BIN/llc" -march=bpf -filetype=obj "$OBJECTS/$name.ll" -o "$OBJECTS/$name.o"
    if [ "$size" -gt 0 ]; then head -c "$size" /dev/zero >>"$OBJECTS/$name.o"; fi
}

make_harness() {
    mkdir -p "$FAKE_REPO/deploy/agent-linux" "$FAKE_REPO/lab" "$FAKE_REPO/crates/ebpf-probes/ebpf" "$FAKE_CARGO_HOME/bin" "$OBJECTS" "$HARNESS/mode"
    chmod 0755 "$FAKE_CARGO_HOME" "$FAKE_CARGO_HOME/bin"
    cp "$FILE_BUILD" "$FAKE_REPO/deploy/agent-linux/build.sh"
    cp "$REPO_DIR/lab/ebpf-no-panic.sh" "$FAKE_REPO/lab/ebpf-no-panic.sh"
    cp "$REPO_DIR/rust-toolchain.toml" "$FAKE_REPO/rust-toolchain.toml"
    printf '[package]\nname = "ebpf-probes-kernel"\nlicense = "MIT OR GPL-2.0-only"\n' >"$FAKE_REPO/crates/ebpf-probes/ebpf/Cargo.toml"
    cat >"$FAKE_REPO/lab/ebpf-build.sh" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
H="$(dirname "$(dirname "$(realpath "$0")")")"
H="$(dirname "$H")"
mkdir -p "$2/bpfel-unknown-none/release"
if [ -e "$H/mode/link-object" ]; then
    ln -s "$H/object.o" "$2/bpfel-unknown-none/release/ebpf-probes-kernel"
else
    cp "$H/object.o" "$2/bpfel-unknown-none/release/ebpf-probes-kernel"
fi
env >"$H/mode/ebpf-build.env"
STUB
    cat >"$FAKE_CARGO_HOME/bin/cargo" <<'STUB'
#!/usr/bin/env bash
set -euo pipefail
H="@HARNESS@"
if [ "$1" = --version ]; then
    if [ -e "$H/mode/wrong-version" ]; then echo "cargo 0.0.1 (stub)"; else echo "cargo $(sed -n 's/^channel = "\(.*\)"$/\1/p' "$H/repo/rust-toolchain.toml") (stub)"; fi
    exit 0
fi
printf '%s\n' "$@" >"$H/mode/cargo.args"
env >"$H/mode/cargo.env"
printf '%s\n' "$CARGO_ENCODED_RUSTFLAGS" | tr '\037' '\n' >"$H/mode/cargo.flags"
target_dir=""
while [ $# -gt 0 ]; do
    if [ "$1" = --target-dir ]; then target_dir="$2"; fi
    shift
done
if [ -e "$H/mode/rename" ]; then mv "$H/u1000/repo" "$H/u1000/repo-moved"; fi
exe="$target_dir/x86_64-unknown-linux-musl/release/ostyr-agent-linux"
mkdir -p "$(dirname "$exe")"
if [ -e "$H/mode/change-object" ]; then printf 'x' >>"$OSTYR_EXEC_OBJECT"; fi
if [ -e "$H/mode/no-symbol" ]; then printf 'plain' >"$exe"; else printf 'run_exec_probe' >"$exe"; fi
if [ -e "$H/mode/cut-object" ]; then
    head -c -1 "$OSTYR_EXEC_OBJECT" >>"$exe"
elif [ -e "$H/mode/swap-object" ]; then
    cat "$H/objects/agpl.o" >>"$exe"
elif [ ! -e "$H/mode/no-object" ]; then
    cat "$OSTYR_EXEC_OBJECT" >>"$exe"
fi
printf 'the end of the program' >>"$exe"
if [ -e "$H/mode/relink-object" ]; then mv "$OSTYR_EXEC_OBJECT" "$OSTYR_EXEC_OBJECT.real"; ln -s "$OSTYR_EXEC_OBJECT.real" "$OSTYR_EXEC_OBJECT"; fi
chmod 755 "$exe"
if [ -e "$H/mode/outside" ]; then exe="$H/planted-binary"; printf 'run_exec_probe planted' >"$exe"; fi
printf '{"reason":"compiler-artifact","target":{"name":"ostyr-agent-linux","kind":["bin"]},"executable":"%s"}\n' "$exe"
STUB
    sed -i "s|@HARNESS@|$HARNESS|" "$FAKE_CARGO_HOME/bin/cargo"
    cp "$BUILDER_HOME/.cargo/bin/rustup" "$FAKE_CARGO_HOME/bin/rustup"
    cp "$BUILDER_HOME/.cargo/bin/rustup" "$FAKE_CARGO_HOME/bin/rustc"
    cat >"$NS_RUN" <<'WRAPPER'
#!/bin/bash -p
set -euo pipefail
mapfile -t mappings <"${NS_MAP:?}"
for mapping in "${mappings[@]}"; do
    read -r kind lower upper work <<<"$mapping"
    if [ "$kind" = overlay ]; then
        mount -t overlay overlay -o "lowerdir=$lower,upperdir=$upper,workdir=$work" "$lower"
    else
        mount --bind "${mapping%% *}" "${mapping#* }"
    fi
done
exec "$@"
WRAPPER
    printf '%s %s\n' "$FAKE_CARGO_HOME" "$BUILDER_HOME/.cargo" >"$HARNESS/map-base"
    printf '%s %s\n%s %s\n' "$FAKE_CARGO_HOME" "$BUILDER_HOME/.cargo" "$HARNESS/settings-override.toml" "$BUILDER_HOME/.rustup/settings.toml" >"$HARNESS/map-override"
    printf '%s %s\n' "$HARNESS/stub-cp" /usr/bin/cp >"$HARNESS/map-cp"
    cp /usr/bin/cp "$HARNESS/real-cp"
    chmod 755 "$FAKE_REPO/lab/ebpf-build.sh" "$FAKE_CARGO_HOME/bin/cargo" "$FAKE_REPO/deploy/agent-linux/build.sh" "$NS_RUN"
    make_object good 'Dual MIT/GPL' '' 0
    printf '\n\0\n' >>"$OBJECTS/good.o"
    make_object panic 'Dual MIT/GPL' '  call void @ebpf_panic_reached()' 0
    make_object big 'Dual MIT/GPL' '' 1100000
    make_object agpl 'AGPL-3.0-only' '' 0
    cp "$OBJECTS/good.o" "$HARNESS/object.o"
}

run_build_env() {
    local stage="$1"
    shift
    env NS_MAP="$HARNESS/map-base" "$@" unshare --mount --propagation private "$NS_RUN" "$FAKE_REPO/deploy/agent-linux/build.sh" "$stage"
}

run_build() {
    run_build_env "$1"
}

run_build_from() {
    local repo="$1"
    local stage="$2"
    env NS_MAP="$HARNESS/map-base" unshare --mount --propagation private "$NS_RUN" "$repo/deploy/agent-linux/build.sh" "$stage"
}

with_object() {
    cp "$OBJECTS/$1.o" "$HARNESS/object.o"
    shift
    local status=0
    "$@" || status=$?
    cp "$OBJECTS/good.o" "$HARNESS/object.o"
    return "$status"
}

with_mode() {
    local mode="$1"
    shift
    : >"$HARNESS/mode/$mode"
    local status=0
    "$@" || status=$?
    rm -f "$HARNESS/mode/$mode"
    return "$status"
}

stage_ok() {
    local stage="$1"
    [ "$(stat -c %a "$stage/usr/local/bin/ostyr-agent-linux")" = 755 ] && [ "$(stat -c %a "$stage/usr/lib/ostyr/ebpf/LICENSE-exec.o")" = 644 ] &&
        [ "$(stat -c %a "$stage/SHA256SUMS")" = 644 ] && [ "$(stat -c %a "$stage/$STAGE_MARKER")" = 644 ] &&
        (cd "$stage" && sha256sum -c --quiet SHA256SUMS) && [ "$(find "$stage" -type f -printf '%P\n' | LC_ALL=C sort)" = "$STAGE_FILES" ] && holds_object "$stage/usr/local/bin/ostyr-agent-linux"
}

holds_object() {
    cmp -s <(printf 'run_exec_probe'; cat "$OBJECTS/good.o"; printf 'the end of the program') "$1"
}

notice_holds() {
    local notice="$1/usr/lib/ostyr/ebpf/LICENSE-exec.o" copyright
    copyright="$(grep -m 1 '^Copyright (c) [0-9]\{4\} [A-Z]' "$notice")" && [ -n "$copyright" ] && grep -Fxq 'SPDX-License-Identifier: MIT OR GPL-2.0-only' "$notice" &&
        [ "$(sed -n '/^Permission is hereby granted/,$p' "$notice" | tr -s '[:space:]' ' ' | sha256sum | cut -d' ' -f1)" = "$MIT_TEXT_SHA256" ]
}

object_checked_before_the_program() {
    rm -f "$HARNESS/mode/cargo.args"
    refused_naming 'over 1048576' with_object big run_build "$HARNESS/stage-big" && [ ! -e "$HARNESS/mode/cargo.args" ]
}

object_path_given() {
    local work_dir
    work_dir="$(dirname "$(grep -Fx -A1 -- --target-dir "$HARNESS/mode/cargo.args" | tail -n 1)")"
    grep -Fxq "OSTYR_EXEC_OBJECT=$work_dir/ebpf/bpfel-unknown-none/release/ebpf-probes-kernel" "$HARNESS/mode/cargo.env" && [[ $work_dir == /* ]]
}

with_mutant() {
    local expression="$1" status=0
    shift
    sed -E "$expression" "$FILE_BUILD" >"$FAKE_REPO/deploy/agent-linux/build.sh"
    if cmp -s "$FILE_BUILD" "$FAKE_REPO/deploy/agent-linux/build.sh"; then status=1; else "$@" >"$HARNESS/last.out" 2>&1 || status=$?; fi
    cp "$FILE_BUILD" "$FAKE_REPO/deploy/agent-linux/build.sh"
    return "$status"
}

big_object_reaches_the_program() {
    rm -f "$HARNESS/mode/cargo.args"
    refused_naming 'over 1048576' with_object big run_build "$HARNESS/stage-m" && [ -e "$HARNESS/mode/cargo.args" ]
}

cargo_args_hold() {
    grep -Fxq -- --features "$HARNESS/mode/cargo.args" && grep -Fxq ebpf-embedded "$HARNESS/mode/cargo.args" && grep -Fxq -- -p "$HARNESS/mode/cargo.args" &&
        grep -Fxq agent-linux "$HARNESS/mode/cargo.args" && grep -Fxq -- --locked "$HARNESS/mode/cargo.args" && grep -Fxq -- --target-dir "$HARNESS/mode/cargo.args"
}

cargo_flags_hold() {
    local work_dir
    work_dir="$(dirname "$(grep -Fx -A1 -- --target-dir "$HARNESS/mode/cargo.args" | tail -n 1)")"
    printf '%s\n%s\n' "--remap-path-prefix=$work_dir=/ostyr-build" "--remap-path-prefix=$BUILDER_HOME/.cargo/registry/src=/cargo-registry" |
        cmp -s - "$HARNESS/mode/cargo.flags"
}

cargo_flags_checked_without_work_remap() {
    sed 's|--remap-path-prefix=$WORK_DIR=$WORK_REMAP_TARGET$UNIT_SEPARATOR||' "$FILE_BUILD" >"$FAKE_REPO/deploy/agent-linux/build.sh"
    run_build "$HARNESS/stage-noremap" >/dev/null 2>&1
    local status=0
    cargo_flags_hold || status=$?
    cp "$FILE_BUILD" "$FAKE_REPO/deploy/agent-linux/build.sh"
    [ "$status" -ne 0 ]
}

cargo_env_is_clean() {
    ! grep -Eq '^(CARGO_BUILD_|RUSTFLAGS|RUSTC|CARGO_TARGET|CARGO_PROFILE)' "$HARNESS/mode/cargo.env" &&
        ! grep -Eq '^(CARGO_BUILD_|RUSTFLAGS|RUSTC|CARGO_TARGET|CARGO_PROFILE|CARGO_ENCODED)' "$HARNESS/mode/ebpf-build.env" &&
        grep -Fxq "HOME=$BUILDER_HOME" "$HARNESS/mode/cargo.env"
}

planted_not_staged() {
    ! grep -aq planted "$1/usr/local/bin/ostyr-agent-linux"
}

planted_config() {
    local path="$1"
    local shown="${2:-$1}"
    mkdir -p "$(dirname "$path")"
    printf '[build]\ntarget-dir = "/nonexistent"\n' >"$path"
    local status=0
    run_build "$HARNESS/stage-config" >"$HARNESS/last.out" 2>&1 || status=$?
    rm -f "$path"
    [ "$status" -ne 0 ] && grep -Fq "a cargo config file exists: $shown" "$HARNESS/last.out"
}

relative_stage_resolved_against_caller() {
    mkdir -p "$HARNESS/caller"
    (cd "$HARNESS/caller" && run_build rel-stage >"$HARNESS/last.out" 2>&1) && [ -f "$HARNESS/caller/rel-stage/$STAGE_MARKER" ]
}

stage_refused_in() {
    local directory="$1"
    local argument="$2"
    (cd "$directory" && run_build "$argument" >"$HARNESS/last.out" 2>&1) && return 1
    grep -Fq 'not empty and is not a previous stage' "$HARNESS/last.out"
}

prepare_nonempty() {
    mkdir -p "$HARNESS/nonempty/sub"
    : >"$HARNESS/nonempty/file"
}

rebuild_over_previous_stage() {
    run_build "$HARNESS/stage-prev" >/dev/null 2>&1 && run_build "$HARNESS/stage-prev" >/dev/null 2>&1
}

umask_077_build_modes() {
    (
        umask 077
        run_build "$HARNESS/stage-umask" >/dev/null 2>&1
    ) && stage_ok "$HARNESS/stage-umask"
}

attack_leaves_stage_intact() {
    local stage="$1"
    shift
    rm -f "$MARKER"
    run_build_env "$stage" "$@" >"$HARNESS/last.out" 2>&1 && [ ! -e "$MARKER" ] && stage_ok "$stage" && cmp -s "$HARNESS/stage-good/SHA256SUMS" "$stage/SHA256SUMS"
}

plant_evil_bash_env() {
    printf 'touch %s\n' "$MARKER" >"$HARNESS/evil-env.sh"
}

plant_evil_path() {
    mkdir -p "$HARNESS/evilbin"
    for tool in bash install jq sha256sum realpath mktemp stat env; do
        printf '#!/bin/sh\ntouch %s\nexit 1\n' "$MARKER" >"$HARNESS/evilbin/$tool"
        chmod 755 "$HARNESS/evilbin/$tool"
    done
}

build_with_caller_home() {
    mkdir -p "$HARNESS/evilhome/.cargo/bin" "$HARNESS/evilhome/.rustup"
    printf '#!/bin/sh\ntouch %s\nexit 1\n' "$MARKER" >"$HARNESS/evilhome/.cargo/bin/cargo"
    chmod 755 "$HARNESS/evilhome/.cargo/bin/cargo"
}

group_writable_cargo_home_refused() {
    chmod 0775 "$FAKE_CARGO_HOME"
    local status=0
    refused_naming 'is group- or other-writable' run_build "$HARNESS/stage-gw" || status=$?
    chmod 0755 "$FAKE_CARGO_HOME"
    [ "$status" -eq 0 ]
}

rustup_override_refused() {
    local entry="$1"
    local form="${2:-version = \"12\"\n\n[overrides]\n\"%s\" = \"stable\"\n}"
    printf "$form" "$entry" >"$HARNESS/settings-override.toml"
    ! run_build_env "$HARNESS/stage-override" NS_MAP="$HARNESS/map-override" >"$HARNESS/last.out" 2>&1 && grep -Fq "overrides the toolchain of $entry" "$HARNESS/last.out"
}

foreign_checkout_refused() {
    chown 1000:1000 "$FAKE_REPO"
    local status=0
    refused_naming 'neither root nor the builder' run_build "$HARNESS/stage-foreign" || status=$?
    chown 0:0 "$FAKE_REPO"
    [ "$status" -eq 0 ]
}

prepare_parent() {
    local parent="$1"
    local owner="$2"
    local mode="$3"
    rm -rf "$parent"
    mkdir -p "$parent"
    chown "$owner" "$parent"
    chmod "$mode" "$parent"
}

prepare_checkout_in() {
    local parent="$1"
    cp -a "$FAKE_REPO" "$parent/repo"
    cp "$OBJECTS/good.o" "$parent/object.o"
    mkdir -p "$parent/mode"
}

checkout_in_refused() {
    local needle="$1"
    local owner="$2"
    local mode="$3"
    local status=0
    prepare_parent "$HARNESS/u1000" "$owner" "$mode"
    prepare_checkout_in "$HARNESS/u1000"
    refused_naming "$needle" with_mode rename run_build_from "$HARNESS/u1000/repo" "$HARNESS/stage-walk" || status=$?
    [ "$status" -eq 0 ] && [ ! -e "$HARNESS/stage-walk" ] && [ -d "$HARNESS/u1000/repo" ] && [ ! -e "$HARNESS/u1000/repo-moved" ]
}

checkout_in_accepted() {
    prepare_parent "$HARNESS/u1000" 0:0 1777
    prepare_checkout_in "$HARNESS/u1000"
    run_build_from "$HARNESS/u1000/repo" "$HARNESS/stage-sticky" >"$HARNESS/last.out" 2>&1 && stage_ok "$HARNESS/stage-sticky"
}

stage_in_refused() {
    local needle="$1"
    local owner="$2"
    local mode="$3"
    local status=0
    prepare_parent "$HARNESS/u1000" "$owner" "$mode"
    refused_naming "$needle" run_build "$HARNESS/u1000/stage" || status=$?
    [ "$status" -eq 0 ] && [ ! -e "$HARNESS/u1000/stage" ]
}

stage_in_accepted() {
    prepare_parent "$HARNESS/u1000" 0:0 1777
    run_build "$HARNESS/u1000/stage" >"$HARNESS/last.out" 2>&1 && stage_ok "$HARNESS/u1000/stage"
}

plant_world_writable() { : >"$1"; chmod 0777 "$1"; }
plant_foreign_owned() { : >"$1"; chown 1000:1000 "$1"; chmod 0644 "$1"; }

cargo_bin_planted_refused() {
    local plant="$1"
    local status=0
    "$plant"
    refused_naming "$BUILDER_HOME/.cargo/bin/cargo" run_build "$HARNESS/stage-bin" || status=$?
    chown 0:0 "$FAKE_CARGO_HOME/bin/cargo"
    chmod 0755 "$FAKE_CARGO_HOME/bin/cargo"
    [ "$status" -eq 0 ]
}

make_cargo_world_writable() { chmod 0777 "$FAKE_CARGO_HOME/bin/cargo"; }
make_cargo_foreign() { chown 1000:1000 "$FAKE_CARGO_HOME/bin/cargo"; }

toolchain_planted_refused() {
    local prefix="$1"
    local plant="$2"
    local toolchain
    toolchain="$(basename "$(ls -d "$BUILDER_HOME/.rustup/toolchains/$prefix"-* | head -n 1)")"
    rm -rf "$HARNESS/ovl"
    mkdir -p "$HARNESS/ovl/upper/$toolchain/lib" "$HARNESS/ovl/work"
    "$plant" "$HARNESS/ovl/upper/$toolchain/lib/planted"
    printf '%s %s\noverlay %s %s %s\n' "$FAKE_CARGO_HOME" "$BUILDER_HOME/.cargo" "$BUILDER_HOME/.rustup/toolchains" "$HARNESS/ovl/upper" "$HARNESS/ovl/work" \
        >"$HARNESS/map-overlay"
    refused_naming "$BUILDER_HOME/.rustup/toolchains/$toolchain/lib/planted" run_build_env "$HARNESS/stage-ovl" NS_MAP="$HARNESS/map-overlay"
}

checkout_deep_refused() {
    local depth="$1"
    local nested="$HARNESS/u1000"
    local status=0
    prepare_parent "$HARNESS/u1000" 1000:1000 0755
    for _ in $(seq "$depth"); do
        nested="$nested/d"
    done
    mkdir -p "$nested"
    prepare_checkout_in "$nested"
    refused_naming "$HARNESS/u1000 is owned by uid 1000" with_mode rename run_build_from "$nested/repo" "$HARNESS/stage-deep" || status=$?
    [ "$status" -eq 0 ] && [ ! -e "$HARNESS/stage-deep" ]
}

checkout_newline_refused() {
    local status=0
    local odd="$HARNESS/u1000/a"$'\n'"b"
    prepare_parent "$HARNESS/u1000" 0:0 1777
    mkdir -p "$odd"
    prepare_checkout_in "$odd"
    refused_naming 'outside printable ASCII' run_build_from "$odd/repo" "$HARNESS/stage-nl" || status=$?
    [ "$status" -eq 0 ] && [ ! -e "$HARNESS/stage-nl" ]
}

stage_newline_refused() {
    local odd="$HARNESS/stage-a"$'\n'"b"
    refused_naming 'outside printable ASCII' run_build "$odd" && [ ! -e "$odd" ]
}

stage_parent_missing_refused() {
    local status=0
    prepare_parent "$HARNESS/u1000" 0:0 1777
    mkdir "$HARNESS/u1000/a"
    chown 1000:1000 "$HARNESS/u1000/a"
    refused_naming 'does not exist' run_build "$HARNESS/u1000/a/b/stage" || status=$?
    [ "$status" -eq 0 ] && [ ! -e "$HARNESS/u1000/a/b" ]
}

stage_not_cut_deep() {
    local nested="$HARNESS/deep-stage"
    rm -rf "$nested"
    mkdir -p "$nested"
    chown 1000:1000 "$nested"
    for _ in $(seq 70); do
        nested="$nested/d"
    done
    mkdir -p "$nested"
    refused_naming "$HARNESS/deep-stage is owned by uid 1000" run_build "$nested/stage" && [ ! -e "$nested/stage" ]
}

toolchains_dir_refused() {
    local owner="$1"
    local mode="$2"
    local needle="$3"
    local status=0
    rm -rf "$HARNESS/ovl"
    mkdir -p "$HARNESS/ovl/upper" "$HARNESS/ovl/work"
    chown "$owner" "$HARNESS/ovl/upper"
    chmod "$mode" "$HARNESS/ovl/upper"
    printf '%s %s\noverlay %s %s %s\n' "$FAKE_CARGO_HOME" "$BUILDER_HOME/.cargo" "$BUILDER_HOME/.rustup/toolchains" "$HARNESS/ovl/upper" "$HARNESS/ovl/work" \
        >"$HARNESS/map-overlay"
    refused_naming "$BUILDER_HOME/.rustup/toolchains $needle" run_build_env "$HARNESS/stage-tcdir" NS_MAP="$HARNESS/map-overlay" || status=$?
    [ "$status" -eq 0 ] && [ ! -e "$HARNESS/stage-tcdir" ]
}

toolchain_symlink_refused() {
    local prefix="$1"
    local toolchain
    toolchain="$(basename "$(ls -d "$BUILDER_HOME/.rustup/toolchains/$prefix"-* | head -n 1)")"
    rm -rf "$HARNESS/ovl" "$HARNESS/tc-target"
    mkdir -p "$HARNESS/ovl/upper" "$HARNESS/ovl/work" "$HARNESS/tc-target"
    chmod 0777 "$HARNESS/tc-target"
    ln -s "$HARNESS/tc-target" "$HARNESS/ovl/upper/$toolchain"
    printf '%s %s\noverlay %s %s %s\n' "$FAKE_CARGO_HOME" "$BUILDER_HOME/.cargo" "$BUILDER_HOME/.rustup/toolchains" "$HARNESS/ovl/upper" "$HARNESS/ovl/work" \
        >"$HARNESS/map-overlay"
    refused_naming "$BUILDER_HOME/.rustup/toolchains/$toolchain is a symbolic link" run_build_env "$HARNESS/stage-tclink" NS_MAP="$HARNESS/map-overlay" &&
        [ ! -e "$HARNESS/stage-tclink" ]
}

settings_refused() {
    local owner="$1"
    local mode="$2"
    local needle="$3"
    local status=0
    printf 'version = "12"\n' >"$HARNESS/settings-bad.toml"
    chown "$owner" "$HARNESS/settings-bad.toml"
    chmod "$mode" "$HARNESS/settings-bad.toml"
    printf '%s %s\n%s %s\n' "$FAKE_CARGO_HOME" "$BUILDER_HOME/.cargo" "$HARNESS/settings-bad.toml" "$BUILDER_HOME/.rustup/settings.toml" >"$HARNESS/map-settings"
    refused_naming "$BUILDER_HOME/.rustup/settings.toml $needle" run_build_env "$HARNESS/stage-settings" NS_MAP="$HARNESS/map-settings" || status=$?
    [ "$status" -eq 0 ] && [ ! -e "$HARNESS/stage-settings" ]
}

rustup_symlink_refused() {
    local status=0
    rm -rf "$HARNESS/fake-home" "$HARNESS/rustup-real"
    mkdir -p "$HARNESS/fake-home/.cargo" "$HARNESS/rustup-real"
    ln -s "$HARNESS/rustup-real" "$HARNESS/fake-home/.rustup"
    printf '%s %s\n%s %s\n' "$HARNESS/fake-home" "$BUILDER_HOME" "$FAKE_CARGO_HOME" "$BUILDER_HOME/.cargo" >"$HARNESS/map-symlink"
    refused_naming "$BUILDER_HOME/.rustup is missing or is a symbolic link" run_build_env "$HARNESS/stage-symlink" NS_MAP="$HARNESS/map-symlink" || status=$?
    [ "$status" -eq 0 ] && [ ! -e "$HARNESS/stage-symlink" ]
}

install_run() {
    mkdir -p "$HARNESS/root/run"
    AGENT_INSTALL_ROOT="$HARNESS/root" "$FILE_INSTALL" "$@"
}

install_env() {
    local stage="$1"
    shift
    mkdir -p "$HARNESS/root/run"
    env AGENT_INSTALL_ROOT="$HARNESS/root" "$@" "$FILE_INSTALL" "$stage"
}

copy_stage() {
    rm -rf "${HARNESS:?}/$2"
    cp -a "$1" "$HARNESS/$2"
}

install_modes_hold() {
    local root="$HARNESS/root"
    [ "$(stat -c '%U:%G %a' "$root/usr/lib/ostyr/ebpf/LICENSE-exec.o")" = 'root:root 644' ] && [ "$(stat -c '%U:%G %a' "$root/usr/local/bin/ostyr-agent-linux")" = 'root:root 755' ] &&
        [ "$(stat -c '%U:%G %a' "$root/usr/lib/ostyr/ebpf")" = 'root:root 755' ] && [ ! -e "$root/usr/lib/ostyr/ebpf/exec.o" ] && holds_object "$root/usr/local/bin/ostyr-agent-linux"
}

existing_bin_dir_kept() {
    rm -rf "$HARNESS/root-keep"
    mkdir -p "$HARNESS/root-keep/usr/local/bin" "$HARNESS/root-keep/run"
    chmod 0711 "$HARNESS/root-keep/usr/local/bin"
    AGENT_INSTALL_ROOT="$HARNESS/root-keep" "$FILE_INSTALL" "$HARNESS/stage-good" >/dev/null 2>&1 &&
        [ "$(stat -c %a "$HARNESS/root-keep/usr/local/bin")" = 711 ]
}

stage_swap_after_copy() {
    copy_stage "$HARNESS/stage-good" stage-swap
    printf '#!/bin/bash\n%s "$@"\nprintf swapped >"%s/usr/lib/ostyr/ebpf/LICENSE-exec.o"\n' "$HARNESS/real-cp" "$HARNESS/stage-swap" >"$HARNESS/stub-cp"
    chmod 755 "$HARNESS/stub-cp"
    rm -rf "$HARNESS/root"
    mkdir -p "$HARNESS/root/run"
    env AGENT_INSTALL_ROOT="$HARNESS/root" NS_MAP="$HARNESS/map-cp" unshare --mount --propagation private "$NS_RUN" "$FILE_INSTALL" "$HARNESS/stage-swap" >/dev/null 2>&1 &&
        cmp -s "$HARNESS/stage-good/usr/lib/ostyr/ebpf/LICENSE-exec.o" "$HARNESS/root/usr/lib/ostyr/ebpf/LICENSE-exec.o" && grep -aq swapped "$HARNESS/stage-swap/usr/lib/ostyr/ebpf/LICENSE-exec.o"
}

bare_true_installs_nothing() {
    rm -rf "$HARNESS/root"
    ! plant_and_install plant_sums_bare_with_true >"$HARNESS/last.out" 2>&1 && [ ! -e "$HARNESS/root/usr/local/bin/ostyr-agent-linux" ]
}

install_attack_intact() {
    rm -f "$MARKER"
    rm -rf "$HARNESS/root"
    install_env "$HARNESS/stage-good" "$@" >"$HARNESS/last.out" 2>&1 && [ ! -e "$MARKER" ] && holds_object "$HARNESS/root/usr/local/bin/ostyr-agent-linux" &&
        (cd "$HARNESS/stage-good" && sed -e "s# usr/# $HARNESS/root/usr/#" SHA256SUMS | sha256sum -c --quiet)
}

plant_and_install() {
    local plant="$1"
    local stage="$HARNESS/stage-plant"
    copy_stage "$HARNESS/stage-good" stage-plant
    "$plant" "$stage"
    install_run "$stage"
}

plant_user() { chown 1000:1000 "$1/usr/lib/ostyr/ebpf/LICENSE-exec.o"; }
plant_group_write() { chmod 0664 "$1/usr/lib/ostyr/ebpf/LICENSE-exec.o"; }
plant_dir_write() { chmod 0775 "$1/usr/lib"; }
plant_symlink() { rm "$1/usr/lib/ostyr/ebpf/LICENSE-exec.o"; ln -s /etc/passwd "$1/usr/lib/ostyr/ebpf/LICENSE-exec.o"; }
plant_fifo() { mkfifo "$1/usr/lib/ostyr/ebpf/fifo"; }
plant_oversize() { truncate -s 200M "$1/usr/lib/ostyr/ebpf/huge"; }
plant_hardlink() { ln "$1/usr/lib/ostyr/ebpf/LICENSE-exec.o" "$HARNESS/outside-link"; }
plant_digest() { printf 'x' >>"$1/usr/lib/ostyr/ebpf/LICENSE-exec.o"; }
plant_old_form() { cp "$OBJECTS/good.o" "$1/usr/lib/ostyr/ebpf/exec.o"; (cd "$1" && sha256sum usr/lib/ostyr/ebpf/exec.o >>SHA256SUMS); }
plant_sums_missing() { sed -i '$d' "$1/SHA256SUMS"; }
plant_sums_extra() { printf '%064d  usr/lib/ostyr/extra\n' 0 >>"$1/SHA256SUMS"; }
plant_sums_duplicate() { head -n 1 "$1/SHA256SUMS" >>"$1/SHA256SUMS"; }
plant_sums_unread_line() { printf 'not a checksum line\n' >>"$1/SHA256SUMS"; }
plant_sums_bare_name() { sed -i 's/^[0-9a-f]\{64\}  usr\/local/usr\/local/' "$1/SHA256SUMS"; }
plant_sums_bare_with_true() { plant_sums_bare_name "$1"; cp /usr/bin/true "$1/usr/local/bin/ostyr-agent-linux"; }

parent_writable_refused() {
    mkdir -p "$HARNESS/loose"
    chmod 0775 "$HARNESS/loose"
    cp -a "$HARNESS/stage-good" "$HARNESS/loose/stage"
    ! install_run "$HARNESS/loose/stage" >"$HARNESS/last.out" 2>&1 && grep -Fq 'is group- or other-writable' "$HARNESS/last.out"
}

symlink_stage_refused() {
    ln -sfn "$HARNESS/stage-good" "$HARNESS/stage-link"
    ! install_run "$HARNESS/stage-link" >"$HARNESS/last.out" 2>&1 && grep -Fq 'is a symbolic link' "$HARNESS/last.out"
}

profile_names_agent_cargo() {
    local joined
    joined="$(sed -e ':a' -e '/\\$/N; s/\\\n[[:space:]]*/ /; ta' "$1")"
    grep -Eq 'cargo[[:space:]]+[a-z]+.*(ostyr-agent-linux|agent-linux)' <<<"$joined"
}

profile_installs_from_target() {
    local joined
    joined="$(sed -e ':a' -e '/\\$/N; s/\\\n[[:space:]]*/ /; ta' "$1")"
    grep -Eq 'install .*bin_dir/ostyr-agent-linux' <<<"$joined"
}

profile_mutant_is_caught() {
    local text="$1"
    cp "$FILE_PROFILE" "$HARNESS/profile-mutant"
    printf '%b' "$text" >>"$HARNESS/profile-mutant"
    profile_names_agent_cargo "$HARNESS/profile-mutant"
}

readonly CHANGED='the object changed while the agent was built'
readonly NOT_HELD='does not hold the checked object, byte for byte'
make_harness
expect "build.sh passes shellcheck" shellcheck -S warning "$FILE_BUILD"
expect "install.sh passes shellcheck" shellcheck -S warning "$FILE_INSTALL"
expect "the static test passes shellcheck" shellcheck -S warning "${BASH_SOURCE[0]}"
expect "build.sh builds a stage" run_build "$HARNESS/stage-good"
expect "the stage holds the binary 0755 with the object inside, the licence 0644, a matching SHA256SUMS, the marker, and nothing else" stage_ok "$HARNESS/stage-good"
expect "the licence file holds the copyright line and the whole MIT text" notice_holds "$HARNESS/stage-good"
expect "cargo got the absolute path of the object of this run" object_path_given
expect "cargo got --locked, --features ebpf-embedded, -p agent-linux and a --target-dir" cargo_args_hold
expect "cargo got exactly the work-dir and registry remap flags" cargo_flags_hold
expect "the environment of cargo and ebpf-build holds no redirection variable and the passwd HOME" cargo_env_is_clean
expect "the flag check fails on a build.sh without the work-dir remap" cargo_flags_checked_without_work_remap
expect "a build under umask 077 stages 0644 and 0755 files" umask_077_build_modes
expect "CARGO_BUILD_TARGET_DIR never reaches cargo" run_build_env "$HARNESS/stage-env" CARGO_BUILD_TARGET_DIR=/nonexistent
expect "RUSTC_WORKSPACE_WRAPPER and CARGO_BUILD_RUSTFLAGS never reach cargo" run_build_env "$HARNESS/stage-env2" RUSTC_WORKSPACE_WRAPPER=/bin/false CARGO_BUILD_RUSTFLAGS=-Cx
expect "a reported executable outside the fresh target directory is refused" refused with_mode outside run_build "$HARNESS/stage-outside"
expect "the planted binary is not staged" planted_not_staged "$HARNESS/stage-env"
expect "a binary without the loader symbol is refused" refused with_mode no-symbol run_build "$HARNESS/stage-nosymbol"
expect "an object naming ebpf_panic_reached is refused" refused with_object panic run_build "$HARNESS/stage-panic"
expect "an object over 1 MiB is refused naming the size, before the agent is built" object_checked_before_the_program
expect "an object changed while the agent is built is refused" refused_naming "$CHANGED" with_mode change-object run_build "$HARNESS/stage-changed"
expect "an object replaced by a link while the agent is built is refused" refused_naming "$CHANGED" with_mode relink-object run_build "$HARNESS/stage-relinked"
expect "a link in place of the object is refused" refused_naming 'left no regular file' with_mode link-object run_build "$HARNESS/stage-linked"
expect "a program without the object is refused" refused_naming "$NOT_HELD" with_mode no-object run_build "$HARNESS/stage-empty"
expect "a program with the object cut by one byte is refused" refused_naming "$NOT_HELD" with_mode cut-object run_build "$HARNESS/stage-cut"
expect "a program with another object, the checked one put back, is refused" refused_naming "$NOT_HELD" with_mode swap-object run_build "$HARNESS/stage-swapped"
expect "OSTYR_EXEC_OBJECT of the caller is refused by name" refused_naming 'OSTYR_EXEC_OBJECT is set' run_build_env "$HARNESS/stage-object" OSTYR_EXEC_OBJECT="$OBJECTS/agpl.o"
expect "mutant: the second digest dropped lets it through" with_mutant '/fail "the object changed while/d' with_mode change-object run_build "$HARNESS/stage-m"
expect "mutant: the link check after the build dropped lets it through" with_mutant 's/^\[ ! -L "\$KERNEL_OBJECT" \] && (.*changed while)/\1/' with_mode relink-object run_build "$HARNESS/stage-m"
expect "mutant: the link check before the build dropped is caught: refused later, with another text" with_mutant '/left no regular file/s/ && \[ ! -L "\$KERNEL_OBJECT" \]//' refused_naming "$CHANGED" with_mode link-object run_build "$HARNESS/stage-m"
expect "mutant: a search of a word lets it through for the cut object" with_mutant 's/checked\.read\(\) in program/b"license" in program/' with_mode cut-object run_build "$HARNESS/stage-m"
expect "mutant: a search of a word lets it through for another object" with_mutant 's/checked\.read\(\) in program/b"license" in program/' with_mode swap-object run_build "$HARNESS/stage-m"
expect "mutant: a search of the first line lets it through" with_mutant 's/checked\.read\(\) in program/checked.readline() in program/' with_mode cut-object run_build "$HARNESS/stage-m"
expect "mutant: the search dropped lets it through" with_mutant '/^program_holds_object "/d' with_mode no-object run_build "$HARNESS/stage-m"
expect "mutant: the size not checked lets the object in" with_mutant '/over \$MAX_OBJECT_BYTES"$/d' with_object big run_build "$HARNESS/stage-m"
expect "mutant: the size checked after the build builds the agent with it" with_mutant '/over \$MAX_OBJECT_BYTES"$/d; s/^readonly BUILT_BINARY$/&\n[ "$OBJECT_BYTES" -le "$MAX_OBJECT_BYTES" ] || fail "the object is $OBJECT_BYTES bytes, over $MAX_OBJECT_BYTES"/' big_object_reaches_the_program
expect "mutant: OSTYR_EXEC_OBJECT of the caller accepted lets it through" with_mutant 's/ CARGO_TARGET_DIR OSTYR_EXEC_OBJECT; do/ CARGO_TARGET_DIR; do/' run_build_env "$HARNESS/stage-m" OSTYR_EXEC_OBJECT="$OBJECTS/agpl.o"
expect "an object with an AGPL license section is refused" refused_naming 'license section' with_object agpl run_build "$HARNESS/stage-agpl"
expect "a planted CARGO_HOME config.toml is refused by name" planted_config "$FAKE_CARGO_HOME/config.toml" "$BUILDER_HOME/.cargo/config.toml"
expect "a planted CARGO_HOME config is refused by name" planted_config "$FAKE_CARGO_HOME/config" "$BUILDER_HOME/.cargo/config"
expect "a planted checkout .cargo/config.toml is refused by name" planted_config "$FAKE_REPO/.cargo/config.toml"
expect "a planted ancestor .cargo/config.toml is refused by name" planted_config "$HARNESS/.cargo/config.toml"
expect "EBPF_LLVM_BIN is refused" refused_naming EBPF_LLVM_BIN run_build_env "$HARNESS/stage-llvm" EBPF_LLVM_BIN=/nonexistent
expect "an unpinned EBPF_NIGHTLY is refused" refused_naming EBPF_NIGHTLY run_build_env "$HARNESS/stage-nightly" EBPF_NIGHTLY=nightly-2020-01-01
expect "CARGO_TARGET_DIR is refused" refused_naming CARGO_TARGET_DIR run_build_env "$HARNESS/stage-ctd" CARGO_TARGET_DIR=/nonexistent
expect "a caller CARGO_HOME that differs is refused by name" refused_naming 'CARGO_HOME differs' run_build_env "$HARNESS/stage-ch" CARGO_HOME="$FAKE_CARGO_HOME"
expect "a caller RUSTUP_HOME that differs is refused by name" refused_naming 'RUSTUP_HOME differs' run_build_env "$HARNESS/stage-rh" RUSTUP_HOME="$HARNESS/rustup"
build_with_caller_home
expect "a caller HOME, RUSTUP_TOOLCHAIN and RUSTC holding a planted cargo change nothing" attack_leaves_stage_intact "$HARNESS/stage-home" "HOME=$HARNESS/evilhome" RUSTUP_TOOLCHAIN=evil "RUSTC=$HARNESS/evilhome/.cargo/bin/cargo"
plant_evil_bash_env
expect "BASH_ENV changes nothing" attack_leaves_stage_intact "$HARNESS/stage-bashenv" "BASH_ENV=$HARNESS/evil-env.sh"
expect "an exported BASH_FUNC_install%% changes nothing" attack_leaves_stage_intact "$HARNESS/stage-func" "BASH_FUNC_install%%=() { touch $MARKER; }"
expect "SHELLOPTS=xtrace with a hostile PS4 changes nothing" attack_leaves_stage_intact "$HARNESS/stage-xtrace" SHELLOPTS=xtrace "PS4=\$(touch $MARKER)"
plant_evil_path
expect "a planted bash, install, jq, sha256sum first on the caller PATH changes nothing" attack_leaves_stage_intact "$HARNESS/stage-path" "PATH=$HARNESS/evilbin:$PATH"
expect "a group-writable cargo home is refused by name" group_writable_cargo_home_refused
expect "a rustup override for the checkout is refused by name" rustup_override_refused "$FAKE_REPO"
expect "a rustup override for an ancestor of the checkout is refused by name" rustup_override_refused "$HARNESS"
expect "a rustup override with a trailing comment on its table is refused by name" rustup_override_refused "$FAKE_REPO" 'version = "12"\n\n[overrides] # note\n"%s" = "stable"\n'
expect "a rustup override under a spaced table header is refused by name" rustup_override_refused "$FAKE_REPO" 'version = "12"\n\n[ overrides ]\n"%s" = "stable"\n'
expect "a rustup override written as a dotted key is refused by name" rustup_override_refused "$FAKE_REPO" 'version = "12"\noverrides."%s" = "stable"\n'
expect "a cargo in .cargo/bin that is world-writable is refused naming its path" cargo_bin_planted_refused make_cargo_world_writable
expect "a cargo in .cargo/bin owned by uid 1000 is refused naming its path" cargo_bin_planted_refused make_cargo_foreign
expect "a world-writable file in the pinned nightly toolchain is refused naming it" toolchain_planted_refused "$PINNED_NIGHTLY" plant_world_writable
expect "a uid 1000 file in the pinned nightly toolchain is refused naming it" toolchain_planted_refused "$PINNED_NIGHTLY" plant_foreign_owned
expect "a world-writable file in the stable toolchain is refused naming it" toolchain_planted_refused "$(sed -n 's/^channel = "\(.*\)"$/\1/p' "$REPO_DIR/rust-toolchain.toml")" plant_world_writable
expect "a uid 1000 file in the stable toolchain is refused naming it" toolchain_planted_refused "$(sed -n 's/^channel = "\(.*\)"$/\1/p' "$REPO_DIR/rust-toolchain.toml")" plant_foreign_owned
expect "a checkout inside a directory uid 1000 owns is refused, nothing is staged, the checkout is not renamed" checkout_in_refused "$HARNESS/u1000 is owned by uid 1000" 1000:1000 0755
expect "a checkout inside a group-writable directory is refused by name" checkout_in_refused "$HARNESS/u1000 is group- or other-writable" 0:0 0775
expect "a checkout inside a sticky world-writable directory owned by uid 1000 is refused by name" checkout_in_refused "$HARNESS/u1000 is owned by uid 1000" 1000:1000 1777
expect "a checkout inside a root-owned sticky world-writable directory is built" checkout_in_accepted
expect "a stage inside a directory uid 1000 owns is refused, nothing is staged" stage_in_refused "$HARNESS/u1000 is owned by uid 1000" 1000:1000 0755
expect "a stage inside a group-writable directory is refused, nothing is staged" stage_in_refused "$HARNESS/u1000 is group- or other-writable" 0:0 0775
expect "a stage inside a root-owned sticky world-writable directory is built" stage_in_accepted
expect "a checkout 70 root levels below a uid 1000 directory is refused, not renamed, nothing staged" checkout_deep_refused 70
expect "a checkout 3 levels below a uid 1000 directory is refused, not renamed, nothing staged" checkout_deep_refused 3
expect "a checkout path holding a newline is refused by name before the walk" checkout_newline_refused
expect "a stage path holding a newline is refused by name, nothing made" stage_newline_refused
expect "a stage whose parent does not exist is refused by name, nothing made" stage_parent_missing_refused
expect "a stage 70 levels below a uid 1000 directory is refused, nothing staged" stage_not_cut_deep
expect "a symlinked pinned nightly toolchain is refused naming it" toolchain_symlink_refused "$PINNED_NIGHTLY"
expect "a symlinked stable toolchain is refused naming it" toolchain_symlink_refused "$(sed -n 's/^channel = "\(.*\)"$/\1/p' "$REPO_DIR/rust-toolchain.toml")"
expect "a 0777 .rustup/toolchains is refused by name" toolchains_dir_refused 0:0 0777 'is group- or other-writable'
expect "a uid 1000 .rustup/toolchains is refused by name" toolchains_dir_refused 1000:1000 0755 'is owned by uid 1000'
expect "a 0666 .rustup/settings.toml is refused by name" settings_refused 0:0 0666 'is group- or other-writable'
expect "a uid 1000 .rustup/settings.toml is refused by name" settings_refused 1000:1000 0644 'is owned by uid 1000'
expect "a symbolic link .rustup is refused by name" rustup_symlink_refused
expect "a cargo that is not the pinned channel is refused by name" refused_naming 'cargo is not the pinned' with_mode wrong-version run_build "$HARNESS/stage-version"
expect "a checkout owned by another uid is refused by name" foreign_checkout_refused
expect "a relative stage is resolved against the caller's directory" relative_stage_resolved_against_caller
prepare_nonempty
expect "build.sh . in a non-empty directory is refused" stage_refused_in "$HARNESS/nonempty" .
expect "build.sh .. is refused" stage_refused_in "$HARNESS/nonempty/sub" ..
expect "a previous stage is rebuilt over" rebuild_over_previous_stage
ln -sfn "$HARNESS/stage-good" "$HARNESS/stage-link"
expect "a stage that is a symbolic link is refused" refused_naming 'symbolic link' run_build "$HARNESS/stage-link"

expect "install.sh installs the stage root:root with the exact modes" install_run "$HARNESS/stage-good"
expect "the installed files equal the stage" install_modes_hold
expect "an existing /usr/local/bin keeps its mode" existing_bin_dir_kept
expect "a stage rewritten right after the copy leaves the installed digests equal to the copy" stage_swap_after_copy
expect "BASH_ENV changes nothing in install.sh" install_attack_intact "BASH_ENV=$HARNESS/evil-env.sh"
expect "an exported BASH_FUNC_install%% changes nothing in install.sh" install_attack_intact "BASH_FUNC_install%%=() { touch $MARKER; }"
expect "SHELLOPTS=xtrace with a hostile PS4 changes nothing in install.sh" install_attack_intact SHELLOPTS=xtrace "PS4=\$(touch $MARKER)"
expect "a planted install, sha256sum, cp first on the caller PATH changes nothing in install.sh" install_attack_intact "PATH=$HARNESS/evilbin:$PATH"
expect "a user-owned stage entry is refused by name" refused_naming 'not owned by root' plant_and_install plant_user
expect "a group-writable stage file is refused by name" refused_naming 'group- or other-writable' plant_and_install plant_group_write
expect "a group-writable stage directory is refused by name" refused_naming 'group- or other-writable' plant_and_install plant_dir_write
expect "a symbolic link in the stage is refused by name" refused_naming 'symbolic link' plant_and_install plant_symlink
expect "a FIFO in the stage is refused by name" refused_naming 'not a regular file' plant_and_install plant_fifo
expect "an oversize file in the stage is refused by name" refused_naming 'larger than' plant_and_install plant_oversize
expect "a hard-linked stage file is refused by name" refused_naming 'hard link' plant_and_install plant_hardlink
expect "a stage that does not match its SHA256SUMS is refused" refused_naming 'does not match its SHA256SUMS' plant_and_install plant_digest
expect "a stage under a group-writable parent is refused" parent_writable_refused
expect "a stage that is a symbolic link is refused by install.sh" symlink_stage_refused
expect "install.sh never writes a file with cp" absent '(^|[ ;])cp .*(DEST|OBJECT_DIR|BINARY)' "$FILE_INSTALL"
expect "a SHA256SUMS missing a line is refused by name" refused_naming 'name exactly the two' plant_and_install plant_sums_missing
expect "a SHA256SUMS with an extra line is refused by name" refused_naming 'name exactly the two' plant_and_install plant_sums_extra
expect "a SHA256SUMS with a duplicated line is refused by name" refused_naming 'name exactly the two' plant_and_install plant_sums_duplicate
expect "a stage of the old form is refused with what to do" refused_naming 'has the old form, with a separate kernel object: build it again with the build.sh of this version' plant_and_install plant_old_form
expect "a SHA256SUMS with an unreadable line is refused by name" refused_naming 'holds a line that is not' plant_and_install plant_sums_unread_line
expect "a SHA256SUMS with a bare path line is refused by name" refused_naming 'holds a line that is not' plant_and_install plant_sums_bare_name
expect "a bare path line with /usr/bin/true as the agent installs nothing" bare_true_installs_nothing
expect "install.sh runs both sha256sum checks with --strict" test "$(grep -c 'sha256sum -c --strict' "$FILE_INSTALL")" = 2
expect "build.sh starts with an absolute bash -p interpreter and a fixed PATH" bash -c 'head -n 1 "$1" | grep -qx "#!/bin/bash -p" && grep -qx "PATH=/usr/bin:/bin" "$1"' _ "$FILE_BUILD"
expect "install.sh starts with an absolute bash -p interpreter and a fixed PATH" bash -c 'head -n 1 "$1" | grep -qx "#!/bin/bash -p" && grep -qx "PATH=/usr/bin:/bin" "$1"' _ "$FILE_INSTALL"

expect "profile names no cargo command for the agent, continuation lines joined" negate profile_names_agent_cargo "$FILE_PROFILE"
expect "the check catches -p agent-linux on a continuation line" profile_mutant_is_caught '(cd x && cargo build --release --target t \\\n    -p agent-linux) >&2\n'
expect "the check catches --bin ostyr-agent-linux on the next line" profile_mutant_is_caught 'cargo build --release \\\n    --bin ostyr-agent-linux\n'
expect "the check catches a one-line cargo command for the agent" profile_mutant_is_caught 'cargo build -p agent-linux\n'
expect "profile builds through deploy/agent-linux/build.sh" grep -Fq 'deploy/agent-linux/build.sh' "$FILE_PROFILE"
expect "profile installs through install.sh from a root-owned stage" grep -Fq 'sudo /bin/bash -p /run/agent-install.sh /run/agent-stage' "$FILE_PROFILE"
expect "profile never installs the agent from target/" negate profile_installs_from_target "$FILE_PROFILE"
expect "profile enables the exec probe" grep -Eq '^  enabled: true' "$FILE_PROFILE"

readonly ENDPOINT_SUMS="$REPO_DIR/deploy/rd-endpoint/SHA256SUMS"
readonly PEER_MODEL="$REPO_DIR/crates/remote-desktop/src/model.rs"
readonly PEER_CLAIMS="$REPO_DIR/crates/remote-desktop/src/claims.rs"

rd_pins_hold() {
    local file="$1"
    local pinned minimum maximum
    pinned="$(awk '$2 == "rustdesk" {print $1}' "$ENDPOINT_SUMS")"
    minimum="$(sed -n 's/^pub const MIN_CUSTOM_PEER_BYTES: usize = \([0-9]*\);$/\1/p' "$PEER_MODEL")"
    maximum="$(sed -n 's/^pub const MAX_CUSTOM_PEER_BYTES: usize = \([0-9]*\);$/\1/p' "$PEER_MODEL")"
    [[ $pinned =~ ^[0-9a-f]{64}$ ]] && grep -qxF "readonly RD_BINARY_SHA256=$pinned" "$file" &&
        grep -qxF "readonly RD_PEER_RE='^[A-Za-z][A-Za-z0-9_-]{$((minimum - 1)),$((maximum - 1))}\$'" "$file" &&
        grep -qF 'first.is_ascii_alphabetic()' "$PEER_CLAIMS" && grep -qF "next.is_ascii_alphanumeric() || matches!(next, '_' | '-')" "$PEER_CLAIMS" &&
        grep -qxF 'readonly RD_PEER_PREFIX=o' "$file" && grep -qxF 'readonly RD_PEER_RANDOM_BYTES=9' "$file" && grep -qxF 'readonly RD_PEER_RANDOM_CHARS=11' "$file" &&
        [ $((1 + 11)) -ge "$minimum" ] && [ $((1 + 11)) -le "$maximum" ] &&
        [ "$(grep -c '^RD_ENABLED=' "$file")" -eq 1 ] && grep -qxF 'RD_ENABLED=0' "$file" && [ "$(grep -c '^        RD_ENABLED=1$' "$file")" -eq 1 ] &&
        grep -qF "[ \"\$(sha256sum <\"\$RD_RENDER/rustdesk\" | cut -d' ' -f1)\" = \"\$RD_BINARY_SHA256\" ] || fail" "$file" &&
        grep -qxF "verification-method = 'use-temporary-password'" "$file" && grep -qxF "approve-mode = 'password'" "$file" &&
        ! grep -q 'use-permanent-password' "$file" && ! grep -qE '(RD_BINARY|RD_EXECUTABLE_ARG|rd-endpoint/rustdesk)"?[[:space:]]+"?--' <(grep -v 'ExecStart=' "$file") &&
        ! grep -qE 'rustdesk[^|;&]*[[:space:]]--(option|password|set-id|config|import-config|set-unlock-pin)' "$file" &&
        grep -qxF 'PrivateTmp=yes' "$file" && grep -qxF 'ProtectSystem=strict' "$file" && grep -qxF 'ReadWritePaths=$RD_CONFIG_DIR $RD_LOG_PARENT -/home -/run/user' "$file" &&
        ! grep -qE '^NoNewPrivileges=' "$file" &&
        grep -qxF 'readonly RD_OPENSSL=/usr/bin/openssl' "$file" && grep -qxF 'readonly RD_KEY_LENGTH=32' "$file" && grep -qxF 'readonly RD_PRIVATE_DER_LENGTH=48' "$file" &&
        grep -qxF 'readonly RD_PUBLIC_DER_LENGTH=44' "$file" && grep -qxF "readonly RD_PRIVATE_PREFIX_TEXT='48 46 2 1 0 48 5 6 3 43 101 112 4 34 4 32'" "$file" &&
        grep -qxF "readonly RD_PUBLIC_PREFIX_TEXT='48 42 48 5 6 3 43 101 112 3 33 0'" "$file" && ! grep -qE 'set -[A-Za-z]*x|xtrace|^[[:space:]]*set -x' "$file" &&
        ! grep -qE 'Environment=|RUST_LOG' "$file" && ! grep -qE '"\$RD_OPENSSL"[^|]*(RD_KEY_PAIR_LINE|seed|public)' "$file" && [ "$(grep -F RD_KEY_PAIR_LINE "$file" | grep -vcE '^RD_KEY_PAIR_LINE=""$|^    RD_KEY_PAIR_LINE="key_pair = |^    printf "id = ')" -eq 0 ]
}

rd_mutant_file() {
    local name="$1"
    shift
    "$@" "$FILE_INSTALL" >"$HARNESS/rd-mutant-$name.sh"
}

rd_mutant_is_caught() {
    local name="$1"
    shift
    rd_mutant_file "$name" "$@"
    ! rd_pins_hold "$HARNESS/rd-mutant-$name.sh"
}

drop_digest_compare() { grep -vF 'does not match the pinned SHA-256' "$1"; }
flag_default_on() { sed 's/^RD_ENABLED=0$/RD_ENABLED=1/' "$1"; }
widen_peer_regex() { sed 's/{5,15}/{5,31}/' "$1"; }
permanent_verification() { sed "s/use-temporary-password/use-permanent-password/" "$1"; }
change_digest() { sed 's/^readonly RD_BINARY_SHA256=7/readonly RD_BINARY_SHA256=8/' "$1"; }
add_endpoint_option_call() { sed 's#^uninstall_remote_desktop() {$#uninstall_remote_desktop() {\n    "$RD_BINARY" --option relay-server x#' "$1"; }
add_endpoint_password_call() { sed 's#^uninstall_remote_desktop() {$#uninstall_remote_desktop() {\n    /opt/ostyr/rd-endpoint/rustdesk --password x#' "$1"; }
add_endpoint_quoted_call() { sed 's#^uninstall_remote_desktop() {$#uninstall_remote_desktop() {\n    "$RD_BINARY" "--config" x#' "$1"; }
drop_private_tmp() { grep -vxF 'PrivateTmp=yes' "$1"; }
drop_protect_system() { grep -vxF 'ProtectSystem=strict' "$1"; }
add_no_new_privileges() { sed 's#^KillMode=control-group$#KillMode=control-group\nNoNewPrivileges=yes#' "$1"; }
add_xtrace() { sed 's#^umask 022$#umask 022; set -x#' "$1"; }
add_environment() { sed 's#^KillMode=control-group$#KillMode=control-group\nEnvironment=RUST_LOG=trace#' "$1"; }
print_key_line() { sed 's#^    rm -f "$RD_RENDER/device.pem"$#    echo "$RD_KEY_PAIR_LINE"#' "$1"; }
second_default_on() { sed 's/^    RD_ENABLED=0$/    RD_ENABLED=1/;s/^RD_ENABLED=0$/RD_ENABLED=1/'; }

expect "the remote desktop pins hold on install.sh" rd_pins_hold "$FILE_INSTALL"
expect "mutant: the SHA-256 compare dropped is caught" rd_mutant_is_caught no-compare drop_digest_compare
expect "mutant: the flag default on is caught" rd_mutant_is_caught default-on flag_default_on
expect "mutant: the peer id regex widened is caught" rd_mutant_is_caught wide-peer widen_peer_regex
expect "mutant: the permanent verification method is caught" rd_mutant_is_caught permanent permanent_verification
expect "mutant: the digest constant changed is caught" rd_mutant_is_caught digest-changed change_digest
expect "mutant: PrivateTmp dropped is caught" rd_mutant_is_caught private-tmp drop_private_tmp
expect "mutant: ProtectSystem dropped is caught" rd_mutant_is_caught protect-system drop_protect_system
expect "mutant: NoNewPrivileges added is caught" rd_mutant_is_caught no-new-privileges add_no_new_privileges
expect "mutant: set -x added is caught" rd_mutant_is_caught xtrace add_xtrace
expect "mutant: an Environment line in the unit is caught" rd_mutant_is_caught environment add_environment
expect "mutant: the key line printed is caught" rd_mutant_is_caught print-key print_key_line
expect "mutant: an endpoint --option call added is caught" rd_mutant_is_caught option-call add_endpoint_option_call
expect "mutant: an endpoint --password call added is caught" rd_mutant_is_caught password-call add_endpoint_password_call
expect "mutant: a quoted --config endpoint call added is caught" rd_mutant_is_caught config-call add_endpoint_quoted_call

readonly MODEL_SOURCE="$REPO_DIR/crates/agent-command/src/model.rs"
readonly AGENT_RUN_SOURCE="$REPO_DIR/crates/agent-linux/src/app.rs"
readonly RELOAD_SOURCE="$REPO_DIR/crates/core-config/src/reload.rs"

# The list <name> of a script, one element a line; init.sh names the scope of its first row through another variable.
key_list() {
    (eval "$(grep -E "^readonly (ROUTINE_ACTIONS|$2)=" "$1")" && declare -n value="$2" && printf '%s\n' "${value[@]}")
}

# <script> <prefix of the lists> <name of the line count>: three or six rows, the first ones of install.sh, with their own count and line count.
keys_table_starts_like() {
    local script="$1" prefix="$2" lines_name="$3" install="$4" count name
    count="$(key_list "$script" "${prefix}COUNT")"
    [[ $count =~ ^[36]$ ]] && [ "$(key_list "$script" "$lines_name")" = $((1 + count * 6)) ] || return 1
    for name in IDS CLASSES ACTIONS; do
        [ "$(key_list "$script" "$prefix$name")" = "$(key_list "$install" "KEY_$name" | head -n "$count")" ] || return 1
    done
}

# The words of ACTION_NAMES, one a line.
agent_actions() {
    sed -n '/^pub const ACTION_NAMES: &\[&str\] = &\[$/,/^\];$/s/^    "\(.*\)",$/\1/p' "$1"
}

keys_pins_hold() {
    local install="$1" issue="$2" init="$3" model="$4" issue_cap
    issue_cap="$(key_list "$issue" MAX_KEYS_BYTES)"
    grep -qxF 'readonly MAX_KEYS_BYTES=2048' "$install" && grep -qxF 'readonly KEY_IDS=(routine-1 update-1 policy-1 scan-1 deploy-1 shell-1)' "$install" &&
        grep -qxF 'readonly KEY_CLASSES=(routine sensitive sensitive sensitive sensitive sensitive)' "$install" &&
        grep -qxF "readonly KEY_ACTIONS=('[ping, collect_status]' '[update]' '[change_policy]' '[av_scan]' '[deploy_package]' '[open_shell]')" "$install" &&
        grep -qxF 'readonly KEY_COUNT=6' "$install" && grep -qxF 'readonly KEYS_LINE_COUNT=37' "$install" && grep -qxF 'readonly FIRST_KEY_COUNT=3' "$install" &&
        grep -qxF 'readonly FIRST_KEYS_LINE_COUNT=19' "$install" && grep -qxF 'readonly LEGACY_KEYS_LINE_COUNT=7' "$install" && grep -qxF 'readonly LEGACY_KEYS_LINE_COUNT=7' "$issue" &&
        [ "$issue_cap" -ge $((33 * $(key_list "$issue" KEYS_LINE_COUNT))) ] && [ "$issue_cap" -le 2048 ] &&
        keys_table_starts_like "$issue" KEY_ KEYS_LINE_COUNT "$install" && keys_table_starts_like "$init" COMMAND_KEY_ COMMAND_KEY_LINES "$install" &&
        [ -z "$(key_list "$install" KEY_ACTIONS | tr -d '[] ' | tr , '\n' | grep -vxFf <(agent_actions "$model"))" ]
}

keys_mutant_is_caught() {
    local name="$1" file="$2" expression="$3" mutated
    mutated="$HARNESS/keys-mutant-$name.sh"
    sed "$expression" "$REPO_DIR/$file" >"$mutated"
    ! cmp -s "$mutated" "$REPO_DIR/$file" || return 1
    case "$file" in
    deploy/agent-linux/install.sh) ! keys_pins_hold "$mutated" "$FILE_ISSUE" "$FILE_INIT" "$MODEL_SOURCE" ;;
    deploy/compose/issue-agent.sh) ! keys_pins_hold "$FILE_INSTALL" "$mutated" "$FILE_INIT" "$MODEL_SOURCE" ;;
    deploy/compose/init.sh) ! keys_pins_hold "$FILE_INSTALL" "$FILE_ISSUE" "$mutated" "$MODEL_SOURCE" ;;
    *) ! keys_pins_hold "$FILE_INSTALL" "$FILE_ISSUE" "$FILE_INIT" "$mutated" ;;
    esac
}

# An issue-agent.sh and an init.sh that hold the six rows of install.sh.
six_rows_hold() {
    local issue="$HARNESS/keys-six-issue.sh" init="$HARNESS/keys-six-init.sh"
    sed -E "s/^readonly MAX_KEYS_BYTES=.*/readonly MAX_KEYS_BYTES=2048/; s/^readonly KEY_COUNT=.*/readonly KEY_COUNT=6/; s/^readonly KEYS_LINE_COUNT=.*/readonly KEYS_LINE_COUNT=37/" "$FILE_ISSUE" | grep -vE '^readonly KEY_(IDS|CLASSES|ACTIONS)=' >"$issue"
    grep -E '^readonly KEY_(IDS|CLASSES|ACTIONS)=' "$FILE_INSTALL" >>"$issue"
    sed -E 's/^readonly COMMAND_KEY_COUNT=.*/readonly COMMAND_KEY_COUNT=6/; s/^readonly COMMAND_KEY_LINES=.*/readonly COMMAND_KEY_LINES=37/' "$FILE_INIT" | grep -vE '^readonly COMMAND_KEY_(IDS|CLASSES|ACTIONS)=' >"$init"
    grep -E '^readonly KEY_(IDS|CLASSES|ACTIONS)=' "$FILE_INSTALL" | sed 's/^readonly KEY_/readonly COMMAND_KEY_/' >>"$init"
    keys_pins_hold "$FILE_INSTALL" "$issue" "$init" "$MODEL_SOURCE"
}

keys_refusal_words_are_the_agents() {
    local install="$1" run="$2" reload="$3"
    grep -Fq 'tracing::warn!(%error, "agent run failed")' "$run" && grep -Fq 'error!(%reason, "configuration reload refused, ' "$reload" &&
        grep -Fxq "readonly KEYS_REFUSED_RE='(agent run failed|configuration reload refused).*command-keys\\.yaml'" "$install"
}

refusal_word_mutant_is_caught() {
    local file="$1" expression="$2" mutated="$HARNESS/refusal-mutant"
    sed "$expression" "$file" >"$mutated"
    ! cmp -s "$mutated" "$file" || return 1
    case "$file" in
    "$FILE_INSTALL") ! keys_refusal_words_are_the_agents "$mutated" "$AGENT_RUN_SOURCE" "$RELOAD_SOURCE" ;;
    "$AGENT_RUN_SOURCE") ! keys_refusal_words_are_the_agents "$FILE_INSTALL" "$mutated" "$RELOAD_SOURCE" ;;
    *) ! keys_refusal_words_are_the_agents "$FILE_INSTALL" "$AGENT_RUN_SOURCE" "$mutated" ;;
    esac
}

expect "install.sh holds the six keys, issue-agent.sh and init.sh its first three or all six, their cap is not above its own" keys_pins_hold "$FILE_INSTALL" "$FILE_ISSUE" "$FILE_INIT" "$MODEL_SOURCE"
expect "an issue-agent.sh and an init.sh with the six rows hold" six_rows_hold
expect "the words of a refused keys file are the ones the agent writes" keys_refusal_words_are_the_agents "$FILE_INSTALL" "$AGENT_RUN_SOURCE" "$RELOAD_SOURCE"
readonly KEYS_INSTALL=deploy/agent-linux/install.sh KEYS_ISSUE=deploy/compose/issue-agent.sh KEYS_INIT=deploy/compose/init.sh
expect "mutant: the cap of install.sh below the one of issue-agent.sh is caught" keys_mutant_is_caught cap-install $KEYS_INSTALL '/^readonly MAX_KEYS_BYTES=/s/=.*/=1023/'
expect "mutant: the cap of issue-agent.sh above the one of install.sh is caught" keys_mutant_is_caught cap-issue $KEYS_ISSUE '/^readonly MAX_KEYS_BYTES=/s/=.*/=2049/'
expect "mutant: a cap of issue-agent.sh below its own file is caught" keys_mutant_is_caught cap-small $KEYS_ISSUE '/^readonly MAX_KEYS_BYTES=/s/=.*/=600/'
expect "mutant: the routine scope widened in install.sh is caught" keys_mutant_is_caught routine-wide $KEYS_INSTALL "/^readonly KEY_ACTIONS=/s/collect_status\]/collect_status, update]/"
expect "mutant: the routine scope widened in init.sh is caught" keys_mutant_is_caught routine-wide-init $KEYS_INIT "/^readonly ROUTINE_ACTIONS=/s/collect_status\]/collect_status, update]/"
expect "mutant: the update scope widened in issue-agent.sh is caught" keys_mutant_is_caught update-wide $KEYS_ISSUE "/^readonly KEY_ACTIONS=/s/\[update\]/[update, change_policy]/"
expect "mutant: the shell scope widened in install.sh is caught" keys_mutant_is_caught shell-wide $KEYS_INSTALL "/^readonly KEY_ACTIONS=/s/\[open_shell\]/[open_shell, update]/"
expect "mutant: another number of keys in install.sh is caught" keys_mutant_is_caught count $KEYS_INSTALL '/^readonly KEY_COUNT=/s/6/7/'
expect "mutant: a file of 25 lines in install.sh is caught" keys_mutant_is_caught lines $KEYS_INSTALL '/^readonly FIRST_KEYS_LINE_COUNT=/s/19/25/'
expect "mutant: KEY_COUNT of issue-agent.sh lowered to 1 is caught" keys_mutant_is_caught count-one $KEYS_ISSUE '/^readonly KEY_COUNT=/s/=.*/=1/'
expect "mutant: COMMAND_KEY_COUNT of init.sh lowered to 1 is caught" keys_mutant_is_caught count-one-init $KEYS_INIT '/^readonly COMMAND_KEY_COUNT=/s/=.*/=1/'
expect "mutant: another line count in issue-agent.sh is caught" keys_mutant_is_caught lines-issue $KEYS_ISSUE '/^readonly KEYS_LINE_COUNT=/s/=.*/=25/'
expect "mutant: another line count in init.sh is caught" keys_mutant_is_caught lines-init $KEYS_INIT '/^readonly COMMAND_KEY_LINES=/s/=.*/=25/'
expect "mutant: one more id alone in issue-agent.sh is caught" keys_mutant_is_caught row-issue $KEYS_ISSUE '/^readonly KEY_IDS=/s/)/ extra-1)/'
expect "mutant: one more id alone in init.sh is caught" keys_mutant_is_caught row-init $KEYS_INIT '/^readonly COMMAND_KEY_IDS=/s/)/ extra-1)/'
expect "mutant: another id in issue-agent.sh is caught" keys_mutant_is_caught id-issue $KEYS_ISSUE '/^readonly KEY_IDS=/s/policy-1/policy-2/'
expect "mutant: another class of update-1 in init.sh is caught" keys_mutant_is_caught class-init $KEYS_INIT '/^readonly COMMAND_KEY_CLASSES=/s/routine sensitive/routine routine/'
expect "mutant: another class of shell-1 in install.sh is caught" keys_mutant_is_caught class $KEYS_INSTALL '/^readonly KEY_CLASSES=/s/sensitive)/routine)/'
expect "mutant: two keys swapped in install.sh is caught" keys_mutant_is_caught swapped $KEYS_INSTALL '/^readonly KEY_IDS=/s/scan-1 deploy-1/deploy-1 scan-1/'
expect "mutant: two keys swapped in issue-agent.sh is caught" keys_mutant_is_caught swapped-issue $KEYS_ISSUE '/^readonly KEY_IDS=/s/update-1 policy-1/policy-1 update-1/'
expect "mutant: an action the agent does not know is caught" keys_mutant_is_caught action crates/agent-command/src/model.rs 's/^    "av_scan",$/    "scan_av",/'
expect "mutant: other words of a refused run in the agent are caught" refusal_word_mutant_is_caught "$AGENT_RUN_SOURCE" 's/"agent run failed"/"agent run ended"/'
expect "mutant: other words of a refused reload in the agent are caught" refusal_word_mutant_is_caught "$RELOAD_SOURCE" 's/"configuration reload refused, /"configuration refused, /'
expect "mutant: other words of a refusal in install.sh are caught" refusal_word_mutant_is_caught "$FILE_INSTALL" '/^readonly KEYS_REFUSED_RE=/s/agent run failed/agent failed/'

readonly RELEASE_SOURCE="$REPO_DIR/crates/agent-command/src/release.rs"
readonly STAGE_SOURCE="$REPO_DIR/crates/agent-linux/src/update_stage.rs"
readonly RELEASE_OPTIONS='[--restart-running] [--reset-settings] [--release-keys <file> --release-keys-digest <64 lowercase hex>] [--with-remote-desktop'

script_value() {
    (eval "$(grep "^readonly $2=" "$1")" && declare -n value="$2" && printf '%s\n' "${value[@]}")
}

rust_number() {
    sed -nE "s/^pub const $2: [a-z0-9]+ = ([0-9_]+);\$/\\1/p" "$1" | tr -d _
}

release_limits_agree() {
    local install="$1" source="$2" bytes sequences longest
    bytes="$(sed -n 's/^pub const FORBIDDEN_KEYS_BYTES: &\[u8\] = b"\(.*\)";$/\1/p' "$source" | sed 's/\\\\/\\/g' | grep -o .)"
    sequences="$(sed -n 's/^pub const FORBIDDEN_KEYS_SEQUENCES: \[&str; 3\] = \["\(.*\)"\];$/\1/p' "$source" | sed 's/", "/\n/g')"
    longest="$(rust_number "$source" MAX_RELEASE_KEY_ID_BYTES)"
    [ "$(wc -l <<<"$bytes")" -eq 12 ] && [ "$(wc -l <<<"$sequences")" -eq 3 ] && [ -n "$longest" ] &&
        [ "$(script_value "$install" RELEASE_MAX_BYTES)" = "$(rust_number "$source" MAX_RELEASE_KEYS_BYTES)" ] && [ "$(script_value "$install" RELEASE_MAX_KEYS)" = "$(rust_number "$source" MAX_RELEASE_KEYS)" ] &&
        [ "$(script_value "$install" RELEASE_FORBIDDEN_BYTES)" = "$bytes" ] && [ "$(script_value "$install" RELEASE_FORBIDDEN_SEQUENCES)" = "$sequences" ] &&
        [ "$(script_value "$install" RELEASE_ID_VALUE)" = "[A-Za-z0-9_][A-Za-z0-9_.-]{0,$((longest - 1))}" ] &&
        grep -Fqx "pub const RELEASE_KEYS_PATH: &str = \"$(script_value "$install" CONFIG_DIR)/$(script_value "$install" RELEASE_NAME)\";" "$STAGE_SOURCE"
}

usage_texts_hold() {
    grep -Fqx "readonly USAGE=\"usage: install.sh $RELEASE_OPTIONS <binary> <rendezvous host:port> <relay host:port> <key file> [--keep-peer-id]] <stage dir> [<bundle dir> <bundle sha256>] (the options need a bundle and come first, in this order)\"" "$1" &&
        grep -Fqx 'readonly UNINSTALL_USAGE="usage: install.sh --uninstall-remote-desktop (no other argument)"' "$1" &&
        [[ $(sed -n 2p "$1") == "# Usage: deploy/agent-linux/install.sh $RELEASE_OPTIONS <endpoint binary> <rendezvous host:port> <relay host:port> <hbbs key file> [--keep-peer-id]] <stage dir> [<bundle dir> <bundle sha256>] "* ]] &&
        [ "$(sed -n 3p "$1")" = '#        deploy/agent-linux/install.sh --uninstall-remote-desktop' ] &&
        grep -Fqx 'readonly REPLACE_USAGE="usage: install.sh --replace-keys <bundle dir> <bundle sha256> (no other argument)"' "$1" &&
        [ "$(sed -n 4p "$1")" = '#        deploy/agent-linux/install.sh --replace-keys <bundle dir> <bundle sha256>' ]
}

release_mutant_is_caught() {
    local name="$1" file="$2" expression="$3" mutated="$HARNESS/release-mutant-$1"
    sed -E "$expression" "$file" >"$mutated"
    ! cmp -s "$mutated" "$file" || return 1
    if [ "$file" = "$RELEASE_SOURCE" ]; then ! release_limits_agree "$FILE_INSTALL" "$mutated"; else ! { release_limits_agree "$mutated" "$RELEASE_SOURCE" && usage_texts_hold "$mutated"; }; fi
}

expect "the release keys size, count, bytes, sequences, id length and path are those of the agent" release_limits_agree "$FILE_INSTALL" "$RELEASE_SOURCE"
expect "both usage texts and the head comment name the options in their order" usage_texts_hold "$FILE_INSTALL"
expect "mutant: another release keys cap in install.sh is caught" release_mutant_is_caught cap "$FILE_INSTALL" '/^readonly RELEASE_MAX_BYTES=/s/16384/16385/'
expect "mutant: another release keys cap in the agent is caught" release_mutant_is_caught cap-agent "$RELEASE_SOURCE" '/^pub const MAX_RELEASE_KEYS_BYTES/s/16_384/32_768/'
expect "mutant: another number of release keys in install.sh is caught" release_mutant_is_caught count "$FILE_INSTALL" '/^readonly RELEASE_MAX_KEYS=/s/16/17/'
expect "mutant: another number of release keys in the agent is caught" release_mutant_is_caught count-agent "$RELEASE_SOURCE" '/^pub const MAX_RELEASE_KEYS:/s/16/8/'
for byte in 1 2 3 4 5 6 7 8 9 10 11 12; do
    expect "mutant: forbidden byte $byte dropped from install.sh is caught" release_mutant_is_caught "byte-$byte" "$FILE_INSTALL" "/^readonly RELEASE_FORBIDDEN_BYTES=/s/ ?('.'|\"..\")//$byte"
done
expect "mutant: a forbidden byte added to the agent is caught" release_mutant_is_caught byte-agent "$RELEASE_SOURCE" '/^pub const FORBIDDEN_KEYS_BYTES/s/!/!%/'
for sequence in 1 2 3; do
    expect "mutant: forbidden sequence $sequence dropped from install.sh is caught" release_mutant_is_caught "sequence-$sequence" "$FILE_INSTALL" "/^readonly RELEASE_FORBIDDEN_SEQUENCES=/s/ ?'[^']+'//$sequence"
done
expect "mutant: another forbidden sequence in the agent is caught" release_mutant_is_caught sequence-agent "$RELEASE_SOURCE" '/^pub const FORBIDDEN_KEYS_SEQUENCES/s/<</<<</'
expect "mutant: a longer release key id in install.sh is caught" release_mutant_is_caught id "$FILE_INSTALL" '/^readonly RELEASE_ID_VALUE=/s/63/64/'
expect "mutant: another release keys file name is caught" release_mutant_is_caught name "$FILE_INSTALL" '/^readonly RELEASE_NAME=/s/release-keys/releases/'
expect "mutant: the usage text without the options is caught" release_mutant_is_caught usage "$FILE_INSTALL" '/^readonly USAGE=/s/ \[--release-keys [^]]*\]//'
expect "mutant: the head comment without the options is caught" release_mutant_is_caught head "$FILE_INSTALL" '2s/ \[--release-keys [^]]*\]//'
expect "mutant: a changed --replace-keys usage is caught" release_mutant_is_caught replace "$FILE_INSTALL" '/^readonly REPLACE_USAGE=/s/no other/one more/'
expect "mutant: a changed uninstall usage is caught" release_mutant_is_caught uninstall "$FILE_INSTALL" '/^readonly UNINSTALL_USAGE=/s/no other/one more/'

# R02K1B: a file is on the disk before its name, and the name before the next step; the record is read with the words the agent writes.
function_text() {
    sed -n "/^$2() {\$/,/^}\$/p" "$1"
}

keys_writes_are_synced() {
    local install="$1" name
    [ "$(function_text "$install" place_file | grep -A 1 '^        sync "\$temporary"$')" = '        sync "$temporary"
        mv -fT "$temporary" "$target"' ] || return 1
    for name in place_key_file put_previous_keys_back remove_previous_keys mark_installed_keys; do
        function_text "$install" "$name" | grep -Eq '^ +sync "\$DEST\$CONFIG_DIR"$' || return 1
    done
    [ "$(function_text "$install" place_key_file)" = 'place_key_file() {
    place_file "$1" "$2" "$3"
    sync "$DEST$CONFIG_DIR"
}' ] && [ "$(grep -cE 'place_file .*"\$(keys|marker|previous)"' "$install")" -eq 0 ]
}

keys_record_words_are_the_agents() {
    local install="$1" app="$2" agent_app="$3" field
    field="$(sed -n 's/^pub const KEYS_FILE_DECLARED_KEY: &str = "\(.*\)";$/\1/p' "$app")"
    [ -n "$field" ] && [ "$(grep -cE '^ +"applied",$|, "refused", \("reason", reason\)\),$' "$agent_app")" -eq 2 ] &&
        grep -Fxq "readonly KEYS_RECORD_RE='\"$field\":\"([0-9a-f]{64})\".*\"result\":\"(applied|refused)\"'" "$install"
}

readonly CHANNEL_APP="$REPO_DIR/crates/agent-channel/src/app.rs"
readonly CHANNEL_AGENT_APP="$REPO_DIR/crates/agent-channel/src/agent_app.rs"

keys_write_mutant_is_caught() {
    local mutated="$HARNESS/keys-write-mutant-$1.sh"
    sed "$2" "$FILE_INSTALL" >"$mutated"
    ! cmp -s "$mutated" "$FILE_INSTALL" && ! { keys_writes_are_synced "$mutated" && keys_record_words_are_the_agents "$mutated" "$CHANNEL_APP" "$CHANNEL_AGENT_APP"; }
}

agent_record_mutant_is_caught() {
    local file="$1" expression="$2" mutated="$HARNESS/record-mutant.rs"
    sed "$expression" "$file" >"$mutated"
    ! cmp -s "$mutated" "$file" || return 1
    if [ "$file" = "$CHANNEL_APP" ]; then ! keys_record_words_are_the_agents "$FILE_INSTALL" "$mutated" "$CHANNEL_AGENT_APP"; else ! keys_record_words_are_the_agents "$FILE_INSTALL" "$CHANNEL_APP" "$mutated"; fi
}

expect "each key file is on the disk before its name, and its name before the next step" keys_writes_are_synced "$FILE_INSTALL"
expect "the words of the keys record are the ones the agent writes" keys_record_words_are_the_agents "$FILE_INSTALL" "$CHANNEL_APP" "$CHANNEL_AGENT_APP"
expect "mutant: a file that is not synced is caught" keys_write_mutant_is_caught file '/^        sync "\$temporary"$/d'
expect "mutant: a file synced after its move is caught" keys_write_mutant_is_caught late '/^        sync "\$temporary"$/d; s/^        mv -fT "\$temporary" "\$target"$/&\n        sync "$target"/'
for name in place_key_file put_previous_keys_back remove_previous_keys mark_installed_keys; do
    expect "mutant: $name without its sync is caught" keys_write_mutant_is_caught "$name" "/^$name() {\$/,/^}\$/{/ sync /d}"
done
expect "mutant: a key file placed without the sync of its directory is caught" keys_write_mutant_is_caught direct 's/place_key_file "\$keys" "\$previous"/place_file "$keys" "$previous"/'
expect "mutant: another word of the record in install.sh is caught" keys_write_mutant_is_caught word '/^readonly KEYS_RECORD_RE=/s/file_sha256/keys_sha256/'
expect "mutant: another word of the digest in the agent is caught" agent_record_mutant_is_caught "$CHANNEL_APP" '/KEYS_FILE_DECLARED_KEY/s/file_sha256/keys_sha256/'
expect "mutant: another word of the result in the agent is caught" agent_record_mutant_is_caught "$CHANNEL_AGENT_APP" 's/^            "applied",$/            "taken",/'

unit_text() {
    sed -n '/^render_unit() {$/,/^}$/p' "$1" | sed -n '/<<UNIT$/,/^UNIT$/p' | sed '1d;$d'
}

unit_limits_open_files() {
    [ "$(grep -c '^LimitNOFILE' "$1")" -eq 1 ] && unit_text "$1" | sed -n '/^\[Service\]$/,/^\[Install\]$/p' | grep -qx 'LimitNOFILE=8192'
}

unit_limit_mutant_is_caught() {
    local name="$1" expression="$2" mutated
    mutated="$HARNESS/unit-mutant-$name.sh"
    sed "$expression" "$FILE_INSTALL" >"$mutated"
    ! cmp -s "$mutated" "$FILE_INSTALL" && ! unit_limits_open_files "$mutated"
}

expect "the agent unit sets LimitNOFILE=8192 once, under [Service]" unit_limits_open_files "$FILE_INSTALL"
expect "mutant: the unit without LimitNOFILE is caught" unit_limit_mutant_is_caught removed '/^LimitNOFILE=/d'
expect "mutant: LimitNOFILE=infinity is caught" unit_limit_mutant_is_caught infinity 's/^LimitNOFILE=.*/LimitNOFILE=infinity/'
expect "mutant: a second LimitNOFILE line is caught" unit_limit_mutant_is_caught twice '/^LimitNOFILE=/p'
expect "mutant: LimitNOFILE added to the remote desktop unit is caught" unit_limit_mutant_is_caught rd-unit '/^PrivateTmp=yes$/i LimitNOFILE=8192'

readonly NEW_KILL_OPTION='--kill-who[m]'

kill_option_is_the_old_one() {
    local found status=0
    found="$(grep -rIlE --exclude='*.md' -- "$NEW_KILL_OPTION" "$1")" || status=$?
    [ "$status" -eq 1 ] && [ -z "$found" ] && absent "$NEW_KILL_OPTION" "$1/agent-linux/README.md"
}

kill_option_mutant_is_caught() {
    local name="$1" file="$2" copy
    copy="$HARNESS/kill-option-$name"
    mkdir -p "$copy/agent-linux/tests/fixtures" "$copy/site"
    cp "$FILE_INSTALL" "$AGENT_DIR/README.md" "$copy/agent-linux/"
    cp "$REPO_DIR/deploy/site/install.sh" "$copy/site/"
    cp "$TESTS_DIR/fixtures/systemctl-verbs-255.txt" "$copy/agent-linux/tests/fixtures/"
    kill_option_is_the_old_one "$copy" || return 1
    printf 'systemctl kill --kill-who%s=main --signal=SIGTERM x.service\n' m >>"$copy/$file"
    ! kill_option_is_the_old_one "$copy"
}

expect "no script under deploy/ and no command of the README uses the kill option that systemd 239 and 249 refuse" kill_option_is_the_old_one "$REPO_DIR/deploy"
expect "a deploy directory that cannot be read fails the kill option check" negate kill_option_is_the_old_one "$HARNESS/no-such-directory"
expect "mutant: the refused kill option in install.sh is caught" kill_option_mutant_is_caught agent agent-linux/install.sh
expect "mutant: the refused kill option in another script is caught" kill_option_mutant_is_caught site site/install.sh
expect "mutant: the refused kill option in the recorded answers is caught" kill_option_mutant_is_caught fixture agent-linux/tests/fixtures/systemctl-verbs-255.txt
expect "mutant: the refused kill option in the README is caught" kill_option_mutant_is_caught readme agent-linux/README.md

if [ "${1:-}" = "--built" ]; then
    stage="${2:?usage: static-test.sh --built <stage dir>}"
    expect "stage binary is 0755" test "$(stat -c %a "$stage/usr/local/bin/ostyr-agent-linux")" = 755
    expect "stage holds the program, the licence, the sums and the marker, and no exec.o" test "$(find "$stage" -type f -printf '%P\n' | LC_ALL=C sort)" = "$STAGE_FILES"
    expect "stage SHA256SUMS verifies" bash -c 'cd "$1" && sha256sum -c --quiet SHA256SUMS' _ "$stage"
    expect "stage binary holds the loader symbol" grep -aq run_exec_probe "$stage/usr/local/bin/ostyr-agent-linux"
    expect "stage holds the object licence with the MIT text" notice_holds "$stage"
    expect "stage binary names no home directory" absent '/home/|/root/\.(cargo|rustup)' "$stage/usr/local/bin/ostyr-agent-linux"
fi

if [ "$failures" -ne 0 ]; then
    echo "$failures check(s) failed" >&2
    exit 1
fi
echo "all checks passed"
