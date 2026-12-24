#!/bin/bash -p
# Usage: deploy/agent-linux/tests/file-integrity-test.sh [mutants | <check name>...]      (by hand, as root; it is not part of the gate)
# R01FM2: checks of file-integrity-stage.sh and file-integrity.sh by behaviour in a scratch root (AGENT_INSTALL_ROOT) with a small tarball of the same layout as the
# release and stub tools that record every call and answer with the output captured on a real host (fixtures/file-integrity). The copy under test differs from the shipped
# script in two lines: TEST_HOOK runs between the copy of the stage and its use, and the read-back cap is 2 s for the daemons that never answer.
# `mutants` runs each mutant against the one check meant to kill it. Both lists are shared out between SHARDS processes, each with its own scratch root.
set -euo pipefail
export LC_ALL=C

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
AGENT_DIR="$(dirname "$TESTS_DIR")"
REPO_DIR="$(dirname "$(dirname "$AGENT_DIR")")"
readonly TESTS_DIR AGENT_DIR REPO_DIR
readonly FIXTURES="$TESTS_DIR/fixtures/file-integrity"
readonly VERSION=v1.8.0
readonly TARBALL="tetragon-$VERSION-amd64.tar.gz"
readonly PREFIX="tetragon-$VERSION-amd64"
readonly OBJECTS=3
readonly SHARDS="${SHARDS:-8}"
readonly SHARD="${SHARD:-}"
READY_CAP=60
MUTATION=""
failures=0
checks=0

[ "$(id -u)" -eq 0 ] || { echo "file-integrity-test.sh needs root" >&2; exit 1; }
umask 022
mkdir -p "$REPO_DIR/target"
HARNESS="$(mktemp -d "$REPO_DIR/target/agent-linux-file-integrity.XXXXXX")"
readonly HARNESS
cleanup() {
    if mountpoint -q "$HARNESS/root/run/tetragon/other"; then umount "$HARNESS/root/run/tetragon/other"; fi
    rm -rf --one-file-system "$HARNESS"
}
trap cleanup EXIT
chmod 0755 "$HARNESS"
readonly ROOT="$HARNESS/root" DIST="$HARNESS/dist" STAGE="$HARNESS/stage" OUT="$HARNESS/last.out"
readonly STUB="$HARNESS/stub" CALLS="$HARNESS/stub/calls"
readonly INSTALLED="$ROOT/usr/local/lib/ostyr/tetragon" UNIT="$ROOT/etc/systemd/system/tetragon.service"
readonly STATE="$ROOT/var/lib/ostyr-agent"
readonly MARKER="$STATE/file-integrity.applied" EXPORT="$STATE/tetragon-absent" POLICIES="$ROOT/etc/ostyr/tetragon-policies"

expect() {
    local description="$1"
    shift
    checks=$((checks + 1))
    if [ -n "$SHARD" ] && [ "$((checks % SHARDS))" -ne "$SHARD" ]; then return 0; fi
    READY_CAP=60
    if "$@"; then
        printf 'ok   %s\n' "$description"
    else
        printf 'FAIL %s\n' "$description"
        if [ -f "$OUT" ]; then tail -n 3 "$OUT" | sed 's/^/     last: /'; fi
        failures=$((failures + 1))
    fi
}

stub() {
    { printf '#!/bin/bash\nS=%q\nR=%q\nF=%q\n' "$STUB" "$ROOT" "$FIXTURES"; cat; } >"$ROOT/usr/bin/$1"
    chmod 0755 "$ROOT/usr/bin/$1"
}

make_tarball() {
    local tree="$HARNESS/tree" top
    rm -rf "$tree" "$HARNESS/plain.tar"
    top="$tree/$PREFIX/usr/local"
    mkdir -p "$top/bin" "$top/lib/tetragon/bpf" "$top/lib/tetragon/tetragon.conf.d"
    printf '#!/bin/bash\nexit 0\n# %s\n' "${2:-first}" >"$top/bin/tetragon"
    printf '#!/bin/bash\necho "tetra $*" >>%q\nif [ -e %q ]; then sleep 30; fi\ncat %q\nexit "$(cat %q)"\n' "$CALLS" "$STUB/tetra-hangs" "$STUB/tetra-answer" "$STUB/tetra-status" >"$top/bin/tetra"
    printf 'x\n' >"$top/bin/bpftool"
    printf 'x\n' >"$tree/$PREFIX/install.sh"
    printf 'unix:///var/run/tetragon/tetragon.sock' >"$top/lib/tetragon/tetragon.conf.d/server-address"
    chmod 0777 "$top/bin/tetragon" "$top/bin/tetra"
    local i
    for i in 1 2 3; do printf 'object %s\n' "$i" >"$top/lib/tetragon/bpf/bpf_$i.o"; done
    chown -R 1001:1001 "$tree"
    case "$1" in
        symlink) ln -sfn tetragon "$top/bin/tetra" ;;
        symlink-object) ln -sfn /etc/passwd "$top/lib/tetragon/bpf/bpf_2.o" ;;
        hardlink) ln -f "$top/bin/tetragon" "$top/bin/tetra" ;;
        device) rm "$top/lib/tetragon/bpf/bpf_2.o"; mknod "$top/lib/tetragon/bpf/bpf_2.o" c 1 3 ;;
        extra) printf 'x\n' >"$top/lib/tetragon/bpf/run.sh" ;;
        dash) printf 'x\n' >"$top/lib/tetragon/bpf/-x.o" ;;
        fourth) printf 'x\n' >"$top/lib/tetragon/bpf/bpf_4.o" ;;
        missing) rm "$top/lib/tetragon/bpf/bpf_3.o" ;;
        no-tetra) rm "$top/bin/tetra" ;;
        space) printf 'x\n' >"$tree/$PREFIX/a b" ;;
        many) for i in {1..1001}; do : >"$tree/$PREFIX/m$i"; done ;;
    esac
    tar -C "$tree" -cf "$HARNESS/plain.tar" "$PREFIX"
    printf 'x\n' >"$tree/x"
    case "$1" in
        dotdot) tar -C "$tree" -rPf "$HARNESS/plain.tar" --transform 's,^x$,../x,' x ;;
        absolute) tar -C "$tree" -rPf "$HARNESS/plain.tar" --transform 's,^x$,/etc/x,' x ;;
        twice) tar -C "$tree" -rf "$HARNESS/plain.tar" "$PREFIX/usr/local/bin/tetra" ;;
    esac
    gzip -nc "$HARNESS/plain.tar" >"$HARNESS/tarball"
}

write_pin() {
    printf 'version %s\nurl https://github.com/cilium/tetragon/releases/download/%s/%s\nsha256 %s\nbytes %s\nobjects %s\n' "$VERSION" "$VERSION" "$TARBALL" \
        "$(sha256sum <"$HARNESS/tarball" | cut -d ' ' -f 1)" "$(stat -c %s "$HARNESS/tarball")" "$OBJECTS" >"$DIST/tetragon.pin"
}

# A tarball of a kind with its pin and its stage: what is wrong with it is then never its digest.
use_tarball() {
    make_tarball "$@"
    write_pin
    rm -rf "$STAGE"
    mkdir -m 0700 "$STAGE"
    cp "$HARNESS/tarball" "$STAGE/$TARBALL"
    printf '%s  %s\n' "$(sha256sum <"$HARNESS/tarball" | cut -d ' ' -f 1)" "$TARBALL" >"$STAGE/SHA256SUMS"
}

make_dist() {
    rm -rf "$DIST"
    mkdir "$DIST"
    cp "$AGENT_DIR/tetragon.service" "$DIST/"
    sed -e "s/^readonly READY_SECONDS=60$/readonly READY_SECONDS=$READY_CAP/" -e 's|^    unpack$|    "${TEST_HOOK:-/bin/true}"; unpack|' \
        "$AGENT_DIR/file-integrity.sh" >"$DIST/file-integrity.sh"
    cp "$AGENT_DIR/file-integrity-stage.sh" "$DIST/"
    if [ -n "$MUTATION" ]; then
        cp "$DIST/file-integrity.sh" "$HARNESS/before"
        cp "$DIST/file-integrity-stage.sh" "$HARNESS/before-stage"
        cp "$DIST/tetragon.service" "$HARNESS/before-unit"
        sed -i -E -e "$MUTATION" "$DIST/${MUTATED_FILE:-file-integrity.sh}"
    fi
    chmod 0755 "$DIST"/*.sh
}

make_root() {
    rm -rf --one-file-system "$ROOT" "$STUB"
    mkdir -p "$STUB" "$ROOT"/{etc/systemd/system,etc/ostyr,usr/bin,usr/lib,usr/local/lib/ostyr,run/systemd,proc/1,proc/77,sys/kernel/btf,sys/kernel/security,var/lib}
    ln -s usr/lib "$ROOT/lib"
    mkdir -m 0700 "$STATE"
    printf 'export_path: /var/lib/ostyr-agent/tetragon-absent/tetragon.log\n' >"$ROOT/etc/ostyr/linux.yaml"
    : >"$ROOT/sys/kernel/btf/vmlinux"
    cp "$FIXTURES/lockdown" "$ROOT/sys/kernel/security/lockdown"
    : >"$CALLS"
    cp "$FIXTURES/tetra-status-running" "$STUB/tetra-answer"
    echo 0 >"$STUB/tetra-status"
    echo 100 >"$STUB/pid"
    echo inactive >"$STUB/active"
    echo 0 >"$STUB/mounts"
    cp "$FIXTURES/ss" "$STUB/ss"
    stub systemctl <<'S'
if [ "$1" = show ]; then
    active="$(cat "$S/active")"
    known=not-found; if [ -e "$R/etc/systemd/system/tetragon.service" ]; then known=loaded; fi
    case "$3" in
        ActiveState) echo "$active" ;;
        MainPID) if [ "$active" = active ]; then cat "$S/pid"; else echo 0; fi ;;
        LoadState) echo "$known" ;;
        FragmentPath) if [ -e "$S/fragment" ]; then cat "$S/fragment"; elif [ "$known" = loaded ]; then echo "$R/etc/systemd/system/tetragon.service"; else echo; fi ;;
        DropInPaths) if [ -e "$S/dropin" ]; then cat "$S/dropin"; else echo; fi ;;
        *) exit 1 ;;
    esac
    exit 0
fi
echo "systemctl $*" >>"$S/calls"
if [ "$1" = daemon-reload ] && [ -e "$S/kill-at-reload" ]; then rm "$S/kill-at-reload"; kill -9 "$PPID"; exit 0; fi
case "$1" in
    restart | start)
        if [ -e "$S/marker-probe" ] && [ -e "$R/var/lib/ostyr-agent/file-integrity.applied" ]; then echo "marker present at $1" >>"$S/calls"; fi
        if [ ! -e "$S/dies" ]; then echo active >"$S/active"; echo "$(($(cat "$S/pid") + 1))" >"$S/pid"; mkdir -p "$R/run/ostyr-tetragon"; fi ;;
    disable | stop) if [ ! -e "$S/survives" ]; then echo inactive >"$S/active"; fi ;;
esac
S
    stub journalctl <<'S'
echo "journalctl $*" >>"$S/calls"
for i in {1..40}; do printf 'line %s \033[31m%0400d\n' "$i" 0; done
S
    stub findmnt <<'S'
[ "$*" = "-rn -o TARGET --mountpoint $R/run/tetragon/cgroup2" ] || exit 2
if [ "$(cat "$S/mounts")" -gt 0 ]; then echo "$R/run/tetragon/cgroup2"; else exit 1; fi
S
    stub umount <<'S'
echo "umount $*" >>"$S/calls"
if [ -e "$S/umount-fails" ]; then echo "umount: target is busy." >&2; exit 32; fi
echo "$(($(cat "$S/mounts") - 1))" >"$S/mounts"
S
    stub ss <<'S'
[ "$*" = "-H -ltunp" ] || exit 2
if [ -e "$S/ss-fails" ]; then exit 1; fi
sed "s/PID/$(cat "$S/pid")/" "$S/ss"
S
    stub uname <<'S'
case "$1" in -m) cat "$S/machine" 2>/dev/null || cat "$F/uname-m" ;; -r) cat "$S/release" 2>/dev/null || cat "$F/uname-r" ;; esac
S
    stub df <<'S'
[ "$1 $2" = "--output=avail -k" ] || exit 2
name="${3#"$R"}"
if [ -e "$S/df${name//\//_}" ]; then printf '   Avail\n%s\n' "$(cat "$S/df${name//\//_}")"; else cat "$F/df"; fi
S
    chmod 0700 "$STATE"
}

fresh() {
    make_root
    make_dist
    use_tarball "${1:-good}"
}

run_script() {
    AGENT_INSTALL_ROOT="$ROOT" TEST_HOOK="${HOOK:-/bin/true}" "$DIST/file-integrity.sh" "$@" >"$OUT" 2>&1
}

content() {
    (cd "$1" && find . -path ./run/ostyr-file-integrity -prune -o -printf '%y %P %m %U:%G %l\n' | sort && find . -path ./run/ostyr-file-integrity -prune -o -type f -exec sha256sum {} + | sort -k 2)
}

# Runs with the arguments after the message: it must fail with that message and leave every path as it was, no systemctl change included.
refused() {
    local message="$1" before
    shift
    before="$(content "$ROOT")"
    if run_script "$@"; then return 1; fi
    grep -qF -- "$message" "$OUT" && [ "$before" = "$(content "$ROOT")" ] && [ ! -s "$CALLS" ]
}

restarts() {
    grep -c '^systemctl restart tetragon.service$' "$CALLS"
}

no_work_left() {
    [ -z "$(find "$ROOT" -name '.*' ! -name . -print -quit)" ]
}

expected_marker() {
    printf 'pin %s\nunit %s\nfiles ' "$(sha256sum <"$DIST/tetragon.pin" | cut -d ' ' -f 1)" "$(sha256sum <"$DIST/tetragon.service" | cut -d ' ' -f 1)"
}

first_run_installs() {
    fresh
    rmdir "$ROOT/usr/local/lib/ostyr"
    run_script "$STAGE" || return 1
    [ "$(cd "$INSTALLED" && find . -printf '%y %U:%G %m %P\n' | sort)" = "$(printf '%s\n' 'd 0:0 755 ' 'd 0:0 755 bpf' 'f 0:0 644 bpf/bpf_1.o' 'f 0:0 644 bpf/bpf_2.o' 'f 0:0 644 bpf/bpf_3.o' 'f 0:0 755 tetra' 'f 0:0 755 tetragon' | sort)" ] &&
        cmp -s "$UNIT" "$AGENT_DIR/tetragon.service" && [ "$(stat -c '%u:%g %a' "$UNIT")" = "0:0 644" ] &&
        [ "$(stat -c '%u %a' "$EXPORT")" = "0 700" ] && [ "$(stat -c '%u %a' "$POLICIES")" = "0 755" ] && [ -z "$(ls -A "$POLICIES")" ] &&
        [ "$(stat -c '%u %a' "$MARKER")" = "0 600" ] && [ "$(head -c 143 "$MARKER")" = "$(expected_marker | head -c 143)" ] && no_work_left &&
        [ "$(grep -v '^tetra' "$CALLS")" = $'systemctl daemon-reload\nsystemctl enable --quiet tetragon.service\nsystemctl restart tetragon.service' ] &&
        grep -qx "tetra --server-address unix://$ROOT/run/ostyr-tetragon/tetragon.sock status" "$CALLS" && ! grep -q 'ostyr-agent-linux' "$CALLS"
}

rerun_changes_nothing() {
    fresh
    run_script "$STAGE" || return 1
    find "$INSTALLED" "$UNIT" "$MARKER" -exec touch -h -d '2020-01-02 03:04:05' {} +
    local before
    before="$(find "$INSTALLED" "$UNIT" "$MARKER" -printf '%p %i %T@\n' | sort)"
    run_script "$STAGE" && [ "$(restarts)" -eq 1 ] && [ "$before" = "$(find "$INSTALLED" "$UNIT" "$MARKER" -printf '%p %i %T@\n' | sort)" ] && grep -q 'nothing changed (pid 101)' "$OUT" && no_work_left
}

rerun_starts_stopped() {
    fresh
    run_script "$STAGE" || return 1
    echo failed >"$STUB/active"
    run_script "$STAGE" && grep -qx 'systemctl start tetragon.service' "$CALLS" && [ "$(restarts)" -eq 1 ]
}

damaged_file_replaced() {
    fresh
    run_script "$STAGE" || return 1
    case "$1" in
        content) printf 'other\n' >"$INSTALLED/bpf/bpf_2.o" ;;
        mode) chmod 0666 "$INSTALLED/tetragon" ;;
        extra) printf 'x\n' >"$INSTALLED/bpf/evil.o" ;;
        owner) chown 1001 "$INSTALLED/tetra" ;;
        link) rm "$INSTALLED/tetra"; ln -s /bin/true "$INSTALLED/tetra" ;;
        unit-mode) chmod 0666 "$UNIT" ;;
    esac
    touch "$STUB/marker-probe"
    run_script "$STAGE" && [ "$(restarts)" -eq 2 ] && ! grep -q 'marker present' "$CALLS" && [ "$(cat "$INSTALLED/bpf/bpf_2.o")" = 'object 2' ] && [ ! -e "$INSTALLED/bpf/evil.o" ] &&
        [ "$(stat -c '%u %a' "$INSTALLED/tetragon")" = '0 755' ] && [ "$(stat -c %U:%F "$INSTALLED/tetra")" = 'root:regular file' ] && [ "$(stat -c %a "$UNIT")" = 644 ] && no_work_left
}

other_version_replaced() {
    fresh
    run_script "$STAGE" || return 1
    use_tarball good second
    run_script "$STAGE" && [ "$(restarts)" -eq 2 ] && grep -q '^# second' "$INSTALLED/tetragon" && grep -q 'not seen for about 40 s' "$OUT" && no_work_left
}

older_unit_upgraded() {
    fresh
    run_script "$STAGE" || return 1
    echo '# older' >>"$UNIT"
    sed -i "s/^readonly PREVIOUS_UNIT_DIGESTS=()/readonly PREVIOUS_UNIT_DIGESTS=($(sha256sum <"$UNIT" | cut -d ' ' -f 1))/" "$DIST/file-integrity.sh"
    run_script "$STAGE" && cmp -s "$UNIT" "$DIST/tetragon.service" && [ "$(restarts)" -eq 2 ]
}

killed_run_repaired() {
    fresh
    run_script "$STAGE" || return 1
    use_tarball good second
    touch "$STUB/kill-at-reload"
    ! run_script "$STAGE" || return 1
    [ "$(restarts)" -eq 1 ] && [ ! -e "$MARKER" ] && grep -q '^# second' "$INSTALLED/tetragon" && [ -n "$(find "$ROOT/usr/local/lib/ostyr" -name '.file-integrity.*')" ] || return 1
    mkdir "$ROOT/usr/local/lib/ostyr/.file-integrity.keep-this-one"
    run_script "$STAGE" && [ "$(restarts)" -eq 2 ] && [ -e "$MARKER" ] && [ "$(find "$ROOT/usr/local/lib/ostyr" -name '.*' -printf '%f\n')" = .file-integrity.keep-this-one ] || return 1
    run_script "$STAGE" && [ "$(restarts)" -eq 2 ]
}

failed_read_back_leaves_no_marker() {
    READY_CAP=2
    fresh
    touch "$STUB/dies"
    ! run_script "$STAGE" && [ ! -e "$MARKER" ] || return 1
    READY_CAP=60
    make_dist
    write_pin
    rm "$STUB/dies"
    run_script "$STAGE" && [ "$(restarts)" -eq 2 ] && [ -e "$MARKER" ]
}

marker_differs_restarts() {
    fresh
    run_script "$STAGE" || return 1
    case "$1" in gone) rm "$MARKER" ;; other) sed -i 's/^unit ./unit x/' "$MARKER" ;; newline) echo >>"$MARKER" ;; esac
    run_script "$STAGE" && [ "$(restarts)" -eq 2 ] && [ "$(grep -c '' "$MARKER")" -eq 3 ]
}

bad_tarball_refused() {
    fresh "$1"
    refused "$2" "$STAGE" && [ ! -e "$ROOT/etc/x" ] && no_work_left
}

changed_byte_refused() {
    fresh
    printf 'X' | dd of="$STAGE/$TARBALL" bs=1 seek=20 conv=notrunc status=none
    refused 'does not have the SHA-256 of tetragon.pin' "$STAGE"
}

changed_byte_and_sums_refused() {
    fresh
    printf 'X' | dd of="$STAGE/$TARBALL" bs=1 seek=20 conv=notrunc status=none
    (cd "$STAGE" && sha256sum "$TARBALL" >SHA256SUMS)
    refused 'SHA256SUMS of the stage does not name the pinned tarball' "$STAGE"
}

pin_refused() {
    fresh
    sed -i "$1" "$DIST/tetragon.pin"
    refused "$2" "$STAGE"
}

size_refused() {
    fresh
    printf 'X' >>"$STAGE/$TARBALL"
    refused "a regular file of" "$STAGE"
}

stage_swapped_after_copy() {
    fresh
    printf '#!/bin/bash\nprintf other >%q\nprintf other >%q\nprintf other >>%q\n' "$STAGE/$TARBALL" "$DIST/tetragon.pin" "$DIST/tetragon.service" >"$HARNESS/hook"
    chmod 0755 "$HARNESS/hook"
    local pin
    pin="$(sha256sum <"$DIST/tetragon.pin" | cut -d ' ' -f 1)"
    HOOK="$HARNESS/hook" run_script "$STAGE" && [ "$(cat "$STAGE/$TARBALL")" = other ] && cmp -s "$UNIT" "$AGENT_DIR/tetragon.service" && grep -qx "pin $pin" "$MARKER" && grep -q '^# first' "$INSTALLED/tetragon"
}

stage_not_ours_refused() {
    fresh
    case "$1" in
        owner) chown 1001 "$STAGE" ;;
        writable) chmod 0770 "$STAGE" ;;
        tarball-owner) chown 1001 "$STAGE/$TARBALL" ;;
        sums-link) mv "$STAGE/SHA256SUMS" "$HARNESS/sums"; ln -s "$HARNESS/sums" "$STAGE/SHA256SUMS" ;;
        tarball-link) mv "$STAGE/$TARBALL" "$HARNESS/moved"; ln -s "$HARNESS/moved" "$STAGE/$TARBALL" ;;
        pin-writable) chmod 0666 "$DIST/tetragon.pin" ;;
        unit-writable) chmod 0666 "$DIST/tetragon.service" ;;
        dist-writable) chmod 0777 "$DIST" ;;
        absent) rm -rf "$STAGE" ;;
    esac
    refused "$2" "$STAGE"
}

host_refused() {
    fresh
    case "$1" in
        machine) echo aarch64 >"$STUB/machine" ;;
        kernel-*) echo "${1#kernel-}" >"$STUB/release" ;;
        btf) rm "$ROOT/sys/kernel/btf/vmlinux" ;;
        lockdown) echo 'none integrity [confidentiality]' >"$ROOT/sys/kernel/security/lockdown" ;;
        disk-*) echo 1048575 >"$STUB/df_${1#disk-}" ;;
        agent) rm "$ROOT/etc/ostyr/linux.yaml" ;;
        path-*) mkdir -p "$ROOT/${1#path-}" ;;
        link-*) mkdir -p "$(dirname "$ROOT/${1#link-}")"; ln -s /nowhere "$ROOT/${1#link-}" ;;
        unit-*) mkdir -p "$ROOT/${1#unit-}"; printf '[Service]\n' >"$ROOT/${1#unit-}/tetragon.service" ;;
        same-*) mkdir -p "$ROOT/${1#same-}"; cp "$DIST/tetragon.service" "$ROOT/${1#same-}/" ;;
        dropin-*) mkdir -p "$ROOT/${1#dropin-}/tetragon.service.d" ;;
        library-link) rmdir "$ROOT/usr/local/lib/ostyr"; mkdir "$ROOT/elsewhere"; ln -s "$ROOT/elsewhere" "$ROOT/usr/local/lib/ostyr" ;;
        library-writable) chmod 0775 "$ROOT/usr/local/lib/ostyr" ;;
        export-link) ln -s /etc "$EXPORT" ;;
        export-owner) mkdir -m 0700 "$EXPORT"; chown 1001 "$EXPORT" ;;
        export-open) mkdir -m 0755 "$EXPORT" ;;
        policies-owner) mkdir -m 0755 "$POLICIES"; chown 1001 "$POLICIES" ;;
        marker-link) ln -s /etc/passwd "$MARKER" ;;
    esac
    refused "$2" "$STAGE"
}

host_accepted() {
    fresh
    case "$1" in kernel-*) echo "${1#kernel-}" >"$STUB/release" ;; integrity) echo 'none [integrity] confidentiality' >"$ROOT/sys/kernel/security/lockdown" ;; no-lockdown) rm "$ROOT/sys/kernel/security/lockdown" ;; esac
    run_script "$STAGE" && { [ "$1" != integrity ] || grep -q 'lockdown is \[integrity\]' "$OUT"; }
}

read_back_fails() {
    case "$1" in dies | initializing | tetra | hangs) READY_CAP=2 ;; esac
    fresh
    case "$1" in
        dies) touch "$STUB/dies" ;;
        initializing) cp "$FIXTURES/tetra-status-initializing" "$STUB/tetra-answer" ;;
        tetra) echo 1 >"$STUB/tetra-status" ;;
        hangs) touch "$STUB/tetra-hangs" ;;
        tcp | udp) cat "$FIXTURES/ss-$1-listener" >>"$STUB/ss" ;;
        ss) touch "$STUB/ss-fails" ;;
        dropin) echo /etc/systemd/system/service.d/x.conf >"$STUB/dropin" ;;
        fragment) echo /run/systemd/system/tetragon.service >"$STUB/fragment" ;;
    esac
    if run_script "$STAGE"; then return 1; fi
    grep -qF -- "$2" "$OUT" && [ ! -e "$MARKER" ] && [ "$(grep -c '^line ' "$OUT")" -eq 20 ] && ! grep -q '^line 20 ' "$OUT" && ! grep -q $'\033' "$OUT" && [ "$(grep '^line ' "$OUT" | awk 'length > 300' | wc -l)" -eq 0 ]
}

listener_of_another_pid_accepted() {
    fresh
    sed 's/PID/1019/' "$FIXTURES/ss-tcp-listener" >>"$STUB/ss"
    run_script "$STAGE"
}

uninstall_removes_all() {
    fresh
    local before
    before="$(content "$ROOT")"
    run_script "$STAGE" || return 1
    mkdir -p "$ROOT/run/tetragon/cgroup2"
    echo "$1" >"$STUB/mounts"
    printf 'x\n' >"$EXPORT/tetragon.log"
    mkdir "$ROOT/usr/local/lib/ostyr/.file-integrity.abcdefgh"
    : >"$CALLS"
    run_script --uninstall && [ "$before" = "$(content "$ROOT")" ] && [ "$(grep -c "^umount $ROOT/run/tetragon/cgroup2$" "$CALLS" || true)" -eq "$1" ] &&
        grep -v '^umount' "$CALLS" | cmp -s - <(printf 'systemctl disable --now --quiet tetragon.service\nsystemctl daemon-reload\n') || return 1
    : >"$CALLS"
    run_script --uninstall && grep -q 'nothing to remove' "$OUT" && [ ! -s "$CALLS" ]
}

uninstall_stops_at_a_mount() {
    fresh
    run_script "$STAGE" || return 1
    mkdir -p "$ROOT/run/tetragon/cgroup2/system.slice"
    case "$1" in fails) echo 1 >"$STUB/mounts"; touch "$STUB/umount-fails" ;; six) echo 6 >"$STUB/mounts" ;; esac
    ! run_script --uninstall && grep -q 'is still mounted' "$OUT" && [ -d "$ROOT/run/tetragon/cgroup2/system.slice" ] && [ "$(grep -c '^umount' "$CALLS")" -eq 5 ]
}

uninstall_never_crosses_a_mount() {
    fresh
    run_script "$STAGE" || return 1
    mkdir -p "$ROOT/run/tetragon/other"
    mount -t tmpfs -o size=64k tmpfs "$ROOT/run/tetragon/other"
    : >"$ROOT/run/tetragon/other/kept"
    local status=0 kept=0
    run_script --uninstall || status=$?
    if [ -e "$ROOT/run/tetragon/other/kept" ]; then kept=1; fi
    umount "$ROOT/run/tetragon/other"
    [ "$status" -ne 0 ] && [ "$kept" -eq 1 ]
}

uninstall_foreign_refused() {
    fresh
    run_script "$STAGE" || return 1
    case "$1" in bytes) echo '#' >>"$UNIT" ;; dropin) mkdir "$UNIT.d" ;; run) mkdir -p "$ROOT/run/systemd/system"; cp "$UNIT" "$ROOT/run/systemd/system/" ;; esac
    : >"$CALLS"
    refused "$2" --uninstall
}

uninstall_reads_back() {
    fresh
    run_script "$STAGE" || return 1
    case "$1" in pid) touch "$STUB/survives" ;; process) ln -s "$INSTALLED/tetragon (deleted)" "$ROOT/proc/77/exe" ;; esac
    ! run_script --uninstall && grep -qF "$2" "$OUT"
}

uninstall_unsafe_library_refused() {
    fresh
    run_script "$STAGE" || return 1
    chmod 0777 "$ROOT/usr/local/lib/ostyr"
    ! run_script --uninstall && grep -q 'group- or other-writable' "$OUT" && [ -e "$INSTALLED/tetragon" ] && [ -e "$UNIT" ]
}

usage_refused() {
    fresh
    refused 'usage:' && refused 'usage:' '' && refused 'usage:' --remove && refused 'usage:' "$STAGE" x && refused 'usage:' --uninstall x
}

not_root_refused() {
    fresh
    ! AGENT_INSTALL_ROOT="$ROOT" setpriv --reuid 65534 --regid 65534 --clear-groups "$DIST/file-integrity.sh" "$STAGE" >"$OUT" 2>&1 && grep -q 'run as root' "$OUT"
}

lock_refused() {
    fresh
    local lock="$ROOT/run/ostyr-file-integrity" status=0
    case "$1" in
        held) mkdir -m 0700 "$lock"; (umask 077 && : >"$lock/lock"); exec 8>>"$lock/lock"; flock -n 8 ;;
        open) mkdir -m 0755 "$lock" ;;
        link) mkdir -m 0700 "$HARNESS/lockdir-$$" 2>/dev/null || true; ln -s "$HARNESS/lockdir-$$" "$lock" ;;
        file-link) mkdir -m 0700 "$lock"; ln -s /etc/passwd "$lock/lock" ;;
        file-mode) mkdir -m 0700 "$lock"; : >"$lock/lock"; chmod 0644 "$lock/lock" ;;
    esac
    run_script "$STAGE" || status=$?
    exec 8>&-
    [ "$status" -ne 0 ] && grep -qF "$2" "$OUT" && [ ! -e "$INSTALLED" ] && [ ! -s "$CALLS" ]
}

full_disk_changes_nothing() {
    fresh
    sed -i 's/^readonly MAX_UNPACKED_BLOCKS=.*/readonly MAX_UNPACKED_BLOCKS=0/' "$DIST/file-integrity.sh"
    refused 'cannot be unpacked' "$STAGE" && no_work_left
}

caller_environment_ignored() {
    fresh
    TAR_OPTIONS=--absolute-names BASH_ENV=/nonexistent run_script "$STAGE" && ! TAR_OPTIONS=--nonsense tar --version >/dev/null 2>&1 && fresh && TAR_OPTIONS=--nonsense run_script "$STAGE"
}

stage_script_works() {
    make_dist
    make_tarball good
    write_pin
    rm -rf "$HARNESS/made"
    "$DIST/file-integrity-stage.sh" "$HARNESS/made" "$HARNESS/tarball" >"$OUT" 2>&1 && [ "$(stat -c %a "$HARNESS/made")" = 700 ] && [ "$(cd "$HARNESS/made" && find . -mindepth 1 | sort)" = "$(printf './SHA256SUMS\n./%s' "$TARBALL")" ] &&
        (cd "$HARNESS/made" && sha256sum --quiet --strict -c SHA256SUMS) || return 1
    make_root
    rm -rf "$STAGE"
    cp -r "$HARNESS/made" "$STAGE"
    run_script "$STAGE"
}

stage_script_refuses() {
    make_dist
    make_tarball good
    write_pin
    rm -rf "$HARNESS/made"
    local message
    case "$1" in
        existing) mkdir "$HARNESS/made"; message='must not exist' ;;
        link) ln -s "$HARNESS/tree" "$HARNESS/made"; message='must not exist' ;;
        byte) printf 'X' | dd of="$HARNESS/tarball" bs=1 seek=20 conv=notrunc status=none; message='pinned SHA-256' ;;
        size) printf 'X' >>"$HARNESS/tarball"; message='is not a file of' ;;
        pin) echo 'touch /x' >>"$DIST/tetragon.pin"; message='exactly five lines' ;;
        url) sed -i 's,cilium,evil,' "$DIST/tetragon.pin"; message='not the release URL' ;;
    esac
    ! "$DIST/file-integrity-stage.sh" "$HARNESS/made" "$HARNESS/tarball" >"$OUT" 2>&1 && grep -q "$message" "$OUT" && [ ! -e "$HARNESS/made/SHA256SUMS" ] && case "$1" in existing | link) [ -e "$HARNESS/made" ] ;; *) [ ! -e "$HARNESS/made" ] ;; esac
}

# The download: a stub curl in place of /usr/bin/curl records its arguments and writes the tarball.
stage_script_downloads() {
    make_dist
    make_tarball good
    write_pin
    rm -rf "$HARNESS/made" "$STUB"
    mkdir -p "$STUB"
    printf '#!/bin/bash\nprintf "%%s\\n" "$@" >%q\nwhile [ "$1" != --output ]; do shift; done\ncat %q >"$2"\n' "$STUB/curl-args" "$HARNESS/tarball" >"$STUB/curl"
    chmod 0755 "$STUB/curl"
    sed -i "s|^readonly CURL_PROGRAM=.*|readonly CURL_PROGRAM=$STUB/curl|" "$DIST/file-integrity-stage.sh"
    "$DIST/file-integrity-stage.sh" "$HARNESS/made" >"$OUT" 2>&1 &&
        [ "$(tr '\n' ' ' <"$STUB/curl-args")" = "-q --proto =https --proto-redir =https --fail --location --silent --show-error --max-time 900 --max-filesize 100000000 --output $HARNESS/made/.download https://github.com/cilium/tetragon/releases/download/$VERSION/$TARBALL " ] || return 1
    rm -rf "$HARNESS/made"
    printf 'X' >>"$HARNESS/tarball"
    ! "$DIST/file-integrity-stage.sh" "$HARNESS/made" >"$OUT" 2>&1 && grep -q 'pinned SHA-256' "$OUT" && [ ! -e "$HARNESS/made" ]
}

shipped_pin_is_the_lab_pin() {
    local digest url
    make_dist
    digest="$(sed -n 's/^sha256 //p' "$AGENT_DIR/tetragon.pin")"
    url="$(sed -n 's/^url //p' "$AGENT_DIR/tetragon.pin")"
    [[ $digest =~ ^[0-9a-f]{64}$ ]] && grep -q "$digest" "$REPO_DIR/lab/tetragon-fetch.sh" && [ "$(sed -n 's/^version //p' "$AGENT_DIR/tetragon.pin")" = "$VERSION" ] && [ "$url" = "https://github.com/cilium/tetragon/releases/download/$VERSION/$TARBALL" ] &&
        [ "$(grep -c '' "$AGENT_DIR/tetragon.pin")" -eq 5 ]
}

unit_is_closed() {
    make_dist
    local unit="$DIST/tetragon.service" option
    for option in health-server-address metrics-server gops-address pprof-address; do grep -qE "^ExecStart=.* --$option= " "$unit" || return 1; done
    ! grep -qE '6789|54321|0\.0\.0\.0|localhost|127\.0' "$unit" && grep -qE ' --server-address unix:///run/ostyr-tetragon/tetragon.sock ' "$unit" && grep -qx 'IPAddressDeny=any' "$unit" &&
        grep -qx 'RestrictAddressFamilies=AF_UNIX AF_NETLINK' "$unit" && grep -qx 'NoNewPrivileges=yes' "$unit" && grep -qx 'UMask=0077' "$unit" && grep -qx 'RuntimeDirectoryMode=0700' "$unit"
}

unit_limits_are_the_measured_ones() {
    make_dist
    local unit="$DIST/tetragon.service"
    grep -qx 'MemoryMax=1280M' "$unit" && grep -qx 'Environment=GOMEMLIMIT=700MiB' "$unit" && grep -q ' --process-cache-size 1024 ' "$unit" && grep -q ' --export-file-max-size-mb 50 --export-file-max-backups 2 --export-file-perm 600 ' "$unit" &&
        grep -q ' --enable-process-ns ' "$unit" && grep -qx 'Restart=always' "$unit" && grep -qx 'StartLimitIntervalSec=0' "$unit" && grep -qx 'readonly READY_SECONDS=60' "$AGENT_DIR/file-integrity.sh"
}

# The export must carry the agent's own `systemctl show`: its arguments and its path are read in the agent's sources.
unit_matches_the_agent() {
    make_dist
    local sensor="${SENSOR_SOURCE:-$REPO_DIR/crates/agent-linux/src/sensor.rs}" model="$REPO_DIR/crates/agent-linux/src/model.rs" keys unit_name program shown
    keys="$(sed -n 's/^pub const SHOW_KEYS: \[&str; [0-9]*\] = \[\(.*\)\];$/\1/p' "$sensor" | tr -d '" ')"
    unit_name="$(sed -n 's/^pub const UNIT_NAME: &str = "\(.*\)";$/\1/p' "$sensor")"
    program="$(sed -n 's/^pub const SYSTEMCTL_PATH: &str = "\(.*\)";$/\1/p' "$model")"
    shown="$(sed -n '/^pub fn show_arguments/,/^}/p' "$sensor" | tr -d ' \n')"
    [ -n "$keys" ] && [ -n "$unit_name" ] && [ -n "$program" ] && [[ $shown == *"[\"show\",\"-p\",\"$keys\",UNIT_NAME]"* ]] &&
        grep -qF "\\\"binary_regex\\\":[\\\"^$program\$\\\"],\\\"arguments_regex\\\":[\\\"^show -p $keys $unit_name\$\\\"]" "$DIST/tetragon.service"
}

an_agent_key_added_is_seen() {
    sed 's/^pub const SHOW_KEYS: .*/pub const SHOW_KEYS: [\&str; 4] = ["ActiveState", "SubState", "ExecMainPID", "NRestarts"];/' "$REPO_DIR/crates/agent-linux/src/sensor.rs" >"$HARNESS/sensor.rs"
    ! cmp -s "$HARNESS/sensor.rs" "$REPO_DIR/crates/agent-linux/src/sensor.rs" && ! SENSOR_SOURCE="$HARNESS/sensor.rs" unit_matches_the_agent || return 1
    sed -i 's/"ActiveState,SubState,ExecMainPID", UNIT_NAME/"ActiveState,SubState,ExecMainPID,NRestarts", UNIT_NAME/' "$HARNESS/sensor.rs"
    ! SENSOR_SOURCE="$HARNESS/sensor.rs" unit_matches_the_agent
}

unit_directories_are_all_scanned() {
    grep -oE '/(etc|run|usr|lib)[a-z./]*systemd/[a-z.]+' <(sed -n '/^readonly UNIT_DIRS=/,/)$/p' "$AGENT_DIR/file-integrity.sh") | sort | cmp -s - <({ cat "$FIXTURES/unit-paths"; echo /lib/systemd/system; } | sort)
}

only_safe_removals() {
    make_dist
    ! grep -E 'rm -[a-z]*r' "$DIST/file-integrity.sh" "$DIST/file-integrity-stage.sh" | grep -v -- '--one-file-system' && ! grep -Eq '(sh|bash)[ ]-c|eval |source ' "$DIST/file-integrity.sh" "$DIST/file-integrity-stage.sh"
}

shellcheck_is_clean() {
    shellcheck "$AGENT_DIR/file-integrity.sh" "$AGENT_DIR/file-integrity-stage.sh" >"$OUT" 2>&1 && shellcheck --severity=warning "$TESTS_DIR/file-integrity-test.sh" >"$OUT" 2>&1
}

run_checks() {
    local kind directory
    expect "a first run installs exactly the pinned tree, the unit, the directories and the marker, and starts it" first_run_installs
    expect "a rerun over old dates changes nothing and does not restart" rerun_changes_nothing
    expect "a rerun starts a stopped daemon" rerun_starts_stopped
    for kind in content mode extra owner link unit-mode; do expect "a damaged installation ($kind) is replaced and restarted, the marker gone first" damaged_file_replaced "$kind"; done
    expect "another version replaces the tree, restarts and prints the window" other_version_replaced
    expect "a unit of an earlier version is replaced and restarted" older_unit_upgraded
    expect "a run killed after the rename is repaired by exactly one restart" killed_run_repaired
    expect "a failed read-back leaves no marker, the next run restarts" failed_read_back_leaves_no_marker
    for kind in gone other newline; do expect "a marker that is $kind means a restart" marker_differs_restarts "$kind"; done
    expect "a changed byte in the tarball is refused" changed_byte_refused
    expect "a changed byte with a matching SHA256SUMS is refused by the pin" changed_byte_and_sums_refused
    expect "a tarball of another size is refused" size_refused
    expect "a changed pin digest is refused" pin_refused 's/^sha256 ...../sha256 00000/' 'does not name the pinned tarball'
    expect "a pin with another URL is refused" pin_refused 's,cilium,evil,' 'not the release URL'
    expect "a pin with a sixth line is refused" pin_refused '$a touch /x' 'exactly five lines'
    expect "a pin with a bad version is refused" pin_refused '1s/.*/version v1.8.0;id/' 'line 1 of tetragon.pin'
    expect "a pin with a bad size is refused" pin_refused 's/^bytes /bytes 0/' 'line 4 of tetragon.pin'
    expect "a pin with a bad count is refused" pin_refused 's/^objects .*/objects x/' 'line 5 of tetragon.pin'
    expect "a member with .. is refused" bad_tarball_refused dotdot 'leaves its directory'
    expect "an absolute member is refused" bad_tarball_refused absolute 'leaves its directory'
    expect "a symbolic link as program is refused" bad_tarball_refused symlink 'not a regular file'
    expect "a symbolic link as object is refused" bad_tarball_refused symlink-object 'not a regular file'
    expect "a hard link is refused" bad_tarball_refused hardlink 'more than one link'
    expect "a device is refused" bad_tarball_refused device 'not a regular file'
    expect "a file that is no object in bpf is refused" bad_tarball_refused extra 'other than objects'
    expect "an object named like an option is refused" bad_tarball_refused dash 'other than objects'
    expect "a fourth object is refused" bad_tarball_refused fourth 'does not hold exactly'
    expect "a missing object is refused" bad_tarball_refused missing 'does not hold exactly'
    expect "a missing tetra is refused" bad_tarball_refused no-tetra 'does not hold exactly'
    expect "a member present twice is refused" bad_tarball_refused twice 'does not hold exactly'
    expect "a member with a space is refused" bad_tarball_refused space 'unexpected name'
    expect "a tarball of more than 1000 members is refused" bad_tarball_refused many 'tarball'
    expect "a stage, a pin and a unit rewritten after the copy change nothing" stage_swapped_after_copy
    expect "a stage owned by a user is refused" stage_not_ours_refused owner 'is not owned by root'
    expect "a group-writable stage is refused" stage_not_ours_refused writable 'group- or other-writable'
    expect "a tarball owned by a user is refused" stage_not_ours_refused tarball-owner 'is not a regular root-owned file'
    expect "a symlinked SHA256SUMS is refused" stage_not_ours_refused sums-link 'is not a regular root-owned file'
    expect "a symlinked tarball is refused" stage_not_ours_refused tarball-link 'does not hold'
    expect "a writable pin is refused" stage_not_ours_refused pin-writable 'is not a regular root-owned file'
    expect "a writable unit beside the script is refused" stage_not_ours_refused unit-writable 'is not a regular root-owned file'
    expect "a writable script directory is refused" stage_not_ours_refused dist-writable 'group- or other-writable'
    expect "an absent stage is refused" stage_not_ours_refused absent 'is not a directory'
    expect "another processor is refused" host_refused machine 'not x86_64'
    for kind in 6.7.12-generic 5.15.0-100-generic 6.1.0-28-amd64; do expect "kernel $kind is refused" host_refused "kernel-$kind" 'is older than 6.8'; done
    expect "an unreadable kernel version is refused" host_refused kernel-abc 'cannot be read'
    for kind in 6.8.0-1-generic 6.12.48+deb13-amd64 7.0.0-56-generic 10.0; do expect "kernel $kind is accepted" host_accepted "kernel-$kind"; done
    expect "a kernel without BTF is refused" host_refused btf 'no BTF'
    expect "lockdown confidentiality is refused" host_refused lockdown '[confidentiality]'
    expect "lockdown integrity is accepted and printed" host_accepted integrity
    expect "a host without a lockdown file is accepted" host_accepted no-lockdown
    expect "less than 1 GiB under /usr/local is refused" host_refused disk-usr_local 'free under /usr/local'
    expect "less than 1 GiB under /var/lib is refused" host_refused disk-var_lib 'free under /var/lib'
    expect "a host without the agent is refused" host_refused agent 'install the agent'
    for kind in etc/tetragon usr/lib/tetragon usr/local/lib/tetragon usr/local/bin/tetragon; do
        expect "an existing /$kind is refused" host_refused "path-$kind" 'another Tetragon'
        expect "a dangling link /$kind is refused" host_refused "link-$kind" 'another Tetragon'
    done
    while read -r directory; do
        expect "a foreign unit in $directory is refused" host_refused "unit-${directory#/}" 'is not the unit of this script'
        expect "a drop-in in $directory is refused" host_refused "dropin-${directory#/}" 'changes the unit'
        if [ "$directory" != /etc/systemd/system ]; then expect "our unit planted in $directory is refused" host_refused "same-${directory#/}" 'is not the unit of this script'; fi
    done <"$FIXTURES/unit-paths"
    expect "the unit directories are those of a real systemd" unit_directories_are_all_scanned
    expect "a symlinked library directory is refused" host_refused library-link 'is a symbolic link'
    expect "a group-writable library directory is refused" host_refused library-writable 'group- or other-writable'
    expect "a symlinked export directory is refused" host_refused export-link 'is not a root 0700 directory'
    expect "an export directory of another user is refused" host_refused export-owner 'is not a root 0700 directory'
    expect "an export directory open to others is refused" host_refused export-open 'is not a root 0700 directory'
    expect "a policy directory of another user is refused" host_refused policies-owner 'is not a root 0755 directory'
    expect "a symlinked marker is refused" host_refused marker-link 'is not a regular root-owned file'
    expect "a daemon that dies fails the run, with 20 cut log lines" read_back_fails dies 'does not answer'
    expect "a daemon that only initialises fails the run (tetra exits 0)" read_back_fails initializing 'does not answer'
    expect "a failing tetra fails the run" read_back_fails tetra 'does not answer'
    expect "a tetra that hangs fails the run" read_back_fails hangs 'does not answer'
    expect "a TCP listener fails the run" read_back_fails tcp 'listens on the network'
    expect "a UDP socket fails the run" read_back_fails udp 'listens on the network'
    expect "a failing ss fails the run" read_back_fails ss 'cannot be read'
    expect "a drop-in fails the run" read_back_fails dropin 'a drop-in changes'
    expect "another unit file fails the run" read_back_fails fragment 'another unit file'
    expect "a listener of another process is no failure" listener_of_another_pid_accepted
    for kind in 0 1 2 5; do expect "--uninstall with $kind mount(s) removes everything, the second run says so" uninstall_removes_all "$kind"; done
    expect "--uninstall stops when umount fails" uninstall_stops_at_a_mount fails
    expect "--uninstall stops at a sixth mount" uninstall_stops_at_a_mount six
    expect "--uninstall never removes below another mount" uninstall_never_crosses_a_mount
    expect "--uninstall refuses a unit with other bytes, nothing touched" uninstall_foreign_refused bytes 'is not the unit of this script'
    expect "--uninstall refuses a drop-in, nothing touched" uninstall_foreign_refused dropin 'changes the unit'
    expect "--uninstall refuses a second unit, nothing touched" uninstall_foreign_refused run 'is not the unit of this script'
    expect "--uninstall names a daemon that is left" uninstall_reads_back pid 'process is left'
    expect "--uninstall names a process of the tree that is left" uninstall_reads_back process 'a process of'
    expect "--uninstall refuses a writable library directory" uninstall_unsafe_library_refused
    expect "bad arguments are refused" usage_refused
    expect "a run by another user is refused" not_root_refused
    expect "a held lock is refused" lock_refused held 'is running'
    expect "an open lock directory is refused" lock_refused open 'is not a root 0700 directory'
    expect "a symlinked lock directory is refused" lock_refused link 'is a symbolic link'
    expect "a symlinked lock file is refused" lock_refused file-link 'is a symbolic link'
    expect "an open lock file is refused" lock_refused file-mode 'is not a regular root 0600 file'
    expect "a write that fails while unpacking changes nothing" full_disk_changes_nothing
    expect "TAR_OPTIONS of the caller is ignored" caller_environment_ignored
    expect "the stage script makes a stage that installs" stage_script_works
    for kind in existing link byte size pin url; do expect "the stage script refuses: $kind" stage_script_refuses "$kind"; done
    expect "the stage script downloads over HTTPS only, with limits, and checks before it renames" stage_script_downloads
    expect "the shipped pin is the one of the lab" shipped_pin_is_the_lab_pin
    expect "the unit opens no address" unit_is_closed
    expect "the unit limits are the measured ones and the read-back is capped at 60 s" unit_limits_are_the_measured_ones
    expect "the unit exports the agent's own systemctl show" unit_matches_the_agent
    expect "a key added to the agent alone is seen" an_agent_key_added_is_seen
    expect "every recursive removal stays on one file system" only_safe_removals
    expect "shellcheck is clean" shellcheck_is_clean
}

# The mutated copy must fail the one check named after it.
mutant_is_caught() {
    local program="$1" caught=1
    shift
    MUTATION="$program"
    make_dist
    if cmp -s "$DIST/file-integrity.sh" "$HARNESS/before" && cmp -s "$DIST/file-integrity-stage.sh" "$HARNESS/before-stage" && cmp -s "$DIST/tetragon.service" "$HARNESS/before-unit"; then
        echo "the mutant changes nothing"
    elif ! bash -n "$DIST/file-integrity.sh" || ! bash -n "$DIST/file-integrity-stage.sh"; then
        echo "the mutant is no shell script"
    elif ! "$@"; then
        caught=0
    fi
    MUTATION=""
    return "$caught"
}

# mutant <name> <sed -E program> <check> [arguments]
mutant() {
    local name="$1" program="$2"
    shift 2
    if [ -z "${MUTANT_ONLY:-}" ] || [[ $name =~ $MUTANT_ONLY ]]; then expect "mutant $name is caught by: $*" mutant_is_caught "$program" "$@"; fi
}

run_mutants() {
    mutant digest_unchecked 's/^    \[ "\$\(digest_of "\$work_dir\/tarball"\)" = .*/    :/' changed_byte_refused
    mutant digest_after_unpack '/^    \[ "\$\(digest_of "\$work_dir\/tarball"\)" = /d; s/^    (.*); unpack$/    \1; unpack; [ "$(digest_of "$work_dir\/tarball")" = "$PIN_SHA256" ] || fail "late SHA-256"/' changed_byte_refused
    mutant sums_unchecked 's/^    printf .* \| cmp -s - "\$work_dir\/sums" .*/    :/' changed_byte_and_sums_refused
    mutant size_unchecked 's/ && \[ "\$\(stat -c %s "\$tarball"\)" -eq "\$PIN_BYTES" \]//; s/ && \[ "\$\(stat -c %s "\$1"\)" -le "\$2" \]//' size_refused
    mutant pin_url_unchecked '/^    \[ "\$\{lines\[1\]\}" = /d' pin_refused 's,cilium,evil,' 'not the release URL'
    mutant pin_lines_unchecked '/^    \[ "\$\{#lines\[@\]\}" -eq 5 \]/d' pin_refused '$a touch /x' 'exactly five lines'
    mutant dotdot_unchecked '/leaves its directory/d' bad_tarball_refused dotdot 'leaves its directory'
    mutant absolute_unchecked "s/'\^\/\|\(\^/'(^/" bad_tarball_refused absolute 'leaves its directory'
    mutant names_unchecked '/unexpected name/d' bad_tarball_refused space 'unexpected name'
    mutant kinds_unchecked '/is not a regular file"$/d' bad_tarball_refused symlink 'not a regular file'
    mutant links_unchecked '/with more than one link"$/d' bad_tarball_refused hardlink 'more than one link'
    mutant objects_unchecked '/other than objects/d' bad_tarball_refused extra 'other than objects'
    mutant count_unchecked '/does not hold exactly tetragon/d' bad_tarball_refused missing 'does not hold exactly'
    mutant members_uncapped 's/ \| head -n "\$\(\(MAX_MEMBERS \+ 1\)\)"//; /holds more than \$MAX_MEMBERS/d' bad_tarball_refused many 'tarball'
    mutant owner_kept 's/ --no-same-owner//; /chown -R 0:0/d' first_run_installs
    mutant modes_kept '/chmod 0755 "\$new" /d' first_run_installs
    mutant unpack_from_stage 's/tar -xzf "\$work_dir\/tarball"/tar -xzf "$stage\/$PIN_TARBALL"/' stage_swapped_after_copy
    mutant unit_read_twice 's/cat "\$work_dir\/unit" >"\$temporary"/cat "$SCRIPT_DIR\/$UNIT_NAME" >"$temporary"/' stage_swapped_after_copy
    mutant stage_owner_unchecked '/^    refuse_unsafe_ancestors "\$stage"/d' stage_not_ours_refused owner 'is not owned by root'
    mutant script_directory_unchecked '/^refuse_unsafe_ancestors "\$SCRIPT_DIR"/d' stage_not_ours_refused dist-writable 'group- or other-writable'
    mutant pin_owner_unchecked '/^    check_root_file "\$SCRIPT_DIR\/tetragon.pin"/d' stage_not_ours_refused pin-writable 'is not a regular root-owned file'
    mutant machine_unchecked '/^    \[ "\$\("\$UNAME" -m\)" = x86_64/d' host_refused machine 'not x86_64'
    mutant kernel_minor_unchecked 's/readonly MIN_KERNEL_MINOR=8/readonly MIN_KERNEL_MINOR=0/' host_refused kernel-6.7.12-generic 'is older than 6.8'
    mutant kernel_major_only 's/"\$\{BASH_REMATCH\[1\]\}" -gt "\$MIN_KERNEL_MAJOR"/1 -eq 0/' host_accepted kernel-7.0.0-56-generic
    mutant btf_unchecked '/^    \[ -f "\$DEST\/sys\/kernel\/btf/d' host_refused btf 'no BTF'
    mutant lockdown_unchecked "/'\[confidentiality\]'/d" host_refused lockdown '[confidentiality]'
    mutant disk_unchecked 's/ && \[ "\$free" -ge "\$MIN_FREE_KIB" \]//' host_refused disk-usr_local 'free under /usr/local'
    mutant disk_one_place 's/in \/usr\/local \/var\/lib; do/in \/usr\/local; do/' host_refused disk-var_lib 'free under /var/lib'
    mutant agent_unchecked '/install the agent with a bundle/d' host_refused agent 'install the agent'
    mutant paths_unchecked 's/^        ! is_present "\$DEST\$path" .*/        :/' host_refused path-etc/tetragon 'another Tetragon'
    mutant dangling_path_missed 's/\[ -e "\$1" \] \|\| \[ -L "\$1" \]/[ -e "$1" ]/' host_refused link-etc/tetragon 'another Tetragon'
    mutant library_path_missed 's/ \/usr\/local\/lib\/tetragon / /' host_refused path-usr/local/lib/tetragon 'another Tetragon'
    mutant unit_always_ours 's/&& unit_is_ours "\$path"/\&\& true/' uninstall_foreign_refused bytes 'is not the unit of this script'
    mutant older_units_unknown 's/ "\$\{PREVIOUS_UNIT_DIGESTS\[@\]\}"; do/; do/' older_unit_upgraded
    mutant unit_any_directory 's/\{ \[ "\$path" = "\$UNIT_FILE" \] && unit_is_ours "\$path"; \}/unit_is_ours "$path"/' host_refused same-run/systemd/system 'is not the unit of this script'
    mutant dropin_unchecked '/changes the unit: remove it first/d' host_refused dropin-etc/systemd/system 'changes the unit'
    mutant control_directory_missed 's/\/etc\/systemd\/system.control //' host_refused unit-etc/systemd/system.control 'is not the unit of this script'
    mutant ancestor_link_followed '/^        \[ ! -L "\$directory" \] /d' host_refused library-link 'is a symbolic link'
    mutant ancestor_mode_unchecked '/is group- or other-writable \(mode/d' host_refused library-writable 'group- or other-writable'
    mutant export_directory_unchecked '/^    if is_present "\$EXPORT_DIR"; then check/d' host_refused export-owner 'is not a root 0700 directory'
    mutant policy_directory_unchecked '/^    if is_present "\$POLICY_DIR"; then check/d' host_refused policies-owner 'is not a root 0755 directory'
    mutant always_restart 's/if \[ "\$changed" -eq 0 \] && .*; then/if false; then/' rerun_changes_nothing
    mutant always_replace 's/\|\| \[ "\$\(tree_state "\$INSTALL_DIR"\)" != "\$wanted" \]/|| true/' rerun_changes_nothing
    mutant tree_unread 's/\|\| \[ "\$\(tree_state "\$INSTALL_DIR"\)" != "\$wanted" \]//' damaged_file_replaced content
    mutant tree_digests_only "s/%U %G %m %n %P/%P/" damaged_file_replaced mode
    mutant unit_mode_unread 's/ \|\| \[ "\$\(stat -c .%u:%g %a. "\$UNIT_FILE"\)" != "0:0 644" \]//' damaged_file_replaced unit-mode
    mutant marker_not_removed_first '/^ +rm -f -- "\$MARKER"$/d' damaged_file_replaced content
    mutant marker_ignored 's/ && \[ -f "\$MARKER" \] && \[ "\$\(cat "\$MARKER" && printf \.\)" = "\$text" \]//' killed_run_repaired
    mutant marker_before_read_back 's/^        "\$SYSTEMCTL" restart "\$UNIT_NAME"$/        write_marker "${text%.}"; "$SYSTEMCTL" restart "$UNIT_NAME"/' failed_read_back_leaves_no_marker
    mutant marker_content_unread 's/\[ "\$\(cat "\$MARKER" && printf \.\)" = "\$text" \]/true/' marker_differs_restarts other
    mutant stopped_stays_stopped '/then "\$SYSTEMCTL" start "\$UNIT_NAME"; fi$/d' rerun_starts_stopped
    mutant leftovers_kept 's/^    find "\$LIBRARY_DIR" -mindepth .*/    :/' killed_run_repaired
    mutant leftovers_by_wide_name 's/-name "\$WORK_PREFIX\.\?{8}"/-name "$WORK_PREFIX.*"/' killed_run_repaired
    mutant answer_unread 's/ && \[ "\$answer" = "Health Status: running" \]//' read_back_fails initializing 'does not answer'
    mutant answer_status_unread 's/status 2>\/dev\/null\)" && /status 2>\/dev\/null)"; /' read_back_fails tetra 'does not answer'
    mutant tetra_not_asked 's/ && daemon_answers / /' read_back_fails tetra 'does not answer'
    mutant sockets_unread '/^    if grep -qE "\[\(,\]pid=/d' read_back_fails tcp 'listens on the network'
    mutant udp_unread 's/<<<"\$sockets"/<<<"$(grep ^tcp <<<"$sockets")"/' read_back_fails udp 'listens on the network'
    mutant pid_prefix_matches 's/pid=\$pid,/pid=$pid/' listener_of_another_pid_accepted
    mutant ss_failure_ignored 's/ \|\| show_log_and_fail "the listening sockets cannot be read"/ || true/' read_back_fails ss 'cannot be read'
    mutant dropins_unread '/a drop-in changes \$UNIT_NAME/d' read_back_fails dropin 'a drop-in changes'
    mutant fragment_unread '/systemd runs another unit file/d' read_back_fails fragment 'another unit file'
    mutant log_uncut 's/ \| cut -c "1-\$LOG_LINE_BYTES"//' read_back_fails dies 'does not answer'
    mutant log_raw "s/ \| tr -c '\[:print:\]\\\\n' '\?'//" read_back_fails dies 'does not answer'
    mutant umount_unchecked '/is still mounted: nothing below/d' uninstall_stops_at_a_mount fails
    mutant umount_once 's/readonly MAX_UNMOUNTS=5/readonly MAX_UNMOUNTS=1/' uninstall_removes_all 2
    mutant umount_without_end 's/readonly MAX_UNMOUNTS=5/readonly MAX_UNMOUNTS=50/' uninstall_stops_at_a_mount six
    mutant mounts_crossed 's/rm -rf --one-file-system -- "\$\{paths/rm -rf -- "${paths/' uninstall_never_crosses_a_mount
    mutant uninstall_before_ownership '/^uninstall_all\(\)/,/^\}/{ /^    refuse_foreign_unit$/d; s/^    unmount_cgroup$/    refuse_foreign_unit; unmount_cgroup/ }' uninstall_foreign_refused bytes 'is not the unit of this script'
    mutant export_left 's/ "\$EXPORT_DIR" "\$MARKER"\)/ "$MARKER")/' uninstall_removes_all 0
    mutant marker_left 's/"\$EXPORT_DIR" "\$MARKER"\)/"$EXPORT_DIR")/; /^uninstall_all\(\)/,/^\}/{ /rm -f -- "\$MARKER"/d }' uninstall_removes_all 0
    mutant left_pid_unread '/a Tetragon process is left/d' uninstall_reads_back pid 'process is left'
    mutant left_process_unread '/a process of \$INSTALL_DIR is left/d' uninstall_reads_back process 'a process of'
    mutant uninstall_ancestors_unchecked '/^uninstall_all\(\)/,/^\}/{ /refuse_unsafe_ancestors/d }' uninstall_unsafe_library_refused
    mutant root_unchecked '/^\[ "\$\(id -u\)" -eq 0 \]/d' not_root_refused
    mutant lock_dropped '/^    \/usr\/bin\/flock -n 9/d' lock_refused held 'is running'
    mutant lock_directory_unchecked '/^    check_directory "\$LOCK_DIR" 700/d' lock_refused open 'is not a root 0700 directory'
    mutant lock_link_followed '/"\$LOCK_FILE"\) is a symbolic link/d' lock_refused file-link 'is a symbolic link'
    mutant work_directory_left '/^trap cleanup EXIT/d' full_disk_changes_nothing
    mutant tar_options_kept '/^unset TAR_OPTIONS/d' caller_environment_ignored
    MUTATED_FILE=file-integrity-stage.sh
    mutant stage_digest_unchecked '/does not have the pinned SHA-256/d' stage_script_refuses byte
    mutant stage_directory_reused 's/^mkdir -m 0700 -- "\$1" \|\| .*/mkdir -p "$1"/' stage_script_refuses existing
    mutant stage_left_behind '/^trap cleanup EXIT/d' stage_script_refuses byte
    mutant stage_plain_http 's/--proto =https --proto-redir =https //' stage_script_downloads
    mutant stage_pin_url_unchecked '/^\s*\[ "\$\{lines\[1\]\}" = /d' stage_script_refuses url
    MUTATED_FILE=tetragon.service
    mutant health_address_open 's/--health-server-address= /--health-server-address=:6789 /' unit_is_closed
    mutant health_address_default 's/ --health-server-address= / /' unit_is_closed
    mutant pprof_default 's/ --pprof-address= / /' unit_is_closed
    mutant server_on_the_network 's/unix:\/\/\/run\/ostyr-tetragon\/tetragon.sock/localhost:54321/' unit_is_closed
    mutant memory_limit_dropped '/^MemoryMax=/d' unit_limits_are_the_measured_ones
    mutant rotation_small 's/max-size-mb 50/max-size-mb 10/' unit_limits_are_the_measured_ones
    mutant liveness_key_added 's/ExecMainPID tetragon/ExecMainPID,NRestarts tetragon/' unit_matches_the_agent
    mutant liveness_program_moved 's/\^\/usr\/bin\/systemctl/^\/bin\/systemctl/' unit_matches_the_agent
    MUTATED_FILE=file-integrity.sh
    mutant removal_unbounded 's/rm -rf --one-file-system -- "\$work_dir"/rm -rf -- "$work_dir"/' only_safe_removals
}

run_list() {
    if [ "${1:-}" = mutants ]; then run_mutants; else run_checks; fi
}

run_shards() {
    local i pid
    local -a pids=()
    for ((i = 0; i < SHARDS; i++)); do
        env "SHARD=$i" "SHARDS=$SHARDS" "$TESTS_DIR/file-integrity-test.sh" "$@" >"$HARNESS/shard.$i" 2>&1 &
        pids+=("$!")
    done
    for pid in "${pids[@]}"; do wait "$pid" || failures=$((failures + 1)); done
    grep -hE '^(ok|FAIL|     last:|the mutant)' "$HARNESS"/shard.* || true
    checks="$(grep -hcE '^(ok|FAIL)' "$HARNESS"/shard.* | paste -sd+ | bc)"
    [ "$checks" -eq "$(sed -n 's/^listed //p' "$HARNESS/shard.0")" ] || { echo "a shard did not finish" >&2; failures=$((failures + 1)); }
}

if [ -n "$SHARD" ]; then
    run_list "$@"
    echo "listed $checks"
elif [ "$#" -eq 0 ] || [ "$1" = mutants ]; then
    run_shards "$@"
else
    expect "$*" "$@"
fi
if [ "$failures" -ne 0 ]; then
    echo "failures: $failures of $checks" >&2
    exit 1
fi
echo "all $checks checks passed"
