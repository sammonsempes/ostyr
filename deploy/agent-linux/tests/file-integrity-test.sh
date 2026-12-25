#!/bin/bash -p
# Usage: deploy/agent-linux/tests/file-integrity-test.sh [mutants | <check name>...]      (by hand, as root; it is not part of the gate)
# R01FM2, R01FM3: checks of file-integrity-stage.sh and file-integrity.sh by behaviour in a scratch root (AGENT_INSTALL_ROOT) with a small tarball of the same layout as the
# release and stub tools that record every call and answer with the output captured on a real host (fixtures/file-integrity). The copy under test differs from the shipped
# script by its hooks and its waits: TEST_HOOK runs between the copy of the stage and its use, EXCHANGE_HOOK between the two renames of the policy directory, RESTORE_HOOK
# between the two that put the old one back, CHANGE_HOOK between the change of the files and the restart, SECTION_HOOK between the watched-path list and the fim section,
# LATE_HOOK after the removals of --uninstall; the waits are 2 s for the daemons and the agents that never answer. The stub daemon loads what the policy directory holds
# when it starts, as the real one does; a line `# stub <mode>` in a policy makes that load go wrong.
# It runs in a lab VM only, never on a host that matters: one empty prefix in a mutant and the scripts act on the real root.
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
READY_CAP=180
ANSWER_CAP=20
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
readonly ROOT="$HARNESS/root" REPO="$HARNESS/repo" STAGE="$HARNESS/stage" OUT="$HARNESS/last.out"
readonly DIST="$REPO/deploy/agent-linux" ROLES="$REPO/crates/linux-fim/roles/linux.yaml"
readonly STUB="$HARNESS/stub" CALLS="$HARNESS/stub/calls"
readonly INSTALLED="$ROOT/usr/local/lib/ostyr/tetragon" UNIT="$ROOT/etc/systemd/system/tetragon.service"
readonly STATE="$ROOT/var/lib/ostyr-agent"
readonly MARKER="$STATE/file-integrity.applied" EXPORT="$STATE/tetragon-absent" POLICIES="$ROOT/etc/ostyr/tetragon-policies"
readonly CONFIG="$ROOT/etc/ostyr"
readonly TABLE="$CONFIG/fim-roles.yaml" PLANTED="$CONFIG/fim-planted.tsv" SETTINGS="$CONFIG/linux.yaml" AUDIT="$STATE/linux-audit.log"
readonly SETTINGS_TEXT='export_path: /var/lib/ostyr-agent/tetragon-absent/tetragon.log'
readonly SECTION=$'fim:\n  table: /etc/ostyr/fim-roles.yaml\n  role: homelab\n  planted: /etc/ostyr/fim-planted.tsv'

expect() {
    local description="$1"
    shift
    checks=$((checks + 1))
    if [ -n "$SHARD" ] && [ "$((checks % SHARDS))" -ne "$SHARD" ]; then return 0; fi
    READY_CAP=180
    ANSWER_CAP=20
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

# A tar header of the directory type whose name has no final slash: it is listed like a file and unpacked as a directory. It goes after the end of an archive, read with
# the zero blocks before it left out.
directory_member() {
    python3 -I - "$1" "$HARNESS/plain.tar" <<'P'
import os
import sys

name, path = sys.argv[1:]
with open(path, "rb") as archive:
    body = archive.read().rstrip(b"\0")
os.truncate(path, -(-len(body) // 512) * 512)
fields = [name.encode().ljust(100, b"\0"), b"0000755\0", b"0000000\0", b"0000000\0", b"00000000000\0", b"00000000000\0", b" " * 8, b"5", b"\0" * 100, b"ustar  \0"]
header = b"".join(fields).ljust(512, b"\0")
header = header[:148] + b"%06o\0 " % sum(header) + header[156:]
sys.stdout.buffer.write(header + b"\0" * 1024)
P
}

# The daemon as tetra shows it: the listing is the one captured on a real host, cut to the policies this daemon loaded.
cat >"$HARNESS/tetra-stub" <<'S'
echo "tetra $*" >>"$S/calls"
if [ -e "$S/marker-probe" ] && [ -e "$M" ]; then echo "marker present at $3" >>"$S/calls"; fi
mode="$(cat "$S/mode" 2>/dev/null)"
if [ -e "$S/tetra-hangs" ]; then sleep 30; fi
if [ "$3" = status ]; then
    case "$mode" in broken | loops) exit 1 ;; esac
    cat "$S/tetra-answer"
elif [ "$3 $4" = "tracingpolicy list" ]; then
    case "$mode" in list-hangs) sleep 30 ;; list-fails) exit 1 ;; silent) exit 0 ;; esac
    if [ "$mode" = columns ]; then head -n 1 "$F/tetra-policies" | sed 's/STATE/WHERE/'; else head -n 1 "$F/tetra-policies"; fi
    names="$(cat "$S/loaded")"
    if [ "$mode" = empty ] || { [ "$mode" = loops ] && [ -e "$S/listed" ]; }; then names=""; fi
    touch "$S/listed"
    for name in $names; do
        row="$(grep -F " $name " "$F/tetra-policies")"
        case "$mode $name" in
            "missing ostyr-fimx-homelab") ;;
            "error ostyr-fimx-homelab" | "broken ostyr-fimx-homelab" | "loops ostyr-fimx-homelab") sed 's/ostyr-fimz/ostyr-fimx/' "$F/tetra-policy-error" ;;
            "disabled ostyr-fimx-homelab") echo "${row/ enabled / disabled }" ;;
            "other-role ostyr-fimx-homelab") echo "${row/homelab/server }" ;;
            *) echo "$row" ;;
        esac
    done
    if [ "$mode" = unknown ]; then grep -F " ostyr-fimx-homelab " "$F/tetra-policies" | sed 's/fimx/fimy/'; fi
    if [ "$mode" = raw ]; then grep -F " ostyr-fimx-homelab " "$F/tetra-policies" | sed $'s/fimx/\033[31mfimy/'; fi
else
    exit 2
fi
if [ -e "$S/pid-moves" ]; then echo "$RANDOM$RANDOM" >"$S/pid"; fi
if [ "$3" = status ]; then exit "$(cat "$S/tetra-status")"; fi
S

make_tarball() {
    local tree="$HARNESS/tree" top
    rm -rf "$tree" "$HARNESS/plain.tar"
    top="$tree/$PREFIX/usr/local"
    mkdir -p "$top/bin" "$top/lib/tetragon/bpf" "$top/lib/tetragon/tetragon.conf.d"
    printf '#!/bin/bash\nexit 0\n# %s\n' "${2:-first}" >"$top/bin/tetragon"
    { printf '#!/bin/bash\nS=%q\nM=%q\nF=%q\n' "$STUB" "$MARKER" "$FIXTURES"; cat "$HARNESS/tetra-stub"; } >"$top/bin/tetra"
    printf 'x\n' >"$top/bin/bpftool"
    printf 'x\n' >"$tree/$PREFIX/install.sh"
    printf 'unix:///var/run/tetragon/tetragon.sock' >"$top/lib/tetragon/tetragon.conf.d/server-address"
    chmod 0777 "$top/bin/tetragon" "$top/bin/tetra"
    local i
    for i in 1 2 3; do printf 'object %s\n' "$i" >"$top/lib/tetragon/bpf/bpf_$i.o"; done
    chmod 0777 "$top/lib/tetragon/bpf"/*.o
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
        many) for ((i = $(find "$tree/$PREFIX" | wc -l); i < 1001; i++)); do : >"$tree/$PREFIX/m$i"; done ;;
    esac
    tar -C "$tree" -cf "$HARNESS/plain.tar" "$PREFIX"
    printf 'x\n' >"$tree/x"
    case "$1" in
        dotdot) tar -C "$tree" -rPf "$HARNESS/plain.tar" --transform 's,^x$,../x,' x ;;
        absolute) tar -C "$tree" -rPf "$HARNESS/plain.tar" --transform 's,^x$,/etc/x,' x ;;
        directory) tar -C "$tree" --delete -f "$HARNESS/plain.tar" "$PREFIX/usr/local/bin/tetra"; directory_member "$PREFIX/usr/local/bin/tetra" >>"$HARNESS/plain.tar" ;;
        twice) tar -C "$tree" -rf "$HARNESS/plain.tar" "$PREFIX/usr/local/bin/tetra" ;;
    esac
    gzip -nc "$HARNESS/plain.tar" >"$HARNESS/tarball"
    if [ "$1" = cut ]; then truncate -s -9 "$HARNESS/tarball"; fi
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
    cp "$ROLES" "$STAGE/fim-roles.yaml"
    cp -r "$DIST/file-integrity/policies" "$STAGE/policies"
    seal_stage
}

seal_stage() {
    (cd "$STAGE" && sha256sum "$TARBALL" fim-roles.yaml policies/*.yaml >SHA256SUMS)
}

# change_policy <mode>: another version of one policy, which the stub daemon loads in that mode
change_policy() {
    printf '# stub %s\n' "$1" >>"$STAGE/policies/ostyr-fimx-homelab.yaml"
    seal_stage
}

change_table() {
    printf '# another version\n' >>"$STAGE/fim-roles.yaml"
    seal_stage
}

# With READY_CAP=2 the clock of the waits is frozen: it moves by one after each look, so a slow machine sees the same two looks. ANSWER_CAP only guards against a hang.
make_dist() {
    local -a waits=()
    rm -rf "$REPO"
    mkdir -p "$DIST/file-integrity" "$(dirname "$ROLES")"
    cp "$REPO_DIR/crates/linux-fim/roles/linux.yaml" "$ROLES"
    cp -r "$AGENT_DIR/file-integrity/policies" "$DIST/file-integrity/"
    cp "$AGENT_DIR/tetragon.service" "$DIST/"
    if [ "$READY_CAP" -ne 180 ]; then
        waits=(-e "s/^readonly (READY|RELOAD)_SECONDS=.*/readonly \\1_SECONDS=$READY_CAP/" -e "s/^readonly ANSWER_SECONDS=.*/readonly ANSWER_SECONDS=$ANSWER_CAP/"
            -e 's/\$\(\(SECONDS \+ /$((${CLOCK:=0} + /' -e 's/\[ "\$SECONDS" -lt /[ "${CLOCK:=0}" -lt /' -e 's/sleep ("\$POLL_SECONDS"|1)/CLOCK=$((CLOCK + 1))/')
    fi
    sed -E "${waits[@]}" -e 's|^    unpack$|    "${TEST_HOOK:-/bin/true}"; unpack|' \
        -e 's|^    daemon="\$\(daemon_text\)"$|    "${CHANGE_HOOK:-/bin/true}"; &|' -e 's|^    mv -T "\$config_work/policies" "\$POLICY_DIR"$|    "${EXCHANGE_HOOK:-/bin/true}"; &|' \
        -e 's|^        mv -T "\$config_work/old" "\$POLICY_DIR"$|        "${RESTORE_HOOK:-/bin/true}"; &|' \
        -e 's|^    turn_on_in_agent .*|    "${SECTION_HOOK:-/bin/true}"; &|' \
        -e 's|^    every_leftover -exec .*|&; "${LATE_HOOK:-/bin/true}"|' \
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
    printf '%s\n' "$SETTINGS_TEXT" >"$SETTINGS"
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
if [ "$*" = "show -P ActiveState ostyr-agent-linux.service" ]; then
    if [ -e "$S/agent-applies" ] && ! grep -q '^fim:' "$R/etc/ostyr/linux.yaml"; then cat "$F/$(cat "$S/agent-applies")" >>"$R/var/lib/ostyr-agent/linux-audit.log"; fi
    if [ -e "$S/agent-active" ]; then echo active; else echo inactive; fi
    exit 0
fi
if [ "$1" = show ]; then
    active="$(cat "$S/active")"
    known=not-found; if [ -e "$R/etc/systemd/system/tetragon.service" ]; then known=loaded; fi
    case "$3" in
        ActiveState) if [ "$active" = active ] && [ -e "$S/activating" ]; then echo activating; else echo "$active"; fi ;;
        MainPID) if [ "$active" = active ] && [ ! -e "$S/no-pid" ]; then cat "$S/pid"; else echo 0; fi ;;
        LoadState) if [ -e "$S/still-loaded" ]; then echo loaded; else echo "$known"; fi ;;
        FragmentPath) if [ -e "$S/fragment" ]; then cat "$S/fragment"; elif [ "$known" = loaded ]; then echo "$R/etc/systemd/system/tetragon.service"; else echo; fi ;;
        DropInPaths) if [ -e "$S/dropin" ]; then cat "$S/dropin"; else echo; fi ;;
        *) exit 1 ;;
    esac
    exit 0
fi
echo "systemctl $*" >>"$S/calls"
if [ "$1" = daemon-reload ] && [ -e "$S/kill-at-reload" ]; then rm "$S/kill-at-reload"; kill -9 "$PPID"; exit 0; fi
if [ -e "$S/$1-fails" ]; then exit 1; fi
case "$1" in
    restart | start)
        if [ -e "$S/marker-probe" ] && [ -e "$R/var/lib/ostyr-agent/file-integrity.applied" ]; then echo "marker present at $1" >>"$S/calls"; fi
        if [ -e "$S/marker-directory" ]; then mkdir "$R/var/lib/ostyr-agent/file-integrity.applied"; fi
        rm -f "$S/listed"
        ls "$R/etc/ostyr/tetragon-policies" 2>/dev/null | sed 's/\.yaml$//' >"$S/loaded"
        if [ -e "$S/back-fails" ] && [ -s "$S/mode" ]; then echo broken >"$S/mode"; else sed -n 's/^# stub //p' "$R"/etc/ostyr/tetragon-policies/*.yaml 2>/dev/null >"$S/mode"; fi
        if [ -e "$S/section-probe" ]; then { grep -c '^fim:' "$R/etc/ostyr/linux.yaml"; ls "$R/etc/ostyr"; } >"$S/seen-at-restart"; fi
        if [ ! -e "$S/dies" ]; then echo active >"$S/active"; echo "$(($(cat "$S/pid") + 1))" >"$S/pid"; mkdir -p "$R/run/ostyr-tetragon"; fi ;;
    disable | stop)
        if grep -q '^fim:' "$R/etc/ostyr/linux.yaml" 2>/dev/null; then echo "stopped with the section" >>"$S/calls"; fi
        if [ ! -e "$S/survives" ]; then echo inactive >"$S/active"; fi
        if [ -e "$S/other-starts" ]; then printf 77 >"$R/run/tetragon/tetragon.pid"; fi ;;
esac
S
    stub journalctl <<'S'
echo "journalctl $*" >>"$S/calls"
for i in {1..100}; do if [ -e "$S/reader-waited-for" ]; then sleep 0.1; fi; done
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
    AGENT_INSTALL_ROOT="$ROOT" TEST_HOOK="${HOOK:-/bin/true}" CHANGE_HOOK="${CHANGE:-/bin/true}" EXCHANGE_HOOK="${EXCHANGE:-/bin/true}" RESTORE_HOOK="${RESTORE:-/bin/true}" SECTION_HOOK="${BEFORE_SECTION:-/bin/true}" LATE_HOOK="${LATE:-/bin/true}" env --default-signal=INT timeout 120 "$DIST/file-integrity.sh" "$@" >"$OUT" 2>&1
}

content() {
    (cd "$1" && find . \( -path ./run/ostyr-file-integrity -o -path ./run/ostyr-agent-install \) -prune -o -printf '%y %P %m %U:%G %l\n' | sort && find . \( -path ./run/ostyr-file-integrity -o -path ./run/ostyr-agent-install \) -prune -o -type f -exec sha256sum {} + | sort -k 2)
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
    chgrp 1001 "$ROOT/etc/systemd/system"
    chmod 2755 "$ROOT/etc/systemd/system"
    run_script "$STAGE" || return 1
    [ "$(stat -c %a "$ROOT/usr/local/lib/ostyr")" = 755 ] && ! grep -qE 'restarts|ignored' "$OUT" && grep -qx 'file-integrity: Tetragon v1.8.0 runs (pid 101), no listening socket, 16 policies enabled' "$OUT" || return 1
    [ "$(cd "$INSTALLED" && find . -printf '%y %U:%G %m %P\n' | sort)" = "$(printf '%s\n' 'd 0:0 755 ' 'd 0:0 755 bpf' 'f 0:0 644 bpf/bpf_1.o' 'f 0:0 644 bpf/bpf_2.o' 'f 0:0 644 bpf/bpf_3.o' 'f 0:0 755 tetra' 'f 0:0 755 tetragon' | sort)" ] &&
        cmp -s "$UNIT" "$AGENT_DIR/tetragon.service" && [ "$(stat -c '%u:%g %a' "$UNIT")" = "0:0 644" ] &&
        [ "$(stat -c '%u %a' "$EXPORT")" = "0 700" ] && [ "$(cd "$POLICIES" && find . -printf '%y %U:%G %m %P\n' | sort)" = "$({ echo 'd 0:0 755 '; cd "$AGENT_DIR/file-integrity/policies" && find . -type f -printf 'f 0:0 644 %P\n'; } | sort)" ] &&
        diff -r "$POLICIES" "$AGENT_DIR/file-integrity/policies" && cmp -s "$TABLE" "$REPO_DIR/crates/linux-fim/roles/linux.yaml" && [ "$(stat -c '%u:%g %a' "$TABLE")" = "0:0 644" ] &&
        [ "$(stat -c '%u:%g %a %s' "$PLANTED")" = "0:0 600 0" ] && [ "$(cat "$SETTINGS")" = "$SETTINGS_TEXT"$'\n'"$SECTION" ] && grep -q 'fim section added' "$OUT" &&
        [ "$(stat -c '%u %a' "$MARKER")" = "0 600" ] && [ "$(head -c 143 "$MARKER")" = "$(expected_marker | head -c 143)" ] && no_work_left &&
        [ "$(grep -v '^tetra' "$CALLS")" = $'systemctl daemon-reload\nsystemctl enable --quiet tetragon.service\nsystemctl restart tetragon.service' ] &&
        [ "$(grep '^tetra' "$CALLS")" = "tetra --server-address unix://$ROOT/run/ostyr-tetragon/tetragon.sock tracingpolicy list"$'\n'"tetra --server-address unix://$ROOT/run/ostyr-tetragon/tetragon.sock status" ] && ! grep -q 'ostyr-agent-linux' "$CALLS"
}

setgid_library_gives_root_files() {
    fresh
    chgrp 1001 "$ROOT/usr/local/lib/ostyr"
    chmod 2755 "$ROOT/usr/local/lib/ostyr"
    run_script "$STAGE" && [ -e "$INSTALLED/tetra" ] && [ -z "$(find "$INSTALLED" \( ! -uid 0 -o ! -gid 0 \) -print -quit)" ]
}

# A unit or a marker that cannot be written: said, no temporary file left, and the next run repairs it.
failed_write_is_said() {
    fresh
    case "$1" in
        unit)
            printf '#!/bin/bash\nmv %q/.file-integrity.*/unit %q\n' "$ROOT/usr/local/lib/ostyr" "$HARNESS/moved-unit" >"$HARNESS/hook"
            chmod 0755 "$HARNESS/hook"
            ! HOOK="$HARNESS/hook" run_script "$STAGE" && grep -q 'cannot write .*/etc/systemd/system/tetragon.service' "$OUT" && [ ! -s "$CALLS" ] || return 1 ;;
        marker)
            touch "$STUB/marker-directory"
            ! run_script "$STAGE" && grep -q 'cannot write .*/file-integrity.applied' "$OUT" || return 1
            rm "$STUB/marker-directory"
            rmdir "$MARKER" ;;
    esac
    no_work_left && run_script "$STAGE" && [ -f "$MARKER" ]
}

installed_files() {
    find "$INSTALLED" "$UNIT" "$MARKER" "$TABLE" "$PLANTED" "$SETTINGS" "$POLICIES" -printf '%p %i %T@\n' | sort
}

rerun_changes_nothing() {
    fresh
    run_script "$STAGE" || return 1
    find "$INSTALLED" "$UNIT" "$MARKER" "$CONFIG" -exec touch -h -d '2020-01-02 03:04:05' {} +
    local before
    before="$(installed_files)"
    : >"$CALLS"
    run_script "$STAGE" && [ "$(grep -v '^tetra' "$CALLS")" = $'systemctl daemon-reload\nsystemctl enable --quiet tetragon.service' ] && [ "$before" = "$(installed_files)" ] &&
        grep -q 'it was not restarted (pid 101), 16 policies enabled' "$OUT" && no_work_left
}

policy_changed_restarts_once() {
    fresh
    run_script "$STAGE" || return 1
    change_policy fine
    touch "$STUB/marker-probe"
    run_script "$STAGE" && [ "$(restarts)" -eq 2 ] && ! grep -q 'marker present' "$CALLS" && diff -r "$POLICIES" "$STAGE/policies" && grep -q '16 policies enabled' "$OUT" && no_work_left || return 1
    rm "$STUB/marker-probe"
    run_script "$STAGE" && [ "$(restarts)" -eq 2 ]
}

# The agent watches linux.yaml only: its date is what tells it that the list has changed.
table_changed_touches_settings() {
    fresh
    run_script "$STAGE" || return 1
    local before
    before="$(sha256sum <"$SETTINGS")"
    touch -d '2020-01-02 03:04:05' "$SETTINGS"
    change_table
    run_script "$STAGE" && [ "$(restarts)" -eq 1 ] && cmp -s "$TABLE" "$STAGE/fim-roles.yaml" && [ "$before" = "$(sha256sum <"$SETTINGS")" ] && [ "$(stat -c %Y "$SETTINGS")" -gt 1700000000 ] || return 1
    touch -d '2020-01-02 03:04:05' "$SETTINGS"
    run_script "$STAGE" && [ "$(stat -c %Y "$SETTINGS")" -lt 1700000000 ] && [ "$(restarts)" -eq 1 ]
}

config_state() {
    find "$CONFIG" -mindepth 1 -printf '%P %y %m %U:%G %l\n' | sort
    find "$CONFIG" -type f ! -path "$POLICIES/*" -printf '%P %i %T@\n' | sort
    find "$CONFIG" -type f -exec sha256sum {} + | sort -k 2
}

# An update whose policies do not come up: policies, list and settings are the old ones, byte for byte, and the old policies run.
update_goes_back() {
    READY_CAP=2
    if [ "$1" = list-hangs ]; then ANSWER_CAP=5; fi
    fresh
    run_script "$STAGE" || return 1
    local before status=0
    before="$(config_state)"
    rm -rf "$HARNESS/good-stage"
    cp -r "$STAGE" "$HARNESS/good-stage"
    change_table
    change_policy "$1"
    run_script "$STAGE" || status=$?
    [ "$status" -eq 1 ] && [ "$before" = "$(config_state)" ] && [ ! -e "$MARKER" ] && [ "$(restarts)" -eq 3 ] && [ "$(cat "$STUB/active")" = active ] && grep -q "the previous policies run again (pid 103)" "$OUT" && grep -qF -- "$2" "$OUT" &&
        [ "$(grep -c '^line ' "$OUT")" -eq 20 ] && no_work_left && [ "$(grep -E '^journalctl|^systemctl restart' "$CALLS" | cut -d ' ' -f 1 | tail -n 2 | tr '\n' ' ')" = 'journalctl systemctl ' ] || return 1
    run_script "$HARNESS/good-stage" && [ -e "$MARKER" ] && [ "$(restarts)" -eq 4 ]
}

frozen_waits() {
    READY_CAP=2
    make_dist
    ! grep -nE '"\$SECONDS"|\(SECONDS|sleep' "$DIST/file-integrity.sh" >"$OUT" && [ "$(grep -c 'CLOCK:=0' "$DIST/file-integrity.sh")" -eq 4 ] && [ "$(grep -c 'CLOCK=\$((CLOCK + 1))' "$DIST/file-integrity.sh")" -eq 2 ]
}

first_install_goes_back() {
    READY_CAP=2
    fresh
    change_policy "$1"
    local status=0
    run_script "$STAGE" || status=$?
    [ "$status" -eq 3 ] && [ "$(cat "$SETTINGS")" = "$SETTINGS_TEXT" ] && [ ! -e "$TABLE" ] && [ ! -e "$PLANTED" ] && [ -d "$POLICIES" ] && [ -z "$(ls -A "$POLICIES")" ] && [ ! -e "$MARKER" ] &&
        grep -q 'Tetragon runs without any policy, file changes are not seen on this server.*file monitoring is OFF on this host' "$OUT" && [ "$(cat "$STUB/active")" = active ] && no_work_left
}

way_back_fails() {
    READY_CAP=2
    fresh
    run_script "$STAGE" || return 1
    local before status=0
    before="$(config_state)"
    change_table
    change_policy missing
    touch "$STUB/back-fails"
    run_script "$STAGE" || status=$?
    [ "$status" -eq 3 ] && [ "$before" = "$(config_state)" ] && [ ! -e "$MARKER" ] && [ "$(cat "$STUB/active")" = inactive ] && grep -q 'file monitoring is OFF on this host' "$OUT" &&
        grep -q 'the previous policies do not come back either' "$OUT" && no_work_left
}

# The daemon is found listening after an update: it is stopped, and the files say what they said before.
stopped_daemon_leaves_old_policies() {
    fresh
    run_script "$STAGE" || return 1
    local before status=0
    before="$(config_state)"
    change_policy fine
    cat "$FIXTURES/ss-tcp-listener" >>"$STUB/ss"
    run_script "$STAGE" || status=$?
    [ "$status" -eq 3 ] && [ "$before" = "$(config_state)" ] && [ "$(cat "$STUB/active")" = inactive ]
}

# The section and the list come after the read-back: a daemon that restarts has neither beside it yet.
section_comes_last() {
    fresh
    touch "$STUB/section-probe"
    run_script "$STAGE" && [ "$(head -n 1 "$STUB/seen-at-restart")" = 0 ] && ! grep -qx 'fim-roles.yaml' "$STUB/seen-at-restart" && grep -qx 'tetragon-policies' "$STUB/seen-at-restart"
}

hook() {
    printf '#!/bin/bash\n%s\n' "$1" >"$HARNESS/hook"
    chmod 0755 "$HARNESS/hook"
}

killed_run_loads_new_policies() {
    fresh
    run_script "$STAGE" || return 1
    change_policy fine
    change_table
    hook 'kill -9 "$PPID"'
    case "$1" in
        exchanged) ! CHANGE="$HARNESS/hook" run_script "$STAGE" && diff -r "$POLICIES" "$STAGE/policies" && [ "$(restarts)" -eq 1 ] || return 1 ;;
        between) ! EXCHANGE="$HARNESS/hook" run_script "$STAGE" && [ ! -e "$POLICIES" ] && [ "$(restarts)" -eq 1 ] || return 1 ;;
        section) ! BEFORE_SECTION="$HARNESS/hook" run_script "$STAGE" && cmp -s "$TABLE" "$STAGE/fim-roles.yaml" && [ "$(restarts)" -eq 2 ] || return 1 ;;
    esac
    [ ! -e "$MARKER" ] || return 1
    local before
    before="$(restarts)"
    touch -d '2020-01-02 03:04:05' "$SETTINGS"
    run_script "$STAGE" && [ "$(restarts)" -eq "$((before + 1))" ] && diff -r "$POLICIES" "$STAGE/policies" && [ -e "$MARKER" ] && cmp -s "$TABLE" "$STAGE/fim-roles.yaml" && [ "$(stat -c %Y "$SETTINGS")" -gt 1700000000 ] && no_work_left
}

# Killed between the two renames, then an update that does not come up: no old policy is left to put back, and the status says that monitoring is off.
killed_run_then_failure_is_off() {
    READY_CAP=2
    fresh
    run_script "$STAGE" || return 1
    change_policy missing
    hook 'kill -9 "$PPID"'
    ! EXCHANGE="$HARNESS/hook" run_script "$STAGE" && [ ! -e "$POLICIES" ] || return 1
    local status=0
    run_script "$STAGE" || status=$?
    [ "$status" -eq 3 ] && [ -d "$POLICIES" ] && [ -z "$(ls -A "$POLICIES")" ] && [ ! -e "$MARKER" ] && grep -q 'without any policy.*file monitoring is OFF on this host' "$OUT" && no_work_left
}

killed_table_change_has_no_marker() {
    fresh
    run_script "$STAGE" || return 1
    change_table
    hook 'kill -9 "$PPID"'
    ! BEFORE_SECTION="$HARNESS/hook" run_script "$STAGE" && cmp -s "$TABLE" "$STAGE/fim-roles.yaml" && [ ! -e "$MARKER" ] && run_script "$STAGE" && [ "$(restarts)" -eq 2 ] && [ -e "$MARKER" ]
}

# Nothing changed on disk, but the running daemon has lost a policy: it is restarted, and the run says that it went wrong.
rerun_finds_a_lost_policy() {
    READY_CAP=2
    fresh
    run_script "$STAGE" || return 1
    echo missing >"$STUB/mode"
    local status=0
    run_script "$STAGE" || status=$?
    [ "$status" -eq 1 ] && [ ! -e "$MARKER" ] && [ "$(restarts)" -eq 2 ] && grep -q 'ostyr-fimx-homelab enabled): the previous policies run again (pid 102)' "$OUT" && diff -r "$POLICIES" "$STAGE/policies"
}

killed_first_run_gets_its_section() {
    fresh
    hook 'kill -9 "$PPID"'
    ! BEFORE_SECTION="$HARNESS/hook" run_script "$STAGE" && [ -e "$TABLE" ] && [ "$(cat "$SETTINGS")" = "$SETTINGS_TEXT" ] && run_script "$STAGE" && [ "$(cat "$SETTINGS")" = "$SETTINGS_TEXT"$'\n'"$SECTION" ]
}

# A run that ends before its policies are read back, for a signal or a failed command, puts the old ones back. twice: a second signal comes between the two renames of the way
# back; it goes to the child too, as a Ctrl-C does (bash goes on after a SIGINT that its child survived).
ended_run_leaves_old_policies() {
    fresh
    run_script "$STAGE" || return 1
    local before
    before="$(config_state)"
    change_policy fine
    case "$1" in
        signal) hook 'kill -TERM "$PPID"'; ! CHANGE="$HARNESS/hook" run_script "$STAGE" || return 1 ;;
        exchange) hook 'kill -TERM "$PPID"'; ! EXCHANGE="$HARNESS/hook" run_script "$STAGE" || return 1 ;;
        command) touch "$STUB/daemon-reload-fails"; ! run_script "$STAGE" || return 1 ;;
        twice-*) hook "kill -${1#twice-} \"\$PPID\" \"\$\$\""; ! CHANGE="$HARNESS/hook" RESTORE="$HARNESS/hook" run_script "$STAGE" || return 1 ;;
    esac
    [ "$before" = "$(config_state)" ] && [ "$(restarts)" -eq 1 ] && [ ! -e "$MARKER" ] && no_work_left
}

# The signal comes once, while a failed update puts the old policies back: cleanup finishes what it interrupted.
ended_way_back_leaves_old_policies() {
    READY_CAP=2
    fresh
    run_script "$STAGE" || return 1
    local before
    before="$(config_state)"
    change_policy missing
    rm -f "$HARNESS/signalled"
    hook "[ -e '$HARNESS/signalled' ] || { : >'$HARNESS/signalled'; kill -TERM \"\$PPID\"; }"
    ! RESTORE="$HARNESS/hook" run_script "$STAGE" && [ -e "$HARNESS/signalled" ] && [ "$before" = "$(config_state)" ] && [ "$(restarts)" -eq 2 ] && [ ! -e "$MARKER" ] && no_work_left
}

# The second line of the name is a policy of the stage: a comparison line by line takes the file for a known one.
policy_with_newline_named() {
    fresh
    run_script "$STAGE" || return 1
    local known
    known="$(find "$STAGE/policies" -name '*.yaml' -printf '%f\n' | sort | head -n 1)"
    printf 'x\n' >"$POLICIES/mine"$'\n'"$known"
    run_script "$STAGE" && grep -qF "tetragon-policies/\$'mine\\n$known' is not in the stage: removed" "$OUT" && [ "$(grep -c 'is not in the stage' "$OUT")" -eq 1 ] &&
        diff -r "$POLICIES" "$AGENT_DIR/file-integrity/policies"
}

policies_named_are_capped() {
    fresh
    run_script "$STAGE" || return 1
    local letter
    for letter in {a..y}; do : >"$POLICIES/mine-$letter"; done
    run_script "$STAGE" && [ "$(grep -c 'is not in the stage: removed' "$OUT")" -eq 20 ] && diff -r "$POLICIES" "$AGENT_DIR/file-integrity/policies"
}

policy_added_by_hand_named() {
    fresh
    run_script "$STAGE" || return 1
    printf 'x\n' >"$POLICIES/mine \$(id).yaml"
    ln -s /etc/passwd "$POLICIES/link"
    run_script "$STAGE" && grep -qF 'tetragon-policies/mine\ \$\(id\).yaml is not in the stage: removed' "$OUT" && grep -qF 'tetragon-policies/link is not in the stage' "$OUT" && [ "$(grep -c 'is not in the stage' "$OUT")" -eq 2 ] &&
        diff -r "$POLICIES" "$AGENT_DIR/file-integrity/policies" && [ "$(restarts)" -eq 2 ]
}

damaged_config_replaced() {
    fresh
    run_script "$STAGE" || return 1
    rm -f "$HARNESS/real" "$HARNESS/second-name"
    case "$1" in
        table-link) mv "$TABLE" "$HARNESS/real"; ln -s "$HARNESS/real" "$TABLE" ;;
        table-fifo) rm "$TABLE"; mkfifo "$TABLE" ;;
        table-writable) chmod 0664 "$TABLE" ;;
        table-owner) chown 1001 "$TABLE" ;;
        table-linked) ln "$TABLE" "$HARNESS/second-name" ;;
        table-directory-link) ln -sfn "$ROOT/usr" "$TABLE" ;;
        planted-directory-link) ln -sfn "$ROOT/usr" "$PLANTED" ;;
        planted-text) echo x >"$PLANTED" ;;
        planted-open) chmod 0644 "$PLANTED" ;;
        policy-mode) chmod 0666 "$POLICIES/ostyr-fim-homelab.yaml" ;;
        policy-link) mv "$POLICIES/ostyr-fim-homelab.yaml" "$HARNESS/real"; ln -s "$HARNESS/real" "$POLICIES/ostyr-fim-homelab.yaml" ;;
    esac
    run_script "$STAGE" && [ "$(stat -c '%F %u:%g %a %h' "$TABLE")" = 'regular file 0:0 644 1' ] && cmp -s "$TABLE" "$STAGE/fim-roles.yaml" && [ "$(stat -c '%F %u:%g %a' "$PLANTED")" = 'regular empty file 0:0 600' ] &&
        [ "$(find "$POLICIES" -type f -perm 644 | wc -l)" -eq 16 ] && [ "$(restarts)" -eq "$2" ]
}

settings_kept_around_the_section() {
    fresh
    local text="$SETTINGS_TEXT" extra=$'suricata:\n  enabled: true\ndocker_logs:\n  enabled: true'
    case "$1" in
        newline) printf '%s\n%s' "$text" "$extra" >"$SETTINGS" ;;
        mode) printf '%s\n%s\n' "$text" "$extra" >"$SETTINGS"; chmod 0640 "$SETTINGS"; chgrp 1001 "$SETTINGS" ;;
    esac
    run_script "$STAGE" && [ "$(cat "$SETTINGS")" = "$text"$'\n'"$extra"$'\n'"$SECTION" ] && { [ "$1" != mode ] || [ "$(stat -c '%u:%g %a' "$SETTINGS")" = '0:1001 640' ]; }
}

existing_section_kept() {
    fresh
    printf '%s\n' "$1" >>"$SETTINGS"
    local before
    before="$(sha256sum <"$SETTINGS")"
    run_script "$STAGE" && [ "$before" = "$(sha256sum <"$SETTINGS")" ] && grep -q 'the existing fim section .* kept as it is' "$OUT"
}

settings_refused() {
    fresh
    case "$1" in linked) ln "$SETTINGS" "$CONFIG/second" ;; open) chmod 0664 "$SETTINGS" ;; owner) chown 1001 "$SETTINGS" ;; big) head -c 1048577 /dev/zero | tr '\0' '#' >"$SETTINGS" ;; esac
    refused 'linux.yaml is not a regular root-owned file' "$STAGE"
}

table_directory_refused() {
    fresh
    mkdir "$CONFIG/$1"
    refused 'is a directory' "$STAGE"
}

stage_policies_refused() {
    fresh
    local policy="$STAGE/policies/ostyr-fimx-homelab.yaml" i
    rm -rf "$HARNESS/real" "$HARNESS/real-policies"
    case "$1" in
        link) mv "$policy" "$HARNESS/real"; ln -s "$HARNESS/real" "$policy" ;;
        fifo) rm "$policy"; mkfifo "$policy" ;;
        owner) chown 1001 "$policy" ;;
        writable) chmod 0664 "$policy" ;;
        big) head -c 65537 /dev/zero | tr '\0' '#' >"$policy"; seal_stage ;;
        directory-link) mv "$STAGE/policies" "$HARNESS/real-policies"; ln -s "$HARNESS/real-policies" "$STAGE/policies" ;;
        directory-writable) chmod 0775 "$STAGE/policies" ;;
        absent) rm -r "$STAGE/policies" ;;
        none) rm "$STAGE/policies"/* ;;
        many) for i in {a..i}; do cp "$policy" "$STAGE/policies/ostyr-fimz$i-homelab.yaml"; done; rm "$policy"; cp "$STAGE/policies/ostyr-fimza-homelab.yaml" "$STAGE/policies/ostyr-fimy-homelab.yaml"; seal_stage ;;
        name) cp "$policy" "$STAGE/policies/ostyr-fimx-server.yaml"; seal_stage ;;
        name-start) cp "$policy" "$STAGE/policies/x-ostyr-fimz-homelab.yaml"; seal_stage ;;
        name-end) cp "$policy" "$STAGE/policies/ostyr-fimz-homelab.yamlx"; seal_stage ;;
        newline) cp "$policy" "$STAGE/policies/"$'ostyr-fimz-homelab.yaml\nx' ;;
        byte) echo '# x' >>"$policy" ;;
        table-byte) echo '# x' >>"$STAGE/fim-roles.yaml" ;;
        table-link) mv "$STAGE/fim-roles.yaml" "$HARNESS/real"; ln -s "$HARNESS/real" "$STAGE/fim-roles.yaml" ;;
        table-big) head -c 65537 /dev/zero | tr '\0' '#' >"$STAGE/fim-roles.yaml"; seal_stage ;;
        unnamed) sed -i '/fimx/d' "$STAGE/SHA256SUMS" ;;
        missing) rm "$policy" ;;
    esac
    refused "$2" "$STAGE" && no_work_left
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

rerun_reads_back() {
    fresh
    run_script "$STAGE" || return 1
    cat "$FIXTURES/ss-tcp-listener" >>"$STUB/ss"
    ! run_script "$STAGE" && grep -q 'listens on the network' "$OUT" && [ ! -e "$MARKER" ] && [ "$(cat "$STUB/active")" = inactive ]
}

# The unit of each earlier version of this script is kept in the fixtures: it must be upgraded and removed as ours.
older_unit_upgraded() {
    fresh
    run_script "$STAGE" || return 1
    cp "$FIXTURES/tetragon.service-1" "$UNIT"
    run_script "$STAGE" && cmp -s "$UNIT" "$DIST/tetragon.service" && [ "$(restarts)" -eq 2 ] || return 1
    cp "$FIXTURES/tetragon.service-1" "$UNIT"
    run_script --uninstall && [ ! -e "$UNIT" ]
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

# The file is repaired to what the marker says, then the run dies before the restart: only the missing marker tells the next run that the daemon is older.
killed_repair_restarts() {
    fresh
    run_script "$STAGE" || return 1
    case "$1" in content) printf 'other\n' >"$INSTALLED/bpf/bpf_2.o" ;; unit-mode) chmod 0666 "$UNIT" ;; esac
    printf '#!/bin/bash\nkill -9 "$PPID"\n' >"$HARNESS/hook"
    chmod 0755 "$HARNESS/hook"
    ! CHANGE="$HARNESS/hook" run_script "$STAGE" && [ "$(restarts)" -eq 1 ] && [ "$(cat "$INSTALLED/bpf/bpf_2.o")" = 'object 2' ] && [ "$(stat -c %a "$UNIT")" = 644 ] || return 1
    run_script "$STAGE" && [ "$(restarts)" -eq 2 ]
}

failed_read_back_leaves_no_marker() {
    READY_CAP=2
    fresh
    touch "$STUB/dies" "$STUB/marker-probe"
    ! run_script "$STAGE" && [ ! -e "$MARKER" ] || return 1
    READY_CAP=180
    make_dist
    write_pin
    rm "$STUB/dies"
    run_script "$STAGE" && [ "$(restarts)" -eq 3 ] && [ -e "$MARKER" ] && ! grep -q 'marker present' "$CALLS"
}

marker_differs_restarts() {
    fresh
    run_script "$STAGE" || return 1
    local good
    good="$(sha256sum <"$MARKER")"
    touch -d '2020-01-02 03:04:05' "$SETTINGS"
    case "$1" in
        gone) rm "$MARKER" ;;
        other) sed -i 's/^unit ./unit x/' "$MARKER" ;;
        policies) sed -i 's/^policies ./policies x/' "$MARKER" ;;
        older) sed -i '4,$d' "$MARKER" ;;
        table) sed -i 's/^table ./table x/' "$MARKER" ;;
        newline) echo >>"$MARKER" ;;
    esac
    run_script "$STAGE" && [ "$(restarts)" -eq "$2" ] && [ "$good" = "$(sha256sum <"$MARKER")" ] && [ "$(grep -c '' "$MARKER")" -eq 6 ] && [ "$(stat -c %Y "$SETTINGS")" -gt 1700000000 ]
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
    seal_stage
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
    printf '#!/bin/bash\nprintf other >%q\nprintf other >%q\nprintf other >>%q\nprintf other >>%q\nprintf other >>%q\n' "$STAGE/$TARBALL" "$DIST/tetragon.pin" "$DIST/tetragon.service" \
        "$STAGE/fim-roles.yaml" "$STAGE/policies/ostyr-fimx-homelab.yaml" >"$HARNESS/hook"
    chmod 0755 "$HARNESS/hook"
    local pin
    pin="$(sha256sum <"$DIST/tetragon.pin" | cut -d ' ' -f 1)"
    HOOK="$HARNESS/hook" run_script "$STAGE" && [ "$(cat "$STAGE/$TARBALL")" = other ] && cmp -s "$UNIT" "$AGENT_DIR/tetragon.service" && grep -qx "pin $pin" "$MARKER" && diff -r "$POLICIES" "$AGENT_DIR/file-integrity/policies" && cmp -s "$TABLE" "$ROLES" && grep -q '^# first' "$INSTALLED/tetragon"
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
        pin-linked) ln "$DIST/tetragon.pin" "$DIST/second" ;;
        pin-big) printf '%01024d' 0 >>"$DIST/tetragon.pin" ;;
        pin-fifo) rm "$DIST/tetragon.pin"; mkfifo "$DIST/tetragon.pin" ;;
        tarball-fifo) rm "$STAGE/$TARBALL"; mkfifo "$STAGE/$TARBALL" ;;
        unit-writable) chmod 0666 "$DIST/tetragon.service" ;;
        dist-writable) chmod 0777 "$DIST" ;;
        absent) rm -rf "$STAGE" ;;
    esac
    refused "$2" "$STAGE"
}

# The pid file of a running Tetragon, as captured, with another pid.
other_daemon() {
    mkdir -p "$ROOT/run/tetragon/cgroup2/system.slice"
    sed "s/54695/$1/" "$FIXTURES/tetragon.pid" >"$ROOT/run/tetragon/tetragon.pid"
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
        parent-writable) rmdir "$ROOT/usr/local/lib/ostyr"; chmod 0777 "$ROOT/usr/local/lib" ;;
        library-writable) chmod 0775 "$ROOT/usr/local/lib/ostyr" ;;
        export-link) ln -s /etc "$EXPORT" ;;
        export-owner) mkdir -m 0700 "$EXPORT"; chown 1001 "$EXPORT" ;;
        export-file) : >"$EXPORT"; chmod 0700 "$EXPORT" ;;
        export-open) mkdir -m 0755 "$EXPORT" ;;
        policies-owner) mkdir -m 0755 "$POLICIES"; chown 1001 "$POLICIES" ;;
        marker-link) ln -s /etc/passwd "$MARKER" ;;
        state-writable) chmod 0770 "$STATE" ;;
        state-absent) rmdir "$STATE" ;;
        config-writable) chmod 0775 "$ROOT/etc/ostyr" ;;
        config-group) chmod g+s "$ROOT/etc/ostyr" ;;
        units-writable) chmod 0775 "$ROOT/etc/systemd/system" ;;
        agent-link) mv "$ROOT/etc/ostyr/linux.yaml" "$ROOT/etc/ostyr/real"; ln -s real "$ROOT/etc/ostyr/linux.yaml" ;;
        other-daemon) other_daemon 77 ;;
    esac
    refused "$2" "$STAGE"
}

stage_by_another_name_accepted() {
    fresh
    ln -sfn "$STAGE" "$HARNESS/by-link"
    run_script "$HARNESS/by-link" && (cd "$HARNESS" && run_script stage)
}

host_accepted() {
    fresh
    case "$1" in kernel-*) echo "${1#kernel-}" >"$STUB/release" ;; integrity) echo 'none [integrity] confidentiality' >"$ROOT/sys/kernel/security/lockdown" ;; no-lockdown) rm "$ROOT/sys/kernel/security/lockdown" ;; esac
    run_script "$STAGE" && { [ "$1" != integrity ] || grep -q 'lockdown is \[integrity\]' "$OUT"; }
}

read_back_fails() {
    case "$1" in dies | initializing | tetra | hangs | moves | no-pid | activating) READY_CAP=2 ;; esac
    if [ "$1" = hangs ]; then ANSWER_CAP=5; fi
    fresh
    case "$1" in
        dies | activating | no-pid | restart-fails) touch "$STUB/$1" ;;
        moves) touch "$STUB/pid-moves" ;;
        initializing) cp "$FIXTURES/tetra-status-initializing" "$STUB/tetra-answer" ;;
        tetra) echo 1 >"$STUB/tetra-status" ;;
        hangs) touch "$STUB/tetra-hangs" ;;
        tcp | udp) cat "$FIXTURES/ss-$1-listener" >>"$STUB/ss" ;;
        ss) touch "$STUB/ss-fails" ;;
        dropin) echo /etc/systemd/system/service.d/x.conf >"$STUB/dropin" ;;
        fragment) echo /run/systemd/system/tetragon.service >"$STUB/fragment" ;;
    esac
    if run_script "$STAGE"; then return 1; fi
    grep -qF -- "$2" "$OUT" && [ ! -e "$MARKER" ] && [ "$(grep -c '^line ' "$OUT")" -eq 20 ] && ! grep -q '^line 20 ' "$OUT" && ! grep -q $'\033' "$OUT" && [ "$(grep '^line ' "$OUT" | awk 'length > 300' | wc -l)" -eq 0 ] &&
        grep -qx 'file-integrity: the last 20 log lines of tetragon.service:' "$OUT" && grep -q 'it was stopped and disabled' "$OUT" && [ "$(cat "$STUB/active")" = inactive ] && [ "$(tail -n 2 "$CALLS")" = $'systemctl disable --now --quiet tetragon.service\njournalctl -u tetragon.service -n 20 -o cat --no-pager' ]
}

# The reader of the output goes after ten bytes, or the output cannot be written at all: the daemon is stopped and disabled all the same.
read_back_fails_unheard() {
    fresh
    cat "$FIXTURES/ss-tcp-listener" >>"$STUB/ss"
    case "$1" in
        reader)
            touch "$STUB/reader-waited-for"
            ! AGENT_INSTALL_ROOT="$ROOT" timeout 120 "$DIST/file-integrity.sh" "$STAGE" 2>&1 | { head -c 10 >"$OUT"; exec <&-; rm "$STUB/reader-waited-for"; } || return 1 ;;
        full) ! AGENT_INSTALL_ROOT="$ROOT" timeout 120 "$DIST/file-integrity.sh" "$STAGE" >/dev/full 2>&1 || return 1 ;;
    esac
    [ ! -e "$MARKER" ] && [ "$(cat "$STUB/active")" = inactive ] && grep -qx 'systemctl disable --now --quiet tetragon.service' "$CALLS" && [ -d "$POLICIES" ] && [ -z "$(ls -A "$POLICIES")" ] && no_work_left
}

read_back_cannot_stop() {
    fresh
    cat "$FIXTURES/ss-tcp-listener" >>"$STUB/ss"
    touch "$STUB/disable-fails"
    ! run_script "$STAGE" && grep -q 'listens on the network; it could not be stopped and disabled' "$OUT" && ! grep -q 'it was stopped' "$OUT"
}

failed_start_is_stopped() {
    fresh
    run_script "$STAGE" || return 1
    echo failed >"$STUB/active"
    touch "$STUB/start-fails"
    ! run_script "$STAGE" && grep -q 'cannot be started: it was stopped and disabled' "$OUT" && [ ! -e "$MARKER" ]
}

own_daemon_accepted() {
    fresh
    run_script "$STAGE" || return 1
    other_daemon 101
    mkdir "$ROOT/proc/101"
    run_script "$STAGE" && ! grep -q 'ignored' "$OUT" && [ "$(restarts)" -eq 1 ]
}

stale_pid_file_ignored() {
    fresh
    case "$1" in
        ended) other_daemon 4242 ;;
        directory) mkdir -p "$ROOT/run/tetragon/tetragon.pid" ;;
        link) mkdir -p "$ROOT/run/tetragon"; ln -s /nowhere "$ROOT/run/tetragon/tetragon.pid" ;;
        fifo) mkdir -p "$ROOT/run/tetragon"; mkfifo "$ROOT/run/tetragon/tetragon.pid" ;;
        *) other_daemon "$1" ;;
    esac
    run_script "$STAGE" && grep -q "$2" "$OUT" && run_script --uninstall && grep -q "$2" "$OUT" && [ ! -e "$ROOT/run/tetragon" ]
}

uninstall_other_daemon_refused() {
    fresh
    if [ "$1" = installed ]; then run_script "$STAGE" || return 1; fi
    other_daemon 77
    echo 1 >"$STUB/mounts"
    : >"$CALLS"
    refused 'the live process 77, which is not tetragon.service' --uninstall && grep -q 'nothing was changed' "$OUT"
}

uninstall_other_daemon_starts() {
    fresh
    run_script "$STAGE" || return 1
    other_daemon 101
    echo 1 >"$STUB/mounts"
    touch "$STUB/other-starts"
    : >"$CALLS"
    ! run_script --uninstall && grep -q 'the live process 77.*its files are still there' "$OUT" && [ "$(cat "$CALLS")" = $'systemctl disable --now --quiet tetragon.service\nsystemctl daemon-reload' ] &&
        [ -d "$ROOT/run/tetragon/cgroup2/system.slice" ] && [ -e "$INSTALLED/tetra" ]
}

listener_of_another_pid_accepted() {
    fresh
    sed 's/PID/1019/' "$FIXTURES/ss-tcp-listener" >>"$STUB/ss"
    run_script "$STAGE"
}

uninstall_removes_all() {
    fresh
    local before
    printf 'suricata:\n  enabled: true\ndocker_logs:\n  enabled: true\n' >>"$SETTINGS"
    before="$(content "$ROOT")"
    run_script "$STAGE" || return 1
    mkdir -p "$ROOT/run/tetragon/cgroup2"
    echo "$1" >"$STUB/mounts"
    printf 'x\n' >"$EXPORT/tetragon.log"
    : >"$CALLS"
    run_script --uninstall && [ "$before" = "$(content "$ROOT")" ] && [ "$(grep -c "^umount $ROOT/run/tetragon/cgroup2$" "$CALLS" || true)" -eq "$1" ] &&
        grep -v '^umount' "$CALLS" | cmp -s - <(printf 'systemctl disable --now --quiet tetragon.service\nsystemctl daemon-reload\n') || return 1
    : >"$CALLS"
    run_script --uninstall && grep -q 'nothing to remove' "$OUT" && [ ! -s "$CALLS" ]
}

# The agent is told first, and waited for: the daemon stops only once the agent has said that it applied the settings without the section.
uninstall_waits_for_the_agent() {
    READY_CAP=2
    fresh
    run_script "$STAGE" || return 1
    cat "$FIXTURES/agent-reload" >"$AUDIT"
    touch "$STUB/agent-active"
    case "$1" in applies) echo agent-reload >"$STUB/agent-applies" ;; refuses) echo agent-reload-denied >"$STUB/agent-applies" ;; other) echo agent-reload-other >"$STUB/agent-applies" ;; esac
    run_script --uninstall && grep -q "$2" "$OUT" && ! grep -q 'stopped with the section' "$CALLS" && [ "$(cat "$SETTINGS")" = "$SETTINGS_TEXT" ] && [ ! -e "$TABLE" ] && [ ! -e "$PLANTED" ] && [ ! -e "$INSTALLED" ] && no_work_left
}

# An audit file that is a link is read from its start: the size of a link is the length of its text, and the line of the agent would be cut there.
uninstall_reads_a_linked_audit() {
    READY_CAP=2
    fresh
    run_script "$STAGE" || return 1
    local target
    target="$HARNESS/$(printf '%0200d' 0)"
    : >"$target"
    ln -s "$target" "$AUDIT"
    touch "$STUB/agent-active"
    echo agent-reload >"$STUB/agent-applies"
    run_script --uninstall && grep -q 'the agent applied linux.yaml without' "$OUT" && [ -L "$AUDIT" ]
}

uninstall_settings_refused() {
    fresh
    run_script "$STAGE" || return 1
    case "$1" in linked) ln "$SETTINGS" "$CONFIG/second" ;; open) chmod 0664 "$SETTINGS" ;; link) mv "$SETTINGS" "$CONFIG/real"; ln -s real "$SETTINGS" ;; esac
    : >"$CALLS"
    refused 'linux.yaml is not a regular root-owned file' --uninstall
}

uninstall_without_settings() {
    fresh
    run_script "$STAGE" || return 1
    rm "$SETTINGS"
    run_script --uninstall && [ ! -e "$SETTINGS" ] && [ ! -e "$POLICIES" ] && [ ! -e "$TABLE" ] && [ ! -e "$UNIT" ] && [ ! -e "$INSTALLED" ]
}

uninstall_other_section_refused() {
    fresh
    run_script "$STAGE" || return 1
    case "$1" in
        role) sed -i 's/role: homelab/role: server/' "$SETTINGS" ;;
        longer) printf '  extra: 1\n' >>"$SETTINGS" ;;
        below) printf '# note\n\n  extra: 1\n' >>"$SETTINGS" ;;
        quoted) sed -i 's/^fim:/"fim":/' "$SETTINGS" ;;
        twice) sed -i '1i fim:' "$SETTINGS" ;;
    esac
    : >"$CALLS"
    refused 'the fim section of /etc/ostyr/linux.yaml is not the one of this script: it was kept and nothing was removed' --uninstall
}

uninstall_removes_only_the_section() {
    fresh
    run_script "$STAGE" || return 1
    printf '# note\n\nsuricata:\n  enabled: true\n' >>"$SETTINGS"
    chmod 0640 "$SETTINGS"
    run_script --uninstall && [ "$(cat "$SETTINGS")" = "$SETTINGS_TEXT"$'\n# note\n\nsuricata:\n  enabled: true' ] && [ "$(stat -c %a "$SETTINGS")" = 640 ] || return 1
    printf '%s\n' "$SECTION" >>"$SETTINGS"
    run_script --uninstall && ! grep -q '^fim' "$SETTINGS"
}

# A first install that was killed leaves only its temporary names: they are found alone, and nothing with another name is touched.
uninstall_finds_leftovers() {
    fresh
    local before leftover library="$ROOT/usr/local/lib/ostyr" units="$ROOT/etc/systemd/system"
    mkdir -p "$library/w/.file-integrity.abcdefgh" "$library/x.file-integrity.abcdefgh" "$library/.file-integrity.old.copy" "$library/.file-integrity.abcdefghi" "$library/xfile-integrity.abcdefgh"
    : >"$library/.file-integrity.ABCDEFGH"
    : >"$units/.tetragon.service.abcde"
    : >"$units/.tetragonxservice.abcdef"
    before="$(content "$ROOT")"
    case "$1" in
        work) leftover="$library/.file-integrity.aB3defgh"; mkdir -m 0700 "$leftover"; : >"$leftover/tarball" ;;
        unit) leftover="$units/.tetragon.service.aB3def"; : >"$leftover" ;;
        marker) leftover="$STATE/.file-integrity.applied.aB3def"; : >"$leftover" ;;
        config) leftover="$CONFIG/.file-integrity.aB3defgh"; mkdir -m 0700 "$leftover"; : >"$leftover/linux.yaml" ;;
    esac
    run_script --uninstall && grep -q 'Tetragon is removed' "$OUT" && [ "$before" = "$(content "$ROOT")" ] && run_script --uninstall && grep -q 'nothing to remove' "$OUT" || return 1
    if [ "$1" = work ] || [ "$1" = config ]; then mkdir "$leftover"; else : >"$leftover"; fi
    run_script "$STAGE" && [ ! -e "$leftover" ]
}

uninstall_stops_a_daemon_without_unit() {
    fresh
    run_script "$STAGE" || return 1
    rm "$UNIT"
    : >"$CALLS"
    run_script --uninstall && [ "$(cat "$CALLS")" = $'systemctl stop tetragon.service\nsystemctl daemon-reload' ]
}

uninstall_names_what_comes_back() {
    fresh
    run_script "$STAGE" || return 1
    printf '#!/bin/bash\nmkdir -p %q\n' "$ROOT/$1" >"$HARNESS/hook"
    chmod 0755 "$HARNESS/hook"
    ! LATE="$HARNESS/hook" run_script --uninstall && grep -q "is still there" "$OUT" && grep -qF "$(basename "$1")" "$OUT"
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
    case "$1" in bytes) echo '#' >>"$UNIT" ;; dropin) mkdir "$UNIT.d" ;; run) mkdir -p "$ROOT/run/systemd/system"; cp "$UNIT" "$ROOT/run/systemd/system/" ;;
        link) mv "$UNIT" "$ROOT/etc/real"; ln -s ../../real "$UNIT" ;; owner) chown 1001 "$UNIT" ;; fifo) rm "$UNIT"; mkfifo "$UNIT" ;; esac
    : >"$CALLS"
    refused "$2" --uninstall
}

uninstall_reads_back() {
    fresh
    run_script "$STAGE" || return 1
    case "$1" in pid) touch "$STUB/survives" ;; loaded) touch "$STUB/still-loaded" ;; process) ln -s "$INSTALLED/tetragon (deleted)" "$ROOT/proc/77/exe" ;; esac
    ! run_script --uninstall && grep -qF "$2" "$OUT"
}

uninstall_unsafe_directory_refused() {
    fresh
    run_script "$STAGE" || return 1
    chmod 0777 "$ROOT/$1"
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
    local lock="$ROOT/run/${3:-ostyr-file-integrity}" status=0
    case "$1" in
        held) mkdir -m 0700 "$lock"; (umask 077 && : >"$lock/lock"); exec 8>>"$lock/lock"; flock -n 8 ;;
        open) mkdir -m 0755 "$lock" ;;
        link) mkdir -m 0700 "$HARNESS/lockdir-$$" 2>/dev/null || true; ln -s "$HARNESS/lockdir-$$" "$lock" ;;
        file-link) mkdir -m 0700 "$lock"; ln -s /etc/passwd "$lock/lock" ;;
        file-mode) mkdir -m 0700 "$lock"; : >"$lock/lock"; chmod 0644 "$lock/lock" ;;
        file-owner) mkdir -m 0700 "$lock"; : >"$lock/lock"; chmod 0600 "$lock/lock"; chown 1001 "$lock/lock" ;;
        file-linked) mkdir -m 0700 "$lock"; (umask 077 && : >"$lock/lock"); ln "$lock/lock" "$lock/second" ;;
        fifo) mkdir -m 0700 "$lock"; mkfifo -m 0600 "$lock/lock" ;;
    esac
    run_script "$STAGE" || status=$?
    exec 8>&-
    [ "$status" -ne 0 ] && grep -qF "$2" "$OUT" && [ ! -e "$INSTALLED" ] && [ ! -s "$CALLS" ]
}

# Programs planted first on the caller's PATH are never run.
caller_path_ignored() {
    fresh
    local name
    mkdir -p "$STUB/evil"
    for name in sha256sum tar stat find id dirname mktemp cat; do printf '#!/bin/bash\necho %s >>%q\nexec /usr/bin/%s "$@"\n' "$name" "$STUB/evil-ran" "$name" >"$STUB/evil/$name"; done
    chmod 0755 "$STUB/evil"/*
    AGENT_INSTALL_ROOT="$ROOT" PATH="$STUB/evil:$PATH" "$DIST/file-integrity.sh" "$STAGE" >"$OUT" 2>&1 && [ ! -e "$STUB/evil-ran" ]
}

fixed_environment() {
    make_dist
    local script
    for script in file-integrity.sh file-integrity-stage.sh; do
        [ "$(sed -n '/^set -/,/^umask /p' "$DIST/$script")" = $'set -euo pipefail\nPATH=/usr/bin:/bin\nexport LC_ALL=C\nunset TAR_OPTIONS GZIP POSIXLY_CORRECT\numask 022' ] || return 1
    done
}

failed_command_stops_the_run() {
    fresh
    touch "$STUB/daemon-reload-fails"
    ! run_script "$STAGE" && [ "$(cat "$CALLS")" = 'systemctl daemon-reload' ] && [ ! -e "$MARKER" ]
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
    "$DIST/file-integrity-stage.sh" "$HARNESS/made" "$HARNESS/tarball" >"$OUT" 2>&1 && [ "$(stat -c %a "$HARNESS/made")" = 700 ] && [ "$(cd "$HARNESS/made" && find . -mindepth 1 | sort)" = "$({ printf './SHA256SUMS\n./%s\n./fim-roles.yaml\n./policies\n' "$TARBALL"; cd "$AGENT_DIR/file-integrity" && find ./policies -type f; } | sort)" ] &&
        diff -r "$HARNESS/made/policies" "$AGENT_DIR/file-integrity/policies" && cmp -s "$HARNESS/made/fim-roles.yaml" "$ROLES" && [ "$(stat -c %a "$HARNESS/made/policies")" = 755 ] &&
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
        count) sed -i 's/^objects .*/objects x/' "$DIST/tetragon.pin"; message='not a number of objects' ;;
        pin-link) mv "$DIST/tetragon.pin" "$DIST/real"; ln -s real "$DIST/tetragon.pin"; message='is not a regular file of at most' ;;
        pin-big) printf '%01024d' 0 >>"$DIST/tetragon.pin"; message='is not a regular file of at most' ;;
        table) rm "$ROLES"; message='run this script from the repository' ;;
        policies) rm -r "$DIST/file-integrity"; message='run this script from the repository' ;;
    esac
    ! "$DIST/file-integrity-stage.sh" "$HARNESS/made" "$HARNESS/tarball" >"$OUT" 2>&1 && grep -q "$message" "$OUT" && [ ! -e "$HARNESS/made/SHA256SUMS" ] && case "$1" in existing | link) [ -e "$HARNESS/made" ] ;; *) [ ! -e "$HARNESS/made" ] ;; esac
}

stage_script_usage() {
    make_dist
    make_tarball good
    write_pin
    rm -rf "$HARNESS/made"
    local -a arguments
    local kind
    for kind in none empty option three; do
        case "$kind" in none) arguments=() ;; empty) arguments=('') ;; option) arguments=(--help) ;; three) arguments=("$HARNESS/made" "$HARNESS/tarball" x) ;; esac
        ! "$DIST/file-integrity-stage.sh" "${arguments[@]}" >"$OUT" 2>&1 && grep -q 'usage: file-integrity-stage.sh' "$OUT" && [ ! -e "$HARNESS/made" ] || return 1
    done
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

# Every line of the unit and every argument of the daemon, one per line: a change of any of them is a change of this list.
unit_is_the_reviewed_one() {
    make_dist
    sed -E '/^ExecStart=/s/ --/\n--/g' "$DIST/tetragon.service" | cmp -s - <(cat <<'U'
[Unit]
Description=Ostyr file integrity sensor (Tetragon)
After=local-fs.target
Before=ostyr-agent-linux.service
StartLimitIntervalSec=0

[Service]
ExecStart=/usr/local/lib/ostyr/tetragon/tetragon
--bpf-lib /usr/local/lib/ostyr/tetragon/bpf
--server-address unix:///run/ostyr-tetragon/tetragon.sock
--health-server-address=
--metrics-server=
--gops-address=
--pprof-address=
--enable-process-ns
--process-cache-size 1024
--tracing-policy-dir /etc/ostyr/tetragon-policies
--export-filename /var/lib/ostyr-agent/tetragon-absent/tetragon.log
--export-file-max-size-mb 50
--export-file-max-backups 2
--export-file-perm 600
--field-filters "{\"event_set\":[\"PROCESS_KPROBE\",\"PROCESS_EXEC\"],\"fields\":\"process.arguments,process.cwd,parent.arguments,parent.cwd\",\"action\":\"EXCLUDE\"}"
--export-allowlist "{\"event_set\":[\"PROCESS_KPROBE\"]}\n{\"event_set\":[\"PROCESS_EXEC\"],\"binary_regex\":[\"^/usr/bin/systemctl$\"],\"arguments_regex\":[\"^show -p ActiveState,SubState,ExecMainPID tetragon.service$\"],\"cel_expression\":[\"process_exec.process.uid == 0u\"]}"
Environment=GOMEMLIMIT=700MiB
RuntimeDirectory=ostyr-tetragon
RuntimeDirectoryMode=0700
Restart=always
RestartSec=5
UMask=0077
NoNewPrivileges=yes
RestrictAddressFamilies=AF_UNIX AF_NETLINK
IPAddressDeny=any
MemoryMax=1280M
TasksMax=256

[Install]
WantedBy=multi-user.target
U
    )
}

# What a normal user can write into the export: no exec line of his own, and none of his arguments or directories in the lines of a file change.
unit_keeps_user_text_out() {
    make_dist
    python3 -I - "$DIST/tetragon.service" <<'P' >"$OUT" 2>&1
import json
import shlex
import sys

lines = open(sys.argv[1], encoding="ascii").read().splitlines()
words = shlex.split(next(line for line in lines if line.startswith("ExecStart=")))
flag = {name: words[i + 1].replace("\\n", "\n") for i, name in enumerate(words) if name in ("--field-filters", "--export-allowlist")}
allowed = [json.loads(line) for line in flag["--export-allowlist"].split("\n")]
execs = [entry for entry in allowed if "PROCESS_EXEC" in entry["event_set"]]
cut = json.loads(flag["--field-filters"])
wanted = {"process.arguments", "process.cwd", "parent.arguments", "parent.cwd"}
root_only = len(execs) == 1 and execs[0].get("cel_expression") == ["process_exec.process.uid == 0u"]
dropped = cut["action"] == "EXCLUDE" and wanted <= set(cut["fields"].split(",")) and {"PROCESS_KPROBE", "PROCESS_EXEC"} <= set(cut["event_set"])
print("root only", root_only, "dropped", dropped)
sys.exit(0 if root_only and dropped else 1)
P
}

unit_limits_are_the_measured_ones() {
    make_dist
    local unit="$DIST/tetragon.service"
    grep -qx 'MemoryMax=1280M' "$unit" && grep -qx 'Environment=GOMEMLIMIT=700MiB' "$unit" && grep -q ' --process-cache-size 1024 ' "$unit" && grep -q ' --export-file-max-size-mb 50 --export-file-max-backups 2 --export-file-perm 600 ' "$unit" &&
        grep -q ' --enable-process-ns ' "$unit" && grep -qx 'Restart=always' "$unit" && grep -qx 'StartLimitIntervalSec=0' "$unit"
}

waits_are_the_measured_ones() {
    make_dist
    [ "$(grep -E '^readonly [A-Z]+_SECONDS=' "$DIST/file-integrity.sh" | sort)" = "$(printf 'readonly %s\n' ANSWER_SECONDS=10 POLL_SECONDS=2 READY_SECONDS=180 RELOAD_SECONDS=60)" ]
}

stub_lists_like_the_real_daemon() {
    fresh
    run_script "$STAGE" && "$INSTALLED/tetra" --server-address x tracingpolicy list | sort | cmp -s - <(sort "$FIXTURES/tetra-policies")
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
    expect "a library directory with a set group gives root files" setgid_library_gives_root_files
    for kind in unit marker; do expect "a $kind that cannot be written is said and leaves nothing" failed_write_is_said "$kind"; done
    expect "a rerun over old dates changes nothing and does not restart" rerun_changes_nothing
    expect "a rerun starts a stopped daemon" rerun_starts_stopped
    for kind in content mode extra owner link unit-mode; do expect "a damaged installation ($kind) is replaced and restarted, the marker gone first" damaged_file_replaced "$kind"; done
    expect "a rerun reads the daemon back too" rerun_reads_back
    expect "another version replaces the tree, restarts and prints the window" other_version_replaced
    expect "a unit of an earlier version is replaced and restarted" older_unit_upgraded
    expect "a run killed after the rename is repaired by exactly one restart" killed_run_repaired
    for kind in content unit-mode; do expect "a repair ($kind) killed before the restart is finished by the next run" killed_repair_restarts "$kind"; done
    expect "a failed read-back leaves no marker, the next run restarts" failed_read_back_leaves_no_marker
    for kind in gone other policies older; do expect "a marker that is $kind means a restart" marker_differs_restarts "$kind" 2; done
    for kind in table newline; do expect "a marker with another end ($kind) means a reload of the agent, no restart" marker_differs_restarts "$kind" 1; done
    expect "a changed policy restarts the daemon once, the marker gone first" policy_changed_restarts_once
    expect "a changed list alone gives linux.yaml a new date, no restart" table_changed_touches_settings
    for kind in list-hangs list-fails silent columns empty; do expect "an update that gives no listing ($kind) goes back to the old policies, list and settings" update_goes_back "$kind" 'missing or unexpected: '; done
    expect "an update with 15 of 16 names goes back and names the missing one" update_goes_back missing '(missing or unexpected: ostyr-fimx-homelab enabled)'
    expect "an update with one policy in error goes back and names it" update_goes_back error 'ostyr-fimx-homelab enabled,ostyr-fimx-homelab load_error'
    for kind in broken loops; do expect "an update whose daemon does not stay up ($kind) goes back and names the policy in error" update_goes_back "$kind" '(missing or unexpected: ostyr-fimx-homelab enabled,ostyr-fimx-homelab load_error)'; done
    expect "the waits of the tests hold no real clock" frozen_waits
    expect "an update with one policy disabled goes back and names it" update_goes_back disabled 'ostyr-fimx-homelab disabled'
    expect "an update with a policy of another role goes back and names it" update_goes_back other-role 'ostyr-fimx-server enabled'
    expect "an update with an unknown seventeenth policy goes back and names it" update_goes_back unknown '(missing or unexpected: ostyr-fimy-homelab enabled)'
    for kind in broken missing; do expect "a first install that fails ($kind) leaves no policy, no list and no section" first_install_goes_back "$kind"; done
    expect "a way back that fails too says OFF and exits 3, the old files in place" way_back_fails
    expect "a daemon stopped for its socket leaves the old policies in place" stopped_daemon_leaves_old_policies
    expect "the list and the section come after the read-back" section_comes_last
    for kind in exchanged between section; do expect "a run killed at: $kind, is finished by one restart" killed_run_loads_new_policies "$kind"; done
    expect "a changed list drops the marker before anything is replaced" killed_table_change_has_no_marker
    expect "a rerun that finds a policy lost by the daemon restarts it and says so" rerun_finds_a_lost_policy
    expect "a first run killed before the section gets it from the next one" killed_first_run_gets_its_section
    for kind in signal exchange command; do expect "a run ended before the read-back ($kind) puts the old policies back" ended_run_leaves_old_policies "$kind"; done
    for kind in twice-TERM twice-INT twice-HUP; do expect "a second signal while the old policies go back ($kind) loses none" ended_run_leaves_old_policies "$kind"; done
    expect "a policy whose name holds a newline and a name of the stage is named" policy_with_newline_named
    expect "a run ended while it puts the old policies back finishes it" ended_way_back_leaves_old_policies
    expect "a failure after a run killed between the renames says that monitoring is off" killed_run_then_failure_is_off
    expect "an update whose listing holds raw text goes back and prints it inert" update_goes_back raw 'ostyr-?[31mfimy-homelab enabled'
    expect "at most 20 policies added by hand are named, all are gone" policies_named_are_capped
    expect "a policy added by hand is named and gone" policy_added_by_hand_named
    for kind in table-link table-fifo table-writable table-owner table-linked table-directory-link planted-directory-link planted-text planted-open; do expect "a damaged file ($kind) is replaced without a restart" damaged_config_replaced "$kind" 1; done
    for kind in policy-mode policy-link; do expect "a damaged policy ($kind) is replaced and loaded" damaged_config_replaced "$kind" 2; done
    for kind in newline mode; do expect "linux.yaml keeps its other sections, owner and mode ($kind)" settings_kept_around_the_section "$kind"; done
    for kind in $'fim:\n  table: /etc/ostyr/mine.yaml' '"fim": {}' "'fim' : x"; do expect "an existing section is kept and named (${kind%%:*})" existing_section_kept "$kind"; done
    for kind in linked open owner big; do expect "a linux.yaml that is $kind is refused" settings_refused "$kind"; done
    for kind in fim-roles.yaml fim-planted.tsv; do expect "a directory $kind is refused" table_directory_refused "$kind"; done
    for kind in link fifo owner writable big table-link table-big; do expect "a stage with a bad file ($kind) is refused" stage_policies_refused "$kind" 'is not a regular root-owned file'; done
    expect "a stage whose policy directory is a link is refused" stage_policies_refused directory-link 'is a symbolic link'
    expect "a stage whose policy directory is writable is refused" stage_policies_refused directory-writable 'group- or other-writable'
    expect "a stage without policy directory is refused" stage_policies_refused absent 'is not a directory'
    for kind in none many; do expect "a stage with $kind policies is refused" stage_policies_refused "$kind" 'does not hold 1 to 24 policies'; done
    for kind in name name-start name-end newline; do expect "a stage with another file ($kind) is refused" stage_policies_refused "$kind" 'something other than policies of the role homelab'; done
    for kind in byte table-byte unnamed missing; do expect "a stage that does not match its sums ($kind) is refused" stage_policies_refused "$kind" 'does not match the SHA256SUMS'; done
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
    expect "a directory listed like a program is refused" bad_tarball_refused directory 'not the list of the wanted members'
    expect "a missing tetra is refused" bad_tarball_refused no-tetra 'does not hold exactly'
    expect "a member present twice is refused" bad_tarball_refused twice 'does not hold exactly'
    expect "a tarball with its last bytes cut off is refused" bad_tarball_refused cut 'cannot be listed'
    expect "a member with a space is refused" bad_tarball_refused space 'unexpected name'
    expect "a tarball of more than 1000 members is refused" bad_tarball_refused many 'holds more than 1000 members'
    expect "a stage, a pin and a unit rewritten after the copy change nothing" stage_swapped_after_copy
    expect "a stage owned by a user is refused" stage_not_ours_refused owner 'is not owned by root'
    expect "a group-writable stage is refused" stage_not_ours_refused writable 'group- or other-writable'
    expect "a tarball owned by a user is refused" stage_not_ours_refused tarball-owner 'is not a regular root-owned file'
    expect "a symlinked SHA256SUMS is refused" stage_not_ours_refused sums-link 'is not a regular root-owned file'
    expect "a symlinked tarball is refused" stage_not_ours_refused tarball-link 'does not hold'
    expect "a writable pin is refused" stage_not_ours_refused pin-writable 'is not a regular root-owned file'
    for kind in linked big fifo; do expect "a pin that is $kind is refused" stage_not_ours_refused "pin-$kind" 'is not a regular root-owned file'; done
    expect "a tarball that is a fifo is refused" stage_not_ours_refused tarball-fifo 'does not hold'
    expect "a writable unit beside the script is refused" stage_not_ours_refused unit-writable 'is not a regular root-owned file'
    expect "a writable script directory is refused" stage_not_ours_refused dist-writable 'group- or other-writable'
    expect "a stage named by a link or a relative path is resolved" stage_by_another_name_accepted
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
    expect "a writable /usr/local/lib is refused before anything is made in it" host_refused parent-writable 'group- or other-writable'
    expect "a group-writable library directory is refused" host_refused library-writable 'group- or other-writable'
    expect "a symlinked export directory is refused" host_refused export-link 'is not a root 0700 directory'
    expect "an export directory of another user is refused" host_refused export-owner 'is not a root 0700 directory'
    expect "an export path that is a file is refused" host_refused export-file 'is not a root 0700 directory'
    expect "an export directory open to others is refused" host_refused export-open 'is not a root 0700 directory'
    expect "a policy directory of another user is refused" host_refused policies-owner 'is not a root 0755 directory'
    expect "a writable state directory is refused" host_refused state-writable 'group- or other-writable'
    expect "an absent state directory is refused" host_refused state-absent 'is not a directory'
    expect "a settings directory with a set group is refused" host_refused config-group 'run chmod g-s /etc/ostyr'
    expect "a writable settings directory is refused" host_refused config-writable 'group- or other-writable'
    expect "a writable unit directory is refused" host_refused units-writable 'group- or other-writable'
    expect "a symlinked linux.yaml is refused" host_refused agent-link 'install the agent'
    expect "another live Tetragon is refused, whatever its unit" host_refused other-daemon 'the live process 77, which is not tetragon.service'
    expect "our own pid file is accepted" own_daemon_accepted
    expect "a pid file of an ended process is said and ignored" stale_pid_file_ignored ended 'names the process 4242, which has ended: ignored'
    for kind in directory link fifo 7x 12345678901; do expect "a pid file without a pid ($kind) is said and ignored" stale_pid_file_ignored "$kind" 'does not hold a pid: ignored'; done
    expect "a symlinked marker is refused" host_refused marker-link 'is not a regular root-owned file'
    expect "a daemon that dies fails the run, with 20 cut log lines" read_back_fails dies 'does not answer'
    expect "a daemon that only initialises fails the run (tetra exits 0)" read_back_fails initializing 'does not answer'
    expect "a failing tetra fails the run" read_back_fails tetra 'does not answer'
    expect "a tetra that hangs fails the run" read_back_fails hangs 'does not answer'
    expect "a daemon whose pid keeps changing fails the run" read_back_fails moves 'does not answer'
    expect "a unit that is not active yet fails the run" read_back_fails activating 'does not answer'
    expect "a unit without a main process fails the run" read_back_fails no-pid 'does not answer'
    expect "a restart that fails stops the daemon" read_back_fails restart-fails 'cannot be started'
    expect "a start that fails stops the daemon" failed_start_is_stopped
    expect "a daemon that cannot be stopped is named" read_back_cannot_stop
    for kind in reader full; do expect "a failed daemon is stopped when nobody hears why ($kind)" read_back_fails_unheard "$kind"; done
    expect "a TCP listener fails the run" read_back_fails tcp 'listens on the network'
    expect "a UDP socket fails the run" read_back_fails udp 'listens on the network'
    expect "a failing ss fails the run" read_back_fails ss 'cannot be read'
    expect "a drop-in fails the run" read_back_fails dropin 'a drop-in changes'
    expect "another unit file fails the run" read_back_fails fragment 'another unit file'
    expect "a listener of another process is no failure" listener_of_another_pid_accepted
    for kind in 0 1 2 5; do expect "--uninstall with $kind mount(s) removes everything, the second run says so" uninstall_removes_all "$kind"; done
    expect "--uninstall waits for the agent to apply the settings" uninstall_waits_for_the_agent applies 'the agent applied linux.yaml without'
    for kind in silent refuses other; do expect "--uninstall goes on when the agent is $kind, and says so" uninstall_waits_for_the_agent "$kind" 'the agent did not say within 2 s'; done
    for kind in role longer below quoted twice; do expect "--uninstall refuses another fim section ($kind), nothing touched" uninstall_other_section_refused "$kind"; done
    expect "--uninstall reads an audit file that is a link from its start" uninstall_reads_a_linked_audit
    for kind in linked open link; do expect "--uninstall refuses a linux.yaml that is: $kind, nothing touched" uninstall_settings_refused "$kind"; done
    expect "--uninstall works without linux.yaml" uninstall_without_settings
    expect "--uninstall removes our four lines and nothing else" uninstall_removes_only_the_section
    for kind in work unit marker config; do expect "--uninstall and the next install remove a leftover ($kind) alone, by its exact name" uninstall_finds_leftovers "$kind"; done
    expect "--uninstall stops a daemon whose unit file is gone" uninstall_stops_a_daemon_without_unit
    for kind in etc/ostyr/tetragon-policies usr/local/lib/ostyr/.file-integrity.abcdefgh; do expect "--uninstall names /$kind when it comes back" uninstall_names_what_comes_back "$kind"; done
    for kind in installed alone; do expect "--uninstall refuses while another Tetragon lives (ours $kind), nothing touched" uninstall_other_daemon_refused "$kind"; done
    expect "--uninstall unmounts nothing when another Tetragon starts as ours stops" uninstall_other_daemon_starts
    expect "--uninstall stops when umount fails" uninstall_stops_at_a_mount fails
    expect "--uninstall stops at a sixth mount" uninstall_stops_at_a_mount six
    expect "--uninstall never removes below another mount" uninstall_never_crosses_a_mount
    expect "--uninstall refuses a unit with other bytes, nothing touched" uninstall_foreign_refused bytes 'is not the unit of this script'
    for kind in link owner fifo; do expect "--uninstall refuses our unit as: $kind" uninstall_foreign_refused "$kind" 'is not the unit of this script'; done
    expect "--uninstall refuses a drop-in, nothing touched" uninstall_foreign_refused dropin 'changes the unit'
    expect "--uninstall refuses a second unit, nothing touched" uninstall_foreign_refused run 'is not the unit of this script'
    expect "--uninstall names a daemon that is left" uninstall_reads_back pid 'process is left'
    expect "--uninstall names a unit systemd still knows" uninstall_reads_back loaded 'systemd still knows'
    expect "--uninstall names a process of the tree that is left" uninstall_reads_back process 'a process of'
    for kind in usr/local/lib/ostyr etc/ostyr var/lib/ostyr-agent; do expect "--uninstall refuses a writable /$kind" uninstall_unsafe_directory_refused "$kind"; done
    expect "bad arguments are refused" usage_refused
    expect "a run by another user is refused" not_root_refused
    expect "a held lock is refused" lock_refused held 'is running'
    expect "an open lock directory is refused" lock_refused open 'is not a root 0700 directory'
    expect "a symlinked lock directory is refused" lock_refused link 'is a symbolic link'
    expect "a symlinked lock file is refused" lock_refused file-link 'is a symbolic link'
    for kind in file-mode file-owner file-linked fifo; do expect "a lock file is refused as: $kind" lock_refused "$kind" 'is not a regular root 0600 file'; done
    expect "a run during install.sh is refused" lock_refused held 'another install.sh is running' ostyr-agent-install
    expect "an open lock directory of install.sh is refused" lock_refused open 'is not a root 0700 directory' ostyr-agent-install
    expect "a write that fails while unpacking changes nothing" full_disk_changes_nothing
    expect "TAR_OPTIONS of the caller is ignored" caller_environment_ignored
    expect "the first lines fix the options, the path, the language and the umask" fixed_environment
    expect "a command that fails stops the run" failed_command_stops_the_run
    expect "programs on the PATH of the caller are ignored" caller_path_ignored
    expect "the stage script makes a stage that installs" stage_script_works
    for kind in existing link byte size pin url count pin-link pin-big table policies; do expect "the stage script refuses: $kind" stage_script_refuses "$kind"; done
    expect "the stage script refuses bad arguments" stage_script_usage
    expect "the stage script downloads over HTTPS only, with limits, and checks before it renames" stage_script_downloads
    expect "the shipped pin is the one of the lab" shipped_pin_is_the_lab_pin
    expect "the unit opens no address" unit_is_closed
    expect "every line and argument of the unit is the reviewed one" unit_is_the_reviewed_one
    expect "the unit keeps the text of a normal user out of the export" unit_keeps_user_text_out
    expect "the unit limits are the measured ones" unit_limits_are_the_measured_ones
    expect "the waits are the measured ones" waits_are_the_measured_ones
    expect "the stub lists its policies like the real daemon" stub_lists_like_the_real_daemon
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
    mutant sums_unchecked 's/^    printf .* \| cmp -s - <\(head -n 1 "\$work_dir\/sums"\) .*/    :/' changed_byte_and_sums_refused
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
    mutant members_uncapped 's/ \| head -n "\$\(\(MAX_MEMBERS \+ 1\)\)"//; /holds more than \$MAX_MEMBERS/d' bad_tarball_refused many 'holds more than 1000 members'
    mutant members_uncounted '/holds more than \$MAX_MEMBERS/d' bad_tarball_refused many 'holds more than 1000 members'
    mutant owner_kept 's/ --no-same-owner//; /chown -R 0:0/d' first_run_installs
    mutant modes_kept '/chmod 0755 "\$new" /d' first_run_installs
    mutant unpack_from_stage 's/tar -xzf "\$work_dir\/tarball"/tar -xzf "$stage\/$PIN_TARBALL"/' stage_swapped_after_copy
    mutant unit_read_twice 's/cat "\$work_dir\/unit" >"\$temporary"/cat "$SCRIPT_DIR\/$UNIT_NAME" >"$temporary"/' stage_swapped_after_copy
    mutant stage_owner_unchecked '/^    refuse_unsafe_ancestors "\$stage\/policies"/d' stage_not_ours_refused owner 'is not owned by root'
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
    mutant marker_ignored 's/ && \[\[ \$before == .* \]\]; then/; then/' killed_run_repaired
    mutant marker_before_read_back 's/^        restart_and_read \|\| go_back$/        write_marker "${daemon%.}${agent%.}"; &/' failed_read_back_leaves_no_marker
    mutant marker_content_unread 's/\[\[ \$before == .* \]\]; then/[ -n "$before" ]; then/' marker_differs_restarts policies 2
    mutant marker_end_unread 's/ && \[ "\$before" = "\$\{daemon%\.\}\$agent" \]//' marker_differs_restarts table 1
    mutant stopped_stays_stopped '/then "\$SYSTEMCTL" start "\$UNIT_NAME" /d' rerun_starts_stopped
    mutant leftovers_kept 's/^    every_leftover -exec .*/    :/' killed_run_repaired
    mutant leftovers_by_wide_name 's/\{\$4\}"/{$4,}"/' uninstall_finds_leftovers work
    mutant leftovers_any_character 's/\[A-Za-z0-9\]\{/.{/' uninstall_finds_leftovers work
    mutant leftovers_any_type 's/ -type "\$2"//' uninstall_finds_leftovers work
    mutant leftovers_dot_unquoted 's/\$\{3\/\/\.\/\\\\\.\}/$3/' uninstall_finds_leftovers unit
    mutant leftovers_no_first_dot 's/"\.\*\/\\\\\.\$/".*\/.$/' uninstall_finds_leftovers work
    mutant leftovers_any_prefix 's/"\.\*\/\\\\\.\$/".*\\\\.$/' uninstall_finds_leftovers work
    mutant leftovers_one_level_down 's/-maxdepth 1 -regextype/-maxdepth 2 -regextype/' uninstall_finds_leftovers work
    mutant leftover_unit_missed '/^    leftovers "\$\(dirname "\$UNIT_FILE"\)"/d' uninstall_finds_leftovers unit
    mutant leftover_marker_missed '/^    leftovers "\$STATE_DIR"/d' uninstall_finds_leftovers marker
    mutant leftovers_alone_missed '/every_leftover\)" \]; then found=1/d' uninstall_finds_leftovers work
    mutant leftover_return_unread '/^    path="\$\(every_leftover\)"/d' uninstall_names_what_comes_back usr/local/lib/ostyr/.file-integrity.abcdefgh
    mutant other_daemon_unread_at_install '/^install_all\(\)/,/^\}/{ /refuse_other_daemon/d }' host_refused other-daemon 'the live process 77'
    mutant other_daemon_unread_at_uninstall '/^    refuse_other_daemon "nothing was changed"/d' uninstall_other_daemon_refused installed
    mutant other_daemon_after_nothing_to_remove '/^uninstall_all\(\)/,/^\}/{ /^    refuse_other_daemon "nothing/d; s/^    for path in "\$LIBRARY_DIR" .*/    refuse_other_daemon "nothing was removed"; &/ }' uninstall_other_daemon_refused alone
    mutant other_daemon_unread_after_stop '/^    refuse_other_daemon "\$UNIT_NAME was/d' uninstall_other_daemon_starts
    mutant other_daemon_read_before_reload '/^    refuse_other_daemon "\$UNIT_NAME was/d; /^uninstall_all\(\)/,/^\}/s/^    rm -f -- "\$UNIT_FILE"$/    refuse_other_daemon "$UNIT_NAME was removed, its files are still there"; &/' uninstall_other_daemon_starts
    mutant other_daemon_dead_blocks 's/\[ ! -d "\$DEST\/proc\/\$pid" \]/false/' stale_pid_file_ignored ended 'has ended'
    mutant absent_pid_file_said '/^    is_present "\$PID_FILE" \|\| return 0/d' first_run_installs
    mutant own_daemon_is_another 's/if \[ "\$pid" != "\$main" \]/if true/' own_daemon_accepted
    mutant pid_file_waited_for 's/if \[ -f "\$PID_FILE" \] && /if /' stale_pid_file_ignored fifo 'does not hold a pid'
    mutant pid_unchecked 's/ && \[\[ \$pid =~ \^\[1-9\]\[0-9\]\{0,9\}\$ \]\]//' stale_pid_file_ignored 7x 'does not hold a pid'
    mutant unit_link_ours 's/\{ \[ ! -L "\$1" \] && \[ -f "\$1" \] && \[ "\$\(stat -c %u "\$1"\)" -eq 0/{ [ -f "$1" ] \&\& [ "$(stat -c %u "$1")" -eq 0/' uninstall_foreign_refused link 'is not the unit of this script'
    mutant unit_kind_unread 's/\[ -f "\$1" \] && \[ "\$\(stat -c %u "\$1"\)" -eq 0/[ "$(stat -c %u "$1")" -eq 0/' uninstall_foreign_refused fifo 'is not the unit of this script'
    mutant unit_owner_unread 's/ && \[ "\$\(stat -c %u "\$1"\)" -eq 0 \]//' uninstall_foreign_refused owner 'is not the unit of this script'
    mutant first_unit_forgotten 's/^readonly PREVIOUS_UNIT_DIGESTS=.*/readonly PREVIOUS_UNIT_DIGESTS=()/' older_unit_upgraded
    mutant errors_ignored 's/^set -euo pipefail/set -uo pipefail/' failed_command_stops_the_run
    mutant pipe_errors_ignored 's/^set -euo pipefail/set -eu/' bad_tarball_refused cut 'cannot be listed'
    mutant language_kept '/^export LC_ALL=C/d' fixed_environment
    mutant umask_kept '/^umask 022/d' fixed_environment
    mutant file_links_unread 's/\[ "\$\(stat -c .%u %h. "\$1"\)" = "0 1" \] \&\& \[ \$\(\(8#/[ "$(stat -c %u "$1")" = 0 ] \&\& [ $((8#/' stage_not_ours_refused pin-linked 'is not a regular root-owned file'
    mutant file_size_unread 's/ \&\& \[ "\$\(stat -c %s "\$1"\)" -le "\$2" \]//' stage_not_ours_refused pin-big 'is not a regular root-owned file'
    mutant file_kind_unread '/^check_root_file/,/^\}/s/ \&\& \[ -f "\$1" \]//' stage_not_ours_refused pin-fifo 'is not a regular root-owned file'
    mutant tarball_kind_unread 's/ \&\& \[ -f "\$tarball" \] \&\& \[ .* -eq "\$PIN_BYTES" \]; \}/; }/' stage_not_ours_refused tarball-fifo 'does not hold'
    mutant directory_kind_unread '/^check_directory/,/^\}/s/ \&\& \[ -d "\$1" \]//' host_refused export-file 'is not a root 0700 directory'
    mutant lock_kind_unread 's/\{ \[ -f "\$file" \] \&\& /{ /' lock_refused fifo 'is not a regular root 0600 file'
    mutant lock_owner_unread "s/'%u %h %a' \"\\\$file\"\)\" = '0 1 600'/'%h %a' \"\$file\")\" = '1 600'/" lock_refused file-owner 'is not a regular root 0600 file'
    mutant lock_links_unread "s/'%u %h %a' \"\\\$file\"\)\" = '0 1 600'/'%u %a' \"\$file\")\" = '0 600'/" lock_refused file-linked 'is not a regular root 0600 file'
    mutant lock_mode_unread "s/'%u %h %a' \"\\\$file\"\)\" = '0 1 600'/'%u %h' \"\$file\")\" = '0 1'/" lock_refused file-mode 'is not a regular root 0600 file'
    mutant parent_unchecked '/^    refuse_unsafe_ancestors "\$DEST\/usr\/local\/lib"/d' host_refused parent-writable 'group- or other-writable'
    mutant group_kept '/^    chown -R 0:0/d' setgid_library_gives_root_files
    mutant object_modes_kept '/-exec chmod 0644 -- /d' first_run_installs
    mutant unit_failure_unsaid '/^        fail "cannot write \$UNIT_FILE"/d' failed_write_is_said unit
    mutant marker_failure_unsaid '/^        fail "cannot write \$MARKER"/d' failed_write_is_said marker
    mutant unit_temporary_left '/^place_unit/,/^\}/{ /^        rm -f/d }' failed_write_is_said unit
    mutant marker_temporary_left '/^write_marker/,/^\}/{ /^        rm -f/d }' failed_write_is_said marker
    mutant log_untitled '/log lines of \$UNIT_NAME:/d' read_back_fails tcp 'listens on the network'
    mutant marker_kept_by_new_tree '/^    if \[ -L "\$INSTALL_DIR" \]/,/^    fi/{ /rm -f/d }' killed_repair_restarts content
    mutant marker_kept_by_new_unit '/^    if ! cmp -s "\$work_dir\/unit"/,/place_unit/{ /rm -f/d }' killed_repair_restarts unit-mode
    mutant stage_unresolved '/^    stage="\$\(cd /d' stage_by_another_name_accepted
    mutant uninstall_settings_unchecked 's/"\$LIBRARY_DIR" "\$CONFIG_DIR" "\$STATE_DIR"; do if/"$LIBRARY_DIR" "$STATE_DIR"; do if/' uninstall_unsafe_directory_refused etc/ostyr
    mutant uninstall_state_unchecked 's/"\$LIBRARY_DIR" "\$CONFIG_DIR" "\$STATE_DIR"; do if/"$LIBRARY_DIR" "$CONFIG_DIR"; do if/' uninstall_unsafe_directory_refused var/lib/ostyr-agent
    mutant path_kept '/^PATH=/d' caller_path_ignored
    mutant pid_read_once 's/ && \[ "\$\(property MainPID\)" = "\$pid" \]//' read_back_fails moves 'does not answer'
    mutant active_unread 's/\[ "\$\(property ActiveState\)" = active \] && \[\[/[[/' read_back_fails activating 'does not answer'
    mutant no_main_process 's/ && \[\[ \$pid =~ \^\[1-9\]\[0-9\]\*\$ \]\]//' read_back_fails no-pid 'does not answer'
    mutant state_directory_unchecked '/^    refuse_unsafe_ancestors "\$STATE_DIR"/d' host_refused state-writable 'group- or other-writable'
    mutant settings_directory_unchecked '/^    refuse_unsafe_ancestors "\$CONFIG_DIR"/d' host_refused config-writable 'group- or other-writable'
    mutant unit_directory_unchecked '/^    refuse_unsafe_ancestors "\$\(dirname/d' host_refused units-writable 'group- or other-writable'
    mutant rerun_reload_dropped '/^install_all\(\)/,/^\}/{ /daemon-reload$/d }' rerun_changes_nothing
    mutant rerun_enable_dropped '/^install_all\(\)/,/^\}/{ /enable --quiet/d }' rerun_changes_nothing
    mutant rerun_read_back_dropped 's/^        read_back \|\| go_back$/        READY_PID=101/' rerun_reads_back
    mutant window_always_printed 's/if \[ "\$running" = active \]; then echo/if true; then echo/' first_run_installs
    mutant library_closed 's/mkdir -m 0755 -- "\$LIBRARY_DIR"/mkdir -m 0700 -- "$LIBRARY_DIR"/' first_run_installs
    mutant unpacked_list_unread '/what was unpacked is not the list/d' bad_tarball_refused directory 'not the list of the wanted members'
    mutant failed_daemon_left 's/^    "\$SYSTEMCTL" disable --now --quiet "\$UNIT_NAME" \|\| stopped=0/    :/' read_back_fails tcp 'listens on the network'
    mutant failed_daemon_left_enabled 's/^    "\$SYSTEMCTL" disable --now --quiet "\$UNIT_NAME" \|\| stopped=0/    "$SYSTEMCTL" stop "$UNIT_NAME" || stopped=0/' read_back_fails tcp 'listens on the network'
    mutant failed_stop_unsaid 's/; it could not be stopped and disabled, do it by hand//' read_back_cannot_stop
    mutant stopped_after_the_log_reader '/^stop_and_fail\(\)/,/^\}/{ /^    rm -f -- "\$MARKER"$/d; /disable --now/d; s/^    \[ "\$stopped" -eq 1 \]/    rm -f -- "$MARKER"; "$SYSTEMCTL" disable --now --quiet "$UNIT_NAME" || stopped=0; &/ }' read_back_fails_unheard reader
    mutant stopped_after_the_log_full '/^stop_and_fail\(\)/,/^\}/{ /^    rm -f -- "\$MARKER"$/d; /disable --now/d; s/^    \[ "\$stopped" -eq 1 \]/    rm -f -- "$MARKER"; "$SYSTEMCTL" disable --now --quiet "$UNIT_NAME" || stopped=0; &/ }' read_back_fails_unheard full
    mutant failed_rerun_keeps_marker '/^stop_and_fail\(\)/,/^\}/{ /rm -f -- "\$MARKER"/d }' rerun_reads_back
    mutant failed_restart_left 's/^    "\$SYSTEMCTL" restart "\$UNIT_NAME" && read_back$/    "$SYSTEMCTL" restart "$UNIT_NAME"; read_back/' read_back_fails restart-fails 'cannot be started'
    mutant failed_start_left '/start "\$UNIT_NAME" \|\|/s/ \|\| stop_and_fail "[^"]*"//' failed_start_is_stopped
    mutant running_without_unit_left '/then "\$SYSTEMCTL" stop "\$UNIT_NAME"; fi$/d' uninstall_stops_a_daemon_without_unit
    mutant left_path_unread '/^    for path in "\$UNIT_FILE" "\$\{paths\[@\]\}"; do ! is_present/d' uninstall_names_what_comes_back etc/ostyr/tetragon-policies
    mutant left_unit_unread '/systemd still knows/d' uninstall_reads_back loaded 'systemd still knows'
    mutant answer_unread 's/ && \[ "\$answer" = "Health Status: running" \]//' read_back_fails initializing 'does not answer'
    mutant answer_status_unread 's/answer="\$\(tetra_says status\)" && /answer="$(tetra_says status)"; /' read_back_fails tetra 'does not answer'
    mutant tetra_not_asked 's/ && daemon_answers / /' read_back_fails tetra 'does not answer'
    mutant sockets_unread '/^    if grep -qE "\[\(,\]pid=/d' read_back_fails tcp 'listens on the network'
    mutant udp_unread 's/<<<"\$sockets"/<<<"$(grep ^tcp <<<"$sockets")"/' read_back_fails udp 'listens on the network'
    mutant pid_prefix_matches 's/pid=\$pid,/pid=$pid/' listener_of_another_pid_accepted
    mutant ss_failure_ignored 's/ \|\| stop_and_fail "the listening sockets cannot be read"/ || true/' read_back_fails ss 'cannot be read'
    mutant dropins_unread '/a drop-in changes \$UNIT_NAME/d' read_back_fails dropin 'a drop-in changes'
    mutant fragment_unread '/systemd runs another unit file/d' read_back_fails fragment 'another unit file'
    mutant log_uncut 's/ \| cut -c "1-\$LOG_LINE_BYTES"//' read_back_fails dies 'does not answer'
    mutant log_raw "s/ \| tr -c '\[:print:\]\\\\n' '\?'//" read_back_fails dies 'does not answer'
    mutant umount_unchecked '/is still mounted: nothing below/d' uninstall_stops_at_a_mount fails
    mutant umount_once 's/readonly MAX_UNMOUNTS=5/readonly MAX_UNMOUNTS=1/' uninstall_removes_all 2
    mutant umount_without_end 's/readonly MAX_UNMOUNTS=5/readonly MAX_UNMOUNTS=50/' uninstall_stops_at_a_mount six
    mutant mounts_crossed 's/rm -rf --one-file-system -- "\$\{paths/rm -rf -- "${paths/' uninstall_never_crosses_a_mount
    mutant uninstall_before_ownership '/^uninstall_all\(\)/,/^\}/{ /^    refuse_foreign_unit$/d; s/^    unmount_cgroup$/    refuse_foreign_unit; unmount_cgroup/ }' uninstall_foreign_refused bytes 'is not the unit of this script'
    mutant export_left '/^uninstall_all\(\)/,/^\}/s/ "\$EXPORT_DIR" "\$MARKER" / "$MARKER" /' uninstall_removes_all 0
    mutant marker_left '/^uninstall_all\(\)/,/^\}/s/ "\$MARKER" "\$TABLE_FILE"/ "$TABLE_FILE"/' uninstall_removes_all 0
    mutant left_pid_unread '/a Tetragon process is left/d' uninstall_reads_back pid 'process is left'
    mutant left_process_unread '/a process of \$INSTALL_DIR is left/d' uninstall_reads_back process 'a process of'
    mutant uninstall_ancestors_unchecked '/^uninstall_all\(\)/,/^\}/{ /refuse_unsafe_ancestors/d }' uninstall_unsafe_directory_refused usr/local/lib/ostyr
    mutant root_unchecked '/^\[ "\$\(id -u\)" -eq 0 \]/d' not_root_refused
    mutant lock_dropped '/flock -n "\$descriptor"/d' lock_refused held 'is running'
    mutant agent_lock_dropped '/^take_lock "\$AGENT_LOCK_DIR"/d' lock_refused held 'another install.sh is running' ostyr-agent-install
    mutant lock_directory_unchecked '/^    check_directory "\$1" 700/d' lock_refused open 'is not a root 0700 directory'
    mutant lock_link_followed '/"\$file"\) is a symbolic link/d' lock_refused file-link 'is a symbolic link'
    mutant work_directory_left '/^trap cleanup EXIT/d' full_disk_changes_nothing
    mutant tar_options_kept '/^unset TAR_OPTIONS/d' caller_environment_ignored
    mutant policy_states_unread 's/print \$2, \$4/print $2, "enabled"/' update_goes_back disabled 'missing or unexpected: '
    mutant policies_counted 's/\[ "\$current" = "\$expected" \]/[ "$(wc -l <<<"$current")" -eq "$(wc -l <<<"$expected")" ]/' update_goes_back other-role 'missing or unexpected: '
    mutant policies_unread 's/if \[ "\$current" = "\$expected" \]; then ready=1/if true; then ready=1/' update_goes_back missing 'missing or unexpected: '
    mutant error_listing_forgotten 's/ in \*error\*\) ;; / in *never*) ;; /' update_goes_back loops 'ostyr-fimx-homelab load_error'
    mutant empty_name_printed "s/ \| sed '\/\^\\$\/d'//" update_goes_back list-fails '(missing or unexpected: ostyr-fim-homelab enabled,'
    mutant fifteen_are_enough 's/\[ "\$current" = "\$expected" \]/[ "$(comm -12 <(echo "$current") <(echo "$expected") | wc -l)" -ge 15 ]/' update_goes_back missing 'missing or unexpected: '
    mutant unknown_policy_accepted 's/\[ "\$current" = "\$expected" \]/[ -z "$(comm -13 <(echo "$current") <(echo "$expected"))" ]/' update_goes_back unknown 'missing or unexpected: '
    mutant list_columns_unread 's/NR == 1 && \([^)]*\) \{ exit 1 \} //' update_goes_back columns 'ostyr-fimx-homelab enabled'
    mutant wait_on_real_clock 's/"\$(SECONDS|\{CLOCK:=0\})" -lt/"$((SECONDS))" -lt/' frozen_waits
    mutant list_waited_for 's/^    timeout "\$ANSWER_SECONDS" /    /' update_goes_back list-hangs 'missing or unexpected: '
    mutant missing_names_unsaid 's/ \(missing or unexpected: \$\{missing%,\}\)//' update_goes_back missing 'ostyr-fimx-homelab enabled'
    mutant old_policies_not_put_back '/^go_back\(\)/,/^\}/{ /^    restore_policies$/d }' update_goes_back missing 'missing or unexpected: '
    mutant old_policies_not_loaded 's/^    restart_and_read \|\| stop_and_fail .*/    READY_PID=103/' update_goes_back missing 'missing or unexpected: '
    mutant old_policies_not_read_back 's/^    restart_and_read \|\| stop_and_fail .*/    "$SYSTEMCTL" restart "$UNIT_NAME"; READY_PID=103/' way_back_fails
    mutant failed_log_read_late '/^go_back\(\)/,/^\}/{ /^    last_log_lines/d; s/^    cat "\$work_dir\/log" >&2/    last_log_lines >\&2/ }' update_goes_back missing 'missing or unexpected: '
    mutant off_is_a_plain_failure 's/^readonly OFF_STATUS=3/readonly OFF_STATUS=1/' way_back_fails
    mutant ended_run_keeps_new_policies '/^    if \[ "\$unproven" -eq 1 \]; then restore_policies; fi/d' ended_run_leaves_old_policies signal
    mutant stopped_daemon_keeps_new_policies '/^    if \[ "\$unproven" -eq 1 \]; then restore_policies; fi/d' stopped_daemon_leaves_old_policies
    mutant lost_policy_keeps_marker '/^go_back\(\)/,/^\}/{ /rm -f -- "\$MARKER"/d }' rerun_finds_a_lost_policy
    mutant second_signal_heard "/^    trap '' TERM INT HUP$/d" ended_run_leaves_old_policies twice-TERM
    mutant second_interrupt_heard "s/^    trap '' TERM INT HUP$/    trap '' TERM HUP/" ended_run_leaves_old_policies twice-INT
    mutant second_hangup_heard "s/^    trap '' TERM INT HUP$/    trap '' TERM INT/" ended_run_leaves_old_policies twice-HUP
    mutant names_compared_by_line 's/^        echo (.* is not in the stage: removed")$/        grep -qxF -e "$name" "$work_dir\/names" || echo \1/' policy_with_newline_named
    mutant marker_kept_by_new_policies '/^    if ! is_present "\$POLICY_DIR"/,/^    fi/{ /rm -f/d }; s/placed=1; else rm -f -- "\$MARKER"; fi/placed=1; fi/' killed_run_loads_new_policies exchanged
    mutant marker_kept_by_new_table 's/placed=1; else rm -f -- "\$MARKER"; fi/placed=1; fi/' killed_table_change_has_no_marker
    mutant restart_before_exchange 's/^        exchange_policies$/        "$SYSTEMCTL" restart "$UNIT_NAME"; exchange_policies/; s/^        restart_and_read \|\| go_back$/        read_back || go_back/' update_goes_back missing 'missing or unexpected: '
    mutant section_before_the_read_back '/^install_all\(\)/,/^\}/s/^    "\$SYSTEMCTL" daemon-reload$/    turn_on_in_agent 1; &/' section_comes_last
    mutant table_before_the_read_back '/^install_all\(\)/,/^\}/s/^    "\$SYSTEMCTL" daemon-reload$/    cat "$config_work\/$TABLE_NAME" >"$TABLE_FILE"; &/' section_comes_last
    mutant policies_tree_unread 's/ \|\| \[ "\$\(tree_state "\$POLICY_DIR"\)" != "[^"]*"\$config_work\/policies"\)" \]; then/; then/' policy_changed_restarts_once
    mutant unknown_policy_unnamed '/then name_unknown_policies; fi$/d' policy_added_by_hand_named
    mutant new_table_unsaid 's/if \[ "\$1" -eq 1 \]; then touch -- "\$AGENT_CONF"; fi/:/' table_changed_touches_settings
    mutant settings_always_touched 's/if \[ "\$1" -eq 1 \]; then touch/if true; then touch/' rerun_changes_nothing
    mutant section_always_added '/^turn_on_in_agent\(\)/,/^\}/s/if \[ "\$section" = absent \]; then/if true; then/' existing_section_kept 'fim: {}'
    mutant quoted_key_missed 's/^( +\/\^)[^f]*fim[^ ]*(\[ .t\]\*:.*)/\1fim\2/' existing_section_kept '"fim": {}'
    mutant other_section_unsaid 's/if \[ "\$section" = other \]; then echo .*; fi$/:/' existing_section_kept 'fim: {}'
    mutant last_line_unended 's/ && if \[ -n "\$\(tail -c 1 "\$AGENT_CONF"\)" \]; then echo; fi//' settings_kept_around_the_section newline
    mutant settings_mode_lost '/^    chmod "\$\(stat -c %a "\$AGENT_CONF"\)"/d' settings_kept_around_the_section mode
    mutant settings_group_lost '/^    chown "\$\(stat -c %u:%g "\$AGENT_CONF"\)"/d' settings_kept_around_the_section mode
    mutant settings_file_unchecked '/^install_all\(\)/,/^\}/{ /check_root_file "\$AGENT_CONF"/d }' settings_refused linked
    mutant settings_group_directory_unchecked '/^    \[ ! -g "\$CONFIG_DIR" \]/d' host_refused config-group 'run chmod g-s /etc/ostyr'
    mutant table_directory_unchecked '/^    for path in "\$TABLE_FILE" "\$PLANTED_FILE"; do/d' table_directory_refused fim-planted.tsv
    mutant table_file_unchecked '/check_root_file "\$1\/\$TABLE_NAME"/d' stage_policies_refused table-link 'is not a regular root-owned file'
    mutant policy_file_unchecked '/check_root_file "\$1\/policies\/\$name"/d' stage_policies_refused link 'is not a regular root-owned file'
    mutant policies_directory_unchecked '/^    refuse_unsafe_ancestors "\$stage\/policies"/d' stage_policies_refused directory-link 'is a symbolic link'
    mutant policy_names_unread '/something other than policies/d' stage_policies_refused name 'something other than policies of the role homelab'
    mutant policy_count_unread '/does not hold 1 to/d' stage_policies_refused many 'does not hold 1 to 24 policies'
    mutant no_policy_accepted 's/\[ -s "\$work_dir\/names" \] && //' stage_policies_refused none 'does not hold 1 to 24 policies'
    mutant policy_sums_unread '/a policy does not match the SHA256SUMS/d' stage_policies_refused byte 'does not match the SHA256SUMS'
    mutant table_from_the_stage 's/^        mv -fT "\$config_work\/\$TABLE_NAME" /        cp "$stage\/$TABLE_NAME" /' stage_swapped_after_copy
    mutant planted_open 's/chmod 0600 "\$config_work\/fim-planted.tsv"/chmod 0644 "$config_work\/fim-planted.tsv"/' first_run_installs
    mutant placed_kind_unread '/^is_placed\(\)/,/^\}/s/\[ -f "\$2" \] && //' damaged_config_replaced table-fifo 1
    mutant placed_mode_unread '/^is_placed\(\)/,/^\}/s/ && \[ "\$\(stat .* 1" \] && / \&\& /' damaged_config_replaced table-writable 1
    mutant placed_content_unread '/^is_placed\(\)/,/^\}/s/ && cmp -s "\$1" "\$2"$//' damaged_config_replaced planted-text 1
    mutant config_leftover_missed '/^    leftovers "\$CONFIG_DIR"/d' uninstall_finds_leftovers config
    mutant c2_name_end_unread "s/homelab\\\\\.yaml\\\$'/homelab\\\\.yaml'/" stage_policies_refused name-end 'something other than policies'
    mutant c2_name_start_unread "s/^readonly POLICY_NAME_RE='\^/readonly POLICY_NAME_RE='/" stage_policies_refused name-start 'something other than policies'
    mutant c2_uninstall_settings_unread '/^uninstall_all\(\)/,/^\}/{ /check_root_file "\$AGENT_CONF"/d }' uninstall_settings_refused linked
    mutant c2_uninstall_needs_settings 's/^    if is_present "\$AGENT_CONF"; then$/    if true; then/' uninstall_without_settings
    mutant c2_named_files_unbounded 's/^readonly MAX_NAMED_FILES=20/readonly MAX_NAMED_FILES=2000000/' policies_named_are_capped
    mutant c2_daemon_text_raw 's/ \| tr -c .\[:print:\]\\n. .\?. \| head -n "\$MAX_POLICIES"/ | head -n "$MAX_POLICIES"/' update_goes_back raw 'ostyr-?[31mfimy-homelab enabled'
    mutant c2_directory_link_refused 's/\[ -L "\$path" \] \|\| \[ ! -d "\$path" \]/[ ! -d "$path" ]/' damaged_config_replaced table-directory-link 1
    mutant c2_audit_link_sized 's/ && \[ ! -L "\$AGENT_AUDIT" \]//' uninstall_reads_a_linked_audit
    mutant c2_flag_after_the_first_rename '/^    unproven=1$/d; s/^(    "\$\{EXCHANGE_HOOK[^;]*;) (.*)/\1 unproven=1; \2/' ended_run_leaves_old_policies exchange
    mutant c2_flag_cleared_before_the_way_back 's/^restore_policies\(\) \{$/&\n    unproven=0/' ended_way_back_leaves_old_policies
    mutant c2_no_policy_is_an_ordinary_failure '/^go_back\(\)/,/^\}/s/exit "\$OFF_STATUS"/exit 1/' killed_run_then_failure_is_off
    mutant uninstall_keeps_the_section '/turn_off_in_agent "\$section"$/d' uninstall_removes_only_the_section
    mutant uninstall_takes_any_section '/it was kept and nothing was removed/d' uninstall_other_section_refused role
    mutant second_key_unread 's/ours = keys == 1$/ours = 1/' uninstall_other_section_refused twice
    mutant longer_section_unread '/^ +if \(line\[i\] ~ .* ours = 0$/d' uninstall_other_section_refused longer
    mutant section_end_at_a_comment 's/^( +for \(i = first \+ count; i <= NR) .*/\1 \&\& 0; i++);/' uninstall_other_section_refused below
    mutant section_lines_unread '/^ +for \(i = 1; i <= count; /d' uninstall_other_section_refused role
    mutant agent_not_waited_for '/^turn_off_in_agent\(\)/,/^\}/s/ = active \]; then$/ = never ]; then/' uninstall_waits_for_the_agent applies 'the agent applied linux.yaml without'
    mutant old_reload_believed 's/tail -c "\+\$\(\(size \+ 1\)\)" /cat /' uninstall_waits_for_the_agent silent 'the agent did not say within 2 s'
    mutant any_reload_believed 's/\.\*agent_linux\\\.fim_role//' uninstall_waits_for_the_agent other 'the agent did not say within 2 s'
    mutant section_after_the_stop '/^uninstall_all\(\)/,/^\}/{ /turn_off_in_agent "\$section"$/d; s/^    rm -f -- "\$UNIT_FILE"$/    [ "$section" = absent ] || turn_off_in_agent "$section"; &/ }' uninstall_waits_for_the_agent applies 'the agent applied linux.yaml without'
    mutant table_left_behind 's/ "\$TABLE_FILE" "\$PLANTED_FILE"\)$/ "$PLANTED_FILE")/' uninstall_removes_all 0
    mutant ready_wait_without_end 's/^readonly READY_SECONDS=180/readonly READY_SECONDS=180000/' waits_are_the_measured_ones
    mutant answer_wait_without_end 's/^readonly ANSWER_SECONDS=10/readonly ANSWER_SECONDS=10000/' waits_are_the_measured_ones
    mutant planted_left_behind 's/ "\$TABLE_FILE" "\$PLANTED_FILE"\)$/ "$TABLE_FILE")/' uninstall_removes_all 0
    MUTATED_FILE=file-integrity-stage.sh
    mutant stage_sources_unchecked '/^\{ \[ -f "\$TABLE_SOURCE" \]/d' stage_script_refuses table
    mutant stage_policies_unsummed 's/ policies\/\*\.yaml\)$/)/' stage_script_works
    mutant stage_digest_unchecked '/does not have the pinned SHA-256/d' stage_script_refuses byte
    mutant stage_directory_reused 's/^mkdir -m 0700 -- "\$1" \|\| .*/mkdir -p "$1"/' stage_script_refuses existing
    mutant stage_left_behind '/^trap cleanup EXIT/d' stage_script_refuses byte
    mutant stage_arguments_unchecked '/\|\| fail "\$USAGE"/d' stage_script_usage
    mutant stage_pin_unchecked '/is not a regular file of at most/d' stage_script_refuses pin-link
    mutant stage_pin_size_unchecked 's/ \&\& \[ "\$\(stat -c %s "\$1"\)" -le "\$MAX_PIN_BYTES" \]//' stage_script_refuses pin-big
    mutant stage_count_unchecked '/is not a number of objects/d' stage_script_refuses count
    mutant stage_path_kept '/^PATH=/d' fixed_environment
    mutant stage_plain_http 's/--proto =https --proto-redir =https //' stage_script_downloads
    mutant stage_pin_url_unchecked '/^\s*\[ "\$\{lines\[1\]\}" = /d' stage_script_refuses url
    MUTATED_FILE=tetragon.service
    mutant health_address_open 's/--health-server-address= /--health-server-address=:6789 /' unit_is_closed
    mutant health_address_default 's/ --health-server-address= / /' unit_is_closed
    mutant pprof_default 's/ --pprof-address= / /' unit_is_closed
    mutant server_on_the_network 's/unix:\/\/\/run\/ostyr-tetragon\/tetragon.sock/localhost:54321/' unit_is_closed
    mutant memory_limit_dropped '/^MemoryMax=/d' unit_limits_are_the_measured_ones
    mutant rotation_small 's/max-size-mb 50/max-size-mb 10/' unit_limits_are_the_measured_ones
    mutant kprobe_replaced 's/--export-allowlist "\{\\"event_set\\":\[\\"PROCESS_KPROBE/--export-allowlist "{\\"event_set\\":[\\"PROCESS_EXIT/' unit_is_the_reviewed_one
    mutant policy_directory_moved 's/tetragon-policies/policies/' unit_is_the_reviewed_one
    mutant tasks_limit_dropped '/^TasksMax=/d' unit_is_the_reviewed_one
    mutant agent_order_dropped '/^Before=/d' unit_is_the_reviewed_one
    mutant wanted_by_another 's/^WantedBy=.*/WantedBy=rescue.target/' unit_is_the_reviewed_one
    mutant any_user_exported 's/,\\"cel_expression\\":\[[^]]*\]//' unit_keeps_user_text_out
    mutant another_user_exported 's/uid == 0u/uid == 1000u/' unit_keeps_user_text_out
    mutant uid_test_reversed 's/uid == 0u/uid != 0u/' unit_keeps_user_text_out
    mutant process_arguments_exported 's/process\.arguments,//' unit_keeps_user_text_out
    mutant process_directory_exported 's/process\.cwd,//' unit_keeps_user_text_out
    mutant parent_arguments_exported 's/parent\.arguments,//' unit_keeps_user_text_out
    mutant parent_directory_exported 's/,parent\.cwd//' unit_keeps_user_text_out
    mutant fields_included 's/EXCLUDE/INCLUDE/' unit_keeps_user_text_out
    mutant fields_of_kprobes_exported 's/--field-filters "\{\\"event_set\\":\[\\"PROCESS_KPROBE\\",/--field-filters "{\\"event_set\\":[/' unit_keeps_user_text_out
    mutant fields_of_execs_exported 's/PROCESS_KPROBE\\",\\"PROCESS_EXEC/PROCESS_KPROBE/' unit_keeps_user_text_out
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
