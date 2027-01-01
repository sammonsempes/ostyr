#!/bin/bash -p
# Usage: deploy/agent-linux/tests/bundle-test.sh [mutants]      (by hand, as root; it is not part of the gate)
# Checks of the bundle mode of install.sh (T1054) by behaviour: a scratch PKI made with openssl, a fake stage, and install.sh run with
# AGENT_INSTALL_ROOT in a scratch root (no systemctl call). Every refusal is a mutant of the good bundle and must be refused by name with nothing installed.
# ONLY=<text> runs only the checks whose description holds the text. FILE_INSTALL points the checks at a mutated copy of install.sh, which must fail named checks.
# LA4CK, LA4CU1: `mutants` runs the mutants of the key order, the start check, the lock and the systemctl retries, each against the one check meant to kill it (MUTANTS=<regex> picks some by name). The stub
# systemctl replays fixtures/systemctl-show-255.txt: the output of systemd 255 (Ubuntu 24.04), one `show` every 3 s, one reading a line; it prints only the properties asked for.
# LA4CU1: fixtures/systemctl-lost-255.txt holds what systemd 255 wrote on stderr, with exit 1 and no output, while it re-executed itself; the stub writes the same.
# R01AX7: the checks named `settings:` run an update over the owner's linux.yaml; the fields of the agent's LinuxFile are read from crates/agent-linux/src/model.rs.
# R02K1B: the checks named `replace:` run --replace-keys against a stand-in for the agent (AGENT_TICK), called once for each pause of the script: it reads the installed file once every `cycle`
# pauses and writes a line only when the digest or the result changes. The two lines are the ones a real agent wrote in the lab R02K1B, with the digest replaced.
# R02K2AL: the checks named `six:` are about a file of six keys, those named `started:` about what a full install says of its keys. For these a stub journalctl reads STUB_DIR/journal
# ("<pid> TAB <line>" a line); `on-start`, `on-kill` and `on-wait` in STUB_DIR are what the agent does then. The refusals are lines of a real agent (lab R02K2AL).
# LA4CU2: fixtures/systemctl-verbs-255.txt holds what systemd 255 answered to every verb the installer uses on a host with a running agent, one "<call> TAB <exit code> <output, LF as |>" a line
# (a process id is written N; the agent's restart count, which depends on the host's history, is compared as any number). The stub must answer the same, unit by unit.
set -euo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AGENT_DIR="$(dirname "$TESTS_DIR")"
REPO_DIR="$(dirname "$(dirname "$AGENT_DIR")")"
readonly FILE_INSTALL="${FILE_INSTALL:-$AGENT_DIR/install.sh}"
readonly RECORDED_READINGS="$TESTS_DIR/fixtures/systemctl-show-255.txt"
readonly RECORDED_VERBS="$TESTS_DIR/fixtures/systemctl-verbs-255.txt"
readonly GOOD_CURSOR=/var/lib/ostyr-agent/source/cursor
readonly RECORDED_LOSSES="$TESTS_DIR/fixtures/systemctl-lost-255.txt"
failures=0
case_number=0

expect() {
    local description="$1"
    shift
    [ -z "${ONLY:-}" ] || [[ "$description" == *"$ONLY"* ]] || return 0
    if "$@"; then
        printf 'ok   %s\n' "$description"
    else
        printf 'FAIL %s\n' "$description"
        if [ -f "$HARNESS/last.out" ]; then tail -n 3 "$HARNESS/last.out" | sed 's/^/     last: /'; fi
        failures=$((failures + 1))
    fi
}

[ "$(id -u)" -eq 0 ] || { echo "bundle-test.sh needs root" >&2; exit 1; }
mkdir -p "$REPO_DIR/target"
HARNESS="$(mktemp -d "$REPO_DIR/target/agent-linux-bundle.XXXXXX")"
readonly HARNESS
trap 'rm -rf "$HARNESS"' EXIT
chmod 0755 "$HARNESS"
readonly PKI="$HARNESS/pki"
readonly STAGE="$HARNESS/stage"
readonly GOOD="$HARNESS/bundle-good"
readonly TENANT=acme
readonly AGENT=host-1
readonly SERVER=10.20.30.40:7443
readonly KEY_ONE=1111111111111111111111111111111111111111111111111111111111111111
readonly KEY_UPDATE=4444444444444444444444444444444444444444444444444444444444444444
readonly KEY_POLICY=5555555555555555555555555555555555555555555555555555555555555555
readonly KEY_TWO=2222222222222222222222222222222222222222222222222222222222222222
readonly KEY_UPDATE_NEW=6666666666666666666666666666666666666666666666666666666666666666
readonly KEY_POLICY_NEW=7777777777777777777777777777777777777777777777777777777777777777
readonly KEY_SCAN=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
readonly KEY_DEPLOY=cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
readonly KEY_SHELL=dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd
readonly KEY_SHELL_NEW=eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee
readonly ROUTINE_SCOPE='[ping, collect_status]'
readonly GOOD5="$HARNESS/bundle-good5"
readonly MARKER_NAME=command-keys.issued

make_pki() {
    mkdir -p "$PKI"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$PKI/ca.key" -out "$PKI/ca.pem" -subj /CN=ca -days 30 \
        -addext basicConstraints=critical,CA:TRUE 2>/dev/null
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$PKI/leaf.key" -out "$PKI/notca.pem" -subj /CN=leaf -days 30 \
        -addext basicConstraints=CA:FALSE 2>/dev/null
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$PKI/agent.key" 2>/dev/null
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$PKI/other.key" 2>/dev/null
}

issue() {
    local out="$1" key="$2" uri="$3"
    shift 3
    printf 'subjectAltName=%s\n' "$uri" >"$PKI/ext"
    openssl req -new -key "$PKI/$key" -subj /CN=agent -out "$PKI/csr" 2>/dev/null
    openssl x509 -req -in "$PKI/csr" -CA "$PKI/ca.pem" -CAkey "$PKI/ca.key" -CAcreateserial -days 30 -extfile "$PKI/ext" -out "$PKI/$out" "$@" 2>/dev/null
}

make_second_pki() {
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$PKI/ca2.key" -out "$PKI/ca2.pem" -subj /CN=ca2 -days 30 \
        -addext basicConstraints=critical,CA:TRUE 2>/dev/null
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$PKI/agent2.key" 2>/dev/null
    printf 'subjectAltName=URI:urn:ostyr:agent:%s:%s\n' "$TENANT" "$AGENT" >"$PKI/ext2"
    openssl req -new -key "$PKI/agent2.key" -subj /CN=agent -out "$PKI/csr2" 2>/dev/null
    openssl x509 -req -in "$PKI/csr2" -CA "$PKI/ca2.pem" -CAkey "$PKI/ca2.key" -CAcreateserial -days 30 -extfile "$PKI/ext2" -out "$PKI/agent2.crt" 2>/dev/null
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -aes256 -pass pass:secret -out "$PKI/agent3.key" 2>/dev/null
    openssl req -new -key "$PKI/agent3.key" -passin pass:secret -subj /CN=agent -out "$PKI/csr3" 2>/dev/null
    openssl x509 -req -in "$PKI/csr3" -CA "$PKI/ca.pem" -CAkey "$PKI/ca.key" -CAcreateserial -days 30 -extfile "$PKI/ext2" -out "$PKI/agent3.crt" 2>/dev/null
}

issue_expired() {
    : >"$PKI/index.txt"
    printf '01\n' >"$PKI/serial"
    cat >"$PKI/ca.cnf" <<CNF
[ca]
default_ca = local
[local]
database = $PKI/index.txt
serial = $PKI/serial
new_certs_dir = $PKI
default_md = sha256
policy = open
unique_subject = no
x509_extensions = leaf
[open]
commonName = supplied
[leaf]
subjectAltName = URI:urn:ostyr:agent:$TENANT:$AGENT
CNF
    openssl req -new -key "$PKI/agent.key" -subj /CN=agent -out "$PKI/csr" 2>/dev/null
    openssl ca -batch -config "$PKI/ca.cnf" -cert "$PKI/ca.pem" -keyfile "$PKI/ca.key" -in "$PKI/csr" -out "$PKI/expired.crt" -notext \
        -startdate 20200101000000Z -enddate 20200102000000Z 2>/dev/null
}

make_certificates() {
    issue agent.crt agent.key "URI:urn:ostyr:agent:$TENANT:$AGENT"
    issue other-identity.crt agent.key "URI:urn:ostyr:agent:$TENANT:other"
    issue two-uris.crt agent.key "URI:urn:ostyr:agent:$TENANT:$AGENT,URI:urn:ostyr:agent:$TENANT:b"
    issue other-key.crt other.key "URI:urn:ostyr:agent:$TENANT:$AGENT"
    issue_expired
}

write_enrol() {
    printf 'server: %s\nserver_name: gateway\ntenant: %s\nagent_id: %s\n' "$SERVER" "$TENANT" "$AGENT" >"$1/enrol.yaml"
}

make_bundle() {
    local dir="$1"
    rm -rf "$dir"
    mkdir -m 0700 "$dir"
    cp "$PKI/agent.crt" "$PKI/agent.key" "$dir/"
    cp "$PKI/ca.pem" "$dir/platform-ca.pem"
    write_enrol "$dir"
    chmod 0600 "$dir/agent.key"
    chmod 0644 "$dir/agent.crt" "$dir/platform-ca.pem" "$dir/enrol.yaml"
}

digest_of() {
    if [ -f "$1/command-keys.yaml" ]; then
        (cd "$1" && sha256sum agent.crt agent.key platform-ca.pem enrol.yaml command-keys.yaml) | sha256sum | cut -d' ' -f1
    else
        (cd "$1" && sha256sum agent.crt agent.key platform-ca.pem enrol.yaml) | sha256sum | cut -d' ' -f1
    fi
}

keys_text() {
    printf 'keys:\n  - id: routine-1\n    class: routine\n    public_key: %s\n    not_before: %s\n    not_after: %s\n    actions: %s\n' \
        "${1:-$KEY_ONE}" "${2:-1700000000}" "${3:-1800000000}" "${4:-$ROUTINE_SCOPE}"
    printf '  - id: update-1\n    class: sensitive\n    public_key: %s\n    not_before: %s\n    not_after: 1800000000\n    actions: [update]\n' "${7:-$KEY_UPDATE}" "${5:-1700000000}"
    printf '  - id: policy-1\n    class: sensitive\n    public_key: %s\n    not_before: %s\n    not_after: 1800000000\n    actions: [change_policy]\n' "${8:-$KEY_POLICY}" "${6:-1700000000}"
}

recovered_keys_text() {
    keys_text "$KEY_TWO" 1700000001 1800000000 "$ROUTINE_SCOPE" 1700000001 1700000001 "$KEY_UPDATE_NEW" "$KEY_POLICY_NEW"
}

key_row() {
    printf '  - id: %s\n    class: sensitive\n    public_key: %s\n    not_before: %s\n    not_after: 1800000000\n    actions: [%s]\n' "$1" "$2" "$3" "$4"
}

# The first three keys as they are given, then the three others: their start dates, and the public key of the last one.
six_text() {
    printf '%s\n' "${1:-$(keys_text)}"
    key_row scan-1 "$KEY_SCAN" "${2:-1700000000}" av_scan
    key_row deploy-1 "$KEY_DEPLOY" "${3:-1700000000}" deploy_package
    key_row shell-1 "${5:-$KEY_SHELL}" "${4:-1700000000}" open_shell
}

newer_six_text() {
    six_text "$(recovered_keys_text)" 1700000001 1700000001 1700000001 "$KEY_SHELL_NEW"
}

seven_text() {
    six_text
    key_row query-1 "$KEY_TWO" 1700000000 query
}

make_bundle_keys() {
    make_bundle "$1"
    keys_text "${@:2}" >"$1/command-keys.yaml"
    chmod 0644 "$1/command-keys.yaml"
}

make_stage() {
    mkdir -p "$STAGE/usr/lib/ostyr/ebpf" "$STAGE/usr/local/bin"
    printf 'licence' >"$STAGE/usr/lib/ostyr/ebpf/LICENSE-exec.o"
    printf '#!/bin/sh\n' >"$STAGE/usr/local/bin/ostyr-agent-linux"
    chmod 0755 "$STAGE/usr/local/bin/ostyr-agent-linux"
    (cd "$STAGE" && sha256sum usr/lib/ostyr/ebpf/LICENSE-exec.o usr/local/bin/ostyr-agent-linux >SHA256SUMS)
    chmod -R go-w "$STAGE"
}

fresh_root() {
    case_number=$((case_number + 1))
    ROOT="$HARNESS/root-$case_number"
    WORK="${ROOT:?}/run/ostyr-agent-install"
    rm -rf "$ROOT"
    mkdir -p "$ROOT/${RUN_NAME:-run}"
}

run_install() {
    AGENT_INSTALL_ROOT="$ROOT" "$FILE_INSTALL" "$STAGE" "$@"
}

install_good() {
    fresh_root
    run_install "$GOOD" "$(digest_of "$GOOD")" >"$HARNESS/last.out" 2>&1
}

refused_bundle() {
    local needle="$1" bundle="$2" digest="${3:-}"
    fresh_root
    [ -n "$digest" ] || digest="$(digest_of "$bundle")"
    ! run_install "$bundle" "$digest" >"$HARNESS/last.out" 2>&1 && grep -Fq -- "$needle" "$HARNESS/last.out" && [ ! -e "$ROOT/etc/ostyr" ] &&
        [ ! -e "$ROOT/usr/local/bin/ostyr-agent-linux" ] && [ ! -e "$ROOT/var/lib/ostyr-agent" ]
}

mutant() {
    local name="$1" needle="$2"
    shift 2
    make_bundle "$HARNESS/m-$name"
    "$@" "$HARNESS/m-$name"
    refused_bundle "$needle" "$HARNESS/m-$name"
}

set_enrol() {
    local dir="$1" text="$2"
    printf '%b' "$text" >"$dir/enrol.yaml"
}

with_enrol() {
    local text="$1"
    set_enrol "$2" "$text"
}

enrol_server() { with_enrol "server: $1\nserver_name: gateway\ntenant: $TENANT\nagent_id: $AGENT\n" "$2"; }
enrol_name() { with_enrol "server: $SERVER\nserver_name: $1\ntenant: $TENANT\nagent_id: $AGENT\n" "$2"; }
enrol_tenant() { with_enrol "server: $SERVER\nserver_name: gateway\ntenant: $1\nagent_id: $AGENT\n" "$2"; }
enrol_agent() { with_enrol "server: $SERVER\nserver_name: gateway\ntenant: $TENANT\nagent_id: $1\n" "$2"; }

plant_group_dir() { chmod 0770 "$1"; }
plant_dir_750() { chmod 0750 "$1"; }
plant_key_mode() { chmod 0640 "$1/agent.key"; }
plant_extra() { : >"$1/notes.txt"; chmod 0644 "$1/notes.txt"; }
plant_missing() { rm "$1/platform-ca.pem"; }
plant_key_symlink() { mv "$1/agent.key" "$1/real.key"; ln -s real.key "$1/agent.key"; }
plant_key_hardlink() { ln "$1/agent.key" "$HARNESS/outside-key-link"; }
plant_user_owned() { chown 1000:1000 "$1/enrol.yaml"; }
plant_group_write() { chmod 0664 "$1/enrol.yaml"; }
plant_subdir() { mkdir "$1/sub"; }
plant_fifo() { mkfifo "$1/agent.crt.fifo"; }
plant_other_identity() { cp "$PKI/other-identity.crt" "$1/agent.crt"; }
plant_two_certificates() { cat "$PKI/agent.crt" "$PKI/agent.crt" >"$1/agent.crt"; }
plant_two_uris() { cp "$PKI/two-uris.crt" "$1/agent.crt"; }
plant_other_key() { cp "$PKI/other-key.crt" "$1/agent.crt"; }
plant_expired() { cp "$PKI/expired.crt" "$1/agent.crt"; }
plant_not_ca() { cp "$PKI/notca.pem" "$1/platform-ca.pem"; }
plant_two_cas() { cat "$PKI/ca.pem" "$PKI/ca.pem" >"$1/platform-ca.pem"; }
plant_encrypted_key() { cp "$PKI/agent3.crt" "$1/agent.crt"; cp "$PKI/agent3.key" "$1/agent.key"; chmod 0600 "$1/agent.key"; }
plant_esc_name() { : >"$1/$(printf 'x\033[31my')"; }
plant_junk_key() { printf 'junk\n' >"$1/agent.key"; chmod 0600 "$1/agent.key"; }
plant_big_enrol() { head -c 2000 /dev/zero | tr '\0' 'a' >>"$1/enrol.yaml"; }
plant_no_final_lf() { printf 'server: %s\nserver_name: gateway\ntenant: %s\nagent_id: %s' "$SERVER" "$TENANT" "$AGENT" >"$1/enrol.yaml"; }
plant_nul() { printf 'server: %s\nserver_name: gateway\ntenant: %s\nagent_id: %s\n\0' "$SERVER" "$TENANT" "$AGENT" >"$1/enrol.yaml"; }

digest_mismatch_refused() {
    fresh_root
    ! run_install "$GOOD" "$(printf '%064d' 0)" >"$HARNESS/last.out" 2>&1 && grep -Fq 'the bundle does not match the digest given' "$HARNESS/last.out" && [ ! -e "$ROOT/etc/ostyr" ]
}

digest_changed_after_digest_refused() {
    make_bundle "$HARNESS/m-late"
    local digest
    digest="$(digest_of "$HARNESS/m-late")"
    printf 'x' >>"$HARNESS/m-late/platform-ca.pem"
    refused_bundle 'the bundle does not match the digest given' "$HARNESS/m-late" "$digest"
}

digest_malformed_refused() {
    fresh_root
    ! run_install "$GOOD" "ABC" >"$HARNESS/last.out" 2>&1 && grep -Fq 'digest is not 64 lowercase hex' "$HARNESS/last.out"
}

bundle_link_refused() {
    ln -sfn "$GOOD" "$HARNESS/bundle-link"
    refused_bundle 'is a symbolic link' "$HARNESS/bundle-link" "$(digest_of "$GOOD")"
}

parent_writable_refused() {
    mkdir -p "$HARNESS/loose"
    chmod 0775 "$HARNESS/loose"
    rm -rf "$HARNESS/loose/b"
    cp -a "$GOOD" "$HARNESS/loose/b"
    refused_bundle 'is group- or other-writable' "$HARNESS/loose/b" "$(digest_of "$GOOD")"
}

parent_foreign_refused() {
    mkdir -p "$HARNESS/foreign"
    chown 1000:1000 "$HARNESS/foreign"
    rm -rf "$HARNESS/foreign/b"
    cp -a "$GOOD" "$HARNESS/foreign/b"
    refused_bundle 'is not owned by root' "$HARNESS/foreign/b" "$(digest_of "$GOOD")"
}

bundle_file_refused() {
    : >"$HARNESS/bundle-file"
    refused_bundle 'is not a directory' "$HARNESS/bundle-file" "$(digest_of "$GOOD")"
}

files_installed() {
    local etc="$ROOT/etc/ostyr"
    [ "$(stat -c '%U:%G %a' "$etc/agent.key")" = 'root:root 600' ] && [ "$(stat -c '%U:%G %a' "$etc/agent.crt")" = 'root:root 644' ] &&
        [ "$(stat -c '%U:%G %a' "$etc/agent.yaml")" = 'root:root 644' ] && [ "$(stat -c '%U:%G %a' "$ROOT/etc/systemd/system/ostyr-agent-linux.service")" = 'root:root 644' ] &&
        [ "$(stat -c '%U:%G %a' "$etc")" = 'root:root 755' ] && cmp -s "$GOOD/agent.key" "$etc/agent.key" && cmp -s "$GOOD/platform-ca.pem" "$etc/platform-ca.pem" &&
        [ "$(cat "$etc/command-keys.yaml")" = 'keys: []' ] && [ ! -e "$etc/shell.yaml" ]
}

state_dirs_hold() {
    local path
    for path in "$ROOT/var/lib/ostyr-agent" "$ROOT/var/lib/ostyr-agent/source" "$ROOT/var/lib/ostyr-agent/source/shell"; do
        [ "$(stat -c '%U:%G %a' "$path")" = 'root:root 700' ] || return 1
    done
    [ ! -e "$ROOT/var/lib/ostyr-agent/tetragon-absent" ]
}

agent_yaml_holds() {
    local file="$ROOT/etc/ostyr/agent.yaml"
    grep -Fxq "server: \"$SERVER\"" "$file" && grep -Fxq 'server_name: "gateway"' "$file" && grep -Fxq "tenant: \"$TENANT\"" "$file" &&
        grep -Fxq "agent_id: \"$AGENT\"" "$file" && grep -Fxq 'key: /etc/ostyr/agent.key' "$file" && grep -Fxq 'spool_file: /var/lib/ostyr-agent/spool' "$file"
}

linux_yaml_holds() {
    local file="$ROOT/etc/ostyr/linux.yaml"
    grep -Fxq 'export_path: /var/lib/ostyr-agent/tetragon-absent/tetragon.log' "$file" && grep -Fxq '  enabled: true' "$file" && grep -Fxq '  max_restarts_per_hour: 0' "$file"
}

plant_program() {
    local name="$1" kind="$2" path="$ROOT/usr/bin/$1"
    mkdir -p "$ROOT/usr/bin"
    case "$kind" in
    exec) printf '#!/bin/sh\n' >"$path" && chmod 0755 "$path" ;;
    dir) mkdir "$path" ;;
    plain) printf 'x\n' >"$path" && chmod 0644 "$path" ;;
    link) printf 'x\n' >"$ROOT/usr/bin/$name.target" && chmod 0644 "$ROOT/usr/bin/$name.target" && ln -s "$name.target" "$path" ;;
    esac
}

sources_case() {
    local journal="$1" packages="$2" manager="$3" line="$4" spec
    shift 4
    fresh_root
    for spec in "$@"; do plant_program "${spec%%=*}" "${spec#*=}"; done
    run_install "$GOOD" "$(digest_of "$GOOD")" >"$HARNESS/last.out" 2>&1 &&
        grep -Fxq "journal:" "$ROOT/etc/ostyr/linux.yaml" && grep -Fxq "packages:" "$ROOT/etc/ostyr/linux.yaml" && grep -Fxq "updates:" "$ROOT/etc/ostyr/linux.yaml" &&
        [ "$(grep -A1 -Fx 'journal:' "$ROOT/etc/ostyr/linux.yaml" | tail -n 1)" = "  enabled: $journal" ] &&
        [ "$(grep -A1 -Fx 'packages:' "$ROOT/etc/ostyr/linux.yaml" | tail -n 1)" = "  enabled: $packages" ] &&
        [ "$(grep -A1 -Fx 'updates:' "$ROOT/etc/ostyr/linux.yaml" | tail -n 1)" = "  manager: $manager" ] &&
        grep -Fxq "$line" "$HARNESS/last.out" && linux_yaml_holds
}

sources_all() {
    sources_case true true apt 'sources: journal=on packages=on updates=apt' journalctl=exec dpkg-query=exec apt=exec dnf=exec
}

sources_dnf_only() {
    sources_case true false dnf 'sources: journal=on packages=off updates=dnf' journalctl=exec dnf=exec
}

sources_none() {
    sources_case false false none 'sources: journal=off packages=off updates=none'
}

sources_directory_absent() {
    sources_case false false none 'sources: journal=off packages=off updates=none' journalctl=dir dpkg-query=dir apt=dir dnf=dir
}

sources_plain_absent() {
    sources_case false false none 'sources: journal=off packages=off updates=none' journalctl=plain dpkg-query=plain apt=plain dnf=plain
}

sources_link_absent() {
    sources_case false false none 'sources: journal=off packages=off updates=none' journalctl=link dpkg-query=link apt=link dnf=link
}

sources_planted_path_ignored() {
    mkdir -p "$HARNESS/plantbin"
    printf '#!/bin/sh\n' >"$HARNESS/plantbin/journalctl" && chmod 0755 "$HARNESS/plantbin/journalctl"
    cp "$HARNESS/plantbin/journalctl" "$HARNESS/plantbin/dpkg-query"
    fresh_root
    (cd "$HARNESS/plantbin" && env "PATH=$HARNESS/plantbin:$PATH" AGENT_INSTALL_ROOT="$ROOT" "$FILE_INSTALL" "$STAGE" "$GOOD" "$(digest_of "$GOOD")") >"$HARNESS/last.out" 2>&1 &&
        grep -Fxq 'sources: journal=off packages=off updates=none' "$HARNESS/last.out"
}

sources_values_fixed() {
    ! sed -n "/^render_linux_yaml()/,/^}/p" "$FILE_INSTALL" | grep -E '\$\(|\$\{|`' | grep -q . &&
        ! sed -n "/^measure_sources()/,/^}/p" "$FILE_INSTALL" | grep -Eq 'command -v|which|type -p|PATH'
}

sources_rerun_remeasures() {
    sources_dnf_only && plant_program apt exec && rm -f "$ROOT/usr/bin/dnf" &&
        run_install "$GOOD" "$(digest_of "$GOOD")" >"$HARNESS/last.out" 2>&1 && grep -Fxq 'sources: journal=on packages=off updates=apt' "$HARNESS/last.out" &&
        [ "$(grep -A1 -Fx 'updates:' "$ROOT/etc/ostyr/linux.yaml" | tail -n 1)" = '  manager: apt' ]
}

expected_unit() {
    cat <<'UNIT'
[Unit]
Description=Ostyr Linux agent
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0
RefuseManualStop=yes

[Service]
User=root
Delegate=yes
KillMode=control-group
LimitNOFILE=8192
ExecStartPre=-/usr/bin/env /usr/local/lib/ostyr/ostyr-agent-linux.previous rollback-check /var/lib/ostyr-agent/source start
ExecStartPre=/usr/bin/install -d -m 0700 /var/lib/ostyr-agent/source/shell
ExecStart=/usr/local/bin/ostyr-agent-linux /etc/ostyr/linux.yaml
Restart=always
RestartSec=2
RestartPreventExitStatus=78
SuccessExitStatus=78
StateDirectory=ostyr-agent
StateDirectoryMode=0700

[Install]
WantedBy=multi-user.target
UNIT
}

unit_holds() {
    local file="$ROOT/etc/systemd/system/ostyr-agent-linux.service"
    cmp -s <(expected_unit) "$file" && ! grep -Eq '^(ProtectSystem|ProtectHome|PrivateTmp|ProtectControlGroups|ProtectProc|PrivatePIDs|SystemCallFilter|RestrictNamespaces|NoNewPrivileges)=' "$file"
}

unit_mutant_fails() {
    local saved="$ROOT" scratch="$HARNESS/unit-mutant" status
    mkdir -p "$scratch/etc/systemd/system"
    sed -E "$1" "$saved/etc/systemd/system/ostyr-agent-linux.service" >"$scratch/etc/systemd/system/ostyr-agent-linux.service"
    if cmp -s "$saved/etc/systemd/system/ostyr-agent-linux.service" "$scratch/etc/systemd/system/ostyr-agent-linux.service"; then
        rm -rf "$scratch"
        return 1
    fi
    ROOT="$scratch"
    unit_holds && status=1 || status=0
    ROOT="$saved"
    rm -rf "$scratch"
    [ "$status" = 0 ]
}

unit_without_line_fails() {
    local saved="$ROOT" scratch="$HARNESS/unit-mutant" status
    mkdir -p "$scratch/etc/systemd/system"
    grep -Fxv "$1" "$saved/etc/systemd/system/ostyr-agent-linux.service" >"$scratch/etc/systemd/system/ostyr-agent-linux.service"
    ROOT="$scratch"
    unit_holds && status=1 || status=0
    ROOT="$saved"
    rm -rf "$scratch"
    [ "$status" = 0 ]
}

unit_template_names_one_variable() {
    local templates
    templates="$(sed -nE '/^render_(unit|rollback_service|rollback_timer)\(\)/,/^\}/p' "$FILE_INSTALL")"
    [ "$(grep -c '^\[Unit\]$' <<<"$templates")" -eq 3 ] && ! sed -E 's/\$AGENT_STATE_DIR( |\/)/\1/' <<<"$templates" | grep -q '[$`\\]'
}

key_never_printed() {
    local body
    body="$(sed -n '2p' "$GOOD/agent.key")"
    ! grep -Fq -- "$body" "$HARNESS/last.out"
}

stage_installed() {
    [ "$(stat -c '%U:%G %a' "$ROOT/usr/local/bin/ostyr-agent-linux")" = 'root:root 755' ]
}

file_state() {
    find "$ROOT/etc" "$ROOT/usr" "$ROOT/var" -type f -printf '%p %i %T@ %C@ %m %U:%G\n' | sort
}

set_dates_back() {
    find "$ROOT/etc" "$ROOT/usr" "$ROOT/var" -type f -exec touch -d @1600000000 {} +
}

rerun_changes_nothing() {
    local before
    install_good || return 1
    set_dates_back
    before="$(file_state)"
    install_into_root && [ "$before" = "$(file_state)" ] && run_install >"$HARNESS/last.out" 2>&1 && [ "$before" = "$(file_state)" ]
}

changed_file_alone_is_replaced() {
    local change="$1" path="$2" mode="$3" source="${4:-$STAGE$2}" changed before after
    install_good || return 1
    changed="$ROOT$path"
    case "$change" in
        byte) printf X | dd of="$changed" bs=1 count=1 conv=notrunc status=none ;;
        owner) chown 1000:1000 "$changed" ;;
        mode) chmod 0700 "$changed" ;;
    esac
    set_dates_back
    before="$(file_state)"
    install_into_root || return 1
    after="$(file_state)"
    [ "$(comm -13 <(echo "$before") <(echo "$after") | cut -d' ' -f1)" = "$changed" ] && [ "$(echo "$before" | wc -l)" = "$(echo "$after" | wc -l)" ] &&
        cmp -s "$source" "$changed" && [ "$(stat -c '%U:%G %a' "$changed")" = "root:root $mode" ]
}

OLD_OBJECT=/usr/lib/ostyr/ebpf/exec.o

plant_old_object() {
    install -d -m 0755 "$ROOT$(dirname "$OLD_OBJECT")"
    printf 'old\n\0object' >"$ROOT$OLD_OBJECT"
    chmod 0644 "$ROOT$OLD_OBJECT"
    touch -d 2026-01-02T03:04:05Z "$ROOT$OLD_OBJECT"
}

old_object_state() {
    stat -c '%i %s %Y %U:%G %a' "$ROOT$OLD_OBJECT" && sha256sum <"$ROOT$OLD_OBJECT"
}

object_never_placed() {
    local loose="$HARNESS/stage-loose"
    install_good && [ ! -e "$ROOT$OLD_OBJECT" ] && ! grep -Fq 'exec.o of an earlier' "$HARNESS/last.out" || return 1
    rm -rf "$loose"
    cp -a "$STAGE" "$loose"
    printf 'left by the stage before' >"$loose$OLD_OBJECT"
    fresh_root
    AGENT_INSTALL_ROOT="$ROOT" "$FILE_INSTALL" "$loose" "$GOOD" "$(digest_of "$GOOD")" >"$HARNESS/last.out" 2>&1 && [ ! -e "$ROOT$OLD_OBJECT" ]
}

old_object_is_left() {
    local before
    install_good || return 1
    plant_old_object
    before="$(old_object_state)"
    printf 'changed' >"$ROOT/usr/local/bin/ostyr-agent-linux"
    install_into_root && [ "$before" = "$(old_object_state)" ] && cmp -s "$STAGE/usr/local/bin/ostyr-agent-linux" "$ROOT/usr/local/bin/ostyr-agent-linux" &&
        [ "$(grep -Fc "$OLD_OBJECT of an earlier version is left as it is" "$HARNESS/last.out")" -eq 1 ]
}

other_stage_refused() {
    local needle="$1" file="$2" other="$HARNESS/stage-other" before
    install_good || return 1
    plant_old_object
    before="$(tree_state)"
    rm -rf "$other"
    cp -a "$STAGE" "$other"
    printf '#!/bin/sh\n#other\n' >"$other/usr/local/bin/ostyr-agent-linux"
    printf 'object' >"$other/$file"
    (cd "$other" && sha256sum usr/lib/ostyr/ebpf/LICENSE-exec.o "$file" usr/local/bin/ostyr-agent-linux >SHA256SUMS)
    ! AGENT_INSTALL_ROOT="$ROOT" "$FILE_INSTALL" "$other" "$GOOD" "$(digest_of "$GOOD")" >"$HARNESS/last.out" 2>&1 && grep -Fq -- "$needle" "$HARNESS/last.out" && [ "$before" = "$(tree_state)" ]
}

killed_after_the_program() {
    local cut="$HARNESS/install-cut.sh"
    fresh_root
    plant_old_object
    sed 's/^place_file "\$COPY\$BINARY" .*$/&\nkill -9 $$/' "$FILE_INSTALL" >"$cut"
    chmod 0755 "$cut"
    ! cmp -s "$cut" "$FILE_INSTALL" && ! AGENT_INSTALL_ROOT="$ROOT" "$cut" "$STAGE" "$GOOD" "$(digest_of "$GOOD")" >"$HARNESS/last.out" 2>&1 &&
        [ -x "$ROOT/usr/local/bin/ostyr-agent-linux" ] && [ -e "$ROOT$OLD_OBJECT" ] && [ ! -e "$ROOT/etc/systemd/system/ostyr-agent-linux.service" ] &&
        install_into_root && files_installed && [ -e "$ROOT/etc/systemd/system/ostyr-agent-linux.service" ] && [ -e "$ROOT$OLD_OBJECT" ]
}

run_object_mutants() {
    local never='object: a first install places none, nor one left in the stage directory' left='object: an update leaves the old one, its bytes and its date, and says so once'
    local old='object: a stage of the old form is refused with what to do, nothing changes' more='object: a stage with one more file is refused, nothing changes'
    local place='^place_file "\$COPY\$BINARY" .*$'
    mutant_is_caught object_placed "$never" "s/$place/&\\n[ ! -e \"\$COPY\$OBJECT_DIR\/exec.o\" ] || place_file \"\$COPY\$OBJECT_DIR\/exec.o\" \"\$DEST\$OBJECT_DIR\/exec.o\" 644/"
    mutant_is_caught object_removed "$left" "s/$place/&\\nrm -f \"\$DEST\$OBJECT_DIR\/exec.o\"/"
    mutant_is_caught object_touched "$left" "s/$place/&\\n[ ! -e \"\$DEST\$OBJECT_DIR\/exec.o\" ] || touch \"\$DEST\$OBJECT_DIR\/exec.o\"/"
    mutant_is_caught object_not_named "$left" '/exec\.o of an earlier version/s/echo .*/:/'
    mutant_is_caught object_named_always "$never" 's/^if is_present "\$DEST\$OBJECT_DIR\/exec\.o"; then$/if true; then/'
    mutant_is_caught old_form_without_a_text "$old" '/has the old form/d'
    mutant_is_caught old_form_accepted "$old" '/has the old form/d; /does not name exactly/d'
    mutant_is_caught list_loose "$more" 's/^\[ "\$STAGE_NAMES" = "\$EXPECTED_SUMS" \]/[[ "$STAGE_NAMES" == *ostyr-agent-linux ]]/'
    mutant_is_caught program_before_the_checks "$old" "/$place/d; s/^STAGE_NAMES=.*\$/place_file \"\$COPY\$BINARY\" \"\$DEST\$BINARY\" 755\\n&/"
}

other_bundle_replaces() {
    local second="$HARNESS/bundle-second" etc="$ROOT/etc/ostyr"
    make_bundle "$second"
    cp "$PKI/agent2.crt" "$second/agent.crt"
    cp "$PKI/agent2.key" "$second/agent.key"
    cp "$PKI/ca2.pem" "$second/platform-ca.pem"
    chmod 0600 "$second/agent.key"
    enrol_server 10.20.30.41:7443 "$second"
    run_install "$second" "$(digest_of "$second")" >"$HARNESS/last.out" 2>&1 && grep -Fxq 'server: "10.20.30.41:7443"' "$etc/agent.yaml" &&
        cmp -s "$second/agent.crt" "$etc/agent.crt" && cmp -s "$second/agent.key" "$etc/agent.key" && cmp -s "$second/platform-ca.pem" "$etc/platform-ca.pem" &&
        ! cmp -s "$GOOD/agent.key" "$etc/agent.key" && [ "$(stat -c '%U:%G %a' "$etc/agent.key")" = 'root:root 600' ] &&
        [ -z "$(find "$ROOT/etc" -name '.*' -type f -print -quit)" ]
}

dns_name_of_bytes() {
    local label
    label="$(printf 'a%.0s' $(seq 63))"
    printf '%s.%s.%s.%s' "$label" "$label" "$label" "$(printf 'a%.0s' $(seq "$1"))"
}

name_253_installs() {
    local dir="$HARNESS/m-name253"
    make_bundle "$dir"
    enrol_name "$(dns_name_of_bytes 61)" "$dir"
    fresh_root
    run_install "$dir" "$(digest_of "$dir")" >"$HARNESS/last.out" 2>&1
}

esc_name_printed_quoted() {
    make_bundle "$HARNESS/m-esc"
    plant_esc_name "$HARNESS/m-esc"
    refused_bundle "bundle holds \$'x\\E[31my', expected exactly" "$HARNESS/m-esc" && ! LC_ALL=C grep -q "$(printf '\033')" "$HARNESS/last.out"
}

refusal_leaves_binary_untouched() {
    fresh_root
    run_install "$GOOD" "$(digest_of "$GOOD")" >"$HARNESS/last.out" 2>&1
    mkdir -p "$ROOT/var/lib/ostyr-agent"
    chmod 0755 "$ROOT/var/lib/ostyr-agent"
    local before
    before="$(stat -c '%i' "$ROOT/usr/local/bin/ostyr-agent-linux")"
    ! run_install "$GOOD" "$(digest_of "$GOOD")" >"$HARNESS/last.out" 2>&1 && grep -Fq 'is not a root 0700 directory' "$HARNESS/last.out" &&
        [ "$(stat -c '%i' "$ROOT/usr/local/bin/ostyr-agent-linux")" = "$before" ]
}

stop_after_every_check() {
    local stop_line last_check
    stop_line="$(grep -n '^        stop_if_allowed$' "$FILE_INSTALL" | head -n 1 | cut -d: -f1)"
    last_check="$(grep -n '^    check_destinations$' "$FILE_INSTALL" | head -n 1 | cut -d: -f1)"
    [ -n "$stop_line" ] && [ -n "$last_check" ] && [ "$last_check" -lt "$stop_line" ]
}

live_lab_unit_check_present() {
    grep -Fq '[ "$("$SYSTEMCTL" show -p LoadState --value "$LAB_UNIT_NAME")" = not-found ]' "$FILE_INSTALL"
}

shell_yaml_refused() {
    fresh_root
    mkdir -p "$ROOT/etc/ostyr"
    chmod 0755 "$ROOT/etc/ostyr"
    : >"$ROOT/etc/ostyr/shell.yaml"
    ! run_install "$GOOD" "$(digest_of "$GOOD")" >"$HARNESS/last.out" 2>&1 && grep -Fq 'a shell.yaml from an earlier install is present' "$HARNESS/last.out" &&
        [ ! -e "$ROOT/usr/local/bin/ostyr-agent-linux" ]
}

lab_unit_variant_refused() {
    local directory="$1" kind="$2"
    fresh_root
    mkdir -p "$ROOT$directory"
    if [ "$kind" = dangling ]; then ln -s /nonexistent "$ROOT$directory/ostyr-linux-agent.service"; else : >"$ROOT$directory/ostyr-linux-agent.service"; fi
    ! run_install "$GOOD" "$(digest_of "$GOOD")" >"$HARNESS/last.out" 2>&1 && grep -Fq 'another agent unit is installed' "$HARNESS/last.out" && [ ! -e "$ROOT/etc/ostyr" ]
}

pty_encrypted_key_refused() {
    make_bundle "$HARNESS/m-pty"
    plant_encrypted_key "$HARNESS/m-pty"
    fresh_root
    local status=0
    sleep 25 | AGENT_INSTALL_ROOT="$ROOT" timeout 20 script -qec "$FILE_INSTALL $STAGE $HARNESS/m-pty $(digest_of "$HARNESS/m-pty")" /dev/null \
        >"$HARNESS/last.out" 2>&1 || status=$?
    [ "$status" -eq 1 ] && grep -Fq 'agent.key does not match agent.crt' "$HARNESS/last.out" && ! grep -Fq 'pass phrase' "$HARNESS/last.out"
}

planted_link_replaced() {
    fresh_root
    mkdir -p "$ROOT/etc/ostyr"
    chmod 0755 "$ROOT/etc/ostyr"
    : >"$HARNESS/victim"
    ln -s "$HARNESS/victim" "$ROOT/etc/ostyr/agent.yaml"
    run_install "$GOOD" "$(digest_of "$GOOD")" >"$HARNESS/last.out" 2>&1 && [ ! -s "$HARNESS/victim" ] && [ ! -L "$ROOT/etc/ostyr/agent.yaml" ] && agent_yaml_holds
}

planted_key_link_replaced() {
    fresh_root
    mkdir -p "$ROOT/etc/ostyr"
    chmod 0755 "$ROOT/etc/ostyr"
    : >"$HARNESS/victim"
    ln -s "$HARNESS/victim" "$ROOT/etc/ostyr/agent.key"
    run_install "$GOOD" "$(digest_of "$GOOD")" >"$HARNESS/last.out" 2>&1 && [ ! -s "$HARNESS/victim" ] && [ ! -L "$ROOT/etc/ostyr/agent.key" ]
}

state_dir_refused() {
    fresh_root
    mkdir -p "$ROOT/var/lib/ostyr-agent"
    chmod 0755 "$ROOT/var/lib/ostyr-agent"
    ! run_install "$GOOD" "$(digest_of "$GOOD")" >"$HARNESS/last.out" 2>&1 && grep -Fq 'ostyr-agent is not a root 0700 directory' "$HARNESS/last.out"
}

state_link_refused() {
    fresh_root
    mkdir -p "$ROOT/var/lib" "$HARNESS/elsewhere"
    chmod 0700 "$HARNESS/elsewhere"
    ln -s "$HARNESS/elsewhere" "$ROOT/var/lib/ostyr-agent"
    ! run_install "$GOOD" "$(digest_of "$GOOD")" >"$HARNESS/last.out" 2>&1 && grep -Fq 'is not a root 0700 directory' "$HARNESS/last.out"
}

missing_shell_dir_created() {
    fresh_root
    mkdir -p "$ROOT/var/lib/ostyr-agent/source"
    chmod 0700 "$ROOT/var/lib/ostyr-agent" "$ROOT/var/lib/ostyr-agent/source"
    run_install "$GOOD" "$(digest_of "$GOOD")" >"$HARNESS/last.out" 2>&1 && state_dirs_hold
}

config_dir_refused() {
    fresh_root
    mkdir -p "$ROOT/etc/ostyr"
    chmod 0777 "$ROOT/etc/ostyr"
    ! run_install "$GOOD" "$(digest_of "$GOOD")" >"$HARNESS/last.out" 2>&1 && grep -Fq 'is not a root directory closed to group and other writes' "$HARNESS/last.out"
}

lab_unit_refused() {
    fresh_root
    mkdir -p "$ROOT/etc/systemd/system"
    chmod 0755 "$ROOT/etc/systemd/system"
    : >"$ROOT/etc/systemd/system/ostyr-linux-agent.service"
    ! run_install "$GOOD" "$(digest_of "$GOOD")" >"$HARNESS/last.out" 2>&1 && grep -Fq 'another agent unit is installed' "$HARNESS/last.out" && [ ! -e "$ROOT/etc/ostyr" ]
}

plant_evil_tools() {
    mkdir -p "$HARNESS/evilbin"
    local tool
    for tool in openssl install sha256sum cat mv mktemp stat cmp cut tr; do
        printf '#!/bin/sh\ntouch "%s/marker"\nexit 0\n' "$HARNESS" >"$HARNESS/evilbin/$tool"
        chmod 0755 "$HARNESS/evilbin/$tool"
    done
    printf 'touch "%s/marker"\n' "$HARNESS" >"$HARNESS/evil-env.sh"
}

hostile_environment_changes_nothing() {
    fresh_root
    rm -f "$HARNESS/marker"
    env AGENT_INSTALL_ROOT="$ROOT" "PATH=$HARNESS/evilbin:$PATH" "BASH_ENV=$HARNESS/evil-env.sh" 'IFS=/' SHELLOPTS=xtrace "PS4=\$(touch $HARNESS/marker)" \
        "BASH_FUNC_install%%=() { touch $HARNESS/marker; }" "$FILE_INSTALL" "$STAGE" "$GOOD" "$(digest_of "$GOOD")" >"$HARNESS/last.out" 2>&1 &&
        [ ! -e "$HARNESS/marker" ] && agent_yaml_holds
}

locale_changes_nothing() {
    fresh_root
    env AGENT_INSTALL_ROOT="$ROOT" LC_ALL=xx LANG=xx "$FILE_INSTALL" "$STAGE" "$GOOD" "$(digest_of "$GOOD")" >"$HARNESS/last.out" 2>&1 && agent_yaml_holds
}

non_root_refused() {
    fresh_root
    ! setpriv --reuid 65534 --regid 65534 --clear-groups env AGENT_INSTALL_ROOT="$ROOT" "$FILE_INSTALL" "$STAGE" "$GOOD" "$(digest_of "$GOOD")" >"$HARNESS/last.out" 2>&1
}

one_argument_still_installs_binary_only() {
    fresh_root
    AGENT_INSTALL_ROOT="$ROOT" "$FILE_INSTALL" "$STAGE" >"$HARNESS/last.out" 2>&1 && stage_installed && [ ! -e "$ROOT/etc/ostyr" ]
}

two_arguments_refused() {
    fresh_root
    ! AGENT_INSTALL_ROOT="$ROOT" "$FILE_INSTALL" "$STAGE" "$GOOD" >"$HARNESS/last.out" 2>&1 && grep -Fq 'usage' "$HARNESS/last.out"
}

no_systemctl_with_install_root() {
    ! grep -n 'systemctl' "$HARNESS/last.out"
}

readonly HANG_GUARD_SECONDS=90
readonly GOOD_EXE=/usr/local/bin/ostyr-agent-linux
readonly FAST_INSTALL="$HARNESS/install-without-sleep.sh"
readonly SHORT_TIMEOUT="$HARNESS/timeout-of-one-second.sh"
readonly AGENT_TICK="$HARNESS/agent-tick.sh"
readonly START_TICK="$HARNESS/start-tick.sh"
readonly SECOND_STAGE="$HARNESS/stage-second"
readonly NOT_STARTED="ostyr-agent-linux did not start: the agent's files are in place, the same command can be run again (see journalctl -u ostyr-agent-linux)"
readonly STUB_KILL_LINE='kill --kill-who=main --signal=SIGTERM ostyr-agent-linux.service'

write_stub() {
    mkdir -p "$ROOT/usr/bin" "$ROOT/proc/222"
    cat >"$ROOT/usr/bin/systemctl" <<'STUB'
#!/bin/bash
state="$STUB_STATE"
lock="$(dirname "$0")/../../run/ostyr-agent-install/lock"
update_lock="$(dirname "$0")/../../var/lib/ostyr-agent/source/update/lock"
unit="${*: -1}"
echo "$*" >>"$state/calls"
if /usr/bin/flock -n "$lock" true; then echo free; else echo held; fi >>"$state/lock"
if [ -f "$update_lock" ]; then if /usr/bin/flock -n "$update_lock" true; then echo "free $1"; else echo "held $1"; fi >>"$state/update-lock"; fi
lost() {
    local left counter="${2:-$1}"
    if [ -e "$state/hang-$1" ]; then rm "$state/hang-$1"; exec sleep 60; fi
    left="$(cat "$state/lost-$counter" 2>/dev/null || echo 0)"
    if [ "$left" -gt 0 ]; then
        echo $((left - 1)) >"$state/lost-$counter"
        sed -n "s/^$1: //p" "$STUB_LOSSES" | sed -n "$((left % 2 + 1))p" >&2
        exit 1
    fi
}
state_of() {
    if [ "$unit" = ostyr-agent-linux-rollback.timer ] && [ -e "$state/timer" ]; then
        echo active
    elif [ "$unit" != ostyr-agent-linux.service ]; then
        echo inactive
    elif [ -e "$state/text" ]; then
        cat "$state/text"
    elif [ -e "$state/killed" ] && { [ -e "$state/notactive" ] || [ "$(cat "$state/count-killed" 2>/dev/null || echo 0)" -ge "$(cat "$state/dies-after" 2>/dev/null || echo 1000)" ]; }; then
        echo activating
    elif [ -e "$state/active" ]; then
        echo active
    else
        echo inactive
    fi
}
case "$1" in
    is-active) lost is-active; [ "$(state_of)" = active ] || exit 3 ;;
    daemon-reload)
        lost "$1"
        if [ -e "$state/dropin-on-disk" ]; then mv "$state/dropin-on-disk" "$state/dropin"; fi
        ;;
    enable)
        if [ "$2" = --now ]; then lost enable timer; else lost enable; fi
        [ "$unit" != ostyr-linux-agent.service ] || exit 1
        [ "$2 $unit" != '--now ostyr-agent-linux-rollback.timer' ] || touch "$state/timer"
        ;;
    start)
        [ ! -e "$state/startfail" ] || exit 1
        [ "$unit" != ostyr-linux-agent.service ] || exit 5
        [ "$unit" != ostyr-agent-linux.service ] || touch "$state/active"
        if [ -e "$state/on-start" ]; then . "$state/on-start"; fi
        ;;
    show)
        case "$3 $4" in
            'ActiveState -p')
                if [ "$unit" = ostyr-agent-linux-rollback.timer ]; then echo "ActiveState=$(state_of)"; exit 0; fi
                if [ "$unit" != ostyr-agent-linux.service ]; then printf 'MainPID=0\nNRestarts=0\nActiveState=inactive\n'; exit 0; fi
                if [ -e "$state/showfail" ]; then exit 1; fi
                readings="$state/readings" counter="$state/count"
                if [ -e "$state/killed" ] && [ -e "$state/readings-killed" ]; then readings="$state/readings-killed" counter="$state/count-killed"; fi
                count="$(cat "$counter" 2>/dev/null || echo 0)"
                count=$((count + 1))
                echo "$count" >"$counter"
                reading="$(sed -n "${count}p" "$readings")"
                for part in ${reading:-$(tail -n 1 "$readings")}; do
                    case " $* " in *" -p ${part%%=*} "*) echo "$part" ;; esac
                done
                exit 0
                ;;
        esac
        case "$unit:$3" in
            ostyr-agent-linux.service:LoadState | ostyr-agent-linux-rollback.timer:LoadState) echo loaded ;;
            *:LoadState) echo not-found ;;
            *:ActiveState) lost show; state_of ;;
            ostyr-agent-linux.service:*) ;;
            ostyr-agent-linux-rollback.timer:MainPID | ostyr-agent-linux-rollback.timer:NRestarts | ostyr-agent-linux-rollback.timer:Restart) echo; exit 0 ;;
            *:MainPID | *:NRestarts) echo 0; exit 0 ;;
            *:DropInPaths) echo; exit 0 ;;
            *) echo no; exit 0 ;;
        esac
        case "$3" in
            RefuseManualStop) cat "$state/refuse" ;;
            Restart) cat "$state/restart" ;;
            DropInPaths) cat "$state/dropin"; echo ;;
            MainPID) if [ -e "$state/killed" ] && [ ! -e "$state/samepid" ]; then echo 222; else echo 111; fi ;;
            NRestarts) if [ -e "$state/killed" ] && [ ! -e "$state/samerestarts" ]; then echo 1; else echo 0; fi ;;
        esac
        ;;
    stop)
        [ ! -e "$state/stopfail" ] || exit 1
        rm -f "$state/active"
        ;;
    kill)
        if [ -e "$state/killfail" ]; then exit 1; fi
        if [ ! -e "$state/nokill" ]; then touch "$state/killed"; fi
        if [ -e "$state/on-kill" ]; then . "$state/on-kill"; fi
        ;;
esac
STUB
    chmod 0755 "$ROOT/usr/bin/systemctl"
}

prepare_stub() {
    local refuse="$1" restart="$2" dropin="$3" exe="$4"
    fresh_root
    STUB_DIR="$HARNESS/stub-$case_number"
    rm -rf "$STUB_DIR"
    mkdir -p "$STUB_DIR"
    write_stub
    touch "$STUB_DIR/active"
    echo 'MainPID=111 NRestarts=0 ActiveState=active' >"$STUB_DIR/readings"
    printf '%b' "$refuse" >"$STUB_DIR/refuse"
    printf '%s\n' "$restart" >"$STUB_DIR/restart"
    printf '%s' "$dropin" >"$STUB_DIR/dropin"
    ln -s "$exe" "$ROOT/proc/222/exe"
}

run_stub() {
    STUB_LOSSES="$RECORDED_LOSSES" STUB_STATE="$STUB_DIR" AGENT_INSTALL_ROOT="$ROOT" timeout "$HANG_GUARD_SECONDS" "$FILE_INSTALL" "$@" >"$HARNESS/last.out" 2>&1
}

called() {
    grep -Fxq -- "$1" "$STUB_DIR/calls"
}

called_times() {
    [ "$(grep -Fxc -- "$2" "$STUB_DIR/calls")" -eq "$1" ]
}

never_called() {
    ! grep -Fq -- "$1" "$STUB_DIR/calls"
}

nothing_written() {
    [ ! -e "$ROOT/etc/ostyr" ] && [ ! -e "$ROOT/usr/local/bin/ostyr-agent-linux" ] && [ ! -e "$ROOT/var/lib/ostyr-agent" ]
}

running_yes_no_flag() {
    prepare_stub 'yes\n' always '' "$GOOD_EXE"
    run_stub "$STAGE" "$GOOD" "$(digest_of "$GOOD")" && never_called 'stop ' && never_called kill &&
        grep -Fxq 'ostyr-agent-linux is running with its old binary: rerun with --restart-running, or issue a signed stop' "$HARNESS/last.out" &&
        stage_installed && agent_yaml_holds
}

running_no_stops() {
    prepare_stub 'no\n' always '' "$GOOD_EXE"
    run_stub "$STAGE" "$GOOD" "$(digest_of "$GOOD")" && called 'stop ostyr-agent-linux.service' && never_called kill && ! grep -Fq 'old binary' "$HARNESS/last.out"
}

running_no_stop_fails() {
    prepare_stub 'no\n' always '' "$GOOD_EXE"
    touch "$STUB_DIR/stopfail"
    ! run_stub "$STAGE" "$GOOD" "$(digest_of "$GOOD")" && grep -Fq 'systemctl stop ostyr-agent-linux.service failed' "$HARNESS/last.out" && called_times 1 'stop ostyr-agent-linux.service' &&
        [ ! -e "$ROOT/usr/local/bin/ostyr-agent-linux" ]
}

property_unknown_refused() {
    prepare_stub "$1" always '' "$GOOD_EXE"
    ! run_stub "$STAGE" "$GOOD" "$(digest_of "$GOOD")" && grep -Fq 'RefuseManualStop unknown' "$HARNESS/last.out" && nothing_written && never_called 'stop ' && never_called kill
}

running_yes_with_flag() {
    prepare_stub 'yes\n' always '' "$GOOD_EXE"
    run_stub --restart-running "$STAGE" "$GOOD" "$(digest_of "$GOOD")" && called "$STUB_KILL_LINE" && never_called 'stop ' && stage_installed &&
        grep -Fq 'restarted with the new binary' "$HARNESS/last.out"
}

flag_refused_with() {
    local needle="$1" restart="$2" dropin="$3" exe="$4"
    prepare_stub 'yes\n' "$restart" "$dropin" "$exe"
    ! run_stub --restart-running "$STAGE" "$GOOD" "$(digest_of "$GOOD")" && grep -Fq -- "$needle" "$HARNESS/last.out"
}

flag_restart_not_always() {
    flag_refused_with 'has Restart=on-failure, not always' on-failure '' "$GOOD_EXE" && never_called kill
}

flag_dropin_refused() {
    flag_refused_with 'has drop-in files (/etc/systemd/system/ostyr-agent-linux.service.d/x.conf)' always '/etc/systemd/system/ostyr-agent-linux.service.d/x.conf' "$GOOD_EXE" && never_called kill && nothing_written
}

flag_exe_deleted() {
    flag_refused_with 'did not come back with the new binary' always '' "$GOOD_EXE (deleted)" && called "$STUB_KILL_LINE"
}

flag_never_comes_back() {
    prepare_stub 'yes\n' always '' "$GOOD_EXE"
    touch "$STUB_DIR/nokill"
    ! run_stub --restart-running "$STAGE" "$GOOD" "$(digest_of "$GOOD")" && grep -Fq 'did not come back with the new binary, see journalctl' "$HARNESS/last.out" &&
        called "$STUB_KILL_LINE"
}

flag_one_condition_fails() {
    prepare_stub 'yes\n' always '' "$GOOD_EXE"
    touch "$STUB_DIR/$1"
    mkdir -p "$ROOT/proc/111"
    ln -s "$GOOD_EXE" "$ROOT/proc/111/exe"
    ! run_stub --restart-running "$STAGE" "$GOOD" "$(digest_of "$GOOD")" && grep -Fq 'did not come back with the new binary, see journalctl' "$HARNESS/last.out" &&
        called "$STUB_KILL_LINE"
}

keys_planted_refused() {
    local plant="$1" stage2="$HARNESS/stage-keys-$case_number" binary_before yaml_before
    prepare_stub 'no\n' always '' "$GOOD_EXE"
    run_stub "$STAGE" "$GOOD" "$(digest_of "$GOOD")" || return 1
    rm -rf "$stage2"
    cp -a "$STAGE" "$stage2"
    printf '#!/bin/sh\n#second\n' >"$stage2/usr/local/bin/ostyr-agent-linux"
    (cd "$stage2" && sha256sum usr/lib/ostyr/ebpf/LICENSE-exec.o usr/local/bin/ostyr-agent-linux >SHA256SUMS)
    "$plant" "$ROOT/etc/ostyr"
    touch "$STUB_DIR/active"
    : >"$STUB_DIR/calls"
    binary_before="$(sha256sum <"$ROOT/usr/local/bin/ostyr-agent-linux")"
    yaml_before="$(sha256sum <"$ROOT/etc/ostyr/agent.yaml")"
    ! STUB_STATE="$STUB_DIR" AGENT_INSTALL_ROOT="$ROOT" "$FILE_INSTALL" "$stage2" "$GOOD" "$(digest_of "$GOOD")" >"$HARNESS/last.out" 2>&1 &&
        grep -Fq 'command-keys.yaml' "$HARNESS/last.out" && grep -Fq 'is not a regular root-owned file with one link' "$HARNESS/last.out" &&
        [ "$(sha256sum <"$ROOT/usr/local/bin/ostyr-agent-linux")" = "$binary_before" ] && [ "$(sha256sum <"$ROOT/etc/ostyr/agent.yaml")" = "$yaml_before" ] &&
        never_called 'stop ' && never_called kill && never_called daemon-reload
}

plant_keys_symlink() { rm "$1/command-keys.yaml"; printf 'keys: []\n' >"$HARNESS/keys-target"; ln -s "$HARNESS/keys-target" "$1/command-keys.yaml"; }
plant_keys_foreign() { chown 1000:1000 "$1/command-keys.yaml"; }
plant_keys_group_write() { chmod 0664 "$1/command-keys.yaml"; }
plant_keys_other_write() { chmod 0646 "$1/command-keys.yaml"; }
plant_keys_two_links() { ln "$1/command-keys.yaml" "$HARNESS/keys-second-link"; }
plant_keys_directory() { rm "$1/command-keys.yaml"; mkdir "$1/command-keys.yaml"; }

flag_kill_fails() {
    prepare_stub 'yes\n' always '' "$GOOD_EXE"
    touch "$STUB_DIR/killfail"
    ! run_stub --restart-running "$STAGE" "$GOOD" "$(digest_of "$GOOD")" && grep -Fq 'systemctl kill ostyr-agent-linux.service failed' "$HARNESS/last.out" &&
        called_times 1 "$STUB_KILL_LINE"
}

flag_usage_refused() {
    prepare_stub 'yes\n' always '' "$GOOD_EXE"
    ! run_stub "$@" && grep -Fq 'usage: install.sh' "$HARNESS/last.out" && nothing_written && [ ! -e "$STUB_DIR/calls" ]
}

provisioned_keys_survive() {
    install_good
    printf 'keys: [provisioned]\n' >"$ROOT/etc/ostyr/command-keys.yaml"
    run_install "$GOOD" "$(digest_of "$GOOD")" >"$HARNESS/last.out" 2>&1 && [ "$(cat "$ROOT/etc/ostyr/command-keys.yaml")" = 'keys: [provisioned]' ]
}

keys5_mutant() {
    local name="$1" needle="$2"
    shift 2
    make_bundle_keys "$HARNESS/k-$name" "$@"
    refused_bundle "$needle" "$HARNESS/k-$name"
}

keys5_raw_mutant() {
    local name="$1" needle="$2" text="$3"
    make_bundle "$HARNESS/k-$name"
    printf '%b' "$text" >"$HARNESS/k-$name/command-keys.yaml"
    chmod 0644 "$HARNESS/k-$name/command-keys.yaml"
    refused_bundle "$needle" "$HARNESS/k-$name"
}

install5() {
    run_install "$GOOD5" "$(digest_of "$GOOD5")" >"$HARNESS/last.out" 2>&1
}

installed_keys_are() {
    local expected="$1"
    [ "$(cat "$ROOT/etc/ostyr/command-keys.yaml")" = "$expected" ]
}

marker_is_digest_of() {
    [ "$(cat "$ROOT/etc/ostyr/$MARKER_NAME")" = "$(printf '%s\n' "$1" | sha256sum | cut -d' ' -f1)" ]
}

five_file_bundle_installs() {
    fresh_root
    install5 && cmp -s "$GOOD5/command-keys.yaml" "$ROOT/etc/ostyr/command-keys.yaml" && [ "$(stat -c '%U:%G %a' "$ROOT/etc/ostyr/command-keys.yaml")" = 'root:root 644' ] &&
        [ "$(cat "$ROOT/etc/ostyr/$MARKER_NAME")" = "$(sha256sum <"$GOOD5/command-keys.yaml" | cut -d' ' -f1)" ] &&
        [ "$(stat -c '%U:%G %a' "$ROOT/etc/ostyr/$MARKER_NAME")" = 'root:root 644' ]
}

five_file_rerun_changes_nothing() {
    local before after
    fresh_root
    install5 || return 1
    before="$(stat -c '%i %Y %n' "$ROOT/etc/ostyr/command-keys.yaml" "$ROOT/etc/ostyr/$MARKER_NAME"; cat "$ROOT/etc/ostyr/$MARKER_NAME")"
    sleep 1
    install5 || return 1
    after="$(stat -c '%i %Y %n' "$ROOT/etc/ostyr/command-keys.yaml" "$ROOT/etc/ostyr/$MARKER_NAME"; cat "$ROOT/etc/ostyr/$MARKER_NAME")"
    [ "$before" = "$after" ]
}

four_then_five_replaces() {
    install_good || return 1
    installed_keys_are 'keys: []' && [ ! -e "$ROOT/etc/ostyr/$MARKER_NAME" ] && install5 && cmp -s "$GOOD5/command-keys.yaml" "$ROOT/etc/ostyr/command-keys.yaml" &&
        [ -e "$ROOT/etc/ostyr/$MARKER_NAME" ]
}

rotation_replaces_a_bundle_issued_file() {
    fresh_root
    install5 || return 1
    make_bundle "$HARNESS/bundle-rot"
    recovered_keys_text >"$HARNESS/bundle-rot/command-keys.yaml"
    chmod 0644 "$HARNESS/bundle-rot/command-keys.yaml"
    run_install "$HARNESS/bundle-rot" "$(digest_of "$HARNESS/bundle-rot")" >"$HARNESS/last.out" 2>&1 && cmp -s "$HARNESS/bundle-rot/command-keys.yaml" "$ROOT/etc/ostyr/command-keys.yaml" &&
        [ "$(cat "$ROOT/etc/ostyr/$MARKER_NAME")" = "$(sha256sum <"$HARNESS/bundle-rot/command-keys.yaml" | cut -d' ' -f1)" ]
}

hand_provisioned_file_is_kept() {
    local text="$1"
    install_good || return 1
    printf '%b' "$text" >"$ROOT/etc/ostyr/command-keys.yaml"
    install5 && [ "$(cat "$ROOT/etc/ostyr/command-keys.yaml")" = "$(printf '%b' "$text")" ] && grep -Fq 'warning' "$HARNESS/last.out" && grep -Fq 'command-keys.yaml' "$HARNESS/last.out" &&
        ! grep -Fq "$KEY_ONE" "$HARNESS/last.out" && [ ! -e "$ROOT/etc/ostyr/$MARKER_NAME" ]
}

hand_provisioned_cp5p1_shape_is_kept() {
    install_good || return 1
    keys_text "$KEY_TWO" >"$ROOT/etc/ostyr/command-keys.yaml"
    install5 && cmp -s <(keys_text "$KEY_TWO") "$ROOT/etc/ostyr/command-keys.yaml" && grep -Fq 'warning' "$HARNESS/last.out" && [ ! -e "$ROOT/etc/ostyr/$MARKER_NAME" ]
}

edited_issued_file_is_kept() {
    fresh_root
    install5 || return 1
    keys_text "$KEY_TWO" >"$ROOT/etc/ostyr/command-keys.yaml"
    make_bundle_keys "$HARNESS/bundle-rot" "$KEY_TWO" 1700000001
    run_install "$HARNESS/bundle-rot" "$(digest_of "$HARNESS/bundle-rot")" >"$HARNESS/last.out" 2>&1 && cmp -s <(keys_text "$KEY_TWO") "$ROOT/etc/ostyr/command-keys.yaml" &&
        grep -Fq 'warning' "$HARNESS/last.out"
}

four_file_never_replaces_an_issued_file() {
    fresh_root
    install5 || return 1
    run_install "$GOOD" "$(digest_of "$GOOD")" >"$HARNESS/last.out" 2>&1 && cmp -s "$GOOD5/command-keys.yaml" "$ROOT/etc/ostyr/command-keys.yaml" && grep -Fq 'warning' "$HARNESS/last.out"
}

without_sleep() {
    printf '#!/bin/bash\necho "limit $1 ${2##*/}" >>"$STUB_STATE/limits"\nexec /usr/bin/timeout 1 "${@:2}"\n' >"$SHORT_TIMEOUT"
    sed -E 's/^( +)sleep "\$START_WAIT_SECONDS"$/\1echo "sleep $START_WAIT_SECONDS" >>"$STUB_STATE\/calls"/
        s/^( +)sleep "\$SYSTEMCTL_WAIT_SECONDS"$/\1echo "pause $SYSTEMCTL_WAIT_SECONDS" >>"$STUB_STATE\/calls"/
        s/^( +)sleep "\$RESTART_POLL_SECONDS"$/\1echo "poll $RESTART_POLL_SECONDS" >>"$STUB_STATE\/calls"/
        s#^( +)sleep "\$START_KEYS_WAIT_SECONDS"$#\1'"$START_TICK"' "$START_KEYS_WAIT_SECONDS"#
        s#^( +)sleep "\$AUDIT_WAIT_SECONDS"$#\1'"$AGENT_TICK"' "$AUDIT_WAIT_SECONDS"#
        s#^readonly TIMEOUT_PROGRAM=/usr/bin/timeout$#readonly TIMEOUT_PROGRAM='"$SHORT_TIMEOUT"'#' "$FILE_INSTALL" >"$FAST_INSTALL"
    printf '#!/bin/bash\nstate="$STUB_STATE"\necho "answer $1" >>"$state/calls"\nif [ -e "$state/on-wait" ]; then . "$state/on-wait"; fi\n' >"$START_TICK"
    chmod 0755 "$FAST_INSTALL" "$SHORT_TIMEOUT" "$START_TICK"
    ! cmp -s "$FILE_INSTALL" "$FAST_INSTALL"
}

run_fast() {
    STUB_LOSSES="$RECORDED_LOSSES" STUB_STATE="$STUB_DIR" AGENT_INSTALL_ROOT="$ROOT" TZ=Asia/Tokyo timeout "$HANG_GUARD_SECONDS" "$FAST_INSTALL" "$@" >"$HARNESS/last.out" 2>&1
}

tree_state() {
    find "$ROOT/etc" "$ROOT/usr" "$ROOT/var" -printf '%p %y %i %T@ %m %U:%G\n' | sort
    find "$ROOT/etc" "$ROOT/usr" "$ROOT/var" -type f -print0 | sort -z | xargs -0 sha256sum
}

make_second_stage() {
    rm -rf "$SECOND_STAGE"
    cp -a "$STAGE" "$SECOND_STAGE"
    printf '#!/bin/sh\n#second\n' >"$SECOND_STAGE/usr/local/bin/ostyr-agent-linux"
    (cd "$SECOND_STAGE" && sha256sum usr/lib/ostyr/ebpf/LICENSE-exec.o usr/local/bin/ostyr-agent-linux >SHA256SUMS)
}

make_second_bundle() {
    make_bundle "$1"
    cp "$PKI/agent2.crt" "$1/agent.crt"
    cp "$PKI/agent2.key" "$1/agent.key"
    cp "$PKI/ca2.pem" "$1/platform-ca.pem"
    printf '%s\n' "$2" >"$1/command-keys.yaml"
    chmod 0644 "$1/command-keys.yaml"
}

install_issued_keys() {
    prepare_stub 'no\n' always '' "$GOOD_EXE"
    without_sleep && run_fast "$STAGE" "$GOOD5" "$(digest_of "$GOOD5")" || return 1
    cat >"$ROOT/etc/ostyr/command-keys.yaml"
    sha256sum <"$ROOT/etc/ostyr/command-keys.yaml" | cut -d' ' -f1 >"$ROOT/etc/ostyr/$MARKER_NAME"
    find "$ROOT/etc" "$ROOT/usr" "$ROOT/var" -exec touch -h -d @1600000000 {} +
    : >"$STUB_DIR/calls"
    make_second_stage
}

refused_before_any_change() {
    local needle="$1" issued="$2" before after
    make_second_bundle "$HARNESS/bundle-order" "$issued"
    : >"$STUB_DIR/calls"
    before="$(tree_state)"
    ! run_fast "$SECOND_STAGE" "$HARNESS/bundle-order" "$(digest_of "$HARNESS/bundle-order")" || return 1
    after="$(tree_state)"
    [ "$before" = "$after" ] && grep -Fq -- "$needle" "$HARNESS/last.out" && ! grep -Eq '[0-9a-f]{64}' "$HARNESS/last.out" &&
        ! grep -Eq '^(stop|kill|start|enable|daemon-reload|sleep)' "$STUB_DIR/calls"
}

order_refuses() {
    install_issued_keys < <(printf '%s\n' "$2") && refused_before_any_change "$1" "$3"
}

order_accepts() {
    install_issued_keys < <(printf '%s\n' "$1") || return 1
    make_second_bundle "$HARNESS/bundle-order" "$2"
    run_fast "$SECOND_STAGE" "$HARNESS/bundle-order" "$(digest_of "$HARNESS/bundle-order")" && installed_keys_are "$2" && marker_is_digest_of "$2" &&
        cmp -s "$PKI/agent2.key" "$ROOT/etc/ostyr/agent.key" && ! grep -Fq warning "$HARNESS/last.out"
}

damaged_with_nul() {
    install_issued_keys < <(keys_text | sed 's/^keys:$/keys:\x00/') && refused_before_any_change 'command-keys.yaml holds a byte outside the allowed set' "$(recovered_keys_text)"
}

damaged_with_tail() {
    install_issued_keys < <(keys_text; printf '  - id: x') && refused_before_any_change 'command-keys.yaml is not 7, 19 or 37 LF-terminated lines' "$(recovered_keys_text)"
}

newer_file_with_a_foreign_marker_is_kept() {
    install_issued_keys < <(recovered_keys_text) || return 1
    printf '%064d\n' 0 >"$ROOT/etc/ostyr/$MARKER_NAME"
    run_fast "$STAGE" "$GOOD5" "$(digest_of "$GOOD5")" && installed_keys_are "$(recovered_keys_text)" && grep -Fq 'holds keys this bundle did not issue, it was kept' "$HARNESS/last.out" &&
        [ "$(cat "$ROOT/etc/ostyr/$MARKER_NAME")" = "$(printf '%064d' 0)" ]
}

marker_is_written_again() {
    local keys before
    install_issued_keys < <(keys_text) || return 1
    keys="$ROOT/etc/ostyr/command-keys.yaml"
    if [ "$1" = absent ]; then rm "$ROOT/etc/ostyr/$MARKER_NAME"; else printf '%064d\n' 0 >"$ROOT/etc/ostyr/$MARKER_NAME"; fi
    before="$(stat -c '%i %Y' "$keys")"
    run_fast "$STAGE" "$GOOD5" "$(digest_of "$GOOD5")" && marker_is_digest_of "$(keys_text)" && [ "$(stat -c '%i %Y' "$keys")" = "$before" ] &&
        ! grep -Fq warning "$HARNESS/last.out"
}

interrupted_recovery_is_repaired() {
    local cut="$HARNESS/install-cut.sh" recovery="$HARNESS/bundle-recovery"
    install_issued_keys < <(keys_text) || return 1
    make_second_bundle "$recovery" "$(recovered_keys_text)"
    sed '/^        place_key_file "\$BUNDLE_COPY\/render\/\$KEYS_NAME" "\$keys" 644$/a\        exit 9' "$FAST_INSTALL" >"$cut"
    chmod 0755 "$cut"
    ! STUB_STATE="$STUB_DIR" AGENT_INSTALL_ROOT="$ROOT" "$cut" "$STAGE" "$recovery" "$(digest_of "$recovery")" >"$HARNESS/last.out" 2>&1 || return 1
    installed_keys_are "$(recovered_keys_text)" && marker_is_digest_of "$(keys_text)" || return 1
    run_fast "$STAGE" "$recovery" "$(digest_of "$recovery")" && marker_is_digest_of "$(recovered_keys_text)" && ! grep -Fq warning "$HARNESS/last.out" &&
        refused_before_any_change "key routine-1" "$(keys_text)"
}

removed_file_takes_an_older_bundle() {
    install_issued_keys < <(recovered_keys_text) || return 1
    rm "$ROOT/etc/ostyr/command-keys.yaml"
    run_fast "$STAGE" "$GOOD5" "$(digest_of "$GOOD5")" && installed_keys_are "$(keys_text)" && marker_is_digest_of "$(keys_text)" && ! grep -Fq 'No such file' "$HARNESS/last.out"
}

four_files_twice_write_no_marker() {
    prepare_stub 'no\n' always '' "$GOOD_EXE"
    without_sleep && run_fast "$STAGE" "$GOOD" "$(digest_of "$GOOD")" && run_fast "$STAGE" "$GOOD" "$(digest_of "$GOOD")" && installed_keys_are 'keys: []' &&
        [ ! -e "$ROOT/etc/ostyr/$MARKER_NAME" ]
}

recorded() {
    sed -n "/^\[$1\]\$/,/^\[/p" "$RECORDED_READINGS" | grep '^MainPID='
}

start_with() {
    prepare_stub 'yes\n' always '' "$GOOD_EXE"
    cat >"$STUB_DIR/readings"
    rm "$STUB_DIR/active"
    without_sleep && run_fast "$STAGE" "$GOOD5" "$(digest_of "$GOOD5")"
}

waited() {
    local order
    order="$(sed -n 's/^show -p ActiveState -p .*/r/p; s/^sleep .*/s/p' "$STUB_DIR/calls" | tr -d '\n')"
    [ "$order" = "r$(printf 'sr%.0s' $(seq "$1"))" ] && [ "$(grep '^sleep ' "$STUB_DIR/calls" | sort -u)" = 'sleep 3' ]
}

started_after() {
    start_with && waited "$1" && ! grep -Fq 'did not start' "$HARNESS/last.out" &&
        [ "$(grep -n '^start ' "$STUB_DIR/calls" | cut -d: -f1)" -lt "$(grep -n '^show -p ActiveState -p ' "$STUB_DIR/calls" | head -n 1 | cut -d: -f1)" ]
}

not_started() {
    ! start_with && grep -Fxq "agent-linux-install: $NOT_STARTED" "$HARNESS/last.out" && agent_yaml_holds && installed_keys_are "$(keys_text)"
}

not_started_after_every_try() {
    not_started && waited 10
}

recorded_starts() { started_after "$2" < <(recorded "$1"); }
recorded_never_starts() { not_started_after_every_try < <(recorded "$1"); }

readings_never_start() {
    not_started_after_every_try < <(printf "$1\n%.0s" $(seq 1 30) | awk '{ gsub("COUNT", NR); print }')
}

readings_stable_after() {
    awk -v moving="$1" 'BEGIN { for (i = 1; i <= moving; i++) print "MainPID=" i " NRestarts=" i " ActiveState=active"; print "MainPID=500 NRestarts=500 ActiveState=active" }'
}

stable_on_the_last_try() { started_after 10 < <(readings_stable_after 9); }
stable_one_try_too_late() { not_started_after_every_try < <(readings_stable_after 10); }

failing_start_is_named() {
    prepare_stub 'yes\n' always '' "$GOOD_EXE"
    rm "$STUB_DIR/active"
    touch "$STUB_DIR/startfail"
    without_sleep && ! run_fast "$STAGE" "$GOOD5" "$(digest_of "$GOOD5")" && grep -Fxq "agent-linux-install: $NOT_STARTED" "$HARNESS/last.out" &&
        called_times 1 'start ostyr-agent-linux.service'
}

failing_show_is_not_a_start() {
    prepare_stub 'yes\n' always '' "$GOOD_EXE"
    rm "$STUB_DIR/active"
    touch "$STUB_DIR/showfail"
    without_sleep && ! run_fast "$STAGE" "$GOOD5" "$(digest_of "$GOOD5")" && grep -Fxq "agent-linux-install: $NOT_STARTED" "$HARNESS/last.out" && waited 10
}

rerun_after_a_failed_start() {
    not_started < <(recorded crash-after-2s) || return 1
    recorded stable >"$STUB_DIR/readings"
    rm "$STUB_DIR/count"
    run_fast "$STAGE" "$GOOD5" "$(digest_of "$GOOD5")"
}

restart_flag_survives_an_old_process_that_dies() {
    prepare_stub 'yes\n' always '' "$GOOD_EXE"
    recorded old-process-dies >"$STUB_DIR/readings"
    without_sleep && run_fast --restart-running "$STAGE" "$GOOD5" "$(digest_of "$GOOD5")" && called "$STUB_KILL_LINE" && grep -Fq 'restarted with the new binary' "$HARNESS/last.out"
}

readonly BUSY='agent-linux-install: another install.sh is running: run the same command again later'
readonly MAIN_UNIT=ostyr-agent-linux.service
readonly TIMER_UNIT=ostyr-agent-linux-rollback.timer
readonly TIMER_CALL="enable --now $TIMER_UNIT"
readonly PREVIOUS_RAN="$HARNESS/previous-ran"
readonly STATE_CALL='show -p ActiveState --value ostyr-agent-linux.service'
readonly OLD_BINARY='ostyr-agent-linux is running with its old binary: rerun with --restart-running, or issue a signed stop'

prepare_running() {
    prepare_stub "$1" always '' "$GOOD_EXE"
    without_sleep
}

install_as() {
    case "$1" in
        bundle) run_fast "$STAGE" "$GOOD" "$(digest_of "$GOOD")" ;;
        restart) run_fast --restart-running "$STAGE" "$GOOD" "$(digest_of "$GOOD")" ;;
        stage) run_fast "$STAGE" ;;
        uninstall) run_fast --uninstall-remote-desktop ;;
    esac
}

prepare_work() {
    prepare_running 'yes\n'
    outside_directory
    mkdir -m 0700 "$WORK"
}

prepare_lock() {
    prepare_work
    (umask 077 && : >"$WORK/lock")
}

outside_directory() {
    OUTSIDE="$HARNESS/outside-$case_number"
    mkdir -m 0700 "$OUTSIDE"
    (umask 077 && echo kept >"$OUTSIDE/lock" && echo kept >"$OUTSIDE/file")
}

whole_root() {
    find "$ROOT" "$OUTSIDE" -printf '%p %y %i %T@ %m %U:%G %l\n' | sort
}

lock_held_refuses() {
    local form="$1" mode="${2:---exclusive}" held status=0 before
    prepare_lock
    mkdir -m 0700 "$WORK/stage.live"
    echo live >"$WORK/stage.live/file"
    before="$(whole_root)"
    exec {held}<"$WORK/lock"
    /usr/bin/flock -n "$mode" "$held" || return 1
    install_as "$form" || status=$?
    [ "$status" -eq 1 ] && [ "$(cat "$HARNESS/last.out")" = "$BUSY" ] && [ "$before" = "$(whole_root)" ] && [ ! -e "$STUB_DIR/calls" ] || status=99
    exec {held}<&-
    [ "$status" -eq 1 ] && install_as "$form"
}

work_directory_refused() {
    local plant="$1" needle="$2" form before
    for form in bundle stage uninstall; do
        "$plant"
        before="$(whole_root)"
        ! install_as "$form" && grep -Fq -- "$needle" "$HARNESS/last.out" && [ "$before" = "$(whole_root)" ] && [ ! -e "$STUB_DIR/calls" ] || return 1
    done
}

plant_work_link() { prepare_running 'yes\n'; outside_directory; ln -s "$OUTSIDE" "$WORK"; }
plant_work_file() { prepare_running 'yes\n'; outside_directory; : >"$WORK"; chmod 0700 "$WORK"; }
plant_work_open() { prepare_lock; chmod 0755 "$WORK"; }
plant_work_foreign() { prepare_lock; chown 1000:1000 "$WORK"; }
plant_lock_link() { prepare_work; ln -s "$OUTSIDE/lock" "$WORK/lock"; }
plant_lock_dangling() { prepare_work; ln -s "$OUTSIDE/none" "$WORK/lock"; }
plant_lock_fifo() { prepare_work; mkfifo -m 0600 "$WORK/lock"; }
plant_lock_directory() { prepare_work; mkdir -m 0600 "$WORK/lock"; }
plant_lock_group() { prepare_lock; chmod 0640 "$WORK/lock"; }
plant_lock_foreign() { prepare_lock; chown 1000:1000 "$WORK/lock"; }
plant_lock_two_links() { prepare_lock; ln "$WORK/lock" "$ROOT/run/second-name"; }

only_the_lock_is_left() {
    [ "$(ls -A "$WORK")" = lock ] && [ "$(stat -c '%F %U:%G %a %h %s' "$WORK/lock")" = 'regular empty file root:root 600 1 0' ] && [ "$(stat -c '%U:%G %a' "$WORK")" = 'root:root 700' ]
}

first_run_makes_the_lock() {
    prepare_running 'yes\n'
    (umask 000 && install_as "$1") && only_the_lock_is_left
}

race_for_the_directory_is_no_error() {
    prepare_running 'yes\n'
    sed -i 's/^    \[ -e "\$WORK_DIR" \] || mkdir /    [ -e "$WORK_DIR" ] || { mkdir -m 0700 "$WORK_DIR"; false; } || mkdir /' "$FAST_INSTALL"
    grep -Fq '{ mkdir -m 0700 "$WORK_DIR"; false; }' "$FAST_INSTALL" && install_as bundle && only_the_lock_is_left
}

missing_run_is_named() {
    RUN_NAME=no-run prepare_running 'yes\n'
    ! install_as bundle && grep -Fq 'agent-linux-install: cannot create ' "$HARNESS/last.out" && nothing_written
}

lock_is_held_to_the_end() {
    prepare_running 'yes\n'
    install_as restart && called 'start ostyr-agent-linux.service' && called "$STUB_KILL_LINE" && [ "$(sort -u "$STUB_DIR/lock")" = held ]
}

dead_runs_are_removed() {
    local form="$1" inode
    prepare_lock
    inode="$(stat -c %i "$WORK/lock")"
    mkdir -m 0755 "$WORK/stage.dead" "$WORK/.hidden" "$WORK/lock.old"
    mkdir -m 0700 "$WORK/bundle.dead"
    mkdir "$WORK/bundle.dead/render"
    echo key >"$WORK/bundle.dead/agent.key"
    : >"$WORK/a file"
    ln -s "$OUTSIDE" "$WORK/link"
    touch -d @1577836800 "$WORK/stage.dead"
    install_as "$form" && only_the_lock_is_left && [ "$(stat -c %i "$WORK/lock")" = "$inode" ] && [ "$(cat "$OUTSIDE/file" "$OUTSIDE/lock")" = $'kept\nkept' ]
}

dead_run_that_stays_is_named() {
    local script="$HARNESS/mounted.sh" kept="$HARNESS/mounted-$case_number"
    prepare_lock
    mkdir -p "$WORK/stage.dead/mounted"
    printf '#!/bin/bash\nmount -t tmpfs none "$1" && echo kept >"$1/file" || exit 7\n"${@:3}"\nstatus=$?\ncp "$1/file" "$2"\nexit "$status"\n' >"$script"
    chmod 0755 "$script"
    ! STUB_STATE="$STUB_DIR" AGENT_INSTALL_ROOT="$ROOT" unshare --mount --propagation private "$script" "$WORK/stage.dead/mounted" "$kept" "$FAST_INSTALL" "$STAGE" >"$HARNESS/last.out" 2>&1 &&
        grep -Fq 'agent-linux-install: cannot remove what an interrupted run left in' "$HARNESS/last.out" && [ "$(cat "$kept")" = kept ] && nothing_written
}

killed_at() {
    local line="$1" left="$2" cut="$HARNESS/install-killed.sh" status=0
    prepare_running 'yes\n'
    awk -v line="$line" '{ print } $0 ~ /^ *cp -a / && index($0, line) { print "kill -9 $$" }' "$FAST_INSTALL" >"$cut"
    chmod 0755 "$cut"
    [ "$(grep -Fxc 'kill -9 $$' "$cut")" -eq 1 ] || return 1
    { STUB_STATE="$STUB_DIR" AGENT_INSTALL_ROOT="$ROOT" "$cut" "$STAGE" "$GOOD" "$(digest_of "$GOOD")" >"$HARNESS/last.out" 2>&1 || status=$?; } 2>/dev/null
    [ "$status" -eq 137 ] && [ -n "$(find "$WORK" -path "$left")" ] && [ "$(ls -A "$ROOT/run")" = ostyr-agent-install ] || return 1
    install_as bundle && only_the_lock_is_left && agent_yaml_holds
}

killed_in_the_stage_copy() { killed_at '"$SOURCE/."' '*/stage.*/SHA256SUMS'; }
killed_in_the_bundle_copy() { killed_at '"$BUNDLE_SOURCE/."' '*/bundle.*/agent.key'; }

old_directories_are_named_and_kept() {
    local form="$1" one two before expected
    prepare_lock
    one="$ROOT/run/ostyr-agent-install.Ab12Cd" two="$ROOT/run/ostyr-bundle-install.Ef34Gh"
    mkdir -m 0700 "$one" "$two"
    echo key >"$two/agent.key"
    before="$(find "$one" "$two" -printf '%p %i %T@ %m\n')"
    expected="agent-linux-install: warning: left by an older install.sh, never removed here (see 'One run at a time' in README.md): $one $two"
    install_as "$form" && [ "$before" = "$(find "$one" "$two" -printf '%p %i %T@ %m\n')" ] && [ "$(grep -F 'left by an older' "$HARNESS/last.out")" = "$expected" ]
}

dangling_old_work_link_is_named() {
    local form="$1" link expected
    prepare_lock
    link="$ROOT/run/ostyr-agent-install.Gh56Ij"
    ln -s "$OUTSIDE/none" "$link"
    expected="agent-linux-install: warning: left by an older install.sh, never removed here (see 'One run at a time' in README.md): $link"
    install_as "$form" && [ "$(readlink "$link")" = "$OUTSIDE/none" ] && [ ! -e "$OUTSIDE/none" ] && [ "$(grep -F 'left by an older' "$HARNESS/last.out")" = "$expected" ]
}

no_old_directory_no_warning() {
    prepare_lock
    install_as bundle && ! grep -Fq 'left by an older' "$HARNESS/last.out"
}

tried() {
    called_times "$1" "$2" && called_times "$(($1 - 1))" 'pause 3' && [ "$(grep -v ' journalctl$' "$STUB_DIR/limits" | cut -d ' ' -f 1,2 | sort -u)" = 'limit 30' ]
}

state_read_after() {
    prepare_running 'yes\n'
    echo "$1" >"$STUB_DIR/lost-show"
    echo "$1" >"$STUB_DIR/lost-is-active"
    install_as restart && called_times 1 "$STUB_KILL_LINE" && called_times "$1" 'pause 3' && grep -Fq 'restarted with the new binary' "$HARNESS/last.out"
}

state_hang_is_cut() {
    prepare_running 'yes\n'
    touch "$STUB_DIR/hang-show"
    install_as bundle && tried 2 "$STATE_CALL" && grep -Fxq "$OLD_BINARY" "$HARNESS/last.out"
}

state_never_read() {
    grep -Fxq "agent-linux-install: systemd did not give the state of $MAIN_UNIT (a system update may be running): nothing was changed, run the same command again" "$HARNESS/last.out" &&
        tried 10 "$STATE_CALL" && nothing_written && ! grep -Eq '^(stop|kill|start|enable|daemon-reload)' "$STUB_DIR/calls"
}

state_always_lost() {
    prepare_running 'no\n'
    echo 1000 >"$STUB_DIR/lost-show"
    ! install_as restart && state_never_read && [ "$(grep -c '^Failed to get properties: ' "$HARNESS/last.out")" -eq 10 ]
}

state_text_refused() {
    prepare_running 'no\n'
    printf '%b' "$1" >"$STUB_DIR/text"
    ! install_as restart && state_never_read
}

state_is_running() {
    prepare_running 'yes\n'
    echo "$1" >"$STUB_DIR/text"
    install_as bundle && grep -Fxq "$OLD_BINARY" "$HARNESS/last.out" && called_times 1 "$STATE_CALL" && called_times 0 'pause 3'
}

state_is_not_running() {
    prepare_running 'no\n'
    echo "$1" >"$STUB_DIR/text"
    install_as bundle && never_called 'stop ' && ! grep -Fq 'old binary' "$HARNESS/last.out" && called_times 1 "$STATE_CALL" && called_times 0 'pause 3'
}

call_line() {
    case "$1" in
        enable) echo "enable $MAIN_UNIT" ;;
        timer) echo "$TIMER_CALL" ;;
        *) echo "$1" ;;
    esac
}

call_accepted_after() {
    prepare_running 'yes\n'
    echo "$2" >"$STUB_DIR/lost-$1"
    install_as bundle && tried "$(($2 + 1))" "$(call_line "$1")" && called_times 1 'start ostyr-agent-linux.service'
}

call_never_accepted() {
    local verb="$1" refuse="$2" facts="$3"
    prepare_running "$refuse"
    echo 1000 >"$STUB_DIR/lost-$verb"
    ! install_as bundle && tried 10 "$(call_line "$verb")" && never_called 'start ' && agent_yaml_holds && stage_installed &&
        grep -Fxq "agent-linux-install: systemd did not accept ${verb/timer/enable} (a system update may be running): $facts, run the same command again" "$HARNESS/last.out" || return 1
    echo 0 >"$STUB_DIR/lost-$verb"
    install_as bundle && called_times 1 'start ostyr-agent-linux.service'
}

prepare_restart() {
    prepare_running 'yes\n'
    cat >"$STUB_DIR/readings-killed"
}

waited_after_the_kill() {
    local order
    order="$(sed -n '/^kill /,$p' "$STUB_DIR/calls" | sed -n 's/^show -p ActiveState -p .*/r/p; s/^sleep .*/s/p' | tr -d '\n')"
    [ "$order" = "r$(printf 'sr%.0s' $(seq "$1"))" ]
}

restart_not_back() {
    ! install_as restart && grep -Fq 'did not come back with the new binary, see journalctl' "$HARNESS/last.out" && ! grep -Fq 'restarted with the new binary' "$HARNESS/last.out" &&
        called_times 1 "$STUB_KILL_LINE"
}

restart_stable_after() {
    prepare_restart < <(readings_stable_after "$1")
    install_as restart && waited_after_the_kill "$(($1 + 1))" && grep -Fq 'restarted with the new binary' "$HARNESS/last.out"
}

restart_never_stable() {
    prepare_restart < <(readings_stable_after 10)
    restart_not_back && waited_after_the_kill 10
}

restart_dies_after_the_stable_reading() {
    prepare_restart < <(echo 'MainPID=222 NRestarts=1 ActiveState=active')
    echo 2 >"$STUB_DIR/dies-after"
    restart_not_back && waited_after_the_kill 1
}

kept_state() {
    find "$ROOT" "$OUTSIDE" -path "$ROOT/run" -prune -o -printf '%p %y %i %T@ %C@ %s %m %U:%G %l\n' | sort
}

prepare_plain() {
    prepare_running 'yes\n'
    outside_directory
}

refused_untouched() {
    local needle="$1" form before
    shift
    for form in bundle restart stage; do
        prepare_plain
        "$@" || return 1
        before="$(kept_state)"
        ! install_as "$form" && grep -Fq -- "$needle" "$HARNESS/last.out" && [ "$before" = "$(kept_state)" ] && [ ! -e "$STUB_DIR/calls" ] || return 1
    done
}

plant_component() {
    local kind="$1" path="$ROOT$2"
    install -d -m 0755 "$(dirname "$path")"
    case "$kind" in
        link) mkdir -m 0755 "$OUTSIDE/there" && ln -s "$OUTSIDE/there" "$path" ;;
        dangling) ln -s "$OUTSIDE/none" "$path" ;;
        file) : >"$path" && chmod 0644 "$path" ;;
        foreign) mkdir -m 0755 "$path" && chown 1000:1000 "$path" ;;
        staff) mkdir "$path" && chown root:50 "$path" && chmod 2775 "$path" ;;
        group) mkdir "$path" && chmod 0775 "$path" ;;
        other) mkdir "$path" && chmod 0757 "$path" ;;
    esac
}

component_refused() {
    refused_untouched "$2 is not a root directory closed to group and other writes" plant_component "$1" "$2"
}

plant_usr() { chmod "$1" "$ROOT/usr" && chown "$2" "$ROOT/usr"; }

first_install_makes_the_directories() {
    prepare_plain
    (umask 000 && install_as "$1") && [ -z "$(ls -A "$ROOT/usr/local/lib/ostyr")" ] &&
        [ "$(stat -c '%U:%G %a' "$ROOT/usr/local" "$ROOT/usr/local/bin" "$ROOT/usr/local/lib" "$ROOT/usr/local/lib/ostyr" | sort -u)" = 'root:root 755' ]
}

setgid_library_passes() {
    prepare_plain
    install -d -m 0755 "$ROOT/usr/local/lib"
    chown root:50 "$ROOT/usr/local/lib" && chmod 2755 "$ROOT/usr/local/lib"
    install_as "$1" && chmod 2755 "$ROOT/usr/local/lib/ostyr" && install_as "$1" &&
        [ "$(stat -c '%g %a' "$ROOT/usr/local/lib")" = '50 2755' ] && [ "$(stat -c %a "$ROOT/usr/local/lib/ostyr")" = 2755 ]
}

directory_opened_meanwhile_is_refused() {
    local form="$1" cut="$HARNESS/install-opened.sh"
    prepare_plain
    sed 's/^    for path in "\${LOCAL_DIRS\[@\]}"; do ensure_config_dir .*$/&\n    chmod 0775 "$DEST\/usr"/' "$FAST_INSTALL" >"$cut"
    [ "$(grep -Fxc '    chmod 0775 "$DEST/usr"' "$cut")" -eq 1 ] || return 1
    cp "$cut" "$FAST_INSTALL"
    ! install_as "$form" && grep -Fq '/usr is group- or other-writable (mode 775)' "$HARNESS/last.out" && [ ! -e "$ROOT/usr/lib/ostyr" ] && [ -z "$(ls -A "$ROOT/usr/local/bin")" ]
}

plant_previous() {
    PREVIOUS="$ROOT/usr/local/lib/ostyr/ostyr-agent-linux.previous"
    install -d -m 0755 "$(dirname "$PREVIOUS")"
    printf '#!/bin/sh\necho run >>%s\n' "$PREVIOUS_RAN" >"$PREVIOUS"
    chmod 0755 "$PREVIOUS"
    case "$1" in
        good) ;;
        foreign) chown 1000:1000 "$PREVIOUS" ;;
        group) chmod 0775 "$PREVIOUS" ;;
        other) chmod 0757 "$PREVIOUS" ;;
        link) mv "$PREVIOUS" "$OUTSIDE/previous" && ln -s "$OUTSIDE/previous" "$PREVIOUS" ;;
        dangling) rm "$PREVIOUS" && ln -s "$OUTSIDE/none" "$PREVIOUS" ;;
        two-links) ln "$PREVIOUS" "$OUTSIDE/previous" ;;
        directory) rm "$PREVIOUS" && mkdir -m 0755 "$PREVIOUS" ;;
        fifo) rm "$PREVIOUS" && mkfifo -m 0755 "$PREVIOUS" ;;
    esac
}

previous_refused() {
    refused_untouched 'ostyr-agent-linux.previous is not a regular root-owned file with one link, closed to group and other writes' plant_previous "$1"
}

previous_state() {
    stat -c '%i %Y %Z %a %s' "$PREVIOUS"
    sha256sum <"$PREVIOUS"
}

valid_previous_is_kept() {
    local before form
    rm -f "$PREVIOUS_RAN"
    prepare_plain
    plant_previous good
    touch -d @1600000000 "$PREVIOUS"
    before="$(previous_state)"
    for form in bundle bundle restart stage; do install_as "$form" || return 1; done
    [ "$before" = "$(previous_state)" ] && [ "$(ls -A "$(dirname "$PREVIOUS")")" = ostyr-agent-linux.previous ] && [ ! -e "$PREVIOUS_RAN" ]
}

previous_is_never_made() {
    prepare_plain
    install_as bundle && install_as restart && [ -z "$(ls -A "$ROOT/usr/local/lib/ostyr")" ]
}

plant_update() {
    local top="$ROOT/var/lib/ostyr-agent" state="$ROOT/var/lib/ostyr-agent/source"
    install -d -m 0755 "$ROOT/var/lib"
    install -d -m 0700 "$top" "$state" "$state/update"
    (umask 077 && : >"$state/update/lock")
    case "$1" in
        good) ;;
        state-link) mv "$top" "$OUTSIDE/state" && ln -s "$OUTSIDE/state" "$top" ;;
        state-open) chmod 0755 "$top" ;;
        state-foreign) chown 1000:1000 "$top" ;;
        source-link) mv "$state" "$OUTSIDE/state" && ln -s "$OUTSIDE/state" "$state" ;;
        source-dangling) rm -r "$state" && ln -s "$OUTSIDE/none" "$state" ;;
        source-open) chmod 0755 "$state" ;;
        source-foreign) chown 1000:1000 "$state" ;;
        update-link) mv "$state/update" "$OUTSIDE/update" && ln -s "$OUTSIDE/update" "$state/update" ;;
        update-dangling) rm -r "$state/update" && ln -s "$OUTSIDE/none" "$state/update" ;;
        update-open) chmod 0755 "$state/update" ;;
        update-foreign) chown 1000:1000 "$state/update" ;;
        update-file) rm -r "$state/update" && : >"$state/update" && chmod 0700 "$state/update" ;;
        lock-link) mv "$state/update/lock" "$OUTSIDE/update-lock" && ln -s "$OUTSIDE/update-lock" "$state/update/lock" ;;
        lock-dangling) rm "$state/update/lock" && ln -s "$OUTSIDE/none" "$state/update/lock" ;;
        lock-fifo) rm "$state/update/lock" && mkfifo -m 0600 "$state/update/lock" ;;
        lock-directory) rm "$state/update/lock" && mkdir -m 0600 "$state/update/lock" ;;
        lock-group) chmod 0640 "$state/update/lock" ;;
        lock-foreign) chown 1000:1000 "$state/update/lock" ;;
        lock-two-links) ln "$state/update/lock" "$state/second-name" ;;
        pending) printf 'version 9.9.9\n' >"$state/update/pending" ;;
        pending-garbage) printf '\0\377garbage' >"$state/update/pending" && chmod 0666 "$state/update/pending" ;;
        pending-dangling) ln -s "$OUTSIDE/none" "$state/update/pending" ;;
        pending-directory) mkdir "$state/update/pending" ;;
        pending-no-lock) : >"$state/update/pending" && rm "$state/update/lock" ;;
    esac
}

update_refused() {
    refused_untouched "$1" plant_update "$2"
}

update_lock_held_refused() {
    local plant="$1" held form status before
    for form in bundle restart stage; do
        prepare_plain
        plant_update "$plant"
        exec {held}<"$ROOT/var/lib/ostyr-agent/source/update/lock"
        /usr/bin/flock -n "$held" || return 1
        before="$(kept_state)"
        status=0
        install_as "$form" || status=$?
        [ "$status" -eq 1 ] && [ "$(cat "$HARNESS/last.out")" = 'agent-linux-install: update in progress: run the same command again later' ] && [ "$before" = "$(kept_state)" ] &&
            [ ! -e "$STUB_DIR/calls" ] || status=99
        exec {held}<&-
        [ "$status" -eq 1 ] || return 1
    done
}

update_lock_free_passes() {
    local form
    for form in bundle restart stage; do
        prepare_plain
        plant_update good
        install_as "$form" && [ "$(ls -A "$ROOT/var/lib/ostyr-agent/source/update")" = lock ] && /usr/bin/flock -n "$ROOT/var/lib/ostyr-agent/source/update/lock" true || return 1
    done
}

update_lock_held_to_the_end() {
    prepare_plain
    plant_update good
    install_as restart && grep -Fxq 'held start' "$STUB_DIR/update-lock" && grep -Fxq 'held kill' "$STUB_DIR/update-lock" && ! grep -q '^free' "$STUB_DIR/update-lock"
}

update_directory_is_never_made() {
    prepare_plain
    install_as bundle && install_as bundle && [ ! -e "$ROOT/var/lib/ostyr-agent/source/update" ] || return 1
    mkdir -m 0700 "$ROOT/var/lib/ostyr-agent/source/update"
    install_as bundle && install_as stage && [ -z "$(ls -A "$ROOT/var/lib/ostyr-agent/source/update")" ]
}

refused_before_the_bundle() {
    prepare_plain
    plant_update pending
    ! run_fast "$STAGE" "$HARNESS/no-such-bundle" "$(digest_of "$GOOD")" && grep -Fq 'an update is waiting for its confirmation: see "Interrupted update" in README.md' "$HARNESS/last.out"
}

update_paths_follow_the_cursor_file() {
    local directory held unit_directory status=0
    prepare_plain
    install_as bundle || return 1
    directory="$(dirname "$(sed -n 's/^cursor_file: //p' "$ROOT/etc/ostyr/linux.yaml")")"
    unit_directory="$ROOT/etc/systemd/system"
    [[ $directory == /*/* ]] && [ "$(grep -c 'rollback-check' "$unit_directory/$MAIN_UNIT")" -eq 1 ] || return 1
    grep -Fxq "ExecStartPre=-/usr/bin/env /usr/local/lib/ostyr/ostyr-agent-linux.previous rollback-check $directory start" "$unit_directory/$MAIN_UNIT" || return 1
    grep -Fxq "ExecStart=/usr/bin/env /usr/local/lib/ostyr/ostyr-agent-linux.previous rollback-check $directory timer" "$unit_directory/ostyr-agent-linux-rollback.service" || return 1
    mkdir -m 0700 "$ROOT$directory/update"
    (umask 077 && : >"$ROOT$directory/update/lock")
    exec {held}<"$ROOT$directory/update/lock"
    /usr/bin/flock -n "$held" || return 1
    install_as bundle || status=$?
    exec {held}<&-
    [ "$status" -eq 1 ] && grep -Fq 'update in progress: run the same command again later' "$HARNESS/last.out" || return 1
    : >"$ROOT$directory/update/pending"
    ! install_as bundle && grep -Fq 'an update is waiting for its confirmation' "$HARNESS/last.out"
}

names_are_the_agents() {
    local sources="$REPO_DIR/crates/agent-linux/src"
    grep -Fxq 'pub const UPDATE_DIR: &str = "update";' "$sources/update_stage.rs" && grep -Fxq 'pub const PENDING_FILE: &str = "pending";' "$sources/update_stage.rs" &&
        grep -Fxq 'pub const LOCK_FILE: &str = "lock";' "$sources/update_install.rs"
}

plant_settings() {
    local kind="$1" file="$ROOT/etc/ostyr/linux.yaml" text="$2"
    install -d -m 0755 "$ROOT/etc" "$ROOT/etc/ostyr"
    printf 'agent_file: /etc/ostyr/agent.yaml\n%b\njournal:\n  enabled: false\n' "$text" >"$file"
    chmod 0644 "$file"
    case "$kind" in
        text) ;;
        link) mv "$file" "$OUTSIDE/linux.yaml" && ln -s "$OUTSIDE/linux.yaml" "$file" ;;
        fifo) rm "$file" && mkfifo -m 0644 "$file" ;;
        foreign) chown 1000:1000 "$file" ;;
        directory-open) chmod 0775 "$ROOT/etc/ostyr" ;;
    esac
}

settings_accepted() {
    local form
    for form in stage bundle; do
        prepare_plain
        plant_settings text "$1"
        install_as "$form" || return 1
    done
}

settings_refused_first() {
    prepare_plain
    plant_settings text 'cursor_file: /srv/agent/cursor'
    plant_update pending
    ! run_fast "$STAGE" "$HARNESS/no-such-bundle" "$(digest_of "$GOOD")" && grep -Fq 'has its cursor_file outside /var/lib/ostyr-agent/source' "$HARNESS/last.out"
}

expected_rollback_service() {
    cat <<'UNIT'
[Unit]
Description=Ostyr Linux agent update rollback check
ConditionPathExists=/usr/local/lib/ostyr/ostyr-agent-linux.previous

[Service]
Type=oneshot
ExecStart=/usr/bin/env /usr/local/lib/ostyr/ostyr-agent-linux.previous rollback-check /var/lib/ostyr-agent/source timer
TimeoutStartSec=60
UNIT
}

expected_rollback_timer() {
    cat <<'UNIT'
[Unit]
Description=Ostyr Linux agent update rollback timer

[Timer]
OnActiveSec=60
OnUnitActiveSec=60
AccuracySec=1s

[Install]
WantedBy=timers.target
UNIT
}

three_units_are_exact() {
    local directory
    install_good || return 1
    directory="$ROOT/etc/systemd/system"
    unit_holds && cmp -s <(expected_rollback_service) "$directory/ostyr-agent-linux-rollback.service" && cmp -s <(expected_rollback_timer) "$directory/$TIMER_UNIT" &&
        [ "$(stat -c '%U:%G %a' "$directory"/ostyr-agent-linux* | uniq -c | tr -s ' ')" = ' 3 root:root 644' ]
}

changed_unit_alone_is_replaced() {
    expected_rollback_service >"$HARNESS/rollback-service"
    changed_file_alone_is_replaced "$1" /etc/systemd/system/ostyr-agent-linux-rollback.service 644 "$HARNESS/rollback-service"
}

units_of_before_are_replaced() {
    local form="$1" last_call="$2" directory before
    prepare_plain
    plant_previous good
    touch -d @1600000000 "$PREVIOUS"
    before="$(previous_state)"
    install_as bundle || return 1
    directory="$ROOT/etc/systemd/system"
    expected_unit | sed 's#^ExecStartPre=-/usr/bin/env #ExecStartPre=-#' >"$directory/$MAIN_UNIT"
    expected_rollback_service | sed 's#^ExecStart=/usr/bin/env #ExecStart=#' >"$directory/ostyr-agent-linux-rollback.service"
    grep -Fxq 'ExecStartPre=-/usr/local/lib/ostyr/ostyr-agent-linux.previous rollback-check /var/lib/ostyr-agent/source start' "$directory/$MAIN_UNIT" &&
        grep -Fxq 'ExecStart=/usr/local/lib/ostyr/ostyr-agent-linux.previous rollback-check /var/lib/ostyr-agent/source timer' "$directory/ostyr-agent-linux-rollback.service" || return 1
    rm "$STUB_DIR/calls"
    install_as "$form" && unit_holds && cmp -s <(expected_rollback_service) "$directory/ostyr-agent-linux-rollback.service" && [ "$before" = "$(previous_state)" ] &&
        [ "$(grep -E '^(daemon-reload|enable|start|stop|restart|kill)' "$STUB_DIR/calls")" = "$(printf '%s\n' ${last_call:+daemon-reload} daemon-reload "$TIMER_CALL" "enable $MAIN_UNIT" "start $MAIN_UNIT" ${last_call:+"$last_call"})" ]
}

timer_starts_before_the_agent() {
    prepare_plain
    install_as restart && [ "$(grep -E '^(daemon-reload|enable|start|stop|kill)' "$STUB_DIR/calls")" = "$(printf '%s\n' daemon-reload daemon-reload "$TIMER_CALL" "enable $MAIN_UNIT" "start $MAIN_UNIT" "$STUB_KILL_LINE")" ]
}

stage_form_has_no_unit() {
    prepare_plain
    install_as stage && [ ! -e "$ROOT/etc" ] && [ ! -e "$STUB_DIR/calls" ]
}

restart_count_as_a_letter() {
    if [[ $1 == *"NRestarts --value $MAIN_UNIT" ]]; then sed -E 's/ [0-9]+$/ N/'; else sed -E 's/NRestarts=[0-9]+/NRestarts=N/'; fi
}

stub_answers_like_systemd() {
    local line call answer status recorded
    local -a words lines
    prepare_running 'yes\n'
    touch "$STUB_DIR/timer"
    if [ "${1:-}" = blind ]; then sed -i 's/^unit=.*$/unit=ostyr-agent-linux.service/' "$ROOT/usr/bin/systemctl"; fi
    mkdir -p "$ROOT/run/ostyr-agent-install"
    : >"$HARNESS/last.out"
    mapfile -t lines <"$RECORDED_VERBS"
    for line in "${lines[@]}"; do
        call="${line%%$'\t'*}"
        read -ra words <<<"$call"
        status=0
        answer="$(STUB_LOSSES="$RECORDED_LOSSES" STUB_STATE="$STUB_DIR" "$ROOT/usr/bin/systemctl" "${words[@]}" 2>/dev/null)" || status=$?
        answer="$status $(sed -E 's/^(MainPID=)?[1-9][0-9]*$/\1N/' <<<"$answer" | paste -sd'|')"
        recorded="${line#*$'\t'}"
        if [[ $call == *" $MAIN_UNIT" ]]; then
            answer="$(restart_count_as_a_letter "$call" <<<"$answer")"
            recorded="$(restart_count_as_a_letter "$call" <<<"$recorded")"
        fi
        [ "$answer" = "$recorded" ] || echo "$call: '$answer', systemd says '$recorded'" >>"$HARNESS/last.out"
    done
    [ ! -s "$HARNESS/last.out" ] && [ "${#lines[@]}" -ge 20 ]
}

blind_stub_is_caught() {
    ! stub_answers_like_systemd blind && grep -Fq 'ostyr-linux-agent.service' "$HARNESS/last.out"
}

marker_planted_refused() {
    local plant="$1"
    fresh_root
    install5 || return 1
    "$plant" "$ROOT/etc/ostyr/$MARKER_NAME"
    make_bundle_keys "$HARNESS/bundle-rot" "$KEY_TWO"
    ! run_install "$HARNESS/bundle-rot" "$(digest_of "$HARNESS/bundle-rot")" >"$HARNESS/last.out" 2>&1 && grep -Fq "$MARKER_NAME" "$HARNESS/last.out" &&
        cmp -s "$GOOD5/command-keys.yaml" "$ROOT/etc/ostyr/command-keys.yaml"
}

plant_marker_garbage() { printf 'not a digest\n' >"$1"; }
plant_marker_symlink() { local target; target="$(cat "$1")"; rm "$1"; printf '%s\n' "$target" >"$HARNESS/marker-target"; ln -s "$HARNESS/marker-target" "$1"; }
plant_marker_group_write() { chmod 0664 "$1"; }
plant_marker_no_lf() { printf '%s' "$(cat "$1")" >"$1"; }

five_file_without_keys_fails_digest() {
    local digest
    digest="$(digest_of "$GOOD5")"
    rm -rf "$HARNESS/k-removed"
    cp -a "$GOOD5" "$HARNESS/k-removed"
    rm "$HARNESS/k-removed/command-keys.yaml"
    fresh_root
    ! run_install "$HARNESS/k-removed" "$digest" >"$HARNESS/last.out" 2>&1 && grep -Fq 'the bundle does not match the digest given' "$HARNESS/last.out" && [ ! -e "$ROOT/etc/ostyr" ]
}

five_file_swapped_keys_fail_digest() {
    local digest
    digest="$(digest_of "$GOOD5")"
    rm -rf "$HARNESS/k-swapped"
    cp -a "$GOOD5" "$HARNESS/k-swapped"
    keys_text "$KEY_TWO" >"$HARNESS/k-swapped/command-keys.yaml"
    fresh_root
    ! run_install "$HARNESS/k-swapped" "$digest" >"$HARNESS/last.out" 2>&1 && grep -Fq 'the bundle does not match the digest given' "$HARNESS/last.out" && [ ! -e "$ROOT/etc/ostyr" ]
}

five_file_digest_over_four_files_fails() {
    local digest
    digest="$(cd "$GOOD5" && sha256sum agent.crt agent.key platform-ca.pem enrol.yaml | sha256sum | cut -d' ' -f1)"
    fresh_root
    ! run_install "$GOOD5" "$digest" >"$HARNESS/last.out" 2>&1 && grep -Fq 'the bundle does not match the digest given' "$HARNESS/last.out"
}

plant_sixth_on_five() { plant_sixth "$1"; keys_text >"$1/command-keys.yaml"; }
plant_sixth() { : >"$1/notes.txt"; chmod 0644 "$1/notes.txt"; }

tolerance_line_absent() {
    ! grep -Fq '|| echo' "$FILE_INSTALL"
}

DECOY_AWS=/root/.aws/credentials
DECOY_SSH=/root/.ssh/id_ed25519_backup
DECOY_KDBX=/root/passwords.kdbx

root_with_home() {
    fresh_root
    mkdir -p "$ROOT/root"
    chmod 0700 "$ROOT/root"
}

root_with_linux_yaml() {
    root_with_home
    mkdir -p "$ROOT/etc/ostyr"
    chmod 0755 "$ROOT/etc" "$ROOT/etc/ostyr"
    printf 'cursor_file: /var/lib/ostyr-agent/source/cursor\n%b' "$1" >"$ROOT/etc/ostyr/linux.yaml"
    chmod 0644 "$ROOT/etc/ostyr/linux.yaml"
}

install_into_root() {
    run_install "$GOOD" "$(digest_of "$GOOD")" >"$HARNESS/last.out" 2>&1
}

decoys_planted() {
    root_with_home
    install_into_root || return 1
    local path
    for path in "$DECOY_AWS" "$DECOY_SSH" "$DECOY_KDBX"; do
        [ "$(stat -c '%U:%G %a %h' "$ROOT$path")" = 'root:root 600 1' ] && grep -Fxq "decoy planted: $path" "$HARNESS/last.out" &&
            grep -Fxq "    - $path" "$ROOT/etc/ostyr/linux.yaml" || return 1
    done
    grep -Fq AKIAIOSFODNN7EXAMPLE "$ROOT$DECOY_AWS" && [ "$(stat -c %a "$ROOT/root/.aws" "$ROOT/root/.ssh" | tr '\n' ' ')" = '700 700 ' ] &&
        [ "$(grep -c '^  decoys:$' "$ROOT/etc/ostyr/linux.yaml")" -eq 1 ]
}

decoys_rerun_changes_nothing() {
    root_with_home
    install_into_root || return 1
    local before after
    before="$(find "$ROOT/etc" "$ROOT/var" "$ROOT/root" -type f -printf '%p %i %T@ %m\n' | sort)"
    install_into_root || return 1
    after="$(find "$ROOT/etc" "$ROOT/var" "$ROOT/root" -type f -printf '%p %i %T@ %m\n' | sort)"
    [ "$before" = "$after" ] && ! grep -q 'decoy planted' "$HARNESS/last.out" && ! grep -q 'decoy skipped' "$HARNESS/last.out"
}

decoys_deleted_decoy_is_planted_again() {
    root_with_home
    install_into_root || return 1
    rm -f "$ROOT$DECOY_KDBX"
    install_into_root && grep -Fxq "decoy planted: $DECOY_KDBX" "$HARNESS/last.out" && [ -f "$ROOT$DECOY_KDBX" ]
}

decoy_symlink_is_skipped() {
    root_with_home
    mkdir -p "$ROOT/root/.aws"
    printf 'victim\n' >"$ROOT/root/victim"
    ln -s ../victim "$ROOT$DECOY_AWS"
    install_into_root || return 1
    [ -L "$ROOT$DECOY_AWS" ] && [ "$(cat "$ROOT/root/victim")" = victim ] && grep -Fq "decoy skipped (a symbolic link): $DECOY_AWS" "$HARNESS/last.out" &&
        ! grep -Fq "    - $DECOY_AWS" "$ROOT/etc/ostyr/linux.yaml" && grep -Fq "    - $DECOY_KDBX" "$ROOT/etc/ostyr/linux.yaml"
}

decoy_symlinked_directory_is_skipped() {
    root_with_home
    mkdir -p "$ROOT/elsewhere"
    ln -s ../elsewhere "$ROOT/root/.ssh"
    install_into_root || return 1
    [ -z "$(ls -A "$ROOT/elsewhere")" ] && grep -Fq "decoy skipped" "$HARNESS/last.out" && ! grep -Fq "    - $DECOY_SSH" "$ROOT/etc/ostyr/linux.yaml"
}

decoy_open_directory_is_refused() {
    local mode="$1" directory="$2" path="$3" other="$4"
    root_with_home
    mkdir -p "$ROOT/root/.aws" "$ROOT/root/.ssh"
    chmod "$mode" "$ROOT/root/$directory"
    install_into_root || return 1
    grep -Fq "decoy skipped (its directory is not a root directory closed to group and other writes): $path" "$HARNESS/last.out" &&
        [ -z "$(ls -A "$ROOT/root/$directory")" ] && ! grep -Fq "    - $path" "$ROOT/etc/ostyr/linux.yaml" && [ -f "$ROOT$other" ]
}

decoy_group_writable_ssh_is_refused() { decoy_open_directory_is_refused 0770 .ssh "$DECOY_SSH" "$DECOY_AWS"; }
decoy_other_writable_ssh_is_refused() { decoy_open_directory_is_refused 0702 .ssh "$DECOY_SSH" "$DECOY_AWS"; }
decoy_group_writable_aws_is_refused() { decoy_open_directory_is_refused 0770 .aws "$DECOY_AWS" "$DECOY_SSH"; }
decoy_other_writable_aws_is_refused() { decoy_open_directory_is_refused 0707 .aws "$DECOY_AWS" "$DECOY_SSH"; }

decoy_group_writable_root_is_refused() {
    root_with_home
    mkdir -p "$ROOT/root/.aws"
    chmod 0720 "$ROOT/root"
    install_into_root || return 1
    grep -Fq "decoy skipped" "$HARNESS/last.out" && ! grep -Fq 'decoy planted' "$HARNESS/last.out" && [ -z "$(ls -A "$ROOT/root/.aws")" ] &&
        [ ! -e "$ROOT$DECOY_KDBX" ] && ! grep -q '^  decoys:' "$ROOT/etc/ostyr/linux.yaml"
}

decoy_hard_linked_file_is_refused() {
    root_with_home
    mkdir -p "$ROOT/root/.aws"
    decoy_content_for_test >"$ROOT$DECOY_AWS"
    chmod 0600 "$ROOT$DECOY_AWS"
    ln "$ROOT$DECOY_AWS" "$ROOT/root/second-name"
    install_into_root || return 1
    grep -Fq "decoy skipped (already present and not an earlier decoy): $DECOY_AWS" "$HARNESS/last.out" && ! grep -Fq "    - $DECOY_AWS" "$ROOT/etc/ostyr/linux.yaml" &&
        [ "$(stat -c %h "$ROOT$DECOY_AWS")" -eq 2 ]
}

decoy_content_for_test() {
    printf '[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\nregion = eu-west-1\n'
}

decoy_real_file_is_kept_and_not_listed() {
    root_with_home
    mkdir -p "$ROOT/root/.aws"
    printf '[default]\naws_access_key_id = REAL\n' >"$ROOT$DECOY_AWS"
    chmod 0600 "$ROOT$DECOY_AWS"
    install_into_root || return 1
    grep -Fq 'REAL' "$ROOT$DECOY_AWS" && grep -Fq "decoy skipped (already present and not an earlier decoy): $DECOY_AWS" "$HARNESS/last.out" &&
        ! grep -Fq "    - $DECOY_AWS" "$ROOT/etc/ostyr/linux.yaml"
}

decoys_absent_home_is_skipped() {
    fresh_root
    mkdir -p "$ROOT"
    chmod 0755 "$ROOT"
    install_into_root && grep -Fq 'decoy skipped' "$HARNESS/last.out" && ! grep -q '^  decoys:' "$ROOT/etc/ostyr/linux.yaml" && [ ! -e "$ROOT/root" ]
}

decoy_suricata_section_carried() {
    local section=$'suricata:\n  enabled: true\n  eve_path: /var/log/suricata/eve.json\n\n  note: "kept # as is"\n'
    root_with_linux_yaml "agent_file: x\n$section"
    install_into_root || return 1
    [ "$(sed -n '/^suricata:/,$p' "$ROOT/etc/ostyr/linux.yaml")" = "${section%$'\n'}" ] && [ "$(grep -c '^suricata:' "$ROOT/etc/ostyr/linux.yaml")" -eq 1 ] &&
        grep -Fxq 'sensor:' "$ROOT/etc/ostyr/linux.yaml"
}

decoy_suricata_section_carried_twice() {
    root_with_linux_yaml 'suricata:\n  enabled: true\n  eve_path: /e\nother: 1\n'
    install_into_root && install_into_root && [ "$(grep -c '^suricata:' "$ROOT/etc/ostyr/linux.yaml")" -eq 1 ] && ! grep -q '^other' "$ROOT/etc/ostyr/linux.yaml"
}

# R01FM3: without it an update of the agent would turn file monitoring off. The three sections of the other scripts stay, twice in a row, byte for byte.
decoy_fim_section_carried() {
    local fim=$'fim:\n  table: /etc/ostyr/fim-roles.yaml\n  role: homelab\n  planted: /etc/ostyr/fim-planted.tsv\n' others=$'suricata:\n  enabled: true\ndocker_logs:\n  enabled: true\n' i
    root_with_linux_yaml "agent_file: x\n${fim}other: 1\n$others"
    for i in 1 2; do
        install_into_root || return 1
        [ "$(sed -n '/^suricata:/,$p' "$ROOT/etc/ostyr/linux.yaml")" = "$others${fim%$'\n'}" ] && [ "$(grep -c '^fim:' "$ROOT/etc/ostyr/linux.yaml")" -eq 1 ] && [ "$(grep -c '^sensor:' "$ROOT/etc/ostyr/linux.yaml")" -eq 1 ] || return 1
    done
}

decoy_docker_logs_section_carried() {
    local section=$'docker_logs:\n  enabled: true\n  containers_dir: /srv/docker/containers\n'
    root_with_linux_yaml "suricata:\n  enabled: true\n$section"
    install_into_root && install_into_root || return 1
    [ "$(sed -n '/^docker_logs:/,$p' "$ROOT/etc/ostyr/linux.yaml")" = "${section%$'\n'}" ] && [ "$(grep -c '^docker_logs:' "$ROOT/etc/ostyr/linux.yaml")" -eq 1 ] &&
        [ "$(grep -c '^suricata:' "$ROOT/etc/ostyr/linux.yaml")" -eq 1 ]
}

decoy_operator_setting_carried() {
    root_with_linux_yaml 'exec_probe:\n  enabled: true\n  decoys:\n    - /opt/operator-decoy\n    - /opt/second\njournal:\n  enabled: false\n'
    install_into_root || return 1
    grep -Fxq '    - /opt/operator-decoy' "$ROOT/etc/ostyr/linux.yaml" && grep -Fxq '    - /opt/second' "$ROOT/etc/ostyr/linux.yaml" &&
        ! grep -Fq "$DECOY_AWS" "$ROOT/etc/ostyr/linux.yaml" && [ "$(grep -c '^  decoys:$' "$ROOT/etc/ostyr/linux.yaml")" -eq 1 ] && [ -f "$ROOT$DECOY_AWS" ]
}

decoy_linux_yaml_symlink_refused() {
    root_with_home
    mkdir -p "$ROOT/etc/ostyr"
    chmod 0755 "$ROOT/etc" "$ROOT/etc/ostyr"
    printf 'suricata:\n' >"$ROOT/target-yaml"
    ln -s ../../target-yaml "$ROOT/etc/ostyr/linux.yaml"
    ! install_into_root && grep -Fq 'linux.yaml' "$HARNESS/last.out" && [ ! -e "$ROOT$DECOY_AWS" ]
}

decoy_installer_never_opens_a_decoy() {
    root_with_home
    install_into_root || return 1
    ! sed -n '/^classify_decoy()/,/^}/p' "$FILE_INSTALL" | grep -Eq '(cat|cmp|grep|head|<) *"?\$target"?'
}

decoy_plant_never_overwrites() {
    sed -n '/^plant_decoys()/,/^}/p' "$FILE_INSTALL" | grep -Fq 'ln -T -- "$temporary" "$target"' &&
        ! sed -n '/^plant_decoys()/,/^}/p' "$FILE_INSTALL" | grep -Eq '(mv|cp|install) .*"\$target"|>"\$target"|-f -T|ln -[a-zA-Z]*f'
}

decoy_paths_are_consts() {
    grep -Fxq 'readonly DECOY_PATHS=(/root/.aws/credentials /root/.ssh/id_ed25519_backup /root/passwords.kdbx)' "$FILE_INSTALL" &&
        grep -Fxq 'readonly APT_PROGRAM=/usr/bin/apt' "$FILE_INSTALL" && ! grep -Fq 'apt-get' "$FILE_INSTALL"
}

# R01AZ6: the last lines of a run name the traps that are in place, so that the owner leaves them out of his backups.
readonly TRAP_WORDS='These files are traps'

trap_text() {
    echo "$TRAP_WORDS: opening one sends an alert. Leave them out of your backups, or each backup sends one:"
    printf '  %s\n' "$@"
    echo 'How, for tar, rsync, restic and borg: deploy/agent-linux/README.md, "Decoy files".'
}

ends_with_traps() {
    [ "$(tail -n "$(($# + 2))" "$HARNESS/last.out")" = "$(trap_text "$@")" ] && [ "$(grep -c "$TRAP_WORDS" "$HARNESS/last.out")" -eq 1 ]
}

no_trap_text() { ! grep -Eq "$TRAP_WORDS|^  /root/|Decoy files" "$HARNESS/last.out"; }

traps_named_when_planted() {
    root_with_home
    install_into_root && ends_with_traps "$DECOY_AWS" "$DECOY_SSH" "$DECOY_KDBX" && ! grep -rqF "$TRAP_WORDS" "$ROOT"
}

traps_named_again_by_a_rerun() {
    traps_named_when_planted && install_into_root && ends_with_traps "$DECOY_AWS" "$DECOY_SSH" "$DECOY_KDBX"
}

traps_leave_out_a_real_file() {
    local path
    for path in "$DECOY_AWS" "$DECOY_SSH" "$DECOY_KDBX"; do
        root_with_home
        install -D -m 0600 /dev/null "$ROOT$path"
        echo mine >"$ROOT$path"
        chmod 0700 "$(dirname "$ROOT$path")"
        install_into_root || return 1
        case "$path" in
        "$DECOY_AWS") ends_with_traps "$DECOY_SSH" "$DECOY_KDBX" || return 1 ;;
        "$DECOY_SSH") ends_with_traps "$DECOY_AWS" "$DECOY_KDBX" || return 1 ;;
        *) ends_with_traps "$DECOY_AWS" "$DECOY_SSH" || return 1 ;;
        esac
    done
}

traps_none_in_place() {
    fresh_root
    install_into_root && no_trap_text && root_with_home && chmod 0770 "$ROOT/root" && install_into_root && no_trap_text
}

traps_only_with_a_bundle() {
    root_with_home
    install_into_root && run_install >"$HARNESS/last.out" 2>&1 && no_trap_text && [ -f "$ROOT$DECOY_AWS" ]
}

traps_switched_off_by_the_owner() {
    root_with_linux_yaml 'exec_probe:\n  enabled: true\n  decoys: []\njournal:\n  enabled: false\n'
    install_into_root && no_trap_text && grep -Fxq '  decoys: []' "$ROOT/etc/ostyr/linux.yaml" && [ "$(grep -c 'decoys' "$ROOT/etc/ostyr/linux.yaml")" -eq 1 ] && [ -f "$ROOT$DECOY_AWS" ]
}

traps_follow_the_owners_list() {
    root_with_linux_yaml 'exec_probe:\n  enabled: true\n  decoys:\n    - /opt/mine\n    - "/root/passwords.kdbx"\n    - /root/.aws/credentials\n'
    mkdir -m 0700 "$ROOT/root/.aws"
    echo mine >"$ROOT$DECOY_AWS"
    install_into_root && ends_with_traps "$DECOY_KDBX" && [ -f "$ROOT$DECOY_SSH" ]
}

# A date of last reading older than the file is moved by any reading, on every mount but noatime: the cat at the end proves that this one tells.
traps_are_not_opened() {
    local path before
    root_with_home
    install_into_root || return 1
    for path in "$DECOY_AWS" "$DECOY_SSH" "$DECOY_KDBX"; do touch -a -d 2001-01-01 "$ROOT$path"; done
    before="$(stat -c '%n %X' "$ROOT$DECOY_AWS" "$ROOT$DECOY_SSH" "$ROOT$DECOY_KDBX")"
    install_into_root && ends_with_traps "$DECOY_AWS" "$DECOY_SSH" "$DECOY_KDBX" &&
        [ "$(stat -c '%n %X' "$ROOT$DECOY_AWS" "$ROOT$DECOY_SSH" "$ROOT$DECOY_KDBX")" = "$before" ] || return 1
    for path in "$DECOY_AWS" "$DECOY_SSH" "$DECOY_KDBX"; do
        cat "$ROOT$path" >/dev/null
        [ "$(stat -c %X "$ROOT$path")" -gt 1000000000 ] || return 1
    done
}

readonly README_FILE="${README_FILE:-$AGENT_DIR/README.md}"
readonly QUICKSTART_FILE="${QUICKSTART_FILE:-$REPO_DIR/docs/quickstart.md}"

decoy_section() { sed -n '/^## Decoy files/,/^## Docker/p' "$README_FILE"; }

# Each backup line of the README, as "<program> <option>": every decoy, by its whole path as that program sees it, and never a name alone.
expected_backup_options() {
    local prefix path
    for prefix in 'tar --exclude=/root/' 'tar --exclude=root/' 'tar --exclude=./' 'rsync --exclude=/root/' 'rsync --exclude=/' 'restic --exclude=/root/' 'borg --exclude=pf:/root/' 'borg --exclude=pf:'; do
        for path in "$DECOY_AWS" "$DECOY_SSH" "$DECOY_KDBX"; do printf '%s%s\n' "$prefix" "${path#/root/}"; done
    done
}

readme_backup_options_hold() {
    local program line options='' lines=()
    mapfile -t lines < <(decoy_section | sed -n 's/^    //p')
    for line in "${lines[@]}"; do
        program="$(grep -oE '\b(tar|rsync|restic|borg) ' <<<"$line" | head -n 1)"
        options+="$(grep -oE -- '--exclude[= ][^ ]+' <<<"$line" | sed "s/^/$program/")"$'\n'
        [ "$program" != 'tar ' ] || [[ $line == 'tar --anchored --exclude='* ]] || return 1
    done
    [ "${#lines[@]}" -eq 8 ] && diff <(printf '%s' "$options") <(expected_backup_options) >"$HARNESS/last.out"
}

# The three commands of the quickstart, run as written in the scratch root (sudo and /root replaced): ours goes, a file with one byte changed stays.
quickstart_removal() {
    grep -E '^ +sudo test ! -L /root/' "$QUICKSTART_FILE" | sed "s|sudo ||g; s|/root/|$ROOT/root/|g" >"$HARNESS/removal.sh"
    [ "$(wc -l <"$HARNESS/removal.sh")" -eq 3 ] || return 1
    bash "$HARNESS/removal.sh" >"$HARNESS/last.out" 2>&1 || true
}

quickstart_removes_what_was_planted() {
    root_with_home
    install_into_root && quickstart_removal && [ ! -e "$ROOT$DECOY_AWS" ] && [ ! -e "$ROOT$DECOY_SSH" ] && [ ! -e "$ROOT$DECOY_KDBX" ]
}

quickstart_keeps_a_changed_file() {
    local path
    root_with_home
    install_into_root || return 1
    for path in "$DECOY_AWS" "$DECOY_SSH" "$DECOY_KDBX"; do printf X | dd of="$ROOT$path" bs=1 seek=20 conv=notrunc status=none; done
    quickstart_removal && [ -f "$ROOT$DECOY_AWS" ] && [ -f "$ROOT$DECOY_SSH" ] && [ -f "$ROOT$DECOY_KDBX" ]
}

readonly COMMAND_TOOL="${COMMAND_TOOL:-$REPO_DIR/target/debug/examples/command_tool}"
readonly RELEASE_DIR="$HARNESS/release"
readonly RELEASE_BUILD_SHA=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
readonly NO_DIGEST=0000000000000000000000000000000000000000000000000000000000000000
readonly RELEASE_PLAIN='printable ASCII or LF'
readonly RELEASE_ONE_ID='does not hold one valid, unquoted id for each key'
readonly RELEASE_ONE_KEY='does not hold one valid, unquoted public_key for each key'
readonly RELEASE_COUNT='does not hold 1 to 16 keys'
readonly RELEASE_ESC=$'\033'

sha_of() {
    sha256sum <"$1" | cut -d' ' -f1
}

release_key() {
    install -d -m 0700 "$RELEASE_DIR"
    [ -s "$RELEASE_DIR/key-$1" ] || openssl genpkey -algorithm ed25519 | openssl pkey -pubout -outform DER | tail -c 32 | base64 -w0 >"$RELEASE_DIR/key-$1"
    cat "$RELEASE_DIR/key-$1"
}

release_entry() {
    printf '  - id: %s\n    public_key: %s\n    not_before: 1700000000\n    not_after: 4000000000\n    revoked: false\n' "$1" "$2"
}

release_text() {
    local i
    printf 'keys:\n'
    for ((i = 1; i <= $1; i++)); do release_entry "key-$i" "$(release_key "$i")"; done
}

release_file() {
    install -d -m 0700 "$RELEASE_DIR"
    RELEASE_FILE="$RELEASE_DIR/release-keys.yaml"
    rm -rf "$RELEASE_FILE"
    cat >"$RELEASE_FILE"
    chmod 0600 "$RELEASE_FILE"
}

release_run() {
    local digest="$1"
    shift
    run_fast --release-keys "$RELEASE_FILE" --release-keys-digest "$digest" "${@:-$STAGE}" "$GOOD" "$(digest_of "$GOOD")"
}

release_installed() {
    local placed="$ROOT/etc/ostyr/release-keys.yaml"
    [ "$(stat -c '%u:%g %a %h %F' "$placed")" = '0:0 600 1 regular file' ] && cmp -s "$RELEASE_FILE" "$placed" &&
        grep -Fxq "release keys: $placed SHA-256 $(sha_of "$RELEASE_FILE"), key ids: $1" "$HARNESS/last.out"
}

release_first_install() {
    release_file < <(release_text 2)
    prepare_running 'no\n'
    release_run "$(sha_of "$RELEASE_FILE")" && release_installed 'key-1 key-2' && agent_yaml_holds
}

release_rerun_adds_the_file() {
    release_file < <(release_text 1)
    prepare_running 'no\n'
    install_as bundle && [ ! -e "$ROOT/etc/ostyr/release-keys.yaml" ] && release_run "$(sha_of "$RELEASE_FILE")" && release_installed key-1
}

release_rerun_keeps_the_inode() {
    local before
    release_first_install || return 1
    set_dates_back
    before="$(file_state)"
    release_run "$(sha_of "$RELEASE_FILE")" && [ "$before" = "$(file_state)" ] && release_installed 'key-1 key-2'
}

release_open_mode_is_closed() {
    release_first_install || return 1
    chmod 0644 "$ROOT/etc/ostyr/release-keys.yaml"
    release_run "$(sha_of "$RELEASE_FILE")" && release_installed 'key-1 key-2'
}

release_absent_without_the_option() {
    prepare_running 'no\n'
    install_as bundle && [ ! -e "$ROOT/etc/ostyr/release-keys.yaml" ] && ! grep -Fiq release "$HARNESS/last.out" &&
        mkfifo -m 0622 "$ROOT/etc/ostyr/release-keys.yaml" && install_as bundle && [ -p "$ROOT/etc/ostyr/release-keys.yaml" ] && ! grep -Fiq release "$HARNESS/last.out"
}

release_passes_with() {
    release_file < <(release_text 1)
    prepare_running 'yes\n'
    run_fast "${@:2}" --release-keys "$RELEASE_FILE" --release-keys-digest "$(sha_of "$RELEASE_FILE")" "$STAGE" "$GOOD" "$(digest_of "$GOOD")" && release_installed key-1 && grep -Fq "$1" "$HARNESS/last.out"
}

release_before_remote_desktop() {
    release_file < <(release_text 1)
    prepare_running 'no\n'
    ! run_fast --release-keys "$RELEASE_FILE" --release-keys-digest "$(sha_of "$RELEASE_FILE")" --with-remote-desktop b nohost r k "$STAGE" "$GOOD" "$(digest_of "$GOOD")" &&
        grep -Fq 'the rendezvous server is not' "$HARNESS/last.out" && nothing_written
}

release_usage() {
    local needle="$1"
    shift
    prepare_running 'no\n'
    ! run_fast "$@" && grep -Fq -- "$needle" "$HARNESS/last.out" && nothing_written && [ ! -e "$WORK" ] && [ ! -e "$STUB_DIR/calls" ]
}

release_refused() {
    local needle="$1" digest="${2:-}" status=0
    [ -n "$digest" ] || digest="$(sha_of "$RELEASE_FILE")"
    prepare_running 'no\n'
    release_run "$digest" || status=$?
    [ "$status" -eq 1 ] && grep -Fq -- "$needle" "$HARNESS/last.out" && nothing_written && never_called 'stop ' && never_called kill && never_called daemon-reload &&
        ! grep -Fq ZZMARK "$HARNESS/last.out"
}

release_content_refused() {
    release_file < <(printf '%b' "$2")
    release_refused "$1"
}

release_line_refused() {
    release_file < <(release_text 1; printf '    note: ZZMARK%bx\n' "$2")
    release_refused "$1"
}

release_text_refused() {
    release_file < <("${@:2}")
    release_refused "$1"
}

release_path_refused() {
    local needle="$1" digest
    release_file < <(release_text 1)
    digest="$(sha_of "$RELEASE_FILE")"
    "$2" "$RELEASE_FILE"
    release_refused "$needle" "$digest"
}

path_link() { mv "$1" "$RELEASE_DIR/target"; ln -s "$RELEASE_DIR/target" "$1"; }
path_hard_link() { rm -f "$RELEASE_DIR/second"; ln "$1" "$RELEASE_DIR/second"; }
path_foreign() { chown 1000:1000 "$1"; }
path_group() { chmod 0620 "$1"; }
path_other() { chmod 0602 "$1"; }
path_fifo() { rm "$1"; mkfifo -m 0600 "$1"; }
path_device() { rm "$1"; mknod -m 0600 "$1" c 1 3; }
path_directory() { rm "$1"; mkdir -m 0700 "$1"; }
path_missing() { rm "$1"; }

release_open_parent_refused() {
    local parent="$HARNESS/release-open"
    release_file < <(release_text 1)
    install -d "$parent"
    chmod 0770 "$parent"
    cp "$RELEASE_FILE" "$parent/keys.yaml"
    RELEASE_FILE="$parent/keys.yaml"
    release_refused 'is group- or other-writable (mode 770)'
}

wrong_digest_refused() {
    release_file < <(release_text 1)
    release_refused 'the release keys file does not match the digest given' "$NO_DIGEST"
}

release_padded_text() {
    release_text 1
    head -c $(($1 - $(release_text 1 | wc -c))) /dev/zero | tr '\0' '\n'
}

release_flat_text() {
    release_text "$1" | sed "s/^  -/$2-/; s/^    /$2  /"
}

entry_with() {
    printf 'keys:\n'
    release_entry "$1" "${2:-$(release_key 1)}"
}

base64_of_bytes() { head -c "$1" /dev/zero | tr '\0' 'k' | base64 -w0; }

not_canonical_key() {
    local key
    key="$(base64_of_bytes 32)"
    printf '%sF=' "${key:0:42}"
}

with_quoted_line() {
    release_text 1
    printf '    %s: "x"\n' "$1"
}

without_line() { release_text 1 | grep -v "$1"; }

with_two_ids() {
    release_text 1
    printf '    id: key-2\n'
}

cut_after() {
    local line="$1" insert="$2" back="${3:-0}" cut="$HARNESS/install-cut.sh" found
    found="$(grep -nxF -- "$line" "$FAST_INSTALL" | cut -d: -f1)"
    [[ $found =~ ^[0-9]+$ ]] || return 1
    found=$((found - back))
    { head -n "$found" "$FAST_INSTALL"; printf '%s\n' "$insert"; tail -n +$((found + 1)) "$FAST_INSTALL"; } >"$cut"
    cp "$cut" "$FAST_INSTALL"
}

readonly PATH_CHECK='    refuse_untrusted_input_file "$RELEASE_LABEL" "$RELEASE_FILE_ARG" "$RELEASE_MAX_BYTES"'
readonly PATH_COPY='    "$RD_HEAD" -c $((RELEASE_MAX_BYTES + 1)) "$(realpath "$RELEASE_FILE_ARG")" >"$copy"'
readonly PLACED_LINE='    place_file "$BUNDLE_COPY/render/$RELEASE_NAME" "$installed" 600'

release_swapped_after_the_check() {
    local needle="$1" digest status=0
    release_file < <(release_text 1)
    digest="$(sha_of "$RELEASE_FILE")"
    prepare_running 'no\n'
    if [ "$2" = big ]; then truncate -s 8M "$STUB_DIR/swap"; else release_text 2 >"$STUB_DIR/swap"; fi
    cut_after "$PATH_CHECK" '    cat "$STUB_STATE/swap" >"$RELEASE_FILE_ARG"' || return 1
    release_run "$digest" || status=$?
    [ "$status" -eq 1 ] && grep -Fq -- "$needle" "$HARNESS/last.out" && nothing_written && never_called 'stop '
}

release_copy_is_capped() {
    local digest
    release_file < <(release_text 1)
    digest="$(sha_of "$RELEASE_FILE")"
    prepare_running 'no\n'
    truncate -s 8M "$STUB_DIR/swap"
    cut_after "$PATH_CHECK" '    cat "$STUB_STATE/swap" >"$RELEASE_FILE_ARG"' && cut_after '    check_release_text "$copy"' '    stat -c "copied %s bytes" "$copy"' 1 || return 1
    ! release_run "$digest" && grep -Fxq 'copied 16385 bytes' "$HARNESS/last.out"
}

release_path_unread_after_the_copy() {
    local digest
    release_file < <(release_text 1)
    digest="$(sha_of "$RELEASE_FILE")"
    prepare_running 'no\n'
    cp "$RELEASE_FILE" "$STUB_DIR/original"
    cut_after "$PATH_COPY" '    echo garbage >"$RELEASE_FILE_ARG"' || return 1
    release_run "$digest" && cmp -s "$STUB_DIR/original" "$ROOT/etc/ostyr/release-keys.yaml"
}

release_prints_the_placed_file() {
    local placed
    release_file < <(release_text 1)
    prepare_running 'no\n'
    placed="$ROOT/etc/ostyr/release-keys.yaml"
    cut_after "$PLACED_LINE" '    printf "  - id: late-1\n  - id: -late\n" >>"$installed"' || return 1
    release_run "$(sha_of "$RELEASE_FILE")" && ! cmp -s "$RELEASE_FILE" "$placed" && grep -Fxq "release keys: $placed SHA-256 $(sha_of "$placed"), key ids: key-1 late-1" "$HARNESS/last.out"
}

release_placed_under_both_locks() {
    release_file < <(release_text 1)
    prepare_running 'yes\n'
    plant_update good
    cut_after "$PLACED_LINE" '    for held in "$LOCK_FILE" "$DEST$UPDATE_DIR/lock"; do if /usr/bin/flock -n "$held" true; then echo "lock free"; else echo "lock held"; fi; done' || return 1
    release_run "$(sha_of "$RELEASE_FILE")" && [ "$(grep -Fxc 'lock held' "$HARNESS/last.out")" -eq 2 ] && ! grep -Fxq 'lock free' "$HARNESS/last.out"
}

release_placed_after_the_command_keys() {
    [ "$(grep -A1 -Fx '    place_keys' "$FILE_INSTALL" | tail -n 1)" = '    if [ "$RELEASE_ENABLED" -eq 1 ]; then place_release_keys; fi' ]
}

existing_release_refused() {
    local needle="$1" installed before status=0
    prepare_running 'no\n'
    install_as bundle || return 1
    installed="$ROOT/etc/ostyr/release-keys.yaml"
    "${@:2}" "$installed" || return 1
    release_file < <(release_text 1)
    make_second_stage
    find "$ROOT/etc" "$ROOT/usr" "$ROOT/var" -exec touch -h -d @1600000000 {} +
    : >"$STUB_DIR/calls"
    before="$(tree_state)"
    (ulimit -f 4096; run_fast --release-keys "$RELEASE_FILE" --release-keys-digest "$(sha_of "$RELEASE_FILE")" "$SECOND_STAGE" "$GOOD" "$(digest_of "$GOOD")") || status=$?
    [ "$status" -eq 1 ] && [ "$before" = "$(tree_state)" ] && grep -Fq -- "$needle" "$HARNESS/last.out" && ! grep -Eq '^(stop|kill|start|enable|daemon-reload)' "$STUB_DIR/calls"
}

place_other() { release_entry other-1 "$(release_key 3)" >"$1" && chmod 0600 "$1"; }
place_same() { release_text 1 >"$1" && chmod 0600 "$1"; }
place_link() { place_same "$RELEASE_DIR/linked"; ln -s "$RELEASE_DIR/linked" "$1"; }
place_group() { place_same "$1"; chmod 0620 "$1"; }
place_foreign() { place_same "$1"; chown 1000:1000 "$1"; }
place_two_links() { place_same "$1"; rm -f "$RELEASE_DIR/second"; ln "$1" "$RELEASE_DIR/second"; }
place_fifo() { mkfifo -m 0600 "$1"; }
place_hostile() { printf '  - id: %s[31mred\n  - id: -bad\n  - id: "quoted"\n\0\n  - id: good-1\n  - id: x;reboot\n' "$RELEASE_ESC" >"$1"; }
place_many() { seq -f '  - id: many-%g' 19 >"$1"; }
place_huge() { { place_other /dev/stdout 2>/dev/null; } >"$1"; truncate -s 8M "$1"; }
place_empty() { : >"$1"; }

different_release_file_is_refused() {
    existing_release_refused 'nothing was changed: review it, run rm' place_other && grep -Fq "is another release keys file (SHA-256 $(sha_of "$ROOT/etc/ostyr/release-keys.yaml"), key ids: other-1)" "$HARNESS/last.out" &&
        grep -Fq "run rm $ROOT/etc/ostyr/release-keys.yaml, then run the same command again" "$HARNESS/last.out" && ! grep -Fq "$(release_key 3)" "$HARNESS/last.out"
}

hostile_release_file_is_never_printed() {
    existing_release_refused 'key ids: good-1)' place_hostile && ! grep -Fq -e "$RELEASE_ESC" -e red -e quoted -e bad -e reboot "$HARNESS/last.out"
}

release_replaced_after_rm() {
    different_release_file_is_refused && rm "$ROOT/etc/ostyr/release-keys.yaml" && release_run "$(sha_of "$RELEASE_FILE")" "$SECOND_STAGE" && release_installed key-1
}

older_command_keys_come_first() {
    install_issued_keys < <(recovered_keys_text) || return 1
    release_file < <("$1" 1)
    make_second_bundle "$HARNESS/bundle-order" "$(keys_text)"
    local before
    before="$(tree_state)"
    ! run_fast --release-keys "$RELEASE_FILE" --release-keys-digest "$(sha_of "$RELEASE_FILE")" "$SECOND_STAGE" "$HARNESS/bundle-order" "$(digest_of "$HARNESS/bundle-order")" &&
        grep -Fq 'is not newer than the installed one' "$HARNESS/last.out" && [ "$before" = "$(tree_state)" ] && [ ! -e "$ROOT/etc/ostyr/release-keys.yaml" ]
}

readme_recipe() {
    sed -n '/^### Make the keys /,/^### The file$/s/^    //p' "$AGENT_DIR/README.md"
}

run_recipe() {
    [ -x "$COMMAND_TOOL" ] || { echo "no $COMMAND_TOOL: run cargo build --locked -p agent-command --example command_tool" >"$HARNESS/last.out"; return 1; }
    rm -rf "$HARNESS/recipe"
    mkdir -m 0700 "$HARNESS/recipe"
    ln -s "$COMMAND_TOOL" "$HARNESS/recipe/command_tool"
    { echo 'set -euo pipefail'; readme_recipe; } >"$HARNESS/recipe.sh"
    (cd "$HARNESS/recipe" && PATH="$HARNESS/recipe:$PATH" bash "$HARNESS/recipe.sh") >"$HARNESS/last.out" 2>&1
}

agent_accepts() {
    local signature
    signature="$("$COMMAND_TOOL" release-sign "$HARNESS/recipe/release.seed" linux 9.8.7 "$RELEASE_BUILD_SHA" 4096)" &&
        [ "$("$COMMAND_TOOL" release-verify "$1" linux 9.8.7 "$RELEASE_BUILD_SHA" 4096 "$signature" 2>>"$HARNESS/last.out")" = 'accepted owner-2026' ]
}

recipe_reaches_the_agent() {
    local seed
    run_recipe || return 1
    [ "$(sed -n 1p "$HARNESS/last.out")" = 'new ledger release.seed.signed: if you signed releases before, stop, copy the old .signed file here and run again' ] &&
        [ "$(sed -n 2p "$HARNESS/last.out")" = 'accepted owner-2026' ] && [ "$(sed -n 3p "$HARNESS/last.out")" = "$(sha_of "$HARNESS/recipe/release-keys.yaml")  release-keys.yaml" ] &&
        [ "$(wc -l <"$HARNESS/last.out")" -eq 3 ] && [ ! -e "$HARNESS/recipe/keygen.out" ] && [ "$(stat -c '%a %s' "$HARNESS/recipe/release.seed")" = '600 65' ] || return 1
    seed="$(cat "$HARNESS/recipe/release.seed")"
    release_file <"$HARNESS/recipe/release-keys.yaml"
    prepare_running 'no\n'
    release_run "$(sha_of "$RELEASE_FILE")" && release_installed owner-2026 && ! grep -Fq "$seed" "$HARNESS/last.out" && agent_accepts "$ROOT/etc/ostyr/release-keys.yaml"
}

recipe_text() { cat "$HARNESS/recipe/release-keys.yaml"; }
recipe_and_others() { recipe_text; release_text 15 | sed 1d; }
recipe_padded() { recipe_text; head -c $((16384 - $(recipe_text | wc -c))) /dev/zero | tr '\0' '\n'; }
recipe_flat() { recipe_text | sed 's/^  //'; }
recipe_deep() { recipe_text | sed 's/^  /        /'; }
recipe_dash_alone() { recipe_text | sed 's/^  - id/  -\n    id/'; }
recipe_dash_wide() { recipe_text | sed 's/^    /      /; s/^  - id/  -   id/'; }
recipe_two_spaces() { recipe_text | sed 's/: /:  /'; }
recipe_trailing_space() { recipe_text | sed 's/$/ /'; }
recipe_long_id() { recipe_text; printf '  - id: %s\n    public_key: %s\n    not_before: 1\n    not_after: 2\n' "$(printf 'a%.0s' $(seq 64))" "$(release_key 1)"; }

both_accept() {
    [ -e "$HARNESS/recipe/release-keys.yaml" ] || run_recipe || return 1
    release_file < <("$@")
    prepare_running 'no\n'
    release_run "$(sha_of "$RELEASE_FILE")" && cmp -s "$RELEASE_FILE" "$ROOT/etc/ostyr/release-keys.yaml" && agent_accepts "$ROOT/etc/ostyr/release-keys.yaml"
}

readonly OLD_KEYS_BACK='the old keys are in place again and are still obeyed'
readonly KEYS_WAITING='the new keys are in place: waiting for the agent to take them, two minutes at most'
readonly KEYS_TAKEN='command keys replaced: the agent took the new keys (this does not say that the host is connected)'
readonly NOT_INSTALLED='the certificate and the private key of the bundle were not installed: delete the bundle, and revoke its serial if it was lost'
readonly NEW_BUNDLE="$HARNESS/bundle-replace"
readonly NEWEST_BUNDLE="$HARNESS/bundle-replace-newest"
readonly REPLACE_CUT="$HARNESS/install-replace-cut.sh"
readonly PREVIOUS_NAME=command-keys.previous

newest_keys_text() {
    keys_text "${KEY_TWO//2/8}" 1700000002 1800000000 "$ROUTINE_SCOPE" 1700000002 1700000002 "${KEY_TWO//2/9}" "${KEY_TWO//2/a}"
}

text_digest() {
    sha256sum | cut -d' ' -f1
}

write_agent_tick() {
    cat >"$AGENT_TICK" <<'TICK'
#!/bin/bash
state="$STUB_STATE"
audit="$AGENT_INSTALL_ROOT/var/lib/ostyr-agent/channel-audit.log"
echo "tick $1" >>"$state/ticks"
ticks="$(wc -l <"$state/ticks")"
if [ "$ticks" -gt 400 ]; then kill -9 "$PPID"; exit 1; fi
if [ -e "$state/silent" ] || [ $((ticks % $(cat "$state/cycle"))) -ne 0 ]; then exit 0; fi
digest="$(sha256sum <"$AGENT_INSTALL_ROOT/etc/ostyr/command-keys.yaml" | cut -d' ' -f1)"
line=1
if grep -Fxq "$digest" "$state/refused"; then line=2; fi
if [ "$(cat "$state/told")" != "$digest $line" ]; then
    sed -n "${line}s/DIGEST/$digest/p" "$state/records" >>"$audit"
    echo "$digest $line" >"$state/told"
fi
TICK
    chmod 0755 "$AGENT_TICK"
    cat >"$STUB_DIR/records" <<'RECORDS'
{"timestamp":"2026-12-26T23:42:09.919275156Z","actor_kind":"system","actor_id":"channel_agent","tenant":"default","module":"channel_agent","action":"config.reload","target":"/etc/ostyr/command-keys.yaml","outcome":"success","request_id":"c8c90ab4-78b3-4589-97f8-b68204a45cfd","justification":null,"parameters":{"changed_files":"[]","changed_settings":"[\"keys.policy-1\",\"keys.routine-1\",\"keys.update-1\"]","diff":"--- a/keys.policy-1\n+++ b/keys.policy-1\n@@ -1 +1 @@\n-class=sensitive not_before=1798328079 not_after=1869608077 revoked=false actions=change_policy public_key=20f1fe14239eb098db0dd4a119b648522a77e0898ce1cabb2981b3b17f736162\n\\ No newline at end of file\n+class=sensitive not_before=1798328080 not_after=1869608077 revoked=false actions=change_policy public_key=b4c6f27ff23c2dc43f72712bdaf9164033bab30091d2a1d1db07bf525b56a40a\n\\ No newline at end of file\n--- a/keys.routine-1\n+++ b/keys.routine-1\n@@ -1 +1 @@\n-class=routine not_before=1798328079 not_after=1869608077 revoked=false actions=collect_status,ping public_key=a6e5b9ad6b21d427ecae35e38fcb0b984e0031d8b241979ab7819f7433f2346e\n\\ No newline at end of file\n+class=routine not_before=1798328080 not_after=1869608077 revoked=false actions=collect_status,ping public_key=83b51d0dfb1c36fecbb57d0c15d1c7d41e747a000c79a7834bcd064e67cc49b2\n\\ No newline at end of file\n--- a/keys.update-1\n+++ b/keys.update-1\n@@ -1 +1 @@\n-class=sensitive not_before=1798328079 not_after=1869608077 revoked=false actions=update public_key=242ad216bd8edfe53a46ce121f42c6b81eb4668bd6db873ce6afe09b9bd59168\n\\ No newline at end of file\n+class=sensitive not_before=1798328080 not_after=1869608077 revoked=false actions=update public_key=5278d1e80e2e5eb181e48c33a780c10c5e8bce729eaff43a13fc23d15d16ce08\n\\ No newline at end of file\n","diff_sha256":"dbf50588c33829019bcda6d87e29acf75a6f9ea2fca63ffe4374a8dba702e190","file_sha256":"DIGEST","origin":"keys-reload/watch","result":"applied"},"previous_hash":"79618dcc4851b874745253b7d4a3091930b2bdc29b3c1e0cb1e2412361a4b92f","hash":"e7fbdcdccabfe8d45500e7e353af3ae9d43a6a9a0995754a2e26990120f1b06a"}
{"timestamp":"2026-12-26T23:38:37.138173911Z","actor_kind":"system","actor_id":"channel_agent","tenant":"default","module":"channel_agent","action":"config.reload","target":"/etc/ostyr/command-keys.yaml","outcome":"denied","request_id":"35a68803-e73d-4a6c-8ba9-615302b02c26","justification":null,"parameters":{"file_sha256":"DIGEST","origin":"keys-reload/watch","reason":"/etc/ostyr/command-keys.yaml:0:0: at `.`: key `routine-1`: weak public key (small order)","result":"refused"},"previous_hash":"e628cb2582457e135d6bf0bba39424fd9103439bfb1d6eabc498626451f58b87","hash":"e569458b56d10aef495f34f603bb84c44853e2d16164b68ac6e960966395a231"}
RECORDS
}

agent_says() {
    local digest="$1" line="$2"
    sed -n "${line}s/DIGEST/$digest/p" "$STUB_DIR/records" >>"$ROOT/var/lib/ostyr-agent/channel-audit.log"
    echo "$digest $line" >"$STUB_DIR/told"
}

make_keys_bundle() {
    make_bundle "$1"
    cat >"$1/command-keys.yaml"
    chmod 0644 "$1/command-keys.yaml"
}

# An agent that runs with the keys of the text on stdin (`keys: []` leaves no marker), and a newer bundle for it.
prepare_replace() {
    install_issued_keys || return 1
    if [ "$(cat "$ROOT/etc/ostyr/command-keys.yaml")" = 'keys: []' ]; then rm "$ROOT/etc/ostyr/$MARKER_NAME"; fi
    write_agent_tick
    echo 3 >"$STUB_DIR/cycle"
    : >"$STUB_DIR/refused"
    : >"$STUB_DIR/ticks"
    : >"$STUB_DIR/journal"
    write_journalctl
    agent_says "$(text_digest <"$ROOT/etc/ostyr/command-keys.yaml")" 1
    make_keys_bundle "$NEW_BUNDLE" < <(recovered_keys_text)
    make_keys_bundle "$NEWEST_BUNDLE" < <(newest_keys_text)
}

run_replace() {
    run_fast --replace-keys "$1" "$(digest_of "$1")"
}

# Everything but the three key files, the audit and the times of their directories.
rest_state() {
    tree_state | grep -v -e '/etc/ostyr/command-keys\.' -e '/channel-audit\.log' -e '/etc/ostyr d ' -e '/ostyr-agent d '
}

keys_state() {
    stat -c '%n %i %Y %a %U:%G' "$ROOT/etc/ostyr/"command-keys.*
    cat "$ROOT/etc/ostyr/"command-keys.*
}

never_touched_the_unit() {
    ! grep -Eq '^(stop|kill|start|enable|daemon-reload|sleep|restart|reload)' "$STUB_DIR/calls"
}

waits_are() {
    [ "$(wc -l <"$STUB_DIR/ticks")" -eq "$1" ] && [ -z "$(grep -vFx 'tick 2' "$STUB_DIR/ticks")" ]
}

nothing_left() {
    [ -z "$(find "$ROOT/etc/ostyr" -name '.*' -o -name "$PREVIOUS_NAME")" ] && only_the_lock_is_left
}

new_keys_hold() {
    installed_keys_are "$1" && marker_is_digest_of "$1" && nothing_left
}

replace_succeeds() {
    local before
    prepare_replace < <(printf '%s\n' "$1") || return 1
    before="$(rest_state)"
    run_replace "$NEW_BUNDLE" && new_keys_hold "$(recovered_keys_text)" && [ "$before" = "$(rest_state)" ] && never_touched_the_unit && waits_are 3 &&
        [ "$(stat -c '%a %U:%G' "$ROOT/etc/ostyr/command-keys.yaml")" = '644 root:root' ] &&
        [ "$(cat "$HARNESS/last.out")" = "$KEYS_WAITING
$KEYS_TAKEN, /etc/ostyr/command-keys.yaml SHA-256 $(recovered_keys_text | text_digest)
$NOT_INSTALLED" ]
}

replace_usage() {
    prepare_stub 'yes\n' always '' "$GOOD_EXE"
    without_sleep
    ! run_fast "$@" && grep -Fq 'usage: install.sh' "$HARNESS/last.out" && nothing_written && [ ! -e "$STUB_DIR/calls" ] && [ ! -e "$WORK" ]
}

# `plant` changes the prepared machine; the run is refused by the needle before any write.
replace_refused() {
    local needle="$1" bundle="$2" before
    shift 2
    prepare_replace < <(keys_text) || return 1
    "$@" || return 1
    before="$(tree_state)"
    ! run_replace "$bundle" && [ "$before" = "$(tree_state)" ] && grep -Fq -- "$needle" "$HARNESS/last.out" && grep -Fq 'nothing was changed' <(tail -n 1 "$HARNESS/last.out"; echo "${NO_SUFFIX:-}") &&
        ! grep -Eq '[0-9a-f]{64}' "$HARNESS/last.out" && never_touched_the_unit && waits_are 0
}

plant_nothing() { :; }
plant_stopped() { rm "$STUB_DIR/active"; }
plant_edited() { keys_text "$KEY_TWO" >"$ROOT/etc/ostyr/command-keys.yaml"; }
plant_no_keys() { rm "$ROOT/etc/ostyr/command-keys.yaml"; }
plant_no_agent() { rm "$ROOT/etc/ostyr/agent.yaml"; }
plant_spaced_tenant() { sed -i 's/^tenant: .*$/tenant:  "acme"/' "$ROOT/etc/ostyr/agent.yaml"; }
plant_second_tenant() { printf 'tenant: "b"\n' >>"$ROOT/etc/ostyr/agent.yaml"; }
plant_waiting_update() { mkdir -m 0700 "$ROOT/var/lib/ostyr-agent/source/update" && : >"$ROOT/var/lib/ostyr-agent/source/update/pending"; }
plant_open_etc() { chmod 0775 "$ROOT/etc"; }
plant_open_config() { chmod 0775 "$ROOT/etc/ostyr"; }
plant_keys_link() { plant_keys_symlink "$ROOT/etc/ostyr"; }
plant_bad_marker() { plant_marker_garbage "$ROOT/etc/ostyr/$MARKER_NAME"; }
plant_newest() { newest_keys_text >"$ROOT/etc/ostyr/command-keys.yaml" && newest_keys_text | text_digest >"$ROOT/etc/ostyr/$MARKER_NAME"; }

other_agent_refused() {
    local field="$1" tenant="$2" agent="$3"
    issue other-agent.crt agent.key "URI:urn:ostyr:agent:$tenant:$agent"
    make_keys_bundle "$HARNESS/bundle-other-agent" < <(recovered_keys_text)
    cp "$PKI/other-agent.crt" "$HARNESS/bundle-other-agent/agent.crt"
    printf 'server: %s\nserver_name: gateway\ntenant: %s\nagent_id: %s\n' "$SERVER" "$tenant" "$agent" >"$HARNESS/bundle-other-agent/enrol.yaml"
    replace_refused "the bundle was made for another agent: its $field is not the one of the installed agent.yaml" "$HARNESS/bundle-other-agent" plant_nothing
}

replace_with_shell_yaml() {
    prepare_replace < <(keys_text) || return 1
    : >"$ROOT/etc/ostyr/shell.yaml"
    run_replace "$NEW_BUNDLE" && new_keys_hold "$(recovered_keys_text)"
}

replace_busy() {
    local lock="$1" needle="$2" held status=0
    prepare_replace < <(keys_text) || return 1
    if [ "$lock" = update ]; then mkdir -m 0700 "$ROOT/var/lib/ostyr-agent/source/update" && (umask 077 && : >"$ROOT/var/lib/ostyr-agent/source/update/lock") && lock="$ROOT/var/lib/ostyr-agent/source/update/lock"; else lock="$WORK/lock"; fi
    exec {held}<"$lock"
    /usr/bin/flock -n "$held" || return 1
    run_replace "$NEW_BUNDLE" || status=$?
    exec {held}<&-
    [ "$status" -eq 1 ] && grep -Fq "$needle" "$HARNESS/last.out" && installed_keys_are "$(keys_text)" && waits_are 0 && run_replace "$NEW_BUNDLE"
}

# The agent's answer, then the old file with its marker, its mode and its owner; a full install succeeds after it.
replace_put_back() {
    local text="$1" waits="$2" mode="$3"
    shift 3
    prepare_replace < <(keys_text) || return 1
    chmod "$mode" "$ROOT/etc/ostyr/command-keys.yaml"
    "$@" || return 1
    ! run_replace "$NEW_BUNDLE" && installed_keys_are "$(keys_text)" && marker_is_digest_of "$(keys_text)" && nothing_left && waits_are "$waits" && never_touched_the_unit &&
        [ "$(stat -c '%a %U:%G' "$ROOT/etc/ostyr/command-keys.yaml")" = "$mode root:root" ] && [ "$(cat "$HARNESS/last.out")" = "$KEYS_WAITING
agent-linux-install: $text; $OLD_KEYS_BACK" ] &&
        run_fast "$STAGE" "$NEW_BUNDLE" "$(digest_of "$NEW_BUNDLE")" && new_keys_hold "$(recovered_keys_text)"
}

readonly REFUSED_TEXT='the agent refused the new keys (reason in channel-audit.log): issue a new bundle'
readonly NO_PROOF_TEXT='no proof that the agent took the new keys: its program is older than this script (update it first), or it could not read or write its files (see journalctl -u ostyr-agent-linux)'

new_digest() { recovered_keys_text | text_digest; }
agent_refuses_new() { new_digest >"$STUB_DIR/refused"; }
agent_is_silent() { : >"$STUB_DIR/silent"; }
agent_without_audit() { agent_is_silent && rm "$ROOT/var/lib/ostyr-agent/channel-audit.log"; }
agent_applied_then_refused() { agent_is_silent && agent_says "$(new_digest)" 1 && agent_says "$(new_digest)" 2; }
agent_order_with_the_words() {
    agent_is_silent && printf '{"action":"command.refused","parameters":{"reason":"x \\"file_sha256\\":\\"%s\\",\\"result\\":\\"applied\\""},"hash":"0"}\n' "$(new_digest)" >>"$ROOT/var/lib/ostyr-agent/channel-audit.log"
}
agent_half_a_line() { agent_is_silent && agent_says "$(new_digest)" 1 && truncate -s -1 "$ROOT/var/lib/ostyr-agent/channel-audit.log"; }
agent_far_record() { agent_is_silent && agent_says "$(new_digest)" 1 && { yes '{"action":"filler"}' || true; } | head -c 1048580 >>"$ROOT/var/lib/ostyr-agent/channel-audit.log"; }
agent_audit_link() { agent_is_silent && agent_says "$(new_digest)" 1 && mv "$ROOT/var/lib/ostyr-agent/channel-audit.log" "$HARNESS/audit-target" && ln -s "$HARNESS/audit-target" "$ROOT/var/lib/ostyr-agent/channel-audit.log"; }

replace_reads_near_record() {
    prepare_replace < <(keys_text) || return 1
    agent_is_silent
    printf '\n\0\377 raw bytes\n' >>"$ROOT/var/lib/ostyr-agent/channel-audit.log"
    agent_says "$(new_digest)" 1
    { yes '{"action":"filler"}' || true; } | head -c 1000000 >>"$ROOT/var/lib/ostyr-agent/channel-audit.log"
    printf '\n\0\377 raw bytes\n' >>"$ROOT/var/lib/ostyr-agent/channel-audit.log"
    run_replace "$NEW_BUNDLE" && waits_are 0 && new_keys_hold "$(recovered_keys_text)"
}

replace_proof_on_the_last_read() {
    prepare_replace < <(keys_text) || return 1
    echo 59 >"$STUB_DIR/cycle"
    run_replace "$NEW_BUNDLE" && waits_are 59 && new_keys_hold "$(recovered_keys_text)"
}

replace_file_changed_meanwhile() {
    prepare_replace < <(keys_text) || return 1
    sed -i '$a if [ "$(wc -l <"$state/ticks")" -eq 3 ]; then echo "keys: []" >"$AGENT_INSTALL_ROOT/etc/ostyr/command-keys.yaml"; fi' "$AGENT_TICK"
    ! run_replace "$NEW_BUNDLE" && grep -Fq 'the agent took the new keys but the file is no longer the one that was placed' "$HARNESS/last.out" && new_keys_hold "$(keys_text)"
}

replace_put_back_fails() {
    local failing="$HARNESS/install-no-put-back.sh"
    prepare_replace < <(keys_text) || return 1
    agent_is_silent
    sed 's#^    mv -fT "$DEST$CONFIG_DIR/$KEYS_PREVIOUS_NAME"#    false "$DEST$CONFIG_DIR/$KEYS_PREVIOUS_NAME"#' "$FAST_INSTALL" >"$failing"
    chmod 0755 "$failing"
    ! cmp -s "$failing" "$FAST_INSTALL" || return 1
    ! FAST_INSTALL_NOW="$failing" run_cut "$NEW_BUNDLE" && grep -Fq 'the old command-keys.yaml could not be put back: the NEW file is still in place, the old keys are in '"$ROOT/etc/ostyr/$PREVIOUS_NAME"', run the same command again' "$HARNESS/last.out" &&
        ! grep -Fq "$OLD_KEYS_BACK" "$HARNESS/last.out" && installed_keys_are "$(recovered_keys_text)" && marker_is_digest_of "$(keys_text)" && cmp -s "$ROOT/etc/ostyr/$PREVIOUS_NAME" <(keys_text)
}

same_bundle_again() {
    local before
    prepare_replace < <(keys_text) || return 1
    run_replace "$NEW_BUNDLE" || return 1
    find "$ROOT/etc/ostyr" -exec touch -h -d @1600000000 {} +
    : >"$STUB_DIR/ticks"
    : >"$STUB_DIR/calls"
    if [ "$1" = silent ]; then
        agent_is_silent
        rm "$ROOT/var/lib/ostyr-agent/channel-audit.log"
        before="$(keys_state; rest_state)"
        ! run_replace "$NEW_BUNDLE" && waits_are 59 && grep -Fq 'the command keys are in place, but the agent has not said that it uses them: restart it (systemctl kill ' "$HARNESS/last.out"
    elif [ "$1" = refused ]; then
        agent_says "$(new_digest)" 2
        before="$(keys_state; rest_state)"
        ! run_replace "$NEW_BUNDLE" && waits_are 0 && grep -Fq 'the agent refuses the installed keys (reason in channel-audit.log): issue a new bundle, nothing was changed' "$HARNESS/last.out"
    elif [ "$1" = deaf ]; then
        journal_holds "$AFTER_THE_RECORD" "$2"
        before="$(keys_state; rest_state)"
        ! run_replace "$NEW_BUNDLE" && waits_are 0 && grep -Fq 'the running agent refuses the installed keys and sends nothing' "$HARNESS/last.out" && grep -Fq 'nothing was changed' "$HARNESS/last.out"
    elif [ "$1" = unread ]; then
        : >"$STUB_DIR/no-journal"
        before="$(keys_state; rest_state)"
        ! run_replace "$NEW_BUNDLE" && waits_are 0 && grep -Fq 'the script could not read in the journal whether the running agent refuses them' "$HARNESS/last.out"
    else
        if [ "$1" = recovered ]; then journal_holds "$BEFORE_THE_RECORD" "$RUN_REFUSED_LINE"; fi
        if [ "$1" = other-process ]; then journal_holds "$AFTER_THE_RECORD" "$RUN_REFUSED_LINE" 110; fi
        before="$(keys_state; rest_state)"
        run_replace "$NEW_BUNDLE" && waits_are 0 && grep -Fxq 'command keys already in place: the agent took them (this does not say that the host is connected), the keys were not changed' "$HARNESS/last.out"
    fi && [ "$before" = "$(keys_state; rest_state)" ] && never_touched_the_unit
}

# The lines of a journal hold no time: `at TAB <epoch>` gives the time of what follows it (none: now). The record of the fixture is of 1798328529.919275.
readonly BEFORE_THE_RECORD=1798328529.919274
readonly AFTER_THE_RECORD=1798328529.919276

journal_holds() {
    printf 'at\t%s\n%s\t%s\n' "$1" "${3:-111}" "$2" >>"$STUB_DIR/journal"
}

# The script is stopped by a signal at a pause: the old file is back and the last line says so.
stops_at() {
    local signal="$1" pause="$2"
    sed -i "/^if \[ -e \"\$state\/silent\"/i if [ \"\$ticks\" -eq $pause ]; then kill -$signal \"\$PPID\"; fi" "$AGENT_TICK"
}

old_keys_after_a_stop() {
    installed_keys_are "$(keys_text)" && marker_is_digest_of "$(keys_text)" && nothing_left && [ "$(tail -n 1 "$HARNESS/last.out")" = "agent-linux-install: stopped before the agent answered: $OLD_KEYS_BACK" ]
}

replace_stopped_by() {
    prepare_replace < <(keys_text) && agent_is_silent && stops_at "$1" 3 || return 1
    ! run_stoppable "$FAST_INSTALL" "$NEW_BUNDLE" && old_keys_after_a_stop && waits_are 3 && grep -Fxq "$KEYS_WAITING" "$HARNESS/last.out" && never_touched_the_unit
}

# INT is ignored in what a shell starts behind its back: the tests may run so.
run_stoppable() {
    STUB_LOSSES="$RECORDED_LOSSES" STUB_STATE="$STUB_DIR" AGENT_INSTALL_ROOT="$ROOT" timeout "$HANG_GUARD_SECONDS" env --default-signal=INT,TERM,HUP,QUIT,PIPE "$1" --replace-keys "$2" "$(digest_of "$2")" >"$HARNESS/last.out" 2>&1
}

# patched_install <sed expression>: a copy of the script with one line more.
patched_install() {
    sed "$1" "$FAST_INSTALL" >"$REPLACE_CUT"
    chmod 0755 "$REPLACE_CUT"
    ! cmp -s "$REPLACE_CUT" "$FAST_INSTALL"
}

# A second stop right after the old file is back.
replace_stopped_twice() {
    prepare_replace < <(keys_text) && agent_is_silent && stops_at INT 3 && patched_install '/^put_previous_keys_back() {$/,/^}$/s/^    sync .*$/&\nkill -INT $$; kill -TERM $$/' || return 1
    ! run_stoppable "$REPLACE_CUT" "$NEW_BUNDLE" && old_keys_after_a_stop
}

replace_stopped_after_the_file() {
    prepare_replace < <(keys_text) && agent_is_silent && patched_install '/^switch_keys() {$/,/^}$/s/^    place_key_file .*$/&\nkill -HUP $$/' || return 1
    ! run_stoppable "$REPLACE_CUT" "$NEW_BUNDLE" && old_keys_after_a_stop && waits_are 0
}

replace_stopped_no_way_back() {
    prepare_replace < <(keys_text) && agent_is_silent && stops_at HUP 3 && patched_install 's#^    mv -fT "$DEST$CONFIG_DIR/$KEYS_PREVIOUS_NAME"#    false "$DEST$CONFIG_DIR/$KEYS_PREVIOUS_NAME"#' || return 1
    ! run_stoppable "$REPLACE_CUT" "$NEW_BUNDLE" && installed_keys_are "$(recovered_keys_text)" && cmp -s "$ROOT/etc/ostyr/$PREVIOUS_NAME" <(keys_text) &&
        [ "$(tail -n 1 "$HARNESS/last.out")" = "agent-linux-install: the old command-keys.yaml could not be put back: the NEW file is still in place, the old keys are in $ROOT/etc/ostyr/$PREVIOUS_NAME, run the same command again" ]
}

# A run cut before, then a second run stopped at a pause: `first` pauses with the same bundle, or in the wait for the earlier file (3) and for its own (70) with a newer one.
cut_then_stopped() {
    local bundle="$1" pause="$2"
    prepare_replace < <(keys_text) && cut_at keys && agent_is_silent && stops_at INT "$pause" || return 1
    ! run_stoppable "$FAST_INSTALL" "$bundle" && old_keys_after_a_stop && waits_are "$pause"
}

# The agent has answered: a stop between its record and the marker changes nothing.
stop_after_the_answer() {
    prepare_replace < <(keys_text) && patched_install '/^complete_keys() {$/,/^}$/s/^    mark_installed_keys$/kill -INT $$\n&/' || return 1
    run_stoppable "$REPLACE_CUT" "$NEW_BUNDLE" && new_keys_hold "$(recovered_keys_text)"
}

stop_after_the_earlier_answer() {
    prepare_replace < <(keys_text) && cut_at proof && patched_install '/^end_earlier_run() {$/,/^}$/s/^            mark_installed_keys$/&\nkill -INT $$/' || return 1
    run_stoppable "$REPLACE_CUT" "$NEWEST_BUNDLE" && new_keys_hold "$(newest_keys_text)"
}

# A full run that ended a cut run can be stopped as any other.
stop_of_a_full_run() {
    local status=0
    prepare_replace < <(keys_text) && cut_at keys && agent_is_silent && agent_does wait 'kill -TERM "$PPID"' || return 1
    run_fast "$STAGE" "$NEW_BUNDLE" "$(digest_of "$NEW_BUNDLE")" || status=$?
    [ "$status" -eq 143 ] && answers_are 1 && grep -Fxq "an earlier run was cut: $OLD_KEYS_BACK, this run goes on" "$HARNESS/last.out"
}

# The line after the change cannot be written: the run goes on to the agent's answer.
replace_without_an_output() {
    prepare_replace < <(keys_text) || return 1
    STUB_LOSSES="$RECORDED_LOSSES" STUB_STATE="$STUB_DIR" AGENT_INSTALL_ROOT="$ROOT" timeout "$HANG_GUARD_SECONDS" "$FAST_INSTALL" --replace-keys "$NEW_BUNDLE" "$(digest_of "$NEW_BUNDLE")" >/dev/full 2>"$HARNESS/last.out" || true
    waits_are 3 && new_keys_hold "$(recovered_keys_text)"
}

# Nobody reads the output any more: the first line after the change stops the run.
replace_into_a_closed_pipe() {
    local reader writer status=0
    prepare_replace < <(keys_text) && agent_is_silent && rm -f "$HARNESS/pipe" && mkfifo "$HARNESS/pipe" || return 1
    exec {reader}<>"$HARNESS/pipe"
    exec {writer}>"$HARNESS/pipe"
    exec {reader}<&-
    STUB_LOSSES="$RECORDED_LOSSES" STUB_STATE="$STUB_DIR" AGENT_INSTALL_ROOT="$ROOT" timeout "$HANG_GUARD_SECONDS" env --default-signal=PIPE "$FAST_INSTALL" --replace-keys "$NEW_BUNDLE" "$(digest_of "$NEW_BUNDLE")" 1>&"$writer" 2>"$HARNESS/last.out" || status=$?
    exec {writer}>&-
    [ "$status" -eq 1 ] && old_keys_after_a_stop && waits_are 0
}

run_cut() {
    STUB_LOSSES="$RECORDED_LOSSES" STUB_STATE="$STUB_DIR" AGENT_INSTALL_ROOT="$ROOT" timeout "$HANG_GUARD_SECONDS" "$FAST_INSTALL_NOW" --replace-keys "$1" "$(digest_of "$1")" >"$HARNESS/last.out" 2>&1
}

# A run killed at one step: copy (the copy is written), keys (the new file too), proof (the agent took it), mark (its marker too), removed (the copy is gone), back (the old file is back).
cut_at() {
    local step="$1" bundle="${2:-$NEW_BUNDLE}" expression status=0
    case "$step" in
        copy) expression='s/^        place_key_file "$keys" "$previous" .*$/&\nkill -9 $$/' ;;
        keys) expression='/^switch_keys() {$/,/^}$/s/^    place_key_file .*$/&\nkill -9 $$/' ;;
        proof) expression='/^complete_keys() {$/,/^}$/s/^    mark_installed_keys$/kill -9 $$\n&/' ;;
        mark) expression='/^complete_keys() {$/,/^}$/s/^    mark_installed_keys$/&\nkill -9 $$/' ;;
        removed) expression='/^complete_keys() {$/,/^}$/s/^    remove_previous_keys$/&\nkill -9 $$/' ;;
        back) expression='/^put_previous_keys_back() {$/,/^}$/s/^    sync .*$/&\nkill -9 $$/' ;;
    esac
    sed "$expression" "$FAST_INSTALL" >"$REPLACE_CUT"
    chmod 0755 "$REPLACE_CUT"
    [ "$(grep -Fxc 'kill -9 $$' "$REPLACE_CUT")" -eq 1 ] || return 1
    { FAST_INSTALL_NOW="$REPLACE_CUT" run_cut "$bundle" || status=$?; } 2>/dev/null
    : >"$STUB_DIR/ticks"
    : >"$STUB_DIR/calls"
    [ "$status" -eq 137 ]
}

cut_then_replace() {
    prepare_replace < <(printf '%s\n' "${2:-$(keys_text)}") || return 1
    if [ "$1" = back ]; then agent_is_silent; fi
    cut_at "$1" || return 1
    rm -f "$STUB_DIR/silent"
    run_replace "$NEW_BUNDLE" && new_keys_hold "$(recovered_keys_text)" && never_touched_the_unit && run_replace "$NEWEST_BUNDLE" && new_keys_hold "$(newest_keys_text)"
}

cut_then_install() {
    prepare_replace < <(printf '%s\n' "${2:-$(keys_text)}") || return 1
    if [ "$1" = back ]; then agent_is_silent; fi
    cut_at "$1" || return 1
    agent_is_silent
    rm "$STUB_DIR/active"
    run_fast "$STAGE" "$NEW_BUNDLE" "$(digest_of "$NEW_BUNDLE")" && new_keys_hold "$(recovered_keys_text)" && waits_are 0 && ! grep -Fq warning "$HARNESS/last.out"
}

cut_then_older_bundle() {
    local form="$1" older="$2" before
    prepare_replace < <(keys_text) || return 1
    make_keys_bundle "$HARNESS/bundle-older" < <(printf '%s\n' "$older")
    cut_at keys "$NEWEST_BUNDLE" || return 1
    agent_is_silent
    before="$(tree_state)"
    if [ "$form" = replace ]; then
        ! run_replace "$HARNESS/bundle-older"
    else
        rm "$STUB_DIR/active"
        ! run_fast "$STAGE" "$HARNESS/bundle-older" "$(digest_of "$HARNESS/bundle-older")"
    fi && [ "$before" = "$(tree_state)" ] && grep -Fq "the bundle's key routine-1 (issued " "$HARNESS/last.out" && never_touched_the_unit && waits_are 0
}

# A, then B taken by the agent and the run cut before the marker, then a bundle that the agent refuses: B comes back, never A.
proved_keys_come_back() {
    prepare_replace < <(keys_text) && cut_at proof || return 1
    newest_keys_text | text_digest >"$STUB_DIR/refused"
    ! run_replace "$NEWEST_BUNDLE" && grep -Fq "$REFUSED_TEXT; $OLD_KEYS_BACK" "$HARNESS/last.out" && new_keys_hold "$(recovered_keys_text)"
}

proved_keys_stay_in_an_install() {
    prepare_replace < <(keys_text) && cut_at proof || return 1
    rm "$STUB_DIR/active"
    run_fast "$STAGE" "$GOOD" "$(digest_of "$GOOD")" && new_keys_hold "$(recovered_keys_text)" && waits_are 0 &&
        grep -Fxq 'an earlier run was cut after the agent took its keys: those keys are the installed ones' "$HARNESS/last.out"
}

unproved_keys_go_in_an_install() {
    prepare_replace < <(keys_text) && cut_at keys || return 1
    run_fast "$STAGE" "$GOOD" "$(digest_of "$GOOD")" && new_keys_hold "$(keys_text)" && grep -Fxq "an earlier run was cut: $OLD_KEYS_BACK, this run goes on" "$HARNESS/last.out"
}

# B is not proved within the full wait: the first copy stays the way back of the next change.
unproved_keys_keep_the_first_copy() {
    prepare_replace < <(keys_text) && cut_at keys || return 1
    agent_is_silent
    ! run_replace "$NEWEST_BUNDLE" && waits_are 118 && new_keys_hold "$(keys_text)"
}

lost_keys_come_from_the_copy() {
    prepare_replace < <(keys_text) && cut_at keys || return 1
    rm "$ROOT/etc/ostyr/command-keys.yaml"
    if [ "$1" = replace ]; then
        run_replace "$NEWEST_BUNDLE" && new_keys_hold "$(newest_keys_text)"
    else
        rm "$STUB_DIR/active"
        run_fast "$STAGE" "$GOOD" "$(digest_of "$GOOD")" && new_keys_hold "$(keys_text)"
    fi && grep -Fxq "an earlier run was cut: $OLD_KEYS_BACK, this run goes on" "$HARNESS/last.out"
}

copy_refused() {
    local form="$1" plant="$2" needle="$3" before copy
    prepare_replace < <(keys_text) && cut_at keys || return 1
    copy="$ROOT/etc/ostyr/$PREVIOUS_NAME"
    case "$plant" in
        link) mv "$copy" "$HARNESS/copy-target" && ln -s "$HARNESS/copy-target" "$copy" ;;
        dangling) rm "$copy" && ln -s "$HARNESS/none" "$copy" ;;
        fifo) rm "$copy" && mkfifo "$copy" ;;
        two-links) ln "$copy" "$ROOT/etc/ostyr/second-name" ;;
        foreign) chown 1000:1000 "$copy" ;;
        group) chmod 0664 "$copy" ;;
        empty) : >"$copy" ;;
        other) keys_text "$KEY_TWO" >"$copy" ;;
        shape) printf 'keys: [x]\n' >"$copy" && text_digest <"$copy" >"$ROOT/etc/ostyr/$MARKER_NAME" ;;
        no-keys) printf 'keys: []\n' >"$copy" ;;
    esac
    before="$(tree_state)"
    if [ "$form" = replace ]; then ! run_replace "$NEWEST_BUNDLE"; else ! run_fast "$STAGE" "$NEWEST_BUNDLE" "$(digest_of "$NEWEST_BUNDLE")"; fi &&
        [ "$before" = "$(tree_state)" ] && grep -Fq -- "$needle" "$HARNESS/last.out" && grep -Fq "$PREVIOUS_NAME" "$HARNESS/last.out" && never_touched_the_unit && waits_are 0
}

# The printed rm, then the same command.
damaged_copy_is_left_behind() {
    copy_refused replace empty 'remove that copy with rm ' && grep -Fq "an earlier run was cut: remove that copy with rm $ROOT/etc/ostyr/$PREVIOUS_NAME and run the same command again" "$HARNESS/last.out" || return 1
    rm "$ROOT/etc/ostyr/$PREVIOUS_NAME"
    run_replace "$NEW_BUNDLE" && new_keys_hold "$(recovered_keys_text)"
}

stale_marker_of_no_keys() {
    prepare_replace < <(printf 'keys: []\n') || return 1
    keys_text | text_digest >"$ROOT/etc/ostyr/$MARKER_NAME"
    cut_at keys && [ ! -e "$ROOT/etc/ostyr/$MARKER_NAME" ] && run_replace "$NEW_BUNDLE" && new_keys_hold "$(recovered_keys_text)"
}

no_keys_come_back() {
    prepare_replace < <(printf 'keys: []\n') || return 1
    agent_is_silent
    ! run_replace "$NEW_BUNDLE" && installed_keys_are 'keys: []' && [ ! -e "$ROOT/etc/ostyr/$MARKER_NAME" ] && nothing_left
}

lost_keys_older_bundle() {
    local before
    prepare_replace < <(recovered_keys_text) && cut_at keys "$NEWEST_BUNDLE" || return 1
    rm "$ROOT/etc/ostyr/command-keys.yaml"
    before="$(tree_state)"
    ! run_replace "$GOOD5" && [ "$before" = "$(tree_state)" ] && grep -Fq "the bundle's key routine-1" "$HARNESS/last.out"
}

keys_file_installs() {
    fresh_root
    make_keys_bundle "$HARNESS/bundle-table" < <("$@")
    run_install "$HARNESS/bundle-table" "$(digest_of "$HARNESS/bundle-table")" >"$HARNESS/last.out" 2>&1 && installed_keys_are "$("$@")" && marker_is_digest_of "$("$@")"
}

six_mutant() {
    keys5_raw_mutant "six_$1" "command-keys.yaml $2" "$(six_text | sed "$3")\n"
}

six_padded() {
    keys5_raw_mutant "six_bytes_$1" "command-keys.yaml $2" "$(six_text)\n$(head -c "$(($1 - 1200))" /dev/zero | tr '\0' ' ')"
}

# The line of the public key of the key 0 to 5.
key_line() {
    echo $((4 + 6 * $1))
}

six_same_key() {
    six_mutant "twice_$1_$2" 'names one public key twice' "$(key_line "$2")s/.*/$(six_text | sed -n "$(key_line "$1")p")/"
}

# An agent that runs and that this run may not stop, with the keys of the text.
prepare_left_running() {
    install_issued_keys < <(printf '%s\n' "$1") || return 1
    if [ "$1" = 'keys: []' ]; then rm "$ROOT/etc/ostyr/$MARKER_NAME"; fi
    echo yes >"$STUB_DIR/refuse"
    touch "$STUB_DIR/active"
}

readonly ADDS_KEYS='this bundle adds command keys, and the running agent would keep its old program: run the same command with --restart-running, or give the keys alone with --replace-keys, nothing was changed'

added_keys_refused() {
    prepare_left_running "$1" && refused_before_any_change "$ADDS_KEYS" "$2"
}

no_keys_file_refused() {
    prepare_left_running "$(keys_text)" && rm "$ROOT/etc/ostyr/command-keys.yaml" && refused_before_any_change "$ADDS_KEYS" "$(keys_text)"
}

install_second() {
    make_second_bundle "$HARNESS/bundle-order" "$1"
    run_fast "${@:2}" "$SECOND_STAGE" "$HARNESS/bundle-order" "$(digest_of "$HARNESS/bundle-order")"
}

added_keys_with_the_option() {
    prepare_left_running "$1" && install_second "$2" --restart-running && installed_keys_are "$2" && marker_is_digest_of "$2" && called "$STUB_KILL_LINE"
}

# Refused as the bundle that adds keys is, and with the only call that a refusal may make; `disk`: systemd learns of the file at that call.
drop_in_refused() {
    local file="$DROP_IN" before
    prepare_left_running "$1" || return 1
    if [ "$3" = disk ]; then printf '%s' "$file" >"$STUB_DIR/dropin-on-disk"; else printf '%s' "$file" >"$STUB_DIR/dropin"; fi
    before="$(tree_state)"
    ! install_second "$2" --restart-running && [ "$before" = "$(tree_state)" ] && never_called kill && never_called 'stop ' && called_times 1 daemon-reload && [ "$(tail -n 1 "$HARNESS/last.out")" = "$DROP_IN_REFUSED" ]
}

drop_in_does_not_matter_without_the_option() {
    prepare_left_running "$(keys_text)" && printf '%s' "$DROP_IN" >"$STUB_DIR/dropin" && install_second "$(recovered_keys_text)" && installed_keys_are "$(recovered_keys_text)"
}

readonly DROP_IN=/run/systemd/system/service.d/zzz-lxc-service.conf
readonly DROP_IN_REFUSED="agent-linux-install: ostyr-agent-linux.service has drop-in files ($DROP_IN): --restart-running does not restart such a unit, nothing was changed; move them away, run systemctl daemon-reload and the same command again, or keep them and follow 'A unit with drop-in files' in README.md"

same_number_without_the_option() {
    prepare_left_running "$1" && install_second "$2" && installed_keys_are "$2" && marker_is_digest_of "$2" && never_called kill && never_called 'stop '
}

added_keys_to_a_stopped_unit() {
    prepare_left_running "$(keys_text)" && rm "$STUB_DIR/active" && install_second "$(six_text)" && installed_keys_are "$(six_text)"
}

added_keys_to_a_foreign_file() {
    prepare_left_running "$(keys_text)" && printf '%064d\n' 0 >"$ROOT/etc/ostyr/$MARKER_NAME" && install_second "$(six_text)" && installed_keys_are "$(keys_text)" &&
        grep -Fq 'holds keys this bundle did not issue, it was kept' "$HARNESS/last.out"
}

# Three keys, then six of a run cut before its proof (or lost): only the copy says what the running program is known to take.
added_keys_after_a_cut_run() {
    prepare_replace < <(keys_text) || return 1
    make_keys_bundle "$NEW_BUNDLE" < <(six_text)
    cut_at keys || return 1
    agent_is_silent
    echo yes >"$STUB_DIR/refuse"
    touch "$STUB_DIR/active"
    if [ "$1" = lost ]; then rm "$ROOT/etc/ostyr/command-keys.yaml"; fi
    refused_before_any_change "$ADDS_KEYS" "$(newer_six_text)"
}

readonly AGENT_TOOK='the agent took its command keys (this does not say that the host is connected)'
readonly NOT_SAID='the agent has not said yet that it takes its command keys: look in journalctl -u ostyr-agent-linux for a line that names command-keys.yaml'
readonly NOT_READ="$NOT_SAID (the script could not read the journal to its end)"
readonly DEAF='agent-linux-install: the agent runs but refuses its command keys and sends nothing (reason in journalctl -u ostyr-agent-linux): its program is older than the keys, or a key is not valid; run the same command with --restart-running and a stage of the platform'"'"'s release, or issue a new bundle'
readonly RUN_REFUSED_LINE=$'\033[2m2026-12-28T00:57:42.645471Z\033[0m \033[33m WARN\033[0m \033[2magent_linux::app\033[0m\033[2m:\033[0m agent run failed \033[3merror\033[0m\033[2m=\033[0m/etc/ostyr/command-keys.yaml:0:0: at `.`: key `scan-1`: unknown action `av_scan`'
readonly RELOAD_REFUSED_LINE='2026-12-28T00:57:10.713191Z ERROR core_config::reload: configuration reload refused, old configuration kept reason=/etc/ostyr/command-keys.yaml:0:0: at `.`: key `policy-1`: weak public key (small order)'
readonly OTHER_REFUSED_LINE='ERROR core_config::reload: configuration reload refused, old configuration kept reason=/etc/ostyr/linux.yaml:3:1: unknown field `x`'
readonly NO_REFUSAL_LINE='INFO agent_channel::agent_app: the keys of /etc/ostyr/command-keys.yaml were read'

write_journalctl() {
    cat >"$ROOT/usr/bin/journalctl" <<'JOURNAL'
#!/bin/bash
state="$STUB_STATE" after=0 since=0 pid=none
[ ! -e "$state/no-journal" ] || exit 1
for argument in "$@"; do
    case "$argument" in
        --show-cursor) echo "-- cursor: s=c;i=$(wc -l <"$state/journal")"; exit 0 ;;
        --after-cursor=*) after="${argument##*=}" ;;
        --since=@*) since="${argument#*@}" ;;
        _PID=*) pid="${argument#*=}" ;;
    esac
done
awk -v pid="$pid" -v after="$after" -v since="$since" -F '\t' '$1 == "at" { time = $2; next } NR > after && $1 == pid && (time == "" || time + 0 >= since + 0) { print substr($0, length(pid) + 2) }' "$state/journal"
JOURNAL
    chmod 0755 "$ROOT/usr/bin/journalctl"
    cat >"$STUB_DIR/says" <<'SAYS'
audit="$AGENT_INSTALL_ROOT/var/lib/ostyr-agent/channel-audit.log"
says() { printf '%s\t%s\n' "$1" "$2" >>"$state/journal"; }
records() { sed -n "${1}s/DIGEST/$(sha256sum <"$AGENT_INSTALL_ROOT/etc/ostyr/command-keys.yaml" | cut -d' ' -f1)/p" "$state/records" >>"$audit"; }
SAYS
}

# What the agent does at one of the moments start, kill and wait; the script it is written in has `says <pid> <line>` and `records <1 applied, 2 refused>`.
agent_does() {
    { cat "$STUB_DIR/says"; printf '%s\n' "$2"; } >"$STUB_DIR/on-$1"
}

# An agent that runs (process 111, 222 once it was restarted) with three keys that it took.
prepare_started() {
    prepare_replace < <(keys_text) || return 1
    echo yes >"$STUB_DIR/refuse"
    touch "$STUB_DIR/active"
    printf '1\tINFO an old line\n' >"$STUB_DIR/journal"
    : >"$STUB_DIR/calls"
    write_journalctl
}

answers_are() {
    [ "$(grep -Fxc 'answer 1' "$STUB_DIR/calls" || true)" -eq "$1" ]
}

# started_says <line> <waits> <moment> <what the agent does> [option]: exit 0 and the line.
started_says() {
    prepare_started && agent_does "$3" "$4" || return 1
    install_second "$(recovered_keys_text)" "${@:5}" && grep -Fxq -- "$1" "$HARNESS/last.out" && [ "$(grep -Fc 'its command keys' "$HARNESS/last.out")" -eq 1 ] && answers_are "$2"
}

# The files are in place, the last line is the refusal.
started_deaf() {
    prepare_started && agent_does "$1" "$2" || return 1
    ! install_second "$(recovered_keys_text)" "${@:3}" && [ "$(tail -n 1 "$HARNESS/last.out")" = "$DEAF" ] && installed_keys_are "$(recovered_keys_text)" && answers_are 9 &&
        ! grep -Fq "$NOT_SAID" "$HARNESS/last.out"
}

started_fresh() {
    prepare_stub 'yes\n' always '' "$GOOD_EXE"
    rm "$STUB_DIR/active"
    without_sleep
    write_agent_tick
    : >"$STUB_DIR/journal"
    write_journalctl
    agent_does start "$1"
    run_fast "$STAGE" "$GOOD5" "$(digest_of "$GOOD5")"
}

started_fresh_takes() { started_fresh 'records 1' && grep -Fxq "$AGENT_TOOK" "$HARNESS/last.out" && answers_are 0; }
started_fresh_deaf() { ! started_fresh "says 111 '$RUN_REFUSED_LINE'" && [ "$(tail -n 1 "$HARNESS/last.out")" = "$DEAF" ] && installed_keys_are "$(keys_text)"; }

# The refusal was logged before this run, by the process that still runs.
started_old_refusal() {
    prepare_started && printf '111\t%s\n' "$RUN_REFUSED_LINE" >>"$STUB_DIR/journal" && install_second "$(recovered_keys_text)" && grep -Fxq "$NOT_SAID" "$HARNESS/last.out"
}

started_long_journal() {
    prepare_started && agent_does start "$1; yes '111	filler filler filler' | head -c 1500000 >>\"\$state/journal\"" || return 1
    install_second "$(recovered_keys_text)"
}

# started_journal_of <lines of 8 bytes>
started_journal_of() {
    prepare_started && agent_does start "yes '111	fillers' | head -n $1 >>\"\$state/journal\"" && install_second "$(recovered_keys_text)" && grep -Fxq "$2" "$HARNESS/last.out"
}

started_long_silent() { started_long_journal : && grep -Fxq "$NOT_READ" "$HARNESS/last.out"; }
started_long_deaf() { ! started_long_journal "says 111 '$RUN_REFUSED_LINE'" && [ "$(tail -n 1 "$HARNESS/last.out")" = "$DEAF" ]; }

started_without_a_journal() {
    prepare_started && : >"$STUB_DIR/no-journal" && install_second "$(recovered_keys_text)" && grep -Fxq "$NOT_READ" "$HARNESS/last.out" && answers_are 9
}

started_without_a_cursor() {
    prepare_started && sed -i '/--show-cursor)/s/echo .*; exit 0/exit 0/' "$ROOT/usr/bin/journalctl" && agent_does start "says 111 '$RUN_REFUSED_LINE'" || return 1
    ! install_second "$(recovered_keys_text)" && [ "$(tail -n 1 "$HARNESS/last.out")" = "$DEAF" ]
}

# The same file twice: the record of the first time counts for the process that still runs, and not for a program that this run started.
started_same_file() {
    prepare_started && install_second "$(keys_text)" "${@:3}" && grep -Fxq -- "$1" "$HARNESS/last.out" && answers_are "$2"
}

# The same file, whose record is older than the program that runs: `journal_holds` says what this one wrote before the run, "$3" is what it writes meanwhile.
started_same_file_after() {
    prepare_started && journal_holds "$1" "$2" && agent_does start "${3:-:}" || return 1
    install_second "$(keys_text)"
}

started_same_file_deaf() { ! started_same_file_after "$@" && [ "$(tail -n 1 "$HARNESS/last.out")" = "$DEAF" ] && ! grep -Fq "$AGENT_TOOK" "$HARNESS/last.out"; }
started_same_file_taken() { started_same_file_after "$@" && grep -Fxq "$AGENT_TOOK" "$HARNESS/last.out" && answers_are 0; }

started_same_file_unread() {
    prepare_started && : >"$STUB_DIR/no-journal" && install_second "$(keys_text)" && grep -Fxq "$NOT_READ" "$HARNESS/last.out"
}

started_audit_replaced() {
    prepare_started && printf '{"action":"filler"}\n' >>"$ROOT/var/lib/ostyr-agent/channel-audit.log" && agent_does kill 'rm "$audit"; records 1' && install_second "$(recovered_keys_text)" --restart-running && grep -Fxq "$AGENT_TOOK" "$HARNESS/last.out"
}

replace_with() {
    prepare_replace < <(printf '%s\n' "$1") || return 1
    make_keys_bundle "$NEW_BUNDLE" < <(printf '%s\n' "$2")
    run_replace "$NEW_BUNDLE" && new_keys_hold "$2" && never_touched_the_unit
}

replace_six_refused_by_the_agent() {
    prepare_replace < <(keys_text) || return 1
    make_keys_bundle "$NEW_BUNDLE" < <(six_text)
    six_text | text_digest >"$STUB_DIR/refused"
    ! run_replace "$NEW_BUNDLE" && grep -Fq "$REFUSED_TEXT; $OLD_KEYS_BACK" "$HARNESS/last.out" && new_keys_hold "$(keys_text)"
}

plant_six() { six_text >"$ROOT/etc/ostyr/command-keys.yaml" && six_text | text_digest >"$ROOT/etc/ostyr/$MARKER_NAME"; }

with_spaced_colon_id() {
    release_text 1
    printf '    id : zz\n'
}

release_sixteen_ids_are_not_counted() {
    release_file < <(release_text 16)
    prepare_running 'no\n'
    release_run "$(sha_of "$RELEASE_FILE")" && release_installed "$(seq -s ' ' -f 'key-%g' 16)"
}

release_without_id() {
    printf 'keys:\n  -\n'
    release_text 1 | sed 1,2d
}

mutant_is_caught() {
    local name="$1" check="$2" expression="$3"
    local mutated="$HARNESS/mutant-$name.sh" output="$HARNESS/mutant-$name.out"
    [[ $name =~ ${MUTANTS:-.} ]] || return 0
    sed -E "$expression" "$FILE_INSTALL" >"$mutated"
    chmod 0755 "$mutated"
    if cmp -s "$mutated" "$FILE_INSTALL"; then
        printf 'FAIL mutant %s changes nothing\n' "$name"
        failures=$((failures + 1))
    elif env FILE_INSTALL="$mutated" ONLY="$check" "${BASH_SOURCE[0]}" >"$output" 2>&1 || ! grep -Fq "FAIL $check" "$output"; then
        printf 'FAIL mutant %s survives: %s\n' "$name" "$check"
        failures=$((failures + 1))
    else
        printf 'ok   mutant %s is caught by: %s\n' "$name" "$check"
    fi
}

# R01AZ6: a mutant of a text the owner copies (README, quickstart) stands in for that file.
text_mutant_is_caught() {
    local name="$1" check="$2" variable="$3" source="$4" expression="$5"
    local mutated="$HARNESS/text-$name.md" output="$HARNESS/text-$name.out"
    [[ $name =~ ${MUTANTS:-.} ]] || return 0
    sed -E "$expression" "$source" >"$mutated"
    if cmp -s "$mutated" "$source"; then
        printf 'FAIL mutant %s changes nothing\n' "$name"
        failures=$((failures + 1))
    elif env "$variable=$mutated" ONLY="$check" "${BASH_SOURCE[0]}" >"$output" 2>&1 || ! grep -Fq "FAIL $check" "$output"; then
        printf 'FAIL mutant %s survives: %s\n' "$name" "$check"
        failures=$((failures + 1))
    else
        printf 'ok   mutant %s is caught by: %s\n' "$name" "$check"
    fi
}

run_trap_mutants() {
    local planted='decoys: the run ends with the traps in place, on the terminal only' real='decoys: a real file at a decoy path is not named as a trap' none='decoys: no trap in place, no text'
    local again='decoys: a rerun names the traps again' owner="decoys: with the owner's list, only our files that are on it are named" off="decoys: the owner's empty list stays, no trap is named"
    local options='decoys: the README leaves out each decoy by its whole path, for each program' removed='decoys: the commands of the quickstart remove what was planted' unread='decoys: a rerun reads no decoy'
    local kept='decoys: the commands of the quickstart keep a changed file' own='\[ "\$DECOY_STATE" = own \]' line='^    name_decoys$' path name
    mutant_is_caught trap_not_named "$planted" "/$line/d"
    mutant_is_caught trap_named_before_the_planting "$planted" "/$line/d; s/^    plant_decoys\$/    name_decoys\\n&/"
    mutant_is_caught trap_named_before_the_settings "$planted" "/$line/d; s/^    plant_decoys\$/&\\n    name_decoys/"
    mutant_is_caught trap_not_at_the_end "$planted" "/$line/d; s/^    stat -c .*CONFIG_DIR\" .*\$/    name_decoys\\n&/"
    mutant_is_caught trap_only_when_planted "$again" "s/$line/    if [ \"\${#DECOY_TO_PLANT[@]}\" -gt 0 ]; then name_decoys; fi/"
    mutant_is_caught trap_without_a_bundle 'decoys: the stage alone names no trap' "/$line/d; \$a name_decoys"
    mutant_is_caught trap_state_always_true_owner "$owner" "s/$own && grep/true \\&\\& grep/"
    mutant_is_caught trap_all_three_listed "$real" "s/if $own && .*; then in_place/if true; then in_place/"
    mutant_is_caught trap_list_not_read "$off" "s/($own) && grep .* \"\\\$DEST\\\$CONFIG_DIR\/linux.yaml\"; then/\\1; then/"
    mutant_is_caught trap_list_not_read_owner "$owner" "s/($own) && grep .* \"\\\$DEST\\\$CONFIG_DIR\/linux.yaml\"; then/\\1; then/"
    mutant_is_caught trap_quoted_path_missed "$owner" 's/&& grep -Fq -- "\$path"/\&\& grep -Fxq -- "    - $path"/'
    mutant_is_caught trap_text_without_a_list "$none" 's/^    if \[ "\$\{#in_place\[@\]\}" -gt 0 \]; then$/    if true; then/'
    mutant_is_caught trap_first_only "$planted" "s/^(        printf '  %s.n' \"\\\$\{in_place)\[@\]/\\1[0]/"
    mutant_is_caught trap_file_opened "$unread" "s/^        if $own && grep .*in_place.*\$/        sha256sum \"\$DEST\$path\" >\/dev\/null 2>\&1 || true\\n&/"
    for path in '\/root\/\.aws\/credentials' '\/root\/\.ssh\/id_ed25519_backup' '\/root\/passwords\.kdbx'; do
        name="${path##*\/}"
        mutant_is_caught "trap_dropped_${name//\\/}" "$planted" "/^readonly DECOY_PATHS=/s/$path ?//"
        text_mutant_is_caught "quickstart_digest_${name//\\/}" "$removed" QUICKSTART_FILE "$QUICKSTART_FILE" "s/^( +sudo test ! -L $path && echo ')./\\1_/"
        text_mutant_is_caught "quickstart_not_compared_${name//\\/}" "$kept" QUICKSTART_FILE "$QUICKSTART_FILE" "s/^( +sudo test ! -L $path )&& echo .* --status /\\1/"
    done
    mutant_is_caught decoy_content_byte "$removed" 's/region = eu-west-1/region = eu-west-2/'
    text_mutant_is_caught readme_name_alone "$options" README_FILE "$README_FILE" 's/^(    restic .*--exclude=)\/root\/\.aws\/credentials/\1credentials/'
    text_mutant_is_caught readme_absolute_for_relative "$options" README_FILE "$README_FILE" 's/^(    tar .*--exclude=)(root\/passwords.*-C \/ )/\1\/\2/'
    text_mutant_is_caught readme_not_anchored "$options" README_FILE "$README_FILE" 's/^(    tar) --anchored(.*-C \/root)/\1\2/'
    text_mutant_is_caught readme_one_left "$options" README_FILE "$README_FILE" 's/^(    rsync .*) --exclude=\/passwords\.kdbx/\1/'
}

run_release_mutants() {
    local swapped='release: a file swapped after the check is refused by its digest' first='release: a first install places the file root 0600 with one link and prints its digest and ids'
    local other='release: a different installed file is refused with its digest, its ids and the fix, nothing changes' link='release: an installed file as link is refused by name, nothing changes'
    mutant_is_caught release_digest_form 'release: a digest in upper case is refused' 's/^        \[\[ \$RELEASE_DIGEST_ARG =~ .*$/        :/'
    mutant_is_caught release_pair 'release: another word in the place of the digest option is a usage refusal' 's/\{ \[ \$# -ge 4 \] && \[ "\$3" = --release-keys-digest \]; \}/[ $# -ge 4 ]/'
    mutant_is_caught release_pair_count 'release: --release-keys alone with three arguments is a usage refusal' 's/\[ \$# -ge 4 \] && \[ "\$3" = --release-keys-digest \]/:/'
    mutant_is_caught release_scan 'release: the options as the values of --with-remote-desktop are a usage refusal' 's/^        \[\[ \$argument != --release-key\* \]\] .*$/        :/'
    mutant_is_caught release_dash_scan 'release: the options before --restart-running are a usage refusal' 's/^        \[\[ \$argument != --\* \]\] .*$/        :/'
    mutant_is_caught release_without_bundle 'release: the options without a bundle are a usage refusal' 's/ \|\| \[ "\$RELEASE_ENABLED" -eq 1 \] \|\| / || /'
    mutant_is_caught release_path_link 'release: a file that is a link is refused' 's/^    \[ ! -L "\$path" \] \|\| fail "the \$label .*$/    :/'
    mutant_is_caught release_path_regular 'release: a fifo is refused, never opened' 's/^    \[ -f "\$path" \] \|\| fail "the \$label .*$/    :/'
    mutant_is_caught release_path_parent 'release: a file in a group-writable directory is refused' 's/^    refuse_unsafe_ancestors "\$\(dirname "\$resolved"\)"$/    :/'
    mutant_is_caught release_path_owner 'release: a file of uid 1000 is refused' 's/"\$\(stat -c .%u %h. "\$resolved"\)" = "0 1"/"$(stat -c %h "$resolved")" = 1/'
    mutant_is_caught release_path_links 'release: a file with two links is refused' 's/"\$\(stat -c .%u %h. "\$resolved"\)" = "0 1"/"$(stat -c %u "$resolved")" = 0/'
    mutant_is_caught release_path_group 'release: a 0620 file is refused' 's/(stat -c %a "\$resolved"\) & 8#0)22/\102/'
    mutant_is_caught release_path_other 'release: a 0602 file is refused' 's/(stat -c %a "\$resolved"\) & 8#0)22/\120/'
    mutant_is_caught release_path_size 'release: 16385 bytes are refused' 's/^    \[ "\$\(stat -c %s "\$resolved"\)" -le "\$max_bytes" \] .*$/    :/'
    mutant_is_caught release_copy_uncapped 'release: at most 16385 bytes are copied' 's/^    "\$RD_HEAD" -c \$\(\(RELEASE_MAX_BYTES \+ 1\)\) "\$\(realpath/    cat "$(realpath/'
    mutant_is_caught release_copy_size 'release: a file that grew after the check is refused by its size' 's/^    \[ "\$\(stat -c %s "\$file"\)" -le "\$RELEASE_MAX_BYTES" \] .*$/    :/'
    mutant_is_caught release_digest 'release: another digest is refused' 's/^    \[ "\$\(sha256sum <"\$file" .* = "\$RELEASE_DIGEST_ARG" \] .*$/    :/'
    mutant_is_caught release_digest_swap "$swapped" 's/^    \[ "\$\(sha256sum <"\$file" .* = "\$RELEASE_DIGEST_ARG" \] .*$/    :/'
    mutant_is_caught release_plain 'release: a NUL is refused' 's/^    \[ .* fail "the \$RELEASE_LABEL holds a byte that .*$/    :/'
    mutant_is_caught release_bytes 'release: the byte ! is refused' 's/^        .* fail "the \$RELEASE_LABEL holds a character .*$/        :/'
    mutant_is_caught release_sequences 'release: the sequence << is refused' 's/^        .* fail "the \$RELEASE_LABEL holds a sequence .*$/        :/'
    mutant_is_caught release_one_byte_less 'release: the byte ? is refused' "s/^(readonly RELEASE_FORBIDDEN_BYTES=.*) '\\?'\\)\$/\\1)/"
    mutant_is_caught release_one_sequence_less 'release: the sequence --- is refused' "s/^(readonly RELEASE_FORBIDDEN_SEQUENCES=.*) '---'/\\1/"
    mutant_is_caught release_no_key 'release: no key is refused' 's/\[ "\$key_lines" -ge 1 \] && //'
    mutant_is_caught release_too_many_keys 'release: 17 keys are refused' 's/ && \[ "\$key_lines" -le "\$RELEASE_MAX_KEYS" \]//'
    mutant_is_caught release_count_two_columns 'release: recipe deep passes' "s/'\\^ \\*-'\\)/'^( {2})?-')/"
    mutant_is_caught release_id 'release: a missing id line is refused' '/^    check_release_field "\$file" id /d'
    mutant_is_caught release_public_key 'release: a key of 31 bytes is refused' '/^    check_release_field "\$file" public_key /d'
    mutant_is_caught release_loose_count 'release: an extra quoted id line is refused' 's/^    \{ \[ .*\$field \*:"\)" -eq "\$expected" \] && /    { /'
    mutant_is_caught release_strict_count 'release: the id "key-1" (7 characters) is refused' 's/^(    \{ \[ .*\$field \*:"\)" -eq "\$expected" \]) && .*; \} \|\|$/\1; } ||/'
    mutant_is_caught release_id_dash 'release: the id -key (4 characters) is refused' "s/^readonly RELEASE_ID_VALUE='\\[/&-/"
    mutant_is_caught release_id_length 'release: the id aaaaaaaaaaaaaaaaaaaa (65 characters) is refused' '/^readonly RELEASE_ID_VALUE=/s/63/64/'
    mutant_is_caught release_id_shorter 'release: recipe long id passes' '/^readonly RELEASE_ID_VALUE=/s/63/62/'
    mutant_is_caught release_key_canonical 'release: a key with a last character that is not canonical is refused' "s/^(readonly RELEASE_KEY_VALUE=).*\$/\\1'[A-Za-z0-9+\\/]{43}='/"
    mutant_is_caught release_cap_thousand 'release: 16385 bytes are refused' '/^readonly RELEASE_MAX_BYTES=/s/$/000/'
    mutant_is_caught release_cap_above 'release: 16385 bytes are refused' '/^readonly RELEASE_MAX_BYTES=/s/16384/16385/'
    mutant_is_caught release_cap_below 'release: recipe padded passes' '/^readonly RELEASE_MAX_BYTES=/s/16384/16383/'
    mutant_is_caught release_keys_thousand 'release: 17 keys are refused' '/^readonly RELEASE_MAX_KEYS=/s/$/000/'
    mutant_is_caught release_keys_above 'release: 17 keys are refused' '/^readonly RELEASE_MAX_KEYS=/s/16/17/'
    mutant_is_caught release_keys_below 'release: recipe and others passes' '/^readonly RELEASE_MAX_KEYS=/s/16/15/'
    mutant_is_caught release_loose_colon 'release: an extra id line with a space before its colon is refused' 's/\$field \*:/$field:/'
    mutant_is_caught release_key_longer 'release: a key of 35 bytes is refused' '/^readonly RELEASE_KEY_VALUE=/s/\{42\}/{42,}/'
    mutant_is_caught release_del 'release: a DEL is refused' "s/tr -d ' -~\\\\n'/tr -d ' -\\\\177\\\\n'/"
    mutant_is_caught release_one_dash_space 'release: recipe dash wide passes' 's/\(- \+\)\?\$field/(- )?$field/g'
    mutant_is_caught release_one_colon_space 'release: recipe two spaces passes' 's/\$field: \+\$value/$field: $value/'
    mutant_is_caught release_no_trailing_space 'release: recipe trailing space passes' 's/\$value \*\\\$"/$value\\$"/'
    mutant_is_caught release_count_at_sixteen 'release: exactly 16 ids are printed with no count of others' 's/-gt "\$RELEASE_MAX_KEYS" \]/-ge "$RELEASE_MAX_KEYS" ]/'
    mutant_is_caught release_after_stop 'release: another digest is refused' '/then prepare_release_keys; fi$/d; s/^        stop_if_allowed$/&\n        if [ "$RELEASE_ENABLED" -eq 1 ]; then prepare_release_keys; fi/'
    mutant_is_caught release_compared_after_stop "$other" '/^    refuse_other_release_keys$/d; s/^        stop_if_allowed$/&\n        if [ "$RELEASE_ENABLED" -eq 1 ]; then refuse_other_release_keys; fi/'
    mutant_is_caught release_compared_late "$other" '/^    refuse_other_release_keys$/d; s/^(.*then )(place_release_keys; fi)$/\1refuse_other_release_keys; \2/'
    mutant_is_caught release_digest_of_path 'release: the path is not read again after the copy' 's/^(    \[ "\$\(sha256sum <)"\$file"(.* = "\$RELEASE_DIGEST_ARG" \])/\1"$RELEASE_FILE_ARG"\2/'
    mutant_is_caught release_grammar_of_path 'release: the path is not read again after the copy' 's/^    key_lines="\$\(count_release_lines "\$file"/    key_lines="$(count_release_lines "$RELEASE_FILE_ARG"/'
    mutant_is_caught release_placed_from_path 'release: the path is not read again after the copy' 's/^    place_file "\$BUNDLE_COPY\/render\/\$RELEASE_NAME"/    place_file "$RELEASE_FILE_ARG"/'
    mutant_is_caught release_after_command_keys_check 'release: older command keys are refused before a bad release keys file' '/^    refuse_older_keys$/d; s/^    render_agent_yaml >.*$/    refuse_older_keys\n&/'
    mutant_is_caught release_existing_unjudged "$link" '/^    check_keys_file "\$installed"$/d'
    mutant_is_caught release_other_overwritten "$other" 's/^        cmp -s "\$copy" "\$BUNDLE_COPY\/render\/\$RELEASE_NAME" \|\|$/        true ||/'
    mutant_is_caught release_other_kept "$other" 's/^( +)fail ("\$\(quoted "\$installed"\) is another)/\1echo \2/; s/then place_release_keys; fi$/then [ -e "$DEST$CONFIG_DIR\/$RELEASE_NAME" ] || place_release_keys; fi/'
    mutant_is_caught release_other_uncapped 'release: an installed file over the cap is named as such' 's/^        "\$RD_HEAD" -c \$\(\(RELEASE_MAX_BYTES \+ 1\)\) "\$installed"/        cat "$installed"/'
    mutant_is_caught release_other_size 'release: an installed file over the cap is named as such' '/^        \[ "\$\(stat -c %s "\$copy"\)" -le "\$RELEASE_MAX_BYTES" \] /d'
    mutant_is_caught release_equal_rewritten 'release: an identical rerun keeps every inode and date' 's/^    place_file ("\$BUNDLE_COPY\/render\/\$RELEASE_NAME" "\$installed") 600$/    install -m 600 \1/'
    mutant_is_caught release_mode "$first" 's/^(    place_file "\$BUNDLE_COPY\/render\/\$RELEASE_NAME" "\$installed") 600$/\1 644/'
    mutant_is_caught release_printed_argument 'release: the printed digest and ids are those of the placed file' '/^    echo "release keys: /s/\$\(sha256sum .* -f1\)/$RELEASE_DIGEST_ARG/'
    mutant_is_caught release_ids_unchecked 'release: hostile text of an installed file is never printed' 's/\(\$RELEASE_ID_VALUE\)/(.*)/'
    mutant_is_caught release_ids_uncapped 'release: at most 16 ids of an installed file are printed, the rest counted' 's/\$\{ids\[\*\]:0:RELEASE_MAX_KEYS\}/${ids[*]}/'
    mutant_is_caught release_always 'release: without the option the file is neither made, opened nor named' 's/^RELEASE_ENABLED=0$/RELEASE_ENABLED=1/'
    mutant_is_caught release_read_always 'release: without the option the file is neither made, opened nor named' 's/^    measure_sources$/&\n    cat "$DEST$CONFIG_DIR\/$RELEASE_NAME" >"$BUNDLE_COPY\/render\/seen" || true/'
    mutant_is_caught release_never_placed "$first" '/then place_release_keys; fi$/d'
    mutant_is_caught release_after_the_locks 'release: the file is placed under both locks' 's/then place_release_keys; fi$/then exec 8<\&- 9>\&-; place_release_keys; fi/'
}

run_mutants() {
    local old='keys: a bundle older than the recovery is refused' compare='^ +number_is_below "\$\{installed_not_before\[j\]\}" "\$\{READ_NOT_BEFORE\[j\]\}" \|\|$'
    mutant_is_caught compare_always_true "$old" "s/$compare/true ||/"
    mutant_is_caught compare_always_false 'keys: a recovery replaces the installed keys' "s/$compare/false ||/"
    mutant_is_caught same_time_allowed 'keys: another routine-1 of the same time is refused' "s/$compare/! number_is_below \"\${READ_NOT_BEFORE[j]}\" \"\${installed_not_before[j]}\" ||/"
    mutant_is_caught only_first_id 'keys: only policy-1 older is refused' 's/^    for \(\(j = 0; j < INSTALLED_KEY_COUNT; j\+\+\)\); do$/    for ((j = 0; j < 1; j++)); do/'
    mutant_is_caught last_id_skipped 'keys: only policy-1 older is refused' 's/^    for \(\(j = 0; j < INSTALLED_KEY_COUNT; j\+\+\)\); do$/    for ((j = 0; j < INSTALLED_KEY_COUNT - 1; j++)); do/'
    mutant_is_caught first_id_skipped 'keys: only routine-1 older is refused' 's/^    for \(\(j = 0; j < INSTALLED_KEY_COUNT; j\+\+\)\); do$/    for ((j = 1; j < INSTALLED_KEY_COUNT; j++)); do/'
    mutant_is_caught first_installed_time 'keys: newer than routine-1 but older than the installed update-1 is refused' 's/^( +number_is_below "\$\{installed_not_before\[)j(\]\}")/\10\2/'
    mutant_is_caught empty_prefix 'keys: an installed file holding keys: [] and another line is refused by name' 's/^    cmp -s "\$1" <\(printf .keys: \[\]\\n.\)$/    grep -q "keys: \\[\\]" "$1"/'
    mutant_is_caught check_after_stop "$old" '/^    refuse_older_keys$/d; s/^        stop_if_allowed$/&\n        refuse_older_keys/'
    mutant_is_caught check_in_place_keys "$old" '/^    refuse_older_keys$/d; s/^    place_keys$/    refuse_older_keys\n&/'
    mutant_is_caught check_dropped "$old" '/^    refuse_older_keys$/d'
    mutant_is_caught marker_condition_dropped 'keys: a newer file whose marker does not match is kept' 's/^(    if .*! keys_are_empty "\$keys") && keys_may_be_replaced "\$keys" "\$marker"; then$/\1; then/'
    mutant_is_caught bundle_condition_dropped 'a four-file bundle never replaces a marker-matching file' 's/^    if \[ "\$HAS_KEYS" -eq 1 \] && (\[ -e "\$keys" \] && ! keys_are_empty)/    if \1/'
    mutant_is_caught empty_condition_dropped 'a five-file bundle replaces the keys: [] a four-file install wrote' 's/ && ! keys_are_empty "\$keys" && / \&\& /'
    mutant_is_caught present_condition_dropped 'keys: a removed keys file takes an older bundle' 's/^(    if \[ "\$HAS_KEYS" -eq 1 \]) && \[ -e "\$keys" \] && !/\1 \&\& !/'
    mutant_is_caught public_key_not_compared 'keys: another update-1 of the same time is refused' 's/\{ \[ "\$\{READ_PUBLIC_KEYS\[j\]\}" = "\$\{installed_keys\[j\]\}" \] && /{ /'
    mutant_is_caught time_not_compared 'keys: the same public key with an older time is refused' 's/ && \[ "\$\{READ_NOT_BEFORE\[j\]\}" = "\$\{installed_not_before\[j\]\}" \]; \}/; }/'
    mutant_is_caught same_keys_not_admitted 'keys: the same keys in a bundle issued again pass' 's/^ +\{ \[ "\$\{READ_PUBLIC_KEYS\[j\]\}" = .*\|\|$/false ||/'
    mutant_is_caught digits_not_counted 'keys: a time with fewer digits is older' 's/^    \[ "\$\{#1\}" -lt "\$\{#2\}" \] \|\| .*$/    [[ $1 < $2 ]]/'
    mutant_is_caught short_is_not_below 'keys: a time with more digits is newer' 's/^    \[ "\$\{#1\}" -lt "\$\{#2\}" \] \|\| /    /'
    mutant_is_caught legacy_counted_as_three 'keys: a routine-only file with the same routine-1 is upgraded' 's/"\$LEGACY_KEYS_LINE_COUNT"\) INSTALLED_KEY_COUNT=1 ;;/"$LEGACY_KEYS_LINE_COUNT") INSTALLED_KEY_COUNT=3 ;;/'
    mutant_is_caught legacy_not_compared 'keys: a routine-only file with a newer routine-1 refuses' 's/"\$LEGACY_KEYS_LINE_COUNT"\) INSTALLED_KEY_COUNT=1 ;;/"$LEGACY_KEYS_LINE_COUNT") INSTALLED_KEY_COUNT=0 ;;/'
    mutant_is_caught any_line_count 'keys: a damaged installed file of 8 lines' 's/^        \*\) fail "\$label is not .*$/        *) INSTALLED_KEY_COUNT=1 ;;/'
    mutant_is_caught installed_tail_unchecked 'keys: an installed file with a piece of a line' '/^    \[ "\$\(tail -c 1 "\$keys" \| wc -l\)" -eq 1 \] \|\| lines_in_file=0$/d'
    mutant_is_caught installed_bytes_unchecked 'keys: an installed file holding a NUL' '/^    check_keys_bytes "\$keys" "\$label"$/d'
    mutant_is_caught size_unchecked 'keys: an installed file over 2048 bytes' '/larger than \$MAX_KEYS_BYTES bytes"$/d'
    mutant_is_caught first_line_unchecked 'keys: a damaged installed first line' "/line 1 is not 'keys:'\"\$/d"
    mutant_is_caught id_unchecked 'a keys file with another id is refused' '/is not the id \$\{KEY_IDS\[j\]\}"$/d'
    mutant_is_caught class_unchecked 'a class changed to routine is refused' '/is not the class \$\{KEY_CLASSES\[j\]\}"$/d'
    mutant_is_caught public_key_line_unchecked 'keys: a damaged installed public key' '/is not a 64 hex digit public_key"$/d'
    mutant_is_caught not_before_unchecked 'keys: a damaged installed time' 's/is not a not_before"$/&; true/; s/(\[\[ \$\{lines\[base \+ 3\]\} =~ .*) \|\| fail .*$/\1 || true/'
    mutant_is_caught not_after_unchecked 'a 20-digit not_after is refused' 's/(\[\[ \$\{lines\[base \+ 4\]\} =~ .*) \|\| fail .*$/\1 || true/'
    mutant_is_caught scope_unchecked 'keys scope [open_shell] is refused by name' '/is not the scope \$\{KEY_ACTIONS\[j\]\}"$/d'
    mutant_is_caught window_unchecked 'not_before after not_after is refused' '/not_before is not before not_after for/d'
    mutant_is_caught files_always_rewritten 'a rerun with the same five-file bundle changes no file' 's/^    if \[ -f "\$target" \] && \[ ! -L "\$target" \] && cmp -s/    if false \&\& cmp -s/'
    mutant_is_caught keys_placed_after_the_start 'start: a program that crashes at once fails' '/^    place_keys$/d; s/^        start_agent$/&\n        place_keys/'
    mutant_is_caught dates_swapped "$old" 's/issued_date "\$\{READ_NOT_BEFORE\[j\]\}"/issued_date "${installed_not_before[j]}"/'
    mutant_is_caught local_time "$old" 's/^    date -u -d /    date -d /'
    mutant_is_caught no_date_fallback 'keys: a time date cannot write' "s/^(    date -u .*) \|\| printf .*\$/\1 || true/"
    mutant_is_caught marker_not_written_again 'keys: the right keys with another marker' '/^    elif \[ "\$HAS_KEYS" -eq 1 \]; then$/,/^        place_file/d'
    mutant_is_caught marker_for_four_files 'keys: a four-file bundle run twice' 's/^    elif \[ "\$HAS_KEYS" -eq 1 \]; then$/    else/'
    mutant_is_caught marker_before_keys 'keys: a run cut between the keys file and its marker' '/^        if \[ "\$HAS_KEYS" -eq 1 \]; then place_key_file .*KEYS_MARKER_NAME/d; s/^        place_key_file "\$BUNDLE_COPY\/render\/\$KEYS_NAME" "\$keys" 644$/        if [ "$HAS_KEYS" -eq 1 ]; then place_key_file "$BUNDLE_COPY\/render\/$KEYS_MARKER_NAME" "$marker" 644; fi\n&/'
    mutant_is_caught first_active_accepted 'start: a program that crashes every 2 s fails' 's/if \[ "\$current" = "\$previous" \] && reading_is_active/if reading_is_active/'
    mutant_is_caught state_not_read 'start: a unit that stays activating fails' 's/ && reading_is_active "\$current"; then/; then/'
    mutant_is_caught restarts_not_asked 'start: the same MainPID with a rising NRestarts fails' 's/ -p NRestarts "\$UNIT_NAME" \|\| true$/ "$UNIT_NAME" || true/; s/ && \[\[ \$reading =~ [^ ]*NRestarts=.*$//'
    mutant_is_caught pid_not_asked 'start: a new MainPID with the same NRestarts fails' 's/ -p MainPID -p NRestarts/ -p NRestarts/; s/ && \[\[ \$reading =~ [^ ]*MainPID=[^ ]* \]\]//'
    mutant_is_caught zero_pid_accepted 'start: active with no main process fails' 's/MainPID=.\[1-9\]\[0-9\]\*/MainPID='"'"'[0-9]*/'
    mutant_is_caught restarts_not_required 'start: a reading without NRestarts fails' 's/ && \[\[ \$reading =~ [^ ]*NRestarts=.*$//'
    mutant_is_caught attempts_times_1000 'start: a program that crashes every 2 s fails' 's/^readonly START_ATTEMPTS=10$/readonly START_ATTEMPTS=10000/'
    mutant_is_caught attempts_one_less 'start: stable on the last try passes' 's/^readonly START_ATTEMPTS=10$/readonly START_ATTEMPTS=9/'
    mutant_is_caught attempts_one_more 'start: stable one try too late fails' 's/^readonly START_ATTEMPTS=10$/readonly START_ATTEMPTS=11/'
    mutant_is_caught wait_times_1000 'start: a stable agent passes after one wait of 3 s' 's/^readonly START_WAIT_SECONDS=3$/readonly START_WAIT_SECONDS=3000/'
    mutant_is_caught wait_dropped 'start: a stable agent passes after one wait of 3 s' '/^wait_until_stable\(\)/,/^\}/{/sleep/d}'
    mutant_is_caught failing_start_ignored 'start: a failing systemctl start is named' 's/^(    "\$SYSTEMCTL" start "\$UNIT_NAME") \|\| fail .*$/\1 || true/'
    mutant_is_caught failing_start_unnamed 'start: a failing systemctl start is named' 's/^(    "\$SYSTEMCTL" start "\$UNIT_NAME") \|\| fail .*$/\1/'
    mutant_is_caught sleep_after_reading 'start: a stable agent passes after one wait of 3 s' '/^wait_until_stable\(\)/,/^\}/{/^        sleep "\$START_WAIT_SECONDS"$/d; s/^        current="\$\(agent_reading\)"$/&\n        sleep "$START_WAIT_SECONDS"/}'
    mutant_is_caught read_before_start 'start: a stable agent passes after one wait of 3 s' '/^    "\$SYSTEMCTL" start "\$UNIT_NAME" \|\| fail/d; s/^    current="\$\(agent_reading\)"$/&\n    "$SYSTEMCTL" start "$UNIT_NAME"/'
    mutant_is_caught never_fails 'start: a program that crashes at once fails' 's/^(    wait_until_stable) \|\| fail .*$/\1 || true/'
    local held='lock: bundle is refused while another run holds the lock' dead='lock: what dead runs left is removed by bundle'
    mutant_is_caught lock_dropped "$held" '/^    "\$FLOCK_PROGRAM" -n 9 \|\| fail/d'
    mutant_is_caught lock_taken_shared 'lock: bundle is refused while another process holds the lock shared' 's/^    "\$FLOCK_PROGRAM" -n 9 \|\|/    "$FLOCK_PROGRAM" -s -n 9 ||/'
    mutant_is_caught lock_after_the_uninstall 'lock: uninstall is refused while another run holds the lock' '/^take_install_lock$/d; s/^SOURCE="\$\(realpath .*$/take_install_lock\n&/'
    mutant_is_caught lock_after_the_first_copy "$held" '/^take_install_lock$/d; s/^chmod 0700 "\$COPY"$/take_install_lock\n&/'
    mutant_is_caught sweep_before_the_lock "$held" '/^remove_dead_runs$/d; s/^take_install_lock$/remove_dead_runs\n&/'
    mutant_is_caught descriptor_closed_early 'lock: held at every systemctl call' 's/^    "\$FLOCK_PROGRAM" -n 9 \|\| fail .*$/&\n    exec 9>\&-/'
    mutant_is_caught sweep_dropped "$dead" '/^remove_dead_runs$/d'
    mutant_is_caught lock_swept "$dead" 's/ ! -name lock / /'
    mutant_is_caught lock_like_names_kept "$dead" 's/ ! -name lock / ! -name "lock*" /'
    mutant_is_caught only_directories_swept "$dead" 's/ ! -name lock / ! -name lock -type d /'
    mutant_is_caught other_file_systems_swept 'lock: a dead run that cannot be removed is named' 's/ --one-file-system//'
    mutant_is_caught sweep_failure_ignored 'lock: a dead run that cannot be removed is named' 's/ \{\} \+ \|\|$/ {} + || true/; /"cannot remove what an interrupted run left/d'
    mutant_is_caught work_link_accepted 'lock: a work directory that is a link is refused' '/^    \[ ! -L "\$WORK_DIR" \] \|\| fail/d'
    mutant_is_caught work_file_accepted 'lock: a work directory that is a file is refused' 's/^    \{ \[ -d "\$WORK_DIR" \] && /    { /'
    mutant_is_caught work_owner_accepted 'lock: a work directory of uid 1000 is refused' "s/'%u %a' \"\\\$WORK_DIR\"\\)\" = '0 700'/%a \"\$WORK_DIR\")\" = 700/"
    mutant_is_caught work_mode_accepted 'lock: a 0755 work directory is refused' "s/'%u %a' \"\\\$WORK_DIR\"\\)\" = '0 700'/%u \"\$WORK_DIR\")\" = 0/"
    mutant_is_caught lock_link_accepted 'lock: a lock that is a link is refused' '/^    \[ ! -L "\$LOCK_FILE" \] \|\| fail/d'
    mutant_is_caught lock_type_accepted 'lock: a lock that is a FIFO is refused, never opened' 's/^    \{ \[ -f "\$LOCK_FILE" \] && /    { /'
    mutant_is_caught lock_owner_accepted 'lock: a lock of uid 1000 is refused' "s/'%u %h %a' \"\\\$LOCK_FILE\"\\)\" = '0 1 600'/'%h %a' \"\$LOCK_FILE\")\" = '1 600'/"
    mutant_is_caught lock_links_accepted 'lock: a lock with two links is refused' "s/'%u %h %a' \"\\\$LOCK_FILE\"\\)\" = '0 1 600'/'%u %a' \"\$LOCK_FILE\")\" = '0 600'/"
    mutant_is_caught lock_mode_accepted 'lock: a 0640 lock is refused' "s/'%u %h %a' \"\\\$LOCK_FILE\"\\)\" = '0 1 600'/'%u %h' \"\$LOCK_FILE\")\" = '0 1'/"
    mutant_is_caught lock_checked_after_the_open 'lock: a lock that is a FIFO is refused, never opened' '/^    exec 9>>"\$LOCK_FILE"$/d; s/^    \{ \[ -f "\$LOCK_FILE" \] .*$/    exec 9>>"$LOCK_FILE"\n&/'
    mutant_is_caught lock_made_open 'lock: a first bundle makes the directory and the lock root-only' 's/\(umask 077 && : >>/(umask 022 \&\& : >>/'
    mutant_is_caught directory_made_open 'lock: a first bundle makes the directory and the lock root-only' 's/mkdir -m 0700 -- "\$WORK_DIR"/mkdir -- "$WORK_DIR"/'
    mutant_is_caught lost_race_is_an_error 'lock: losing the race for the directory is no error' 's/ \|\| \[ -d "\$WORK_DIR" \] \|\| fail "cannot create/ || fail "cannot create/'
    mutant_is_caught missing_run_unnamed 'lock: a missing /run is named' 's/ \|\| fail "cannot create \$\(quoted "\$WORK_DIR"\)"$/ || true/'
    mutant_is_caught stage_copy_outside 'lock: a run killed in the stage copy' 's/"\$WORK_DIR\/stage\.XXXXXX"/"$DEST\/run\/ostyr-agent-install.XXXXXX"/'
    mutant_is_caught bundle_copy_outside 'lock: a run killed in the bundle copy' 's/"\$WORK_DIR\/bundle\.XXXXXX"/"$DEST\/run\/ostyr-bundle-install.XXXXXX"/'
    mutant_is_caught old_stage_not_named 'lock: old directories are named once and kept by bundle' 's/^(readonly OLD_WORK_NAMES=\()ostyr-agent-install /\1/'
    mutant_is_caught old_bundle_not_named 'lock: old directories are named once and kept by bundle' 's/^(readonly OLD_WORK_NAMES=\(ostyr-agent-install) ostyr-bundle-install/\1/'
    mutant_is_caught old_dangling_link_unnamed 'lock: a dangling link as an old work directory is named by bundle' 's/^( +if \[ -e "\$path" \]) \|\| \[ -L "\$path" \](; then names=)/\1\2/'
    mutant_is_caught old_directories_removed 'lock: old directories are named once and kept by bundle' 's/^( +)(if \[ -e "\$path" \].*)$/\1rm -rf -- "$DEST"\/run\/ostyr-bundle-install.??????; \2/'
    mutant_is_caught old_warning_always 'lock: no old directory, no warning' 's/^    if \[ -n "\$names" \]; then$/    if true; then/'
    local lost='state: always lost is refused after ten tries' never='busy: daemon-reload always lost is named after ten tries' word
    mutant_is_caught back_to_is_active 'state: lost twice, then active' 's/ && unit_is_running "\$UNIT_NAME" "nothing was changed"; then$/ \&\& "$SYSTEMCTL" is-active --quiet "$UNIT_NAME"; then/'
    mutant_is_caught lost_state_is_inactive "$lost" 's/^        \*\) false ;;$/        *) UNIT_RUNNING=0 ;;/'
    mutant_is_caught lost_state_is_active "$lost" 's/^        \*\) false ;;$/        *) UNIT_RUNNING=1 ;;/'
    mutant_is_caught state_failure_ignored "$lost" 's/^(    repeat_until_accepted read_running_once "\$unit") \|\| fail .*$/\1 || true/'
    mutant_is_caught state_read_after_the_files "$lost" '/^    if service_managed && unit_is_running "\$UNIT_NAME"/,/^    fi$/d; s/^stat -c .*"\$DEST\$BINARY"$/&\nif service_managed \&\& unit_is_running "$UNIT_NAME" "nothing was changed"; then stop_if_allowed; fi/'
    for word in reloading refreshing; do mutant_is_caught "${word}_unknown" "state: $word is running" "s/^(        active.*) \| $word/\1/"; done
    mutant_is_caught active_unknown 'state: active is running' 's/^        active \| reloading/        reloading/'
    for word in failed activating deactivating; do mutant_is_caught "${word}_unknown" "state: $word is not running" "s/^(        inactive.*) \| $word/\1/"; done
    mutant_is_caught inactive_unknown 'state: inactive is not running' 's/^        inactive \| failed/        failed/'
    mutant_is_caught activating_is_running 'state: activating is not running' 's/^        active \| reloading/        active | activating | reloading/'
    mutant_is_caught no_retry 'busy: enable lost twice is repeated' 's/^readonly SYSTEMCTL_ATTEMPTS=10$/readonly SYSTEMCTL_ATTEMPTS=1/'
    mutant_is_caught tries_one_less 'busy: enable lost nine times is repeated' 's/^readonly SYSTEMCTL_ATTEMPTS=10$/readonly SYSTEMCTL_ATTEMPTS=9/'
    mutant_is_caught tries_one_more "$never" 's/^readonly SYSTEMCTL_ATTEMPTS=10$/readonly SYSTEMCTL_ATTEMPTS=11/'
    mutant_is_caught tries_times_1000 "$never" 's/^readonly SYSTEMCTL_ATTEMPTS=10$/readonly SYSTEMCTL_ATTEMPTS=10000/'
    mutant_is_caught pause_times_1000 "$never" 's/^readonly SYSTEMCTL_WAIT_SECONDS=3$/readonly SYSTEMCTL_WAIT_SECONDS=3000/'
    mutant_is_caught pause_dropped "$never" '/^            sleep "\$SYSTEMCTL_WAIT_SECONDS"$/s/sleep .*/:/'
    mutant_is_caught pause_after_the_last_try "$never" 's/^        elif \[ "\$attempt" -lt "\$SYSTEMCTL_ATTEMPTS" \]; then$/        else/'
    mutant_is_caught limit_times_1000 'state: a call that hangs is cut' 's/^readonly SYSTEMCTL_TIMEOUT_SECONDS=30$/readonly SYSTEMCTL_TIMEOUT_SECONDS=30000/'
    mutant_is_caught limit_dropped 'state: a call that hangs is cut' 's/^    "\$TIMEOUT_PROGRAM" "\$SYSTEMCTL_TIMEOUT_SECONDS" "\$SYSTEMCTL" "\$@"$/    "$SYSTEMCTL" "$@"/'
    mutant_is_caught reload_outside_the_helper 'busy: daemon-reload lost twice is repeated' 's/systemd_accepts "\$\(files_in_place\)" daemon-reload$/"$SYSTEMCTL" daemon-reload/'
    mutant_is_caught enable_outside_the_helper 'busy: enable lost twice is repeated' 's/systemd_accepts "\$\(files_in_place\)" enable /"$SYSTEMCTL" enable /'
    mutant_is_caught refusal_ignored "$never" 's/^(    repeat_until_accepted systemctl_once "\$@") \|\| fail .*$/\1 || true/'
    mutant_is_caught stop_not_told 'busy: enable always lost after a stop' '/^            STOPPED_HERE=1$/d'
    mutant_is_caught stop_always_told "$never" 's/^STOPPED_HERE=0$/STOPPED_HERE=1/'
    mutant_is_caught start_repeated 'start: a failing systemctl start is named' 's/^    "\$SYSTEMCTL" start "\$UNIT_NAME" \|\| fail/    repeat_until_accepted systemctl_once start "$UNIT_NAME" || fail/'
    mutant_is_caught stop_repeated 'RefuseManualStop no and a failing stop is fatal' 's/^            "\$SYSTEMCTL" stop "\$UNIT_NAME" \|\| fail/            repeat_until_accepted systemctl_once stop "$UNIT_NAME" || fail/'
    mutant_is_caught kill_option_of_252 'RefuseManualStop yes with the flag: kill the main process, wait, running again' 's/^(    "\$SYSTEMCTL" kill --kill-who)=/\1m=/'
    mutant_is_caught kill_repeated 'the flag when systemctl kill fails is fatal' 's/^    "\$SYSTEMCTL" kill (.*) \|\| fail/    repeat_until_accepted systemctl_once kill \1 || fail/'
    mutant_is_caught no_stable_wait 'restart: a pid and NRestarts that change at every reading fail' 's/ && wait_until_stable && agent_is_replaced/ \&\& agent_is_replaced/'
    mutant_is_caught last_check_dropped 'restart: a process that dies after the stable reading fails' 's/ && wait_until_stable && agent_is_replaced [^;]*;/ \&\& wait_until_stable;/'
    mutant_is_caught last_check_too_early 'restart: a process that dies after the stable reading fails' 's/ && wait_until_stable && (agent_is_replaced [^;]*);/ \&\& \1 \&\& wait_until_stable;/'
    local open_usr='dirs: a group-writable /usr is refused' previous='previous: a valid one keeps its inode' exact='units: the agent unit and the timer pair are exact' path
    for path in /usr/local /usr/local/bin /usr/local/lib /usr/local/lib/ostyr; do
        mutant_is_caught "directory_unchecked_${path//\//_}" "dirs: $path as file is refused" "s#^(    for path in .*; do) (check_config_dir .*; done)\$#\\1 [ \"\$path\" = $path ] || \\2#"
    done
    mutant_is_caught walk_dropped "$open_usr" '/^        refuse_unsafe_ancestors "\$deepest"$/d'
    mutant_is_caught usr_not_walked "$open_usr" 's#^(        for component in) /usr #\1 #'
    mutant_is_caught directory_link_followed 'dirs: /usr/local/bin as link is refused' '/^check_config_dir\(\)/,/^\}/{s/\[ ! -L "\$path" \] && //; s/stat -c/stat -L -c/g}'
    mutant_is_caught directory_type_accepted 'dirs: /usr/local/bin as file is refused' '/^check_config_dir\(\)/,/^\}/s/\[ -d "\$path" \] && //'
    mutant_is_caught directory_owner_accepted 'dirs: /usr/local/bin as foreign is refused' '/^check_config_dir\(\)/,/^\}/s/\[ "\$\(stat -c %u "\$path"\)" -eq 0 \] && //'
    mutant_is_caught directory_mode_accepted 'dirs: /usr/local/bin as staff is refused' '/^check_config_dir\(\)/,/^\}/s/ && \[ \$\(\(8#.*8#022\)\) -eq 0 \]//'
    mutant_is_caught setgid_refused 'dirs: a 2755 /usr/local/lib passes with bundle' '/^check_config_dir\(\)/,/^\}/s/8#022/8#2022/'
    mutant_is_caught made_before_the_walk "$open_usr" '/^create_local_directories$/d; s/^check_local_directories$/create_local_directories/'
    mutant_is_caught second_walk_dropped 'dirs: a directory opened while bundle makes them' '/^create_local_directories\(\)/,/^\}/{/^    check_local_directories$/d}'
    mutant_is_caught walk_only_with_a_bundle "$open_usr" 's/^check_local_directories$/if [ -n "$BUNDLE_ARG" ]; then check_local_directories; fi/'
    mutant_is_caught directories_made_open 'dirs: a first bundle with no /usr/local' '/^ensure_config_dir\(\)/,/^\}/s/-m 0755/-m 0775/'
    mutant_is_caught previous_unchecked 'previous: foreign is refused' '/^check_keys_file "\$DEST\$PREVIOUS_BINARY"$/d'
    mutant_is_caught previous_only_with_a_bundle 'previous: group is refused' 's/^check_keys_file "\$DEST\$PREVIOUS_BINARY"$/if [ -n "$BUNDLE_ARG" ]; then &; fi/'
    mutant_is_caught previous_link_followed 'previous: link is refused' '/^check_keys_file\(\)/,/^\}/{s/\[ ! -L "\$path" \] && //; s/stat -c/stat -L -c/g}'
    mutant_is_caught previous_dangling_accepted 'previous: dangling is refused' '/^check_keys_file\(\)/,/^\}/s/ \|\| \[ -L "\$path" \]//'
    mutant_is_caught previous_type_accepted 'previous: fifo is refused' '/^check_keys_file\(\)/,/^\}/s/\[ -f "\$path" \] && //'
    mutant_is_caught previous_owner_accepted 'previous: foreign is refused' "/^check_keys_file\(\)/,/^\}/s/'%u %h' \"\\\$path\"\)\" = \"0 1\"/%h \"\$path\")\" = 1/"
    mutant_is_caught previous_links_accepted 'previous: two-links is refused' "/^check_keys_file\(\)/,/^\}/s/'%u %h' \"\\\$path\"\)\" = \"0 1\"/%u \"\$path\")\" = 0/"
    mutant_is_caught previous_mode_accepted 'previous: group is refused' '/^check_keys_file\(\)/,/^\}/s/ && \[ \$\(\(8#.*8#022\)\) -eq 0 \]//'
    mutant_is_caught previous_rewritten "$previous" 's/^place_file "\$COPY\$BINARY" .*$/&\n[ ! -e "$DEST$PREVIOUS_BINARY" ] || cp "$DEST$BINARY" "$DEST$PREVIOUS_BINARY"/'
    mutant_is_caught previous_made 'previous: the installer never makes one' 's/^place_file "\$COPY\$BINARY" .*$/&\n[ -e "$DEST$PREVIOUS_BINARY" ] || cp "$DEST$BINARY" "$DEST$PREVIOUS_BINARY"/'
    mutant_is_caught previous_run "$previous" 's/^take_update_lock$/&\n[ ! -e "$DEST$PREVIOUS_BINARY" ] || "$DEST$PREVIOUS_BINARY" rollback-check "$STATE_DIR" start/'
    local held_update='update: a held lock is refused' waiting='update: pending is refused' in_update='/^take_update_lock\(\)/,/^\}/'
    mutant_is_caught state_unchecked 'update: state-open is refused' "$in_update"'{/check_root_dir "\$DEST\$STATE_DIR" 700$/d}'
    mutant_is_caught source_unchecked 'update: source-open is refused' "$in_update"'{/check_root_dir "\$DEST\$AGENT_STATE_DIR" 700$/d}'
    local paths='path: both units and the lock use the parent' outside='path: cursor_file /srv/agent/cursor is refused' unread='path: '"'# none'"' cannot be read'
    mutant_is_caught old_path_in_the_unit "$paths" 's/(rollback-check \$)AGENT_STATE_DIR start$/\1STATE_DIR start/'
    mutant_is_caught old_path_in_the_service "$paths" 's/(rollback-check \$)AGENT_STATE_DIR timer$/\1STATE_DIR timer/'
    mutant_is_caught old_path_of_the_lock "$paths" 's/^(readonly UPDATE_DIR="\$)AGENT_STATE_DIR/\1STATE_DIR/'
    mutant_is_caught cursor_written_elsewhere "$paths" 's/^(cursor_file: \$)AGENT_STATE_DIR/\1STATE_DIR/'
    mutant_is_caught settings_not_read "$outside" '/^refuse_other_state_directory$/d'
    mutant_is_caught settings_only_with_a_bundle "$outside" 's/^refuse_other_state_directory$/if [ -n "$BUNDLE_ARG" ]; then &; fi/'
    mutant_is_caught settings_only_without_a_bundle "$outside" 's/^refuse_other_state_directory$/if [ -z "$BUNDLE_ARG" ]; then &; fi/'
    mutant_is_caught settings_parent_not_compared "$outside" '/ has its cursor_file outside /d'
    mutant_is_caught settings_unread_accepted "$unread" 's/^        \[ -n "\$cursor" \] \|\| fail .*$/        [ -n "$cursor" ] || cursor="$AGENT_STATE_DIR\/cursor"/'
    mutant_is_caught settings_not_judged 'path: linux.yaml as fifo is refused' '/^refuse_other_state_directory\(\)/,/^\}/{/^    check_keys_file "\$file"$/d}'
    mutant_is_caught settings_directory_not_judged 'path: a group-writable /etc/ostyr is refused' '/^refuse_other_state_directory\(\)/,/^\}/{/^    check_config_dir /d}'
    mutant_is_caught settings_after_the_marker 'path: another cursor_file is refused before the marker' '/^refuse_other_state_directory$/d; s/^take_update_lock$/&\nrefuse_other_state_directory/'
    mutant_is_caught settings_first_line_only 'path: two cursor_file lines are refused, nothing' 's/^(        cursor="\$\(sed -nE .*\$LINUX_EXISTING")\)"$/\1 | head -n 1)"/'
    mutant_is_caught settings_last_line_only 'path: two cursor_file lines are refused in the other order' 's/^(        cursor="\$\(sed -nE .*\$LINUX_EXISTING")\)"$/\1 | tail -n 1)"/'
    mutant_is_caught settings_hash_is_a_comment 'path: '"'cursor_file: /var/lib/ostyr-agent/source/cursor#x'"' cannot be read' 's/\( #\.\*\)\?/(#.*)?/'
    mutant_is_caught settings_double_quotes_refused 'path: cursor_file "/var/lib/ostyr-agent/source/cursor" passes' '/^readonly CURSOR_LINE=/s/\[\\"/[/'
    mutant_is_caught settings_comment_refused 'path: cursor_file /var/lib/ostyr-agent/source/cursor # ours passes' '/^readonly CURSOR_LINE=/s/\( #\.\*\)\?//'
    mutant_is_caught another_variable_in_a_template 'the unit templates name no variable' 's/^Description=Ostyr Linux agent$/&$DEST/'
    mutant_is_caught update_unchecked 'update: update-open is refused' "$in_update"'{/check_root_dir "\$DEST\$UPDATE_DIR" 700$/d}'
    mutant_is_caught update_lock_link_accepted 'update: lock-link is refused' "$in_update"'{/ is a symbolic link"$/d}'
    mutant_is_caught update_lock_dangling_ignored 'update: lock-dangling is refused' "$in_update"'s/if is_present "\$lock"/if [ -e "$lock" ]/'
    mutant_is_caught update_lock_type_accepted 'update: lock-fifo is refused' "$in_update"'s/\[ -f "\$lock" \] && //'
    mutant_is_caught update_lock_owner_accepted 'update: lock-foreign is refused' "$in_update""s/%u %h %a' \"\\\$lock\"\)\" = '0 1 600'/%h %a' \"\$lock\")\" = '1 600'/"
    mutant_is_caught update_lock_links_accepted 'update: lock-two-links is refused' "$in_update""s/%u %h %a' \"\\\$lock\"\)\" = '0 1 600'/%u %a' \"\$lock\")\" = '0 600'/"
    mutant_is_caught update_lock_mode_accepted 'update: lock-group is refused' "$in_update""s/%u %h %a' \"\\\$lock\"\)\" = '0 1 600'/%u %h' \"\$lock\")\" = '0 1'/"
    mutant_is_caught update_lock_opened_first 'update: lock-fifo is refused' "$in_update"'{/^        exec 8<"\$lock"$/d; s/^        \{ \[ -f "\$lock" \] .*$/        exec 8<"$lock"\n&/}'
    mutant_is_caught update_lock_not_taken "$held_update" '/^        "\$FLOCK_PROGRAM" -n 8 \|\| fail/d'
    mutant_is_caught update_lock_closed_early 'update: the lock is held at the start' 's/^        "\$FLOCK_PROGRAM" -n 8 \|\| fail .*$/&\n        exec 8<\&-/'
    mutant_is_caught update_lock_made 'update: the installer never makes update/ or its lock' "$in_update"'s/^    if is_present "\$lock"; then$/    [ ! -d "$DEST$UPDATE_DIR" ] || (umask 077 \&\& : >>"$lock")\n&/'
    mutant_is_caught marker_ignored "$waiting" '/^    ! is_present "\$DEST\$UPDATE_DIR\/pending" \|\| fail/d'
    mutant_is_caught dangling_marker_ignored 'update: pending-dangling is refused' 's/^    ! is_present ("\$DEST\$UPDATE_DIR\/pending") \|\|/    [ ! -e \1 ] ||/'
    mutant_is_caught marker_before_the_lock 'update: a held lock with a marker' "$in_update"'{/^    ! is_present .*pending/d; s/^    if is_present "\$lock"; then$/    ! is_present "$DEST$UPDATE_DIR\/pending" || fail "an update is waiting for its confirmation"\n&/}'
    mutant_is_caught update_checked_after_the_bundle 'update: a waiting update is refused before the bundle is read' '/^take_update_lock$/d; s/^create_local_directories$/take_update_lock\n&/'
    mutant_is_caught update_only_with_a_bundle "$waiting" 's/^take_update_lock$/if [ -n "$BUNDLE_ARG" ]; then take_update_lock; fi/'
    mutant_is_caught update_only_without_a_bundle "$waiting" 's/^take_update_lock$/if [ -z "$BUNDLE_ARG" ]; then take_update_lock; fi/'
    mutant_is_caught always_replaced_licence 'a rerun with the same bundle, then the stage alone' 's/^place_file ("[^ ]*\/LICENSE-exec.o") ("[^ ]*") 644$/install -o root -g root -m 0644 \1 \2.new; mv -f \2.new \2/'
    mutant_is_caught always_replaced_binary 'a rerun with the same bundle, then the stage alone' 's/^place_file ("\$COPY\$BINARY") ("[^ ]*") 755$/install -o root -g root -m 0755 \1 \2.new; mv -f \2.new \2/'
    mutant_is_caught bytes_not_compared 'dirs: one changed byte of the binary' 's/ && cmp -s "\$source" "\$target" && / \&\& /'
    mutant_is_caught owner_not_compared 'dirs: one changed owner of the binary' "s/'%U:%G %a' \"\\\$target\"\)\" = \"root:root \\\$mode\"/%a \"\$target\")\" = \"\$mode\"/"
    mutant_is_caught mode_not_compared 'dirs: one changed mode of the binary' "s/'%U:%G %a' \"\\\$target\"\)\" = \"root:root \\\$mode\"/%U:%G \"\$target\")\" = \"root:root\"/"
    local start_line='^ExecStartPre=-(\/usr\/bin\/env \/usr\/local\/lib\/ostyr\/ostyr-agent-linux\.previous rollback-check \$AGENT_STATE_DIR) start$'
    mutant_is_caught unit_line_dropped "$exact" "/$start_line/d"
    mutant_is_caught unit_line_without_start "$exact" "s/$start_line/ExecStartPre=-\\1/"
    mutant_is_caught unit_line_says_timer "$exact" "s/$start_line/ExecStartPre=-\\1 timer/"
    mutant_is_caught unit_line_without_dash "$exact" "s/$start_line/ExecStartPre=\\1 start/"
    mutant_is_caught unit_line_last "$exact" "/$start_line/d; s/^ExecStartPre=\\/usr\\/bin\\/install .*\$/&\\nExecStartPre=-\\/usr\\/bin\\/env \\/usr\\/local\\/lib\\/ostyr\\/ostyr-agent-linux.previous rollback-check \$AGENT_STATE_DIR start/"
    local env='\/usr\/bin\/env ' old_units='units: a rerun replaces the units of the version before' rerun='a rerun with the same bundle, then the stage alone' unit
    mutant_is_caught unit_line_without_env "$exact" "s/^(ExecStartPre=-)$env/\\1/"
    mutant_is_caught service_without_env "$exact" "s/^(ExecStart=)$env/\\1/"
    mutant_is_caught unit_line_dash_moved "$exact" "s/^ExecStartPre=-$env/ExecStartPre=${env}-/"
    mutant_is_caught service_condition_on_env "$exact" "s/^(ConditionPathExists=).*\$/\\1\/usr\/bin\/env/"
    mutant_is_caught start_and_timer_swapped "$exact" 's/( rollback-check \$AGENT_STATE_DIR) start$/\1 swapped/; s/( rollback-check \$AGENT_STATE_DIR) timer$/\1 start/; s/ swapped$/ timer/'
    mutant_is_caught unit_line_clears_the_environment "$exact" "s/^(ExecStartPre=-\/usr\/bin\/env) /\\1 -i /"
    mutant_is_caught service_clears_the_environment "$exact" "s/^(ExecStart=\/usr\/bin\/env) /\\1 -i /"
    for unit in UNIT_NAME ROLLBACK_SERVICE_NAME; do
        mutant_is_caught "old_unit_kept_$unit" "$old_units" "s/^    (place_file \"\\\$BUNDLE_COPY\/render\/\\\$$unit\" (\"[^ ]*\") 644)\$/    [ -e \\2 ] || \\1/"
        mutant_is_caught "always_replaced_$unit" "$rerun" "s/^    place_file (\"\\\$BUNDLE_COPY\/render\/\\\$$unit\") (\"[^ ]*\") 644\$/    install -o root -g root -m 0644 \\1 \\2.new; mv -f \\2.new \\2/"
    done
    mutant_is_caught unit_bytes_not_compared 'units: one changed byte of the rollback service' 's/ && cmp -s "\$source" "\$target" && / \&\& /'
    mutant_is_caught unit_owner_not_compared 'units: one changed owner of the rollback service' "s/'%U:%G %a' \"\\\$target\"\)\" = \"root:root \\\$mode\"/%a \"\$target\")\" = \"\$mode\"/"
    mutant_is_caught unit_mode_not_compared 'units: one changed mode of the rollback service' "s/'%U:%G %a' \"\\\$target\"\)\" = \"root:root \\\$mode\"/%U:%G \"\$target\")\" = \"root:root\"/"
    mutant_is_caught update_exit_not_restarted "$exact" 's/^RestartPreventExitStatus=78$/RestartPreventExitStatus=78 75/'
    mutant_is_caught update_exit_a_success "$exact" 's/^SuccessExitStatus=78$/SuccessExitStatus=78 75/'
    mutant_is_caught start_limit_added "$exact" 's/^StartLimitIntervalSec=0$/StartLimitIntervalSec=10/'
    mutant_is_caught agent_unit_sandboxed "$exact" 's/^LimitNOFILE=8192$/&\nProtectSystem=full/'
    mutant_is_caught service_says_start "$exact" 's/( rollback-check \$AGENT_STATE_DIR) timer$/\1 start/'
    mutant_is_caught service_limit_times_1000 "$exact" 's/^TimeoutStartSec=60$/TimeoutStartSec=60000/'
    mutant_is_caught service_condition_dropped "$exact" '/^ConditionPathExists=/d'
    mutant_is_caught timer_accuracy_dropped "$exact" '/^AccuracySec=1s$/d'
    mutant_is_caught timer_period_times_1000 "$exact" 's/^OnUnitActiveSec=60$/OnUnitActiveSec=60000/'
    mutant_is_caught timer_first_run_times_1000 "$exact" 's/^OnActiveSec=60$/OnActiveSec=60000/'
    mutant_is_caught timer_not_placed "$exact" '/^    place_file .*\$ROLLBACK_TIMER_NAME" 644$/d; s/"\$DEST\$UNIT_DIR\/\$ROLLBACK_TIMER_NAME" //'
    local order='units: daemon-reload, the timer, then the agent'
    mutant_is_caught timer_not_enabled "$order" '/enable --now "\$ROLLBACK_TIMER_NAME"$/d'
    mutant_is_caught timer_not_started "$order" 's/enable --now "\$ROLLBACK_TIMER_NAME"$/enable "$ROLLBACK_TIMER_NAME"/'
    mutant_is_caught timer_after_the_agent "$order" '/enable --now "\$ROLLBACK_TIMER_NAME"$/d; s/^        start_agent$/&\n        systemd_accepts "$(files_in_place)" enable --now "$ROLLBACK_TIMER_NAME"/'
    mutant_is_caught timer_before_the_reload "$order" '/enable --now "\$ROLLBACK_TIMER_NAME"$/d; s/^        systemd_accepts .* daemon-reload$/        systemd_accepts "$(files_in_place)" enable --now "$ROLLBACK_TIMER_NAME"\n&/'
    mutant_is_caught timer_outside_the_helper 'busy: timer lost twice is repeated' 's/systemd_accepts "\$\(files_in_place\)" enable --now /"$SYSTEMCTL" enable --now /'
}

# R01AX7: what an update of the agent keeps of the owner's linux.yaml. Each check starts from the file a first run wrote on a machine with journalctl, dpkg-query and apt.
readonly OFF_LINE='kept off (it was off in linux.yaml; set'
MODEL_FILE="$REPO_DIR/crates/agent-linux/src/model.rs"
readonly UNREAD='linux.yaml has a form this installer does not read: line'

settings_root() {
    local name
    prepare_plain
    mkdir -m 0700 "$ROOT/root"
    for name in journalctl dpkg-query apt; do plant_program "$name" exec || return 1; done
    SETTINGS="$ROOT/etc/ostyr/linux.yaml"
    install_as bundle && cp "$SETTINGS" "$HARNESS/settings.first"
}

settings_changed() {
    settings_root && sed -i -E "$1" "$SETTINGS" && ! cmp -s "$SETTINGS" "$HARNESS/settings.first" && cp "$SETTINGS" "$HARNESS/settings.old"
}

settings_with() {
    settings_root && printf '%b' "$1" >>"$SETTINGS" && cp "$SETTINGS" "$HARNESS/settings.old"
}

update_settings() { install_as bundle; }

reset_settings() { run_fast --reset-settings "$STAGE" "$GOOD" "$(digest_of "$GOOD")"; }

settings_copies() { find "$ROOT/etc/ostyr" -name 'linux.yaml.before-*' | sort; }

settings_untouched() {
    [ -z "$(settings_copies)" ] && ! grep -q '^not kept' "$HARNESS/last.out"
}

said() { grep -Fxq -- "$1" "$HARNESS/last.out"; }

one_copy_of_the_old_file() {
    local copy
    copy="$(settings_copies)"
    [ "$copy" = "$SETTINGS.before-$(sha_of "$HARNESS/settings.old" | cut -c1-12)" ] && cmp -s "$HARNESS/settings.old" "$copy" && [ "$(stat -c '%U:%G %a %h' "$copy")" = 'root:root 600 1' ] &&
        said "your linux.yaml as it was: $copy"
}

settings_rerun_is_silent() {
    local before
    settings_root || return 1
    set_dates_back
    before="$(file_state)"
    update_settings && [ "$before" = "$(file_state)" ] && settings_untouched && ! grep -Fq 'linux.yaml)' "$HARNESS/last.out"
}

settings_off_is_kept() {
    local section="$1" word="$2" back="$3" line="$4"
    settings_changed "/^$section:/,/^[^ ]/s/^  (enabled|manager): (true|apt)\$/  \\1: $word/" || return 1
    update_settings && cmp -s "$SETTINGS" "$HARNESS/settings.old" && settings_untouched && said "$section: $OFF_LINE $back to turn it on)" && said "$line" &&
        [ "$(grep -Fc "$OFF_LINE" "$HARNESS/last.out")" -eq 1 ]
}

settings_probe_off() {
    settings_off_is_kept exec_probe false 'enabled: true' 'agent-linux-install: warning: programs started here and the decoy files are not watched' && no_trap_text || return 1
    rm "$ROOT$DECOY_AWS"
    sed -i '/^  decoys:/,/^journal:/{/^  /d}' "$SETTINGS"
    update_settings && [ ! -e "$ROOT$DECOY_AWS" ] && said "decoy not planted (the exec probe is off): $DECOY_AWS" && [ -f "$ROOT$DECOY_KDBX" ] && no_trap_text &&
        ! grep -Fq "$DECOY_AWS" "$SETTINGS" && grep -Fxq "    - $DECOY_KDBX" "$SETTINGS"
}

settings_absent_section_is_named() {
    settings_changed '/^journal:$/,+1d' && update_settings && cmp -s "$SETTINGS" "$HARNESS/settings.first" && said 'journal: on (it was not in linux.yaml)' && settings_untouched
}

settings_section_without_enabled_is_off() {
    settings_changed '/^journal:$/{n;s/.*/  interval_seconds: 30/}' && update_settings && said "journal: $OFF_LINE enabled: true to turn it on)" && one_copy_of_the_old_file &&
        said 'not kept: journal.interval_seconds (was 30)' && [ "$(grep -A1 -Fx 'journal:' "$SETTINGS" | tail -n 1)" = '  enabled: false' ]
}

settings_other_manager_is_named() {
    settings_changed 's/^  manager: apt$/  manager: dnf/' && update_settings && cmp -s "$SETTINGS" "$HARNESS/settings.first" && said 'not kept: updates.manager (was dnf)' && one_copy_of_the_old_file
}

# The line behind the value of an off is dropped with it, so it is named.
settings_off_with_a_comment() {
    settings_changed 's/^  enabled: true$/&  # why/; /^journal:/,/^packages:/s/true  # why/false   # private/' && update_settings && said "journal: $OFF_LINE enabled: true to turn it on)" &&
        said 'not kept: the comments of journal' && said 'not kept: the comments of packages' && one_copy_of_the_old_file && [ "$(grep -A1 -Fx 'journal:' "$SETTINGS" | tail -n 1)" = '  enabled: false' ]
}

# The file now in place is refused at this line before any write or call that changes the agent; with --reset-settings, a fresh file and one copy.
settings_refused_at() {
    local line="$1" before
    set_dates_back
    before="$(file_state)"
    : >"$STUB_DIR/calls"
    ! update_settings && grep -Fq -- "$UNREAD $line, nothing was changed" "$HARNESS/last.out" && [ "$before" = "$(file_state)" ] && never_called stop && never_called kill && never_called enable || return 1
    reset_settings && cmp -s "$SETTINGS" "$HARNESS/settings.first" && one_copy_of_the_old_file &&
        said "not kept: the whole file (line $line has a form this installer does not read): what was off in it may be on now"
}

settings_form_refused() { settings_changed "$2" && settings_refused_at "$1"; }

settings_tail_refused() { settings_with "$2" && settings_refused_at "$(($(wc -l <"$HARNESS/settings.first") + $1))"; }

readonly SETTINGS_ODD=$'settings:\n  poll_millis: 250\n\n  # in a section\nisolation:\n  dns: [192.0.2.1,\n    "192.0.2.2"]\ncredentials_path: "/etc/with space/cred"   # mine\nmetrics  :   # odd\n     interval_seconds:   300\n     mounts:\n     - /\n     - "/srv: [a"\n"osquery":\n  deadline_seconds: 90\n# between two\n\'clamav\': {enabled: true, socket: \'/run/it\'\'s.ctl\'}\nsuricata:\n  enabled: true\n  eve_path: "/var/log/a#b \\" {"\nremote_addresses:\n  enabled: true\n  eve_path: /var/log/suricata/eve-flow.json\ndocker_logs:\n  enabled: false\n  exclude_ids: []\nwatched_units:\n  - home-backup.timer\ndisks:\n  enabled: false\nfim:\n  table: /etc/ostyr/fim-roles.yaml\n  role: homelab\n  planted: /etc/ostyr/fim-planted.tsv\n\n# the last line'

settings_sections_carried() {
    settings_root || return 1
    printf '%s' "$SETTINGS_ODD" >>"$SETTINGS"
    set_dates_back
    update_settings && [ "$(cat "$SETTINGS")" = "$(cat "$HARNESS/settings.first")"$'\n'"$SETTINGS_ODD" ] && [ "$(tail -c 1 "$SETTINGS" | wc -l)" -eq 1 ] && settings_untouched &&
        said 'credentials_path: kept' || return 1
    set_dates_back
    file_state >"$HARNESS/settings.before"
    update_settings && cmp -s "$HARNESS/settings.before" <(file_state) && settings_untouched
}

# The same sections in front of ours and in another order: each once, whole.
settings_sections_moved() {
    settings_root || return 1
    { printf 'suricata:\n  enabled: true\nmetrics:\n  interval_seconds: 300\n'; cat "$HARNESS/settings.first"; printf 'fim:\n  role: x\nclamav:\n  enabled: true\n'; } >"$SETTINGS"
    update_settings && settings_untouched && [ "$(cat "$SETTINGS")" = "$(cat "$HARNESS/settings.first"; printf 'metrics:\n  interval_seconds: 300\nclamav:\n  enabled: true\nsuricata:\n  enabled: true\nfim:\n  role: x\n')" ]
}

settings_comments_kept() {
    settings_root || return 1
    { printf '# at the top\n\n'; sed 's|^    - /root/passwords.kdbx$|  # in the list\n&\n# behind the list|' "$HARNESS/settings.first"; printf 'suricata:\n# at the margin\n  enabled: true\n# at the end\n'; } >"$SETTINGS"
    cp "$SETTINGS" "$HARNESS/settings.old"
    update_settings && cmp -s "$SETTINGS" "$HARNESS/settings.old" && settings_untouched
}

settings_dropped_comments_are_named() {
    settings_with '# about nothing\n\n' && sed -i 's/^agent_file: .*$/&  # ours/' "$SETTINGS" && cp "$SETTINGS" "$HARNESS/settings.old" && update_settings && cmp -s "$SETTINGS" "$HARNESS/settings.first" &&
        said 'not kept: the comments of sensor' && said 'not kept: the comments of agent_file' && one_copy_of_the_old_file
}

settings_unknown_section_is_named() {
    settings_with 'deception:\n  enabled: true\nsuricata:\n  enabled: true\n' && update_settings && said 'not kept: the section deception' && one_copy_of_the_old_file &&
        [ "$(cat "$SETTINGS")" = "$(cat "$HARNESS/settings.first"; printf 'suricata:\n  enabled: true\n')" ]
}

settings_inner_keys_are_named() {
    settings_changed 's/^(  window_seconds: )240$/\1120/; s/^(  max_restarts_per_hour: ).*$/\1"6"/; s/^(export_path: ).*$/\1\/srv\/t.log/; s/^journal:$/&\n  interval_seconds: 30\n  max_entries_per_round: "$(id) x"/' &&
        update_settings && cmp -s "$SETTINGS" "$HARNESS/settings.first" && one_copy_of_the_old_file && [ "$(grep -c '^not kept' "$HARNESS/last.out")" -eq 5 ] &&
        said 'not kept: sensor.window_seconds (was 120)' && said 'not kept: sensor.max_restarts_per_hour (was 6)' && said 'not kept: export_path (was /srv/t.log)' &&
        said 'not kept: journal.interval_seconds (was 30)' && said 'not kept: journal.max_entries_per_round'
}

settings_long_value_is_not_printed() {
    local value
    value="$(printf 'a%.0s' $(seq "$1"))"
    settings_changed "s/^(export_path: ).*\$/\\1$value/" && update_settings && said "not kept: export_path$2"
}

settings_quotes_are_no_change() {
    settings_changed 's/^(agent_file: )(.*)$/\1"\2"/; s/^(audit_file: )(.*)$/\1'"'\\2'"'/' && update_settings && cmp -s "$SETTINGS" "$HARNESS/settings.first" && settings_untouched
}

settings_scope_is_kept() {
    settings_changed '/^journal:$/{n;s/$/\n  scope: system  # family/}' && update_settings && cmp -s "$SETTINGS" "$HARNESS/settings.old" && settings_untouched && said 'journal.scope: kept (is system)'
}

settings_reset_names_all() {
    settings_changed 's/^  enabled: true$/  enabled: false/; s/^    - .*passwords.*$/    - \/opt\/mine/; $a\credentials_path: /srv/c\nfim:\n  role: x' && sed -i '1i # mine' "$SETTINGS" && cp "$SETTINGS" "$HARNESS/settings.old" &&
        reset_settings && cmp -s "$SETTINGS" "$HARNESS/settings.first" && one_copy_of_the_old_file && ! grep -Fq "$OFF_LINE" "$HARNESS/last.out" &&
        [ "$(grep '^not kept' "$HARNESS/last.out")" = "$(printf 'not kept: %s\n' 'the lines at the top' exec_probe.decoys 'exec_probe.enabled (was false)' 'journal.enabled (was false)' 'packages.enabled (was false)' \
            'the section credentials_path' 'the section fim')" ]
}

settings_reset_of_ours_keeps_no_copy() {
    settings_root && reset_settings && cmp -s "$SETTINGS" "$HARNESS/settings.first" && settings_untouched
}

settings_same_loss_one_copy() {
    settings_with 'other: 1\n' && update_settings && one_copy_of_the_old_file && cp "$HARNESS/settings.old" "$SETTINGS" && update_settings && one_copy_of_the_old_file
}

settings_ninth_copy_refused() {
    local i before
    settings_with 'other: 1\n' || return 1
    for i in 1 2 3 4 5 6 7; do echo "$i" >"$SETTINGS.before-$i"; done
    update_settings && [ "$(settings_copies | wc -l)" -eq 8 ] || return 1
    printf 'other: 2\n' >>"$SETTINGS"
    set_dates_back
    before="$(file_state)"
    : >"$STUB_DIR/calls"
    ! update_settings && [ "$before" = "$(file_state)" ] && never_called stop && never_called enable && grep -Fq 'there are 8 already, nothing was changed' "$HARNESS/last.out" || return 1
    for i in $(settings_copies); do grep -Fq -- "$i" "$HARNESS/last.out" || return 1; done
    rm "$SETTINGS.before-3"
    update_settings && [ "$(settings_copies | wc -l)" -eq 8 ]
}

settings_planted_copy_refused() {
    local kind="$1" needle="$2" copy before
    settings_with 'other: 1\n' || return 1
    copy="$SETTINGS.before-$(sha_of "$SETTINGS" | cut -c1-12)"
    case "$kind" in
        other) echo mine >"$copy" ;;
        link) ln -s "$OUTSIDE/none" "$copy" ;;
        foreign) cp "$SETTINGS" "$copy" && chown 1000:1000 "$copy" ;;
    esac
    before="$(file_state)"
    ! update_settings && grep -Fq -- "$needle" "$HARNESS/last.out" && [ "$before" = "$(file_state)" ] && [ ! -e "$OUTSIDE/none" ]
}

settings_file_refused() {
    local kind="$1" needle="$2" before
    settings_root || return 1
    case "$kind" in
        two-links) ln "$SETTINGS" "$ROOT/second-name" ;;
        group) chmod 0664 "$SETTINGS" ;;
        other) chmod 0646 "$SETTINGS" ;;
        big) printf '#%0*d\n' "$((65535 - $(stat -c %s "$SETTINGS")))" 0 >>"$SETTINGS" ;;
    esac
    before="$(file_state)"
    ! update_settings && grep -Fq -- "$needle" "$HARNESS/last.out" && [ "$before" = "$(file_state)" ] && ! reset_settings && [ "$before" = "$(file_state)" ]
}

settings_of_64_kib_pass() {
    settings_root && printf 'fim:\n#%0*d\n' "$((65529 - $(stat -c %s "$SETTINGS")))" 0 >>"$SETTINGS" && [ "$(stat -c %s "$SETTINGS")" -eq 65536 ] && cp "$SETTINGS" "$HARNESS/settings.old" && update_settings &&
        cmp -s "$SETTINGS" "$HARNESS/settings.old"
}

# settings_run_with <line to insert> <text>: a run of the installer with one more line before the first line that holds the text.
settings_run_with() {
    local cut="$HARNESS/install-settings.sh"
    awk -v line="$1" -v text="$2" 'index($0, text) && !done { print line; done = 1 } { print }' "$FAST_INSTALL" >"$cut"
    chmod 0755 "$cut"
    ! cmp -s "$cut" "$FAST_INSTALL" && STUB_LOSSES="$RECORDED_LOSSES" STUB_STATE="$STUB_DIR" AGENT_INSTALL_ROOT="$ROOT" "$cut" "$STAGE" "$GOOD" "$(digest_of "$GOOD")" >"$HARNESS/last.out" 2>&1
}

settings_changed_meanwhile_are_kept() {
    settings_with 'other: 1\n' || return 1
    ! settings_run_with 'echo "late: 1" >>"$DEST$CONFIG_DIR/linux.yaml"' '    ensure_root_dir "$DEST$STATE_DIR" 700' && grep -Fq 'linux.yaml was changed during this run and was kept' "$HARNESS/last.out" &&
        [ "$(tail -n 2 "$SETTINGS")" = $'other: 1\nlate: 1' ] && [ -z "$(settings_copies)" ] || return 1
    rm "$SETTINGS"
    ! settings_run_with 'echo "late: 1" >"$DEST$CONFIG_DIR/linux.yaml"' '    ensure_root_dir "$DEST$STATE_DIR" 700' && grep -Fq 'linux.yaml was made during this run and was kept' "$HARNESS/last.out" && [ "$(cat "$SETTINGS")" = 'late: 1' ]
}

settings_killed_before_the_new_file() {
    settings_with 'other: 1\n' || return 1
    { ! settings_run_with 'kill -9 $$' '    place_file "$BUNDLE_COPY/render/linux.yaml"'; } 2>/dev/null
    cmp -s "$SETTINGS" "$HARNESS/settings.old" && one_copy_of_the_old_file && said 'not kept: the section other' && update_settings && one_copy_of_the_old_file && cmp -s "$SETTINGS" "$HARNESS/settings.first"
}

settings_list_is_the_agents() {
    local names
    names="$(sed -n '/^pub struct LinuxFile {$/,/^}$/p' "$MODEL_FILE" | awk '/#\[serde\(skip\)\]/ { skip = 1; next } /^    pub / { if (!skip) { sub(/:.*/, ""); print $2 } skip = 0 }' | sort)"
    [ "$(wc -l <<<"$names")" -gt 15 ] &&
        [ "$names" = "$(sed -nE 's/^readonly (WRITTEN_PATHS|WRITTEN_SECTIONS|CARRIED_SECTIONS)=\((.*)\)$/\2/p' "$FILE_INSTALL" | tr ' ' '\n' | sort)" ]
}

run_replace_mutants() {
    local good='replace: newer keys, the marker, nothing else' cut='replace: a run cut' switch='/^switch_keys\(\)/,/^\}/' ready='/^refuse_unready_agent\(\)/,/^\}/' judge='/^judge_earlier_run\(\)/,/^\}/'
    local signal check complete='/^complete_keys\(\)/,/^\}/' ending='/^end_earlier_run\(\)/,/^\}/' replace='/^replace_keys\(\)/,/^\}/' silent='replace: no record' last='/^last_keys_verdict\(\)/,/^\}/'
    mutant_is_caught replace_second_place 'replace: the option after --restart-running' 's/^        shift$/&\n        if [ "${1:-}" = --replace-keys ]; then shift; set -- "" "$@"; MODE_REPLACE=1; fi/'
    mutant_is_caught replace_any_count 'replace: a fourth argument' 's/^    \{ \[ \$# -eq 3 \] && \[\[ \$2/    { [[ $2/'
    mutant_is_caught replace_no_digest 'replace: no digest' 's/^    \{ \[ \$# -eq 3 \] && \[\[ \$2 .*$/    set -- "$1" "${2:-}" "${3:-}"/'
    mutant_is_caught replace_twice 'replace: the option twice' 's/ && \[\[ \$2 != --\* \]\] && / \&\& /'
    mutant_is_caught replace_stops "$good" "$switch"'s/^    complete_keys$/    "$SYSTEMCTL" stop "$UNIT_NAME"\n&/'
    mutant_is_caught replace_certificate "$good" "$switch"'s/^    complete_keys$/    place_file "$BUNDLE_COPY\/platform-ca.pem" "$DEST$CONFIG_DIR\/agent.crt" 644\n&/'
    mutant_is_caught replace_agent_unchecked 'replace: a bundle of another agent' '/^    check_bundle_of_this_host$/d'
    mutant_is_caught replace_tenant_only 'replace: a bundle of another agent' 's/^(    for line in "tenant: [^;]*") "agent_id: [^;]*;/\1;/'
    mutant_is_caught replace_agent_only 'replace: a bundle of another tenant' 's/^    for line in "tenant: \\"\$ENROL_TENANT\\"" /    for line in /'
    mutant_is_caught replace_second_line 'replace: a second tenant line' 's/^        \{ \[ "\$\(grep -ac .*\)" -eq 1 \] && grep/        { grep/'
    mutant_is_caught replace_edited 'replace: a file edited by hand' "$ready"'s/^        keys_may_be_replaced .*$/        :/'
    mutant_is_caught replace_stopped 'replace: a stopped unit' "$ready"'s/^    \{ service_managed && unit_is_running .*$/    true ||/'
    mutant_is_caught replace_pending 'replace: an update that waits' '/^if \[ "\$MODE_REPLACE" -eq 1 \]/,/^fi/{/take_update_lock/d}'
    mutant_is_caught replace_update_lock 'replace: an update that runs' '/^if \[ "\$MODE_REPLACE" -eq 1 \]/,/^fi/{/take_update_lock/d}'
    mutant_is_caught replace_open_etc 'replace: a group-writable /etc is' "$ready"'{/refuse_unsafe_ancestors/d}'
    mutant_is_caught replace_open_config 'replace: a group-writable /etc/ostyr' "$ready"'{/check_config_dir/d}; /^refuse_other_state_directory\(\)/,/^\}/{/check_config_dir/d}'
    mutant_is_caught replace_marker_unchecked 'replace: a damaged marker' "$ready"'{/check_marker/d}'
    mutant_is_caught replace_keys_link 'replace: a link in place of the keys' "$ready"'{/check_keys_file/d}'
    mutant_is_caught replace_destinations 'replace: a host with a shell.yaml' "$ready"'s/^    check_marker .*$/    check_destinations/'
    mutant_is_caught replace_four_files 'replace: a bundle without keys' "$ready"'{/^    \[ "\$HAS_KEYS" -eq 1 \]/d}'
    mutant_is_caught replace_older 'replace: an older bundle' "$ready"'s/^        refuse_older_keys$/        :/'
    mutant_is_caught replace_first_key_only 'replace: only policy-1 older' 's/^    for \(\(j = 0; j < INSTALLED_KEY_COUNT; j\+\+\)\); do$/    for ((j = 0; j < 1; j++)); do/'
    mutant_is_caught replace_public_key 'replace: another key of the same date' 's/\{ \[ "\$\{READ_PUBLIC_KEYS\[j\]\}" = "\$\{installed_keys\[j\]\}" \] && /{ /'
    mutant_is_caught replace_written_again 'replace: the same bundle again changes no file' "$replace"'s/if cmp -s "\$render" "\$keys"; then confirm_installed_keys; else switch_keys; fi/switch_keys/; s/^    if \[ -f "\$target" \] && \[ ! -L "\$target" \] && cmp -s/    if false \&\& cmp -s/'
    mutant_is_caught replace_proof_skipped 'replace: the same bundle again without a record' '/^confirm_installed_keys\(\)/,/^\}/s/^    wait_keys_verdict .*$/    KEYS_VERDICT=applied/'
    mutant_is_caught replace_refused_is_silent 'replace: the same bundle again, refused' '/^confirm_installed_keys\(\)/,/^\}/{/!= refused/d}'
    mutant_is_caught replace_refused_as_applied 'replace: refused' 's/echo "\$\{BASH_REMATCH\[2\]\}"; else/echo applied; else/'
    mutant_is_caught replace_no_record_is_success "$silent" 's/; else echo none; fi$/; else echo applied; fi/'
    mutant_is_caught replace_digest_not_compared "$silent" 's/ && \[ "\$\{BASH_REMATCH\[1\]\}" = "\$digest" \]//'
    mutant_is_caught replace_quotes_dropped 'replace: an order that carries the words' "/^readonly KEYS_RECORD_RE=/s/=.*/='file_sha256[^0-9a-f]*([0-9a-f]{64}).*result[^a-z]*(applied|refused)'/"
    mutant_is_caught replace_first_record 'replace: applied, then refused' "$last"'s/\| tail -n 1 /| head -n 1 /'
    mutant_is_caught replace_half_line 'replace: a line without its end' "$last"'s/"\$RD_HEAD" -n "\$\(wc -l <"\$copy"\)" "\$copy"/cat "$copy"/'
    mutant_is_caught replace_whole_audit 'replace: a record more than 1 MiB back' "$last"'s/tail -c "\$bytes" "\$audit"/cat "$audit"/'
    mutant_is_caught replace_short_tail 'replace: a record behind 1 MB' '/^readonly AUDIT_TAIL_BYTES=/s/1048576/65536/'
    mutant_is_caught replace_audit_link 'replace: an audit that is a link' "$last"'s/ && \[ ! -L "\$audit" \]//'
    mutant_is_caught replace_text_grep 'replace: a record behind 1 MB' "$last"'s/grep -aoE/grep -oE/'
    mutant_is_caught replace_many_reads "$silent" '/^readonly AUDIT_ATTEMPTS=/s/60/60000/'
    mutant_is_caught replace_one_read_less 'replace: a record at the last read' '/^readonly AUDIT_ATTEMPTS=/s/60/59/'
    mutant_is_caught replace_other_pause "$good" '/^readonly AUDIT_WAIT_SECONDS=/s/2/3/'
    mutant_is_caught replace_mark_first "$silent" "$switch"'s/^    complete_keys$/    mark_installed_keys\n&/'
    mutant_is_caught replace_copy_after "$silent" "$switch"'s/^        place_key_file "\$keys" "\$previous".*$/        :/; '"$switch"'s/^    complete_keys$/    place_key_file "$keys" "$previous" 644\n&/'
    mutant_is_caught replace_copy_removed_first "$silent" "$switch"'s/^    complete_keys$/    remove_previous_keys\n&/'
    mutant_is_caught confirm_journal_unasked 'replace: the same bundle again, the running program refuses the file' '/^confirm_installed_keys\(\)/,/^\}/{/verdict_since_the_record/d}'
    mutant_is_caught confirm_any_process 'replace: the same bundle again, another process refused the file' '/^verdict_since_the_record\(\)/,/^\}/s/ "_PID=\$pid"/ _PID=110/'
    mutant_is_caught confirm_whole_journal 'replace: the same bundle again, refused before it was taken' 's/ "--since=@\$moment"//'
    mutant_is_caught confirm_unread_is_taken 'replace: the same bundle again, a journal that cannot be read' '/^confirm_installed_keys\(\)/,/^\}/{/!= unread/,+1d}'
    mutant_is_caught stop_no_trap 'replace: stopped by INT while it waits' '/^put_back_on_a_stop\(\)/,/^\}/s/^    trap .*$/    :/'
    mutant_is_caught stop_trap_only_after_a_cut 'replace: stopped by INT while it waits' "$switch"'{/^    put_back_on_a_stop$/d}'
    mutant_is_caught stop_trap_not_after_a_cut 'replace: a run cut after the keys, the same command stopped' "$replace"'{/put_back_on_a_stop/d}'
    mutant_is_caught stop_trap_not_for_the_earlier "$cut after the keys, a newer bundle stopped in the first wait" "$replace"'s/^    if (.* = open \]); then put_back_on_a_stop; fi$/    if \1 \&\& cmp -s "$render" "$keys"; then put_back_on_a_stop; fi/'
    mutant_is_caught stop_trap_after_the_file 'replace: stopped right after the new file' "$switch"'{/^    put_back_on_a_stop$/d;s/^    place_key_file "\$BUNDLE_COPY.*$/&\n    put_back_on_a_stop/}'
    mutant_is_caught stop_says_nothing 'replace: stopped by INT while it waits' '/^put_back_on_a_stop\(\)/,/^\}/s/fail "[^"]*"/exit 1/'
    for signal in INT TERM HUP QUIT PIPE; do
        check="replace: stopped by $signal while it waits"
        if [ "$signal" = PIPE ]; then check='replace: a closed pipe'; fi
        mutant_is_caught "stop_without_$signal" "$check" "/^readonly STOP_SIGNALS=/s/( |\\()$signal( |\\))/\\1\\2/"
    done
    mutant_is_caught stop_second_counts 'replace: stopped twice' '/^put_back_on_a_stop\(\)/,/^\}/s/trap "" "[^"]*"; //'
    mutant_is_caught stop_undoes_the_answer 'replace: stopped after the answer' "$complete"'{/^    trap /d}'
    mutant_is_caught stop_undoes_the_earlier_answer 'replace: stopped after the answer to an earlier run' "$ending"'{/^        trap /d}'
    mutant_is_caught stop_is_deaf_afterwards 'replace: a full run after a cut one can be stopped' "$ending"'{/\|\| trap - /d}'
    mutant_is_caught output_ends_the_run 'replace: an output that cannot be written' "$complete"'s/ \|\| true$//'
    mutant_is_caught put_back_copy_unnamed 'replace: stopped and no way back' 's/, the old keys are in \$\(quoted "[^"]*"\), /, /'
    mutant_is_caught cut_marker_after_the_removal 'replace: B taken, cut before the marker, then a bundle that is refused' "$complete"'{/^    mark_installed_keys$/d;s/^    remove_previous_keys$/&\n    mark_installed_keys/}'
    mutant_is_caught replace_copy_mode "$silent" "$switch"'s/"\$\(stat -c %a "\$keys"\)"/644/'
    mutant_is_caught replace_readback 'replace: a file changed after the record' "$complete"'s/ && ! cmp -s "\$render" "\$keys"/ \&\& false/'
    mutant_is_caught replace_put_back_unnamed 'replace: a put-back that fails' '/^put_previous_keys_back\(\)/,/^\}/{s/^(    mv .*) \|\|$/\1 || true/;/^        fail /d}'
    mutant_is_caught cut_put_back_over_proof 'replace: B taken, cut before the marker, then a bundle that is refused' "$ending"'s/if \[ "\$KEYS_VERDICT" = applied \]; then/if false; then/'
    mutant_is_caught cut_install_always_back 'replace: B taken, cut before the marker, then an install' "$ending"'s/if \[ "\$KEYS_VERDICT" = applied \]; then/if [ "$MODE_REPLACE" -eq 1 ]; then/'
    mutant_is_caught cut_copy_over_the_marker "$cut after mark, then an install" "$judge"'s/keys_match_marker "\$keys" "\$marker" \|\| //'
    mutant_is_caught cut_copy_written_again 'replace: B without a record' "$switch"'s/^    if \[ "\$EARLIER_RUN" != open \]; then$/    if true; then/'
    mutant_is_caught cut_install_refused "$cut after keys, then an install" 's/^    judge_earlier_run$/&\n    [ "$EARLIER_RUN" != open ] || [ "$MODE_REPLACE" -eq 1 ] || fail "use --replace-keys"/'
    mutant_is_caught cut_install_keeps_unproved 'replace: B not taken, then an install' "$ending"'s/^            EARLIER_RUN=missing$/            :/'
    mutant_is_caught cut_install_waits "$cut after keys, then an install" 's/^    end_earlier_run 1$/    end_earlier_run 60/'
    mutant_is_caught cut_date_asks_the_marker 'replace: cut after the keys, then a bundle between' "$judge"'s/^            if \[ -e "\$keys" \] && /            if keys_match_marker "$keys" "$marker" \&\& /'
    mutant_is_caught cut_date_of_the_copy_only 'replace: cut after the keys, then an install between' "$judge"'{/refuse_keys_older_than "\$keys"/s/refuse.*/:/}'
    mutant_is_caught cut_date_of_the_keys_only 'replace: a lost keys file, then a bundle older than the copy' "$judge"'{/\|\| refuse_keys_older_than "\$previous"/d}'
    mutant_is_caught cut_copy_unjudged 'replace: a copy that the marker does not name' "$judge"'{/^        keys_match_marker "\$previous"/d}'
    mutant_is_caught cut_copy_shape 'replace: a copy of a bad shape' "$judge"'{/count_installed_keys "\$previous"/d}'
    mutant_is_caught cut_copy_link 'replace: a copy as link' "$judge"'{/^    check_keys_file "\$previous"$/d}'
    mutant_is_caught cut_copy_fifo 'replace: a copy as fifo' "$judge"'{/^    check_keys_file "\$previous"$/d}'
    mutant_is_caught cut_copy_links 'replace: a copy as two-links' "$judge"'{/^    check_keys_file "\$previous"$/d}'
    mutant_is_caught cut_marker_of_no_keys 'replace: keys: [] with a marker of before' "$switch"'{/^        mark_installed_keys$/d}'
    mutant_is_caught cut_lost_keys 'replace: a lost keys file comes from the copy' "$ending"'s/^        missing\)$/        none)/'
}

settings_new_field_is_seen() {
    local model="$HARNESS/model.rs"
    sed 's/^    pub fim: Option<FimFile>,$/&\n    #[serde(default)]\n    pub later: LaterSettings,/' "$MODEL_FILE" >"$model"
    ! cmp -s "$model" "$MODEL_FILE" && settings_list_is_the_agents && ! MODEL_FILE="$model" settings_list_is_the_agents
}

run_six_mutants() {
    local left='six: a running agent, '
    mutant_is_caught six_37_refused 'six: 37 lines are installed' '/^        "\$KEYS_LINE_COUNT"\) BUNDLE_KEY_COUNT/d'
    mutant_is_caught six_19_refused 'six: 19 lines are installed' '/^        "\$FIRST_KEYS_LINE_COUNT"\) BUNDLE_KEY_COUNT/d'
    mutant_is_caught six_25_accepted 'six: 25 lines are refused' 's/^        "\$KEYS_LINE_COUNT"\) BUNDLE_KEY_COUNT.*$/&\n        25) BUNDLE_KEY_COUNT=4 ;;/'
    mutant_is_caught six_tail_unchecked 'six: no last LF' '/^    \[ "\$\(tail -c 1 "\$file" \| wc -l\)" -eq 1 \] \|\| lines_in_file=0$/d; s/^    lines_in_file="\$\(wc -l <"\$file"\)"$/    lines_in_file="$(grep -c "" "$file")"/'
    mutant_is_caught six_three_read 'six: a wider scope for deploy-1' 's/^    read_keys "\$file" "\$KEYS_NAME" "\$BUNDLE_KEY_COUNT"$/    read_keys "$file" "$KEYS_NAME" "$FIRST_KEY_COUNT"/'
    mutant_is_caught six_twice_neighbours 'six: keys 0 and 5 are one public key' 's/ \| sort -u \| wc -l/ | uniq | wc -l/'
    mutant_is_caught six_twice_accepted 'six: keys 3 and 5 are one public key' '/names one public key twice"$/d'
    mutant_is_caught six_scope_begins 'six: a wider scope for shell-1' 's/\[ "\$\{lines\[base \+ 5\]\}" = "    actions: \$\{KEY_ACTIONS\[j\]\}" \]/[[ ${lines[base + 5]} == "    actions: ${KEY_ACTIONS[j]%]}"* ]]/'
    mutant_is_caught six_id_begins 'six: a longer id for shell-1' 's/\[ "\$\{lines\[base\]\}" = "  - id: \$\{KEY_IDS\[j\]\}" \]/[[ ${lines[base]} == "  - id: ${KEY_IDS[j]}"* ]]/'
    mutant_is_caught six_class_of_one 'six: another class for scan-1' 's/^        (\[ "\$\{lines\[base \+ 1\]\}" = )/        [ "$j" -eq 3 ] || \1/'
    mutant_is_caught six_other_action 'six: 37 lines are installed' "/^readonly KEY_ACTIONS=/s/open_shell/update/"
    mutant_is_caught six_cap_thousand 'six: 2049 bytes are refused' '/^readonly MAX_KEYS_BYTES=/s/$/000/'
    mutant_is_caught six_cap_below 'six: 2048 bytes are read' '/^readonly MAX_KEYS_BYTES=/s/2048/2047/'
    mutant_is_caught six_old_read_as_six 'six: 19 lines, then 37 newer' 's/^(        "\$FIRST_KEYS_LINE_COUNT"\) INSTALLED_KEY_COUNT=)"\$FIRST_KEY_COUNT"/\1"$KEY_COUNT"/'
    mutant_is_caught six_installed_unread 'six: 37 lines, then the same' '/^        "\$KEYS_LINE_COUNT"\) INSTALLED_KEY_COUNT/d'
    mutant_is_caught six_fewer_accepted 'six: 37 lines, then 19 newer are refused' '/^    \[ "\$BUNDLE_KEY_COUNT" -ge "\$INSTALLED_KEY_COUNT" \] \|\|$/,+1d'
    mutant_is_caught six_fewer_replaced 'six: replace: 37 lines, then 19 newer' '/^    \[ "\$BUNDLE_KEY_COUNT" -ge "\$INSTALLED_KEY_COUNT" \] \|\|$/,+1d'
    mutant_is_caught six_bundle_read_as_six 'keys: a recovery replaces the installed keys' 's/^(    read_keys "\$BUNDLE_COPY\/\$KEYS_NAME" "\$KEYS_NAME") "\$BUNDLE_KEY_COUNT"$/\1 "$KEY_COUNT"/'
    mutant_is_caught six_first_three_compared 'six: 37 lines, then newer ones with an older scan-1' 's/^    for \(\(j = 0; j < INSTALLED_KEY_COUNT; j\+\+\)\); do$/    for ((j = 0; j < 3 \&\& j < INSTALLED_KEY_COUNT; j++)); do/'
    mutant_is_caught six_last_not_compared 'six: replace: only an older shell-1' 's/^    for \(\(j = 0; j < INSTALLED_KEY_COUNT; j\+\+\)\); do$/    for ((j = 0; j < 5 \&\& j < INSTALLED_KEY_COUNT; j++)); do/'
    mutant_is_caught six_added_unchecked "${left}19 to 37 lines without the option" 's/then refuse_added_keys; else/then :; else/'
    mutant_is_caught six_added_late "${left}19 to 37 lines without the option" 's/then refuse_added_keys; else/then :; else/; s/^    place_keys$/    refuse_added_keys\n&/'
    mutant_is_caught six_added_always "${left}37 to newer 37 lines" 's/^        \[ "\$BUNDLE_KEY_COUNT" -le "\$INSTALLED_KEY_COUNT" \] \|\|$/        false ||/'
    mutant_is_caught six_added_despite_the_option "${left}19 to 37 lines with the option" 's/^            if .*then refuse_added_keys; else .*$/            refuse_added_keys/'
    mutant_is_caught drop_in_after_the_write "${left}19 to 37 lines with the option and a drop-in" 's/else refuse_drop_ins; fi$/fi/'
    mutant_is_caught drop_in_of_the_last_reload "${left}19 to 37 lines with the option and a drop-in on the disk" '/^refuse_drop_ins\(\)/,/^\}/{/daemon-reload$/d}'
    mutant_is_caught drop_in_always "${left}newer 19 lines and a drop-in without the option" 's/then refuse_added_keys; else refuse_drop_ins; fi$/then refuse_added_keys; fi; refuse_drop_ins/'
    mutant_is_caught six_added_to_no_keys "${left}keys: [] to 19 lines" 's/^        INSTALLED_KEY_COUNT=0$/        INSTALLED_KEY_COUNT="$BUNDLE_KEY_COUNT"/'
    mutant_is_caught six_added_to_no_file "${left}no keys file" 's/ \|\| \[ ! -e "\$file" \] \|\| keys_may_be_replaced/ || keys_may_be_replaced/'
    mutant_is_caught six_added_after_a_cut "${left}19 to 37 lines after a cut run: refused" '/^    case "\$EARLIER_RUN" in open \| missing\) file=/d'
    mutant_is_caught six_added_after_a_lost_file "${left}19 to 37 lines after a cut run and a lost file" 's/^    case "\$EARLIER_RUN" in open \| missing\) file=.*$/    if [ "$EARLIER_RUN" = open ]; then file="$previous"; else file="$BUNDLE_COPY\/$KEYS_NAME"; fi/'
    mutant_is_caught six_added_to_a_foreign_file 'six: a running agent keeps a file' 's/ \|\| keys_may_be_replaced "\$file" "\$marker"; \}; then$/ || true; }; then/'
    mutant_is_caught started_not_asked 'started: a restarted agent takes the new keys' '/^        ask_started_agent$/d'
    mutant_is_caught started_not_refused 'started: a restarted agent refuses the new keys' '/^    refuse_deaf_agent$/d'
    mutant_is_caught started_old_record 'started: the same file, a restarted agent' 's/AUDIT_MARK="\$\(stat .*\)"/AUDIT_MARK=0/'
    mutant_is_caught started_old_record_of_any 'started: the same file, a restarted agent' 's/if is_left_running && (\[ "\$digest")/if \1/'
    mutant_is_caught started_record_of_the_replaced 'started: the program that was replaced took them' '/^    mark_audit$/{N;/SIGTERM/s/^    mark_audit\n//}'
    mutant_is_caught started_same_file_waits 'started: the same file, the running agent' '/^    if is_left_running && \[ "\$digest" = /d'
    mutant_is_caught started_cursor_late 'started: a restarted agent refuses the new keys' 's/^    note_keys_start$/    :/; s/^        ask_started_agent$/        note_keys_start\n&/'
    mutant_is_caught started_no_cursor 'started: a refusal of before this run' 's/\$\{JOURNAL_CURSOR:\+"[^ ]*"\} //'
    mutant_is_caught started_any_process 'started: a refusal of the program that was replaced' 's/"_PID=\$pid"/"_PID=111"/'
    mutant_is_caught started_any_mention 'started: a line that names the file' "s/^(readonly KEYS_REFUSED_RE=')\(.*\)\.\*/\1/"
    mutant_is_caught started_any_file 'started: the refusal of another file' "/^readonly KEYS_REFUSED_RE=/s/\.\*command-keys.*\$/'/"
    mutant_is_caught started_reload_unseen 'started: the running agent refuses the new keys' 's/\|configuration reload refused\)/)/'
    mutant_is_caught started_run_unseen 'started: a restarted agent refuses the new keys' "s/^(readonly KEYS_REFUSED_RE='\()agent run failed\|/\1/"
    mutant_is_caught started_one_read_less 'started: an answer at the last read' '/^readonly START_KEYS_ATTEMPTS=/s/10/9/'
    mutant_is_caught started_reads_thousand 'started: no answer is no proof' '/^readonly START_KEYS_ATTEMPTS=/s/$/000/'
    mutant_is_caught started_wait_thousand 'started: no answer is no proof' '/^readonly START_KEYS_WAIT_SECONDS=/s/$/000/'
    mutant_is_caught started_old_refusal_wins 'started: the running agent refused the old file' 's/ && ! \{ is_left_running && .* = applied \]; \}//'
    mutant_is_caught started_old_program_wins 'started: the old program took them' 's/! \{ is_left_running && \[ "\$digest" != "\$KEYS_BEFORE" \]/! { true/'
    mutant_is_caught started_applied_of_before 'started: the same file, refused during the run by a clock that was set back' 's/ && \[ "\$digest" != "\$KEYS_BEFORE" \] && \[ "\$record" = applied \]; \}/ \&\& [ "$record" = applied ]; }/'
    mutant_is_caught started_journal_of_before_unread 'started: the same file, refused before the run' '/^    elif is_left_running && .*KEYS_BEFORE/,+1d'
    mutant_is_caught started_whole_journal 'started: the same file, refused before it was taken' 's/ "--since=@\$moment"//'
    mutant_is_caught started_whole_second 'started: the same file, refused before it was taken' 's/\+%s\.%6N/+%s/'
    mutant_is_caught started_same_file_unread_is_taken 'started: the same file, a journal that cannot be read' '/^verdict_since_the_record\(\)/,/^\}/s/echo unread/echo applied/'
    mutant_is_caught started_record_refusal_unseen 'started: only the record holds the refusal' 's/^    elif \[ "\$record" != none \]; then$/    elif [ "$record" = applied ]; then/'
    mutant_is_caught started_cut_is_silent 'started: a journal over 1 MiB' 's/^        START_VERDICT=unread$/        START_VERDICT=none/'
    mutant_is_caught started_size_unread 'started: a journal of 1 MiB and 8 bytes' 's/^        \[ "\$\(stat -c %s "\$journal"\)" -le "\$AUDIT_TAIL_BYTES" \]; then$/        true; then/'
    mutant_is_caught started_size_below 'started: a journal of 1 MiB is read' '/%s "\$journal"/s/ -le / -lt /'
    mutant_is_caught started_failure_unseen 'started: a journal that cannot be read' 's/ && read_journal -b/ \&\& { read_journal -b/; s/"_PID=\$pid" \|/"_PID=$pid" || true; } |/'
    mutant_is_caught started_new_audit 'started: a new audit file' 's/if \[ "\$fresh" -ge 0 \] && /if /'
}

run_settings_mutants() {
    local silent="settings: a rerun with nothing of the owner's" carried='settings: the known sections are carried byte for byte' named="settings: the owner's keys in our sections are named" unknown='settings: an unknown section is not carried' section word
    local margin='at the margin is refused' in_reader='/^read_settings\(\)/,/^\}/' killed='settings: a run killed after the copy' ninth='settings: a ninth copy is refused' late='settings: a file changed or made during the run'
    for word in 'exec_probe PROBE the' 'journal JOURNAL journal' 'packages PACKAGES packages' 'updates UPDATES updates'; do
        section="${word%% *}"
        word="${word#* }"
        case "$section" in exec_probe) set -- 'settings: the exec probe off stays off' ;; *) set -- "settings: $section off stays off" ;; esac
        mutant_is_caught "off_dropped_$section" "$1" "/^    if is_switched_off $section /d"
        mutant_is_caught "off_of_all_$section" 'settings: journal off stays off' "s/^(    if is_switched_off journal .*then SOURCE_JOURNAL=false);/\\1; SOURCE_${word%% *}=0;/"
    done
    mutant_is_caught missing_enabled_is_on 'settings: a section without enabled is off' 's/\$1\.\$2\]:-none\}/$1.$2]:-true}/'
    mutant_is_caught absent_section_is_off 'settings: a section that is not there' 's/^(            SETTINGS_NOTES\+=.*it was not in linux.yaml.*)$/\1; off=0/'
    mutant_is_caught absent_section_silent 'settings: a section that is not there' '/it was not in linux.yaml\)/s/SETTINGS_NOTES\+=.*/:/'
    mutant_is_caught probe_warning_dropped 'settings: the exec probe off stays off' '/programs started here and the decoy files/d'
    mutant_is_caught probe_off_plants_decoys 'settings: the exec probe off stays off' 's/^            if \[ "\$SOURCE_PROBE" = true \]; then$/            if true; then/'
    mutant_is_caught probe_off_names_traps 'settings: the exec probe off stays off' '/^    \[ "\$SOURCE_PROBE" = true \] \|\| in_place=\(\)$/d'
    mutant_is_caught other_enabled_read "settings: 'enabled: False' in journal is refused" '/\.enabled\$\/ && raw/d'
    mutant_is_caught quoted_enabled_read "settings: 'enabled: \"false\"' in journal is refused" 's/(\.enabled\$\/ && )raw/\1value_of(value)/'
    mutant_is_caught other_manager_read 'settings: manager: yum is refused' '/"updates\.manager" && raw/d'
    mutant_is_caught spaced_colon_ignored "settings: 'enabled : false' in journal is refused" 's/^( +)if \(\$0 !~ .*index\(\$0, ":"\) > 66\) refuse\(NR\)$/\1if ($0 !~ \/^  [A-Za-z_][A-Za-z0-9_]*:( |$)\/) return/'
    mutant_is_caught one_line_section_ignored 'settings: journal: {enabled: false} is refused' '/section in is_written && rest !~/s/refuse\(NR\)/scan_new(rest)/'
    mutant_is_caught second_key_accepted 'settings: enabled twice is refused' "$in_reader"'s/if \(name in seen\) refuse\(NR\)/;/'
    mutant_is_caught second_section_accepted "settings: the line journal: $margin" "$in_reader"'s/^( +)once\("section " name\)$/\1;/'
    mutant_is_caught margin_text_accepted "settings: the line --- $margin" '/ \*:\( \|\$\)\/\) refuse\(NR\)$/d'
    mutant_is_caught path_second_line_accepted 'settings: a second line of a path is refused' 's/^( +)section == "" \|\| section in is_value \{ refuse\(NR\); next \}$/\1section == "" { refuse(NR); next }/'
    mutant_is_caught first_indent_accepted 'settings: a first line with a space in front' 's/^( +)section == "" \|\| section in is_value \{ refuse\(NR\); next \}$/\1section in is_value { refuse(NR); next }/'
    mutant_is_caught open_bracket_accepted "settings: the line fim: {a: b" "$in_reader"'s/if \(open_at_end\(\)\) refuse\(opened\)/;/'
    mutant_is_caught marks_accepted "settings: the line fim: | $margin" 's/index\("&\*!\|>%@`,\]\}", c\)/index("]}", c)/'
    mutant_is_caught bytes_not_checked "settings: the line fim: \\0033[31m $margin" 's/^    UNREAD_LINE="\$\(tr .*$/    UNREAD_LINE=""/'
    mutant_is_caught high_bytes_not_checked "settings: the line fim: x\\0302\\0205y $margin" '/^readonly UNREAD_BYTES=/s/\|\\302\[\\200-\\237\]//'
    mutant_is_caught line_breaks_not_checked "settings: the line fim: x\\0342\\0200\\0250y $margin" '/^readonly UNREAD_BYTES=/s/\|\\342\\200\[\\250\\251\]//'
    mutant_is_caught comment_is_a_form 'settings: comments and empty lines stay' 's/^( +)!open_at_end\(\) && \/\^ \*\(#\.\*\)\?\$\/ \{$/\1!open_at_end() \&\& \/^ *$\/ {/'
    mutant_is_caught comments_silent 'settings: a comment that goes is named' '/^                else if \(\/#\/\) note_comment\(\)$/d'
    mutant_is_caught value_comments_silent 'settings: an off with a comment behind it' '/^                    else if \(commented\) note_comment\(\)$/d'
    mutant_is_caught path_comments_silent 'settings: a comment that goes is named' '/section in is_value && commented/d'
    for section in settings isolation credentials_path metrics osquery clamav suricata remote_addresses docker_logs watched_units disks fim; do
        mutant_is_caught "section_dropped_$section" "$carried" "/^readonly CARRIED_SECTIONS=/s/([( ])$section( |\\))/\\1\\2/"
    done
    mutant_is_caught sections_twice "$carried" 's/^    carried_text "\$\{CARRIED_SECTIONS\[@\]\}"$/&\n&/'
    mutant_is_caught last_line_glued "$carried" 's/^( +function keep\(name\) .*)\$0 "\\n" \}$/\1$0 (NR == last ? "" : "\\n") }/; s/^        awk -v directory=/        awk -v last="$(grep -c "" "$file")" -v directory=/'
    mutant_is_caught unknown_carried "$unknown" 's/^( +)if \(section in is_carried\) keep\(section\)$/\1if (!(section in is_written || section in is_value)) keep("fim")/'
    mutant_is_caught lost_section_silent "$unknown" "/LOST_SETTINGS\\+=\\(\"the \\\$\\{name/s/\\|\\| .*/|| :/"
    mutant_is_caught lost_key_silent "$named" '/LOST_SETTINGS\+=\("\$name\$\(printed_value/s/LOST.*/:/'
    mutant_is_caught odd_value_printed "$named" 's/^    if \[\[ \$1 =~ \$PRINTED_VALUE_RE \]\]; then/    if true; then/'
    mutant_is_caught long_value_printed 'settings: a value of 65 characters' '/^readonly PRINTED_VALUE_RE=/s/64/65/'
    mutant_is_caught quotes_are_a_change 'settings: quotes around our own value' 's/^( +)return raw ~ .*$/\1return raw/'
    mutant_is_caught scope_dropped 'settings: journal.scope is kept' '/^    carried_text journal\.scope$/d'
    mutant_is_caught copy_each_time "$silent" 's/^    if \[ "\$\{#LOST_SETTINGS\[@\]\}" -gt 0 \]; then$/    if [ "$HAS_SETTINGS" -eq 1 ]; then/; s/^( +printf .not kept: )/true || &/'
    mutant_is_caught copy_open "$unknown" 's/(place_file "\$LINUX_EXISTING" "\$SETTINGS_COPY") 600/\1 644/'
    mutant_is_caught copy_not_made "$unknown" 's/^    if \[ -n "\$SETTINGS_COPY" \]; then place_file .*$/    :/'
    mutant_is_caught copy_after_the_new_file "$killed" 's/^    if \[ -n "\$SETTINGS_COPY" \]; then place_file .*$/    :/; s/^    place_file "\$BUNDLE_COPY\/render\/linux.yaml" .*$/&\n    if [ -n "$SETTINGS_COPY" ]; then place_file "$LINUX_EXISTING" "$SETTINGS_COPY" 600; fi/'
    mutant_is_caught lines_after_the_new_file "$killed" 's/^        printf .not kept: .*$/        :/; s/^    place_file "\$BUNDLE_COPY\/render\/linux.yaml" .*$/&\n    printf "not kept: %s\\n" "${LOST_SETTINGS[@]}"/'
    mutant_is_caught ninth_copy_goes_on "$ninth" 's/^            \[ "\$\{#copies\[@\]\}" -lt "\$MAX_SETTINGS_COPIES" \] \|\|$/            true ||/'
    mutant_is_caught ninth_copy_not_kept "$ninth" 's/^            \[ "\$\{#copies\[@\]\}" -lt "\$MAX_SETTINGS_COPIES" \] \|\|$/            [ "${#copies[@]}" -lt "$MAX_SETTINGS_COPIES" ] || SETTINGS_COPY="" || /'
    mutant_is_caught copy_not_compared 'settings: other text under the name of the copy' '/ is not the copy its name says/d'
    mutant_is_caught copy_link_followed 'settings: a link under the name of the copy' '/^            check_keys_file "\$SETTINGS_COPY"$/d'
    mutant_is_caught settings_size_unchecked 'settings: linux.yaml of 65537 bytes' '/ is larger than \$SETTINGS_MAX_BYTES bytes/d'
    mutant_is_caught settings_size_one_less 'settings: linux.yaml of 65536 bytes' '/^readonly SETTINGS_MAX_BYTES=/s/65536/65535/'
    mutant_is_caught late_change_overwritten "$late" '/ was changed during this run and was kept/d'
    mutant_is_caught late_file_overwritten "$late" 's/^        ! is_present "\$file" \|\| fail .* was made during this run.*$/        :/'
    mutant_is_caught written_before_the_check "settings: the line --- $margin" 's/^    render_agent_yaml >"\$BUNDLE_COPY\/render\/agent.yaml"$/&\n    place_file "$BUNDLE_COPY\/render\/agent.yaml" "$DEST$CONFIG_DIR\/agent.yaml" 644; touch "$DEST$CONFIG_DIR\/agent.yaml"/'
    mutant_is_caught checked_after_the_stop "settings: the line --- $margin" '/^    read_owner_settings$/d; s/^        stop_if_allowed$/&\n        "$SYSTEMCTL" enable x\n        read_owner_settings/'
    mutant_is_caught form_goes_on "settings: the line --- $margin" 's/^            fail (.* has a form this installer does not read: )/            echo \1/'
    mutant_is_caught reset_carries 'settings: --reset-settings on a file it reads' 's/^        if \[ "\$RESET_SETTINGS" -eq 0 \] && \[ -f/        if [ -f/'
    mutant_is_caught reset_keeps_the_offs 'settings: --reset-settings on a file it reads' 's/^    if \[ "\$OLD_IS_READ" -eq 1 \] && \[ "\$RESET_SETTINGS" -eq 0 \]; then$/    if [ "$OLD_IS_READ" -eq 1 ]; then/'
    mutant_is_caught reset_without_a_bundle 'settings: --reset-settings needs a bundle' 's/ \|\| \[ "\$RESET_SETTINGS" -eq 1 \] \|\| / || /'
}

make_pki
make_certificates
make_second_pki
make_stage
make_bundle "$GOOD"
make_bundle_keys "$GOOD5"
plant_evil_tools

if [ "${1:-}" = mutants ]; then
    run_object_mutants
    run_mutants
    run_release_mutants
    run_trap_mutants
    run_settings_mutants
    run_replace_mutants
    run_six_mutants
    [ "$failures" -eq 0 ] || { echo "$failures mutant(s) not caught" >&2; exit 1; }
    echo "all mutants caught"
    exit 0
fi

expect "install.sh passes shellcheck" shellcheck -x -S warning "$FILE_INSTALL"
expect "the bundle test passes shellcheck" shellcheck -x -S warning "${BASH_SOURCE[0]}"
expect "a good bundle installs" install_good
expect "the credentials, settings and unit are root-owned with the exact modes" files_installed
expect "the state directories are root 0700 and no Tetragon path is created" state_dirs_hold
expect "agent.yaml holds the bundle values double-quoted and the state paths" agent_yaml_holds
expect "linux.yaml has the probe on, no Tetragon export and no restarts" linux_yaml_holds
expect "all three sources on: yaml blocks and printed line" sources_all
expect "dnf and journalctl only: journal on, packages off, dnf" sources_dnf_only
expect "no program: journal off, packages off, manager none" sources_none
expect "programs that are directories count as absent" sources_directory_absent
expect "non-executable programs count as absent" sources_plain_absent
expect "symlinks to non-executable files count as absent" sources_link_absent
expect "a planted journalctl in PATH and cwd changes nothing" sources_planted_path_ignored
expect "the rendered linux.yaml holds fixed text, no substitution but the three values" sources_values_fixed
expect "a rerun rewrites the sources with the values measured then" sources_rerun_remeasures
expect "the unit holds the prescribed settings and none of the refused ones" unit_holds
expect "the unit without RestartPreventExitStatus=78 is caught" unit_without_line_fails RestartPreventExitStatus=78
expect "the unit without SuccessExitStatus=78 is caught" unit_without_line_fails SuccessExitStatus=78
expect "the unit without RefuseManualStop=yes is caught" unit_without_line_fails RefuseManualStop=yes
expect "the unit without LimitNOFILE=8192 is caught" unit_without_line_fails LimitNOFILE=8192
expect "LimitNOFILE=infinity is caught" unit_mutant_fails 's/^LimitNOFILE=8192$/LimitNOFILE=infinity/'
expect "RefuseManualStop=yes moved under [Service] is caught" unit_mutant_fails '/^RefuseManualStop=yes$/d; /^\[Service\]$/a RefuseManualStop=yes'
expect "StartLimitIntervalSec=0 moved under [Service] is caught" unit_mutant_fails '/^StartLimitIntervalSec=0$/d; /^\[Service\]$/a StartLimitIntervalSec=0'
expect "Restart=always moved under [Unit] is caught" unit_mutant_fails '/^Restart=always$/d; /^\[Unit\]$/a Restart=always'
expect "a duplicated line is caught" unit_mutant_fails '/^RestartSec=2$/p'
expect "a removed [Service] header is caught" unit_mutant_fails '/^\[Service\]$/d'
expect "an added # comment is caught" unit_mutant_fails '$a # note'
expect "a backslash continuation is caught" unit_mutant_fails 's/^RestartSec=2$/&\\/'
expect "the unit without StartLimitIntervalSec=0 is caught" unit_without_line_fails StartLimitIntervalSec=0
expect "the unit templates name no variable but the state directory" unit_template_names_one_variable
expect "the stage binary is installed too" stage_installed
expect "the key text is never printed" key_never_printed
expect "no systemctl call is made under AGENT_INSTALL_ROOT" no_systemctl_with_install_root
expect "a rerun with the same bundle, then the stage alone, changes no file, inode or time" rerun_changes_nothing
expect "another bundle replaces the files and leaves no temporary name" other_bundle_replaces
expect "a planted symlink at agent.yaml is replaced, its target untouched" planted_link_replaced
expect "a planted symlink at agent.key is replaced, its target untouched" planted_key_link_replaced
expect "a /var/lib/ostyr-agent of mode 0755 is refused by name" state_dir_refused
expect "a /var/lib/ostyr-agent symlink is refused by name" state_link_refused
expect "a missing source/shell is created root 0700" missing_shell_dir_created
expect "a world-writable /etc/ostyr is refused by name" config_dir_refused
expect "an installed lab unit is refused by name, nothing written" lab_unit_refused
expect "a hostile PATH, BASH_ENV, IFS, SHELLOPTS and function change nothing" hostile_environment_changes_nothing
expect "LC_ALL=xx changes nothing" locale_changes_nothing
expect "a non-root caller is refused" non_root_refused
expect "one argument installs the binary and the object only" one_argument_still_installs_binary_only
expect "two arguments are refused" two_arguments_refused
expect "a bundle directory group-writable is refused by name" mutant group_dir 'group- or other-writable (mode 770)' plant_group_dir
expect "a bundle directory of mode 0750 is refused by name" mutant dir_750 'bundle directory mode is 750, expected 0700' plant_dir_750
expect "agent.key mode 0640 is refused by name" mutant key_mode 'bundle agent.key mode is 640' plant_key_mode
expect "an extra file is refused by name" mutant extra 'bundle holds notes.txt, expected exactly' plant_extra
expect "a sub-directory is refused by name" mutant subdir 'bundle holds sub, expected exactly' plant_subdir
expect "a FIFO is refused by name" mutant fifo 'not a regular file' plant_fifo
expect "a missing file is refused by name" mutant missing 'bundle holds no platform-ca.pem' plant_missing
expect "a symlinked agent.key is refused by name" mutant key_link 'symbolic link' plant_key_symlink
expect "a hard-linked agent.key is refused by name" mutant key_hardlink 'hard link' plant_key_hardlink
expect "a user-owned bundle file is refused by name" mutant user_owned 'not owned by root' plant_user_owned
expect "a group-writable bundle file is refused by name" mutant group_write 'group- or other-writable' plant_group_write
expect "a bundle symlink is refused by name" bundle_link_refused
expect "a bundle under a group-writable parent is refused by name" parent_writable_refused
expect "a bundle under a directory uid 1000 owns is refused by name" parent_foreign_refused
expect "a bundle that is a file is refused by name" bundle_file_refused
expect "a digest that does not match is refused by name" digest_mismatch_refused
expect "a file changed after its digest was computed is refused by name" digest_changed_after_digest_refused
expect "a malformed digest argument is refused by name" digest_malformed_refused
expect "an enrol.yaml over 1024 bytes is refused by name" mutant big_enrol 'enrol.yaml is larger than 1024 bytes' plant_big_enrol
expect "an enrol.yaml without its last LF is refused by name" mutant no_lf 'enrol.yaml is not exactly 4 LF-terminated lines' plant_no_final_lf
expect "an enrol.yaml holding a NUL is refused by name" mutant nul 'not printable ASCII or LF' plant_nul
expect "a YAML tag in enrol.yaml is refused by name" mutant tag 'enrol.yaml server is not <IPv4>:<port>' enrol_server '!!str 10.20.30.40:7443'
expect "an anchor in enrol.yaml is refused by name" mutant anchor 'enrol.yaml tenant is not a tenant name' enrol_tenant '&a acme'
expect "a block scalar in enrol.yaml is refused by name" mutant block 'enrol.yaml tenant is not a tenant name' enrol_tenant '|'
expect "a CR in enrol.yaml is refused by name" mutant cr 'not printable ASCII or LF' enrol_agent 'host-1\r'
expect "a tab in enrol.yaml is refused by name" mutant tab 'not printable ASCII or LF' enrol_agent 'host\t1'
expect "a quoted value is refused by name" mutant quote 'enrol.yaml tenant is not a tenant name' enrol_tenant '"acme"'
expect "a fifth key is refused by name" mutant fifth 'is not exactly 4 LF-terminated lines' with_enrol "server: $SERVER\nserver_name: gateway\ntenant: $TENANT\nagent_id: $AGENT\nextra: x\n"
expect "swapped keys are refused naming the line" mutant swapped 'enrol.yaml line 1 is not server: <value>' with_enrol "server_name: gateway\nserver: $SERVER\ntenant: $TENANT\nagent_id: $AGENT\n"
expect "tenant -x is refused by name" mutant tenant_dash 'enrol.yaml tenant is not a tenant name' enrol_tenant '-x'
expect "tenant platform is refused as reserved" mutant tenant_platform 'enrol.yaml tenant is reserved' enrol_tenant platform
expect "tenant All is refused as reserved" mutant tenant_all 'enrol.yaml tenant is reserved' enrol_tenant All
expect "a 65-byte tenant is refused by name" mutant tenant_long 'enrol.yaml tenant is not a tenant name' enrol_tenant "$(printf 'a%.0s' $(seq 65))"
expect "agent_id -x is refused by name" mutant agent_dash 'enrol.yaml agent_id is not an agent id' enrol_agent '-x'
expect "agent_id with a colon is refused by name" mutant agent_colon 'enrol.yaml agent_id is not an agent id' enrol_agent 'a:b'
expect "server port 99999 is refused by name" mutant port_big 'enrol.yaml server is not <IPv4>:<port>' enrol_server '10.20.30.40:99999'
expect "server port 0 is refused by name" mutant port_zero 'enrol.yaml server is not <IPv4>:<port>' enrol_server '10.20.30.40:0'
expect "server port 07443 is refused by name" mutant port_zeros 'enrol.yaml server is not <IPv4>:<port>' enrol_server '10.20.30.40:07443'
expect "server host name is refused by name" mutant host_name 'enrol.yaml server is not <IPv4>:<port>' enrol_server 'myhost:7443'
expect "server 010.0.0.1 is refused by name" mutant octal 'enrol.yaml server is not <IPv4>:<port>' enrol_server '010.0.0.1:7443'
expect "server 256.0.0.1 is refused by name" mutant octet 'enrol.yaml server is not <IPv4>:<port>' enrol_server '256.0.0.1:7443'
expect "server 0.0.0.0 is refused by name" mutant unspecified 'enrol.yaml server is not <IPv4>:<port>' enrol_server '0.0.0.0:7443'
expect "server 255.255.255.255 is refused by name" mutant broadcast 'enrol.yaml server is not <IPv4>:<port>' enrol_server '255.255.255.255:7443'
expect "server with an IPv6 literal is refused by name" mutant ipv6 'enrol.yaml server is not <IPv4>:<port>' enrol_server '[::1]:7443'
expect "server_name that is an IPv4 literal is refused by name" mutant name_ip 'enrol.yaml server_name is not a DNS name' enrol_name '10.20.30.40'
expect "server_name with an underscore is refused by name" mutant name_underscore 'enrol.yaml server_name is not a DNS name' enrol_name 'my_host'
expect "server_name with a leading dash label is refused by name" mutant name_dash 'enrol.yaml server_name is not a DNS name' enrol_name '-a.example'
expect "server_name with a 64-byte label is refused by name" mutant name_long_label 'enrol.yaml server_name is not a DNS name' enrol_name "$(printf 'a%.0s' $(seq 64)).example"
expect "server_name of 254 bytes made of legal labels is refused by name" mutant name_254 'enrol.yaml server_name is not a DNS name' enrol_name "$(dns_name_of_bytes 62)"
expect "server_name of 255 bytes made of legal labels is refused by name" mutant name_255 'enrol.yaml server_name is not a DNS name' enrol_name "$(dns_name_of_bytes 63)"
expect "server_name of exactly 253 bytes is accepted" name_253_installs
expect "an encrypted agent.key is refused by name without a prompt" mutant encrypted_key 'agent.key does not match agent.crt' plant_encrypted_key
expect "an encrypted agent.key on a pty is refused without a pass phrase prompt" pty_encrypted_key_refused
expect "a lab unit under /usr/local/lib/systemd/system is refused by name" lab_unit_variant_refused /usr/local/lib/systemd/system file
expect "a lab unit under /etc/systemd/system.control is refused by name" lab_unit_variant_refused /etc/systemd/system.control file
expect "a lab unit under /run/systemd/system.control is refused by name" lab_unit_variant_refused /run/systemd/system.control file
expect "a lab unit under /run/systemd/transient is refused by name" lab_unit_variant_refused /run/systemd/transient file
expect "an ESC in a bundle file name is printed with %q, never raw" esc_name_printed_quoted
expect "a destination refusal is reached before the service stop" stop_after_every_check
expect "a destination refusal leaves the installed binary untouched" refusal_leaves_binary_untouched
expect "a shell.yaml from an earlier install is refused by name" shell_yaml_refused
expect "a dangling lab unit symlink is refused by name" lab_unit_variant_refused /etc/systemd/system dangling
expect "a lab unit under /run/systemd/system is refused by name" lab_unit_variant_refused /run/systemd/system file
expect "a lab unit under /lib/systemd/system is refused by name" lab_unit_variant_refused /lib/systemd/system file
expect "a lab unit under /etc/systemd/system.attached is refused by name" lab_unit_variant_refused /etc/systemd/system.attached file
expect "a lab unit under /run/systemd/system.attached is refused by name" lab_unit_variant_refused /run/systemd/system.attached file
expect "a lab unit under /run/systemd/generator is refused by name" lab_unit_variant_refused /run/systemd/generator file
expect "a lab unit under /run/systemd/generator.early is refused by name" lab_unit_variant_refused /run/systemd/generator.early file
expect "a lab unit under /run/systemd/generator.late is refused by name" lab_unit_variant_refused /run/systemd/generator.late file
expect "the live lab-unit check asks systemctl for the load state" live_lab_unit_check_present
expect "tenant a.b is refused by name" mutant tenant_dot 'enrol.yaml tenant is not a tenant name' enrol_tenant 'a.b'
expect "agent_id a.b is refused by name" mutant agent_dot 'enrol.yaml agent_id is not an agent id' enrol_agent 'a.b'
expect "agent.crt with another identity is refused by name" mutant identity 'agent.crt identity does not match enrol.yaml' plant_other_identity
expect "an agent.crt holding two certificates is refused by name" mutant two_certificates 'agent.crt is not one certificate' plant_two_certificates
expect "agent.crt with two URI names is refused by name" mutant two_uris 'agent.crt identity does not match enrol.yaml' plant_two_uris
expect "a key that does not match the certificate is refused by name" mutant key_match 'agent.key does not match agent.crt' plant_other_key
expect "a junk agent.key is refused by name" mutant junk_key 'agent.key does not match agent.crt' plant_junk_key
expect "an expired certificate is refused by name" mutant expired 'agent.crt has expired' plant_expired
expect "a platform-ca.pem that is not a CA is refused by name" mutant not_ca 'platform-ca.pem is not a CA certificate' plant_not_ca
expect "a platform-ca.pem with two certificates is refused by name" mutant two_cas 'platform-ca.pem is not a CA certificate' plant_two_cas
expect "the stop tolerance line is gone" tolerance_line_absent
expect "provisioned command keys survive a rerun" provisioned_keys_survive
expect "a five-file bundle installs its keys file and the marker, root 0644" five_file_bundle_installs
expect "a rerun with the same five-file bundle changes no file and leaves the marker unchanged" five_file_rerun_changes_nothing
expect "a five-file bundle replaces the keys: [] a four-file install wrote and writes the marker" four_then_five_replaces
expect "a rotated five-file bundle replaces the file the marker names" rotation_replaces_a_bundle_issued_file
expect "a hand-provisioned file is kept with a named warning" hand_provisioned_file_is_kept 'keys: [provisioned]\n'
expect "a hand-provisioned file in exactly the CP5P1 shape and no marker is kept" hand_provisioned_cp5p1_shape_is_kept
expect "a bundle-issued file edited by hand (marker mismatch) is kept with a warning" edited_issued_file_is_kept
expect "a four-file bundle never replaces a marker-matching file" four_file_never_replaces_an_issued_file
expect "keys: a bundle older than the recovery is refused, nothing changed or stopped, both dates named" order_refuses \
    "agent-linux-install: command-keys.yaml: the bundle's key routine-1 (issued 2023-11-14T22:13:20Z) is not newer than the installed one (issued 2023-11-14T22:13:21Z): issue a new bundle" \
    "$(recovered_keys_text)" "$(keys_text)"
expect "keys: a recovery replaces the installed keys and the marker" order_accepts "$(keys_text)" "$(recovered_keys_text)"
expect "keys: the same keys in a bundle issued again pass" order_accepts "$(keys_text)" "$(keys_text)"
expect "keys: another routine-1 of the same time is refused" order_refuses "the bundle's key routine-1" "$(keys_text)" "$(keys_text "$KEY_TWO")"
expect "keys: another update-1 of the same time is refused" order_refuses "the bundle's key update-1" "$(keys_text)" "$(keys_text '' '' '' '' '' '' "$KEY_UPDATE_NEW")"
expect "keys: another policy-1 of the same time is refused" order_refuses "the bundle's key policy-1" "$(keys_text)" "$(keys_text '' '' '' '' '' '' '' "$KEY_POLICY_NEW")"
expect "keys: only routine-1 older is refused" order_refuses "the bundle's key routine-1" "$(keys_text "$KEY_TWO" 1700000001)" "$(keys_text)"
expect "keys: only update-1 older is refused" order_refuses "the bundle's key update-1" "$(keys_text '' '' '' '' 1700000001 '' "$KEY_UPDATE_NEW")" "$(keys_text)"
expect "keys: only policy-1 older is refused" order_refuses "the bundle's key policy-1" "$(keys_text '' '' '' '' '' 1700000001 '' "$KEY_POLICY_NEW")" "$(keys_text)"
expect "keys: newer than routine-1 but older than the installed update-1 is refused" order_refuses "the bundle's key update-1" "$(keys_text '' '' '' '' 1700000009 1700000009)" "$(keys_text '' '' '' '' 1700000005 1700000005 "$KEY_UPDATE_NEW" "$KEY_POLICY_NEW")"
expect "keys: the same public key with an older time is refused" order_refuses "the bundle's key update-1" "$(keys_text '' '' '' '' 1700000001)" "$(keys_text)"
expect "keys: the same public key with a later time passes" order_accepts "$(keys_text)" "$(keys_text '' '' '' '' 1700000001)"
expect "keys: a time with fewer digits is older" order_refuses "the bundle's key routine-1" "$(keys_text)" "$(keys_text "$KEY_TWO" 999999999)"
expect "keys: a time with more digits is newer" order_accepts "$(keys_text "$KEY_ONE" 999999999)" "$(recovered_keys_text)"
expect "keys: a time date cannot write is printed as a number" order_refuses 'installed one (issued second 9223372036854775807)' "$(keys_text "$KEY_TWO" 9223372036854775807 9223372036854775808)" "$(keys_text)"
expect "keys: a routine-only file with the same routine-1 is upgraded" order_accepts "$(keys_text | head -n 7)" "$(keys_text)"
expect "keys: a routine-only file with a newer routine-1 refuses the bundle" order_refuses "the bundle's key routine-1" "$(recovered_keys_text | head -n 7)" "$(keys_text)"
expect "keys: a damaged installed file of 8 lines is refused by name" order_refuses 'command-keys.yaml is not 7, 19 or 37 LF-terminated lines' "$(keys_text | head -n 8)" "$(recovered_keys_text)"
expect "keys: an installed file holding keys: [] and another line is refused by name" order_refuses 'command-keys.yaml is not 7, 19 or 37 LF-terminated lines' $'keys: []\nkeys: []' "$(recovered_keys_text)"
expect "keys: an installed file with a piece of a line after the last LF is refused by name" damaged_with_tail
expect "keys: a damaged installed first line is refused by name" order_refuses "command-keys.yaml line 1 is not 'keys:'" "$(keys_text | sed '1s/.*/keys :/')" "$(recovered_keys_text)"
expect "keys: a damaged installed public key is refused by name" order_refuses 'command-keys.yaml line 16 is not a 64 hex digit public_key' "$(keys_text | sed '16s/7*$/x/;16s/.x$//')" "$(recovered_keys_text)"
expect "keys: a damaged installed time is refused by name" order_refuses 'command-keys.yaml line 11 is not a not_before' "$(keys_text '' '' '' '' 0)" "$(recovered_keys_text)"
expect "keys: an installed file over 2048 bytes is refused by name" order_refuses 'command-keys.yaml is larger than 2048 bytes' "$(keys_text)$(printf ' %.0s' $(seq 2100))" "$(recovered_keys_text)"
expect "keys: an installed file holding a NUL is refused by name" damaged_with_nul
expect "keys: a newer file whose marker does not match is kept with the warning" newer_file_with_a_foreign_marker_is_kept
expect "keys: the right keys with another marker get their marker again" marker_is_written_again other
expect "keys: the right keys with no marker get their marker again" marker_is_written_again absent
expect "keys: a run cut between the keys file and its marker is repaired by a rerun" interrupted_recovery_is_repaired
expect "keys: a removed keys file takes an older bundle, without a stray error" removed_file_takes_an_older_bundle
expect "keys: a four-file bundle run twice passes and writes no marker" four_files_twice_write_no_marker
expect "start: a stable agent passes after one wait of 3 s" recorded_starts stable 1
expect "start: an old process that dies, then a stable one, passes" recorded_starts old-process-dies 3
expect "start: a program that crashes every 2 s fails after 10 waits, files in place" recorded_never_starts crash-after-2s
expect "start: a program that crashes at once fails after 10 waits, files in place" recorded_never_starts crash-at-once
expect "start: the same MainPID with a rising NRestarts fails" readings_never_start 'MainPID=111 NRestarts=COUNT ActiveState=active'
expect "start: a new MainPID with the same NRestarts fails" readings_never_start 'MainPID=COUNT NRestarts=0 ActiveState=active'
expect "start: a unit that stays activating fails" readings_never_start 'MainPID=111 NRestarts=0 ActiveState=activating'
expect "start: active with no main process fails" readings_never_start 'MainPID=0 NRestarts=0 ActiveState=active'
expect "start: a reading without NRestarts fails" readings_never_start 'MainPID=111 ActiveState=active'
expect "start: stable on the last try passes" stable_on_the_last_try
expect "start: stable one try too late fails" stable_one_try_too_late
expect "start: a failing systemctl start is named, files in place" failing_start_is_named
expect "start: a failing systemctl show is no start" failing_show_is_not_a_start
expect "start: the same command passes after a failed start" rerun_after_a_failed_start
expect "start: --restart-running goes on when the old process dies first" restart_flag_survives_an_old_process_that_dies
expect "a garbage marker is refused by name before any write" marker_planted_refused plant_marker_garbage
expect "a symlinked marker is refused by name before any write" marker_planted_refused plant_marker_symlink
expect "a group-writable marker is refused by name before any write" marker_planted_refused plant_marker_group_write
expect "a marker without its LF is refused by name before any write" marker_planted_refused plant_marker_no_lf
expect "a five-file bundle with its keys file removed fails the digest" five_file_without_keys_fails_digest
expect "a five-file bundle with another valid keys file fails the digest" five_file_swapped_keys_fail_digest
expect "a digest computed over four files fails a five-file bundle" five_file_digest_over_four_files_fails
expect "a sixth file beside the keys file is refused by name" mutant sixth_file 'bundle holds notes.txt, expected exactly' plant_sixth_on_five
expect "keys scope [open_shell] is refused by name" keys5_mutant open_shell 'command-keys.yaml line 7 is not the scope' "$KEY_ONE" 1700000000 1800000000 '[open_shell]'
expect "keys scope with a third action is refused by name" keys5_mutant three_actions 'command-keys.yaml line 7 is not the scope' "$KEY_ONE" 1700000000 1800000000 '[ping, collect_status, stop]'
expect "a YAML anchor on the key is refused by name" keys5_mutant anchor 'command-keys.yaml holds a byte outside the allowed set' '&a 1111'
expect "a YAML tag on the key is refused by name" keys5_mutant tag 'command-keys.yaml holds a byte outside the allowed set' '!!str 1111'
expect "a short public key is refused by name" keys5_mutant short_key 'command-keys.yaml line 4 is not a 64 hex digit public_key' 1111
expect "an upper-case public key is refused by name" keys5_mutant upper_key 'command-keys.yaml holds a byte outside the allowed set' "$(printf 'A%.0s' $(seq 64))"
expect "a leading-zero not_before is refused by name" keys5_mutant zero_before 'command-keys.yaml line 5 is not a not_before' "$KEY_ONE" 01700000000
expect "a 20-digit not_after is refused by name" keys5_mutant long_after 'command-keys.yaml line 6 is not a not_after' "$KEY_ONE" 1700000000 18000000000000000000
expect "not_before equal to not_after is refused by name" keys5_mutant equal_times 'command-keys.yaml not_before is not before not_after' "$KEY_ONE" 1700000000 1700000000
expect "not_before after not_after is refused by name" keys5_mutant reversed_times 'command-keys.yaml not_before is not before not_after' "$KEY_ONE" 1800000000 1700000000
expect "a 19-digit not_before above not_after is refused by name" keys5_mutant wide_times 'command-keys.yaml not_before is not before not_after' "$KEY_ONE" 9999999999999999998 9999999999999999990
expect "a CR in the keys file is refused by name" keys5_raw_mutant cr 'command-keys.yaml holds a byte outside the allowed set' "$(keys_text | sed 's/^keys:$/keys:\r/')"
expect "a tab in the keys file is refused by name" keys5_raw_mutant tab 'command-keys.yaml holds a byte outside the allowed set' "$(keys_text | sed 's/^keys:$/keys:\t/')"
expect "a comment in the keys file is refused by name" keys5_raw_mutant comment 'command-keys.yaml holds a byte outside the allowed set' "$(keys_text | sed 's/^keys:$/keys: # c/')"
expect "a keys file without its last LF is refused by name" keys5_raw_mutant no_lf 'command-keys.yaml is not exactly 19 or 37 LF-terminated lines' "$(keys_text | head -c -1)"
expect "a keys file with a twentieth line is refused by name" keys5_raw_mutant eight_lines 'command-keys.yaml is not exactly 19 or 37 LF-terminated lines' "$(keys_text)\n\n"
expect "a keys file over 2048 bytes is refused by name" keys5_raw_mutant big 'command-keys.yaml is larger than 2048 bytes' "$(keys_text)$(head -c 2100 /dev/zero | tr '\0' ' ')"
expect "a keys file with another id is refused by name" keys5_raw_mutant other_id 'command-keys.yaml line 2 is not' "$(keys_text | sed 's/routine-1/routine-2/')\n"
expect "the routine-only keys file is refused by name with the rerun hint" keys5_raw_mutant legacy 'command-keys.yaml holds the routine key only: rerun init.sh' "$(keys_text | head -n 7)\n"
expect "update-1 widened to update and change_policy is refused by name" keys5_raw_mutant update_wide 'command-keys.yaml line 13 is not the scope [update]' "$(keys_text | sed '13s/.*/    actions: [update, change_policy]/')\n"
expect "update-1 with an empty scope is refused by name" keys5_raw_mutant update_empty 'command-keys.yaml line 13 is not the scope [update]' "$(keys_text | sed '13s/.*/    actions: []/')\n"
expect "policy-1 with a wildcard scope is refused by name" keys5_raw_mutant policy_star 'command-keys.yaml holds a byte outside the allowed set' "$(keys_text | sed '19s/.*/    actions: [*]/')\n"
expect "the routine key carrying update is refused by name" keys5_mutant routine_update 'command-keys.yaml line 7 is not the scope [ping, collect_status]' "$KEY_ONE" 1700000000 1800000000 '[ping, collect_status, update]'
expect "policy-1 carrying update is refused by name" keys5_raw_mutant policy_update 'command-keys.yaml line 19 is not the scope [change_policy]' "$(keys_text | sed '19s/.*/    actions: [update]/')\n"
expect "update-1 and policy-1 swapped is refused by name" keys5_raw_mutant swapped 'command-keys.yaml line 8 is not the id update-1' "$(keys_text | sed '8s/.*/  - id: policy-1/;14s/.*/  - id: update-1/')\n"
expect "a class changed to routine is refused by name" keys5_raw_mutant class_changed 'command-keys.yaml line 9 is not the class sensitive' "$(keys_text | sed '9s/.*/    class: routine/')\n"
expect "the routine class changed to sensitive is refused by name" keys5_raw_mutant class_routine 'command-keys.yaml line 3 is not the class routine' "$(keys_text | sed '3s/.*/    class: sensitive/')\n"
expect "a duplicate public key is refused by name" keys5_raw_mutant dup_key 'command-keys.yaml names one public key twice' "$(keys_text | sed "16s/.*/    public_key: $KEY_UPDATE/")\n"
expect "a duplicate id is refused by name" keys5_raw_mutant dup_id 'command-keys.yaml line 14 is not the id policy-1' "$(keys_text | sed '14s/.*/  - id: update-1/')\n"
expect "a fourth key is refused by name" keys5_raw_mutant fourth_key 'command-keys.yaml is not exactly 19 or 37 LF-terminated lines' "$(keys_text)\n  - id: fourth-1\n    class: sensitive\n    public_key: $KEY_ONE\n    not_before: 1\n    not_after: 2\n    actions: [update]\n"
expect "a YAML alias in the keys file is refused by name" keys5_raw_mutant alias 'command-keys.yaml holds a byte outside the allowed set' "$(keys_text | sed '9s/.*/    class: *c/')\n"
expect "a merge key in the keys file is refused by name" keys5_raw_mutant merge 'command-keys.yaml holds a byte outside the allowed set' "$(keys_text | sed '9s/.*/    <<: x/')\n"
expect "a non-ASCII byte in the keys file is refused by name" keys5_raw_mutant non_ascii 'command-keys.yaml holds a byte outside the allowed set' "$(keys_text | sed '9s/.*/    class: sensitivé/')\n"
expect "RefuseManualStop yes and no flag: no stop, the fixed line, exit 0, files staged" running_yes_no_flag
expect "RefuseManualStop no: stop is called, no kill" running_no_stops
expect "RefuseManualStop no and a failing stop is fatal, nothing replaced" running_no_stop_fails
expect "an empty RefuseManualStop is fatal before any write" property_unknown_refused ''
expect "a two-line RefuseManualStop is fatal before any write" property_unknown_refused 'yes\nyes\n'
expect "a garbage RefuseManualStop is fatal before any write" property_unknown_refused 'maybe\n'
expect "YES in capitals is fatal before any write" property_unknown_refused 'YES\n'
expect "RefuseManualStop yes with the flag: kill the main process, wait, running again" running_yes_with_flag
expect "the flag with Restart not always is fatal and kills nothing" flag_restart_not_always
expect "the flag with a drop-in is fatal and kills nothing" flag_dropin_refused
expect "the flag with the exe still deleted is fatal" flag_exe_deleted
expect "the flag when the agent never comes back is a named failure" flag_never_comes_back
expect "the flag when systemctl kill fails is fatal" flag_kill_fails
expect "the flag with the same MainPID after the kill is a named failure" flag_one_condition_fails samepid
expect "the flag with NRestarts not raised is a named failure" flag_one_condition_fails samerestarts
expect "the flag with the unit not active is a named failure" flag_one_condition_fails notactive
expect "a symlinked command-keys.yaml is refused by name" keys_planted_refused plant_keys_symlink
expect "a foreign-owned command-keys.yaml is refused by name" keys_planted_refused plant_keys_foreign
expect "a group-writable command-keys.yaml is refused by name" keys_planted_refused plant_keys_group_write
expect "an other-writable command-keys.yaml is refused by name" keys_planted_refused plant_keys_other_write
expect "a command-keys.yaml with two links is refused by name" keys_planted_refused plant_keys_two_links
expect "a command-keys.yaml that is a directory is refused by name" keys_planted_refused plant_keys_directory
expect "--restart-running=x is a usage refusal before anything" flag_usage_refused --restart-running=x "$STAGE" "$GOOD" "$(digest_of "$GOOD")"
expect "a repeated flag is a usage refusal" flag_usage_refused --restart-running --restart-running "$STAGE" "$GOOD" "$(digest_of "$GOOD")"
expect "the flag after the positional arguments is a usage refusal" flag_usage_refused "$STAGE" "$GOOD" "$(digest_of "$GOOD")" --restart-running
expect "the flag without a bundle is a usage refusal" flag_usage_refused --restart-running "$STAGE"
expect "the flag after the stage is a usage refusal" flag_usage_refused "$STAGE" --restart-running

expect "decoys: planted root 0600, listed in linux.yaml, directories 0700" decoys_planted
expect "decoys: a rerun changes no file, inode or time and says nothing" decoys_rerun_changes_nothing
expect "decoys: a deleted decoy is planted again" decoys_deleted_decoy_is_planted_again
expect "decoys: a symlinked decoy path is skipped, named and its target untouched" decoy_symlink_is_skipped
expect "decoys: a symlinked decoy directory is skipped and nothing is written through it" decoy_symlinked_directory_is_skipped
expect "decoys: a group-writable .ssh is refused, named, nothing written" decoy_group_writable_ssh_is_refused
expect "decoys: an other-writable .ssh is refused, named, nothing written" decoy_other_writable_ssh_is_refused
expect "decoys: a group-writable .aws is refused, named, nothing written" decoy_group_writable_aws_is_refused
expect "decoys: an other-writable .aws is refused, named, nothing written" decoy_other_writable_aws_is_refused
expect "decoys: a group-writable /root is refused through its existing directory" decoy_group_writable_root_is_refused
expect "decoys: a hard-linked file at a decoy path is refused and untouched" decoy_hard_linked_file_is_refused
expect "decoys: a real file at a decoy path is kept and not listed" decoy_real_file_is_kept_and_not_listed
expect "decoys: an absent home is skipped by name and not created" decoys_absent_home_is_skipped
expect "decoys: the suricata section is carried over byte for byte, once" decoy_suricata_section_carried
expect "decoys: the suricata section survives a second run" decoy_suricata_section_carried_twice
expect "decoys: the docker_logs section is carried over byte for byte, once" decoy_docker_logs_section_carried
expect "decoys: the fim section is carried over byte for byte, once, twice in a row" decoy_fim_section_carried
expect "decoys: an operator's exec_probe.decoys is carried over and ours not listed" decoy_operator_setting_carried
expect "decoys: a symlinked linux.yaml is refused by name before any write" decoy_linux_yaml_symlink_refused
expect "decoys: the classification never opens a decoy" decoy_installer_never_opens_a_decoy
expect "decoys: planting links the new file and can never overwrite" decoy_plant_never_overwrites
expect "decoys: the paths are consts and apt is probed, not apt-get" decoy_paths_are_consts
expect "decoys: the run ends with the traps in place, on the terminal only" traps_named_when_planted
expect "decoys: a rerun names the traps again" traps_named_again_by_a_rerun
expect "decoys: a real file at a decoy path is not named as a trap" traps_leave_out_a_real_file
expect "decoys: no trap in place, no text" traps_none_in_place
expect "decoys: the stage alone names no trap" traps_only_with_a_bundle
expect "decoys: the owner's empty list stays, no trap is named" traps_switched_off_by_the_owner
expect "decoys: with the owner's list, only our files that are on it are named" traps_follow_the_owners_list
expect "decoys: a rerun reads no decoy" traps_are_not_opened
expect "decoys: the README leaves out each decoy by its whole path, for each program" readme_backup_options_hold
expect "decoys: the commands of the quickstart remove what was planted" quickstart_removes_what_was_planted
expect "decoys: the commands of the quickstart keep a changed file" quickstart_keeps_a_changed_file

for form in bundle stage uninstall; do
    expect "lock: $form is refused while another run holds the lock, nothing changes, then passes" lock_held_refuses "$form"
    expect "lock: $form is refused while another process holds the lock shared, nothing changes, then passes" lock_held_refuses "$form" --shared
    expect "lock: a first $form makes the directory and the lock root-only and leaves nothing else" first_run_makes_the_lock "$form"
    expect "lock: what dead runs left is removed by $form, link targets and the lock stay" dead_runs_are_removed "$form"
    expect "lock: old directories are named once and kept by $form" old_directories_are_named_and_kept "$form"
    expect "lock: a dangling link as an old work directory is named by $form and kept" dangling_old_work_link_is_named "$form"
done
expect "lock: a work directory that is a link is refused" work_directory_refused plant_work_link 'ostyr-agent-install is a symbolic link'
expect "lock: a 0755 work directory is refused" work_directory_refused plant_work_open 'is not a root 0700 directory'
expect "lock: a work directory of uid 1000 is refused" work_directory_refused plant_work_foreign 'is not a root 0700 directory'
expect "lock: a work directory that is a file is refused" work_directory_refused plant_work_file 'is not a root 0700 directory'
expect "lock: a lock that is a link is refused" work_directory_refused plant_lock_link 'lock is a symbolic link'
expect "lock: a lock that is a dangling link is refused, its target not made" work_directory_refused plant_lock_dangling 'lock is a symbolic link'
expect "lock: a lock that is a FIFO is refused, never opened" work_directory_refused plant_lock_fifo 'is not a regular root 0600 file with one link'
expect "lock: a lock that is a directory is refused" work_directory_refused plant_lock_directory 'is not a regular root 0600 file with one link'
expect "lock: a 0640 lock is refused" work_directory_refused plant_lock_group 'is not a regular root 0600 file with one link'
expect "lock: a lock of uid 1000 is refused" work_directory_refused plant_lock_foreign 'is not a regular root 0600 file with one link'
expect "lock: a lock with two links is refused" work_directory_refused plant_lock_two_links 'is not a regular root 0600 file with one link'
expect "lock: losing the race for the directory is no error" race_for_the_directory_is_no_error
expect "lock: a missing /run is named" missing_run_is_named
expect "lock: held at every systemctl call, to the end" lock_is_held_to_the_end
expect "lock: a dead run that cannot be removed is named, its mount is not entered" dead_run_that_stays_is_named
expect "lock: a run killed in the stage copy, then a rerun leaves only the lock" killed_in_the_stage_copy
expect "lock: a run killed in the bundle copy, then a rerun leaves only the lock" killed_in_the_bundle_copy
expect "lock: no old directory, no warning" no_old_directory_no_warning
expect "state: lost twice, then active: --restart-running kills once" state_read_after 2
expect "state: lost nine times, then active: --restart-running kills once" state_read_after 9
expect "state: a call that hangs is cut and repeated" state_hang_is_cut
expect "state: always lost is refused after ten tries, nothing changes" state_always_lost
expect "state: maintenance is refused after ten tries, nothing changes" state_text_refused 'maintenance\n'
expect "state: no text is refused after ten tries, nothing changes" state_text_refused '\n'
expect "state: two lines are refused after ten tries, nothing changes" state_text_refused 'active\ninactive\n'
for word in active reloading refreshing; do expect "state: $word is running" state_is_running "$word"; done
for word in inactive failed activating deactivating; do expect "state: $word is not running" state_is_not_running "$word"; done
for verb in daemon-reload timer enable; do
    expect "busy: $verb lost twice is repeated" call_accepted_after "$verb" 2
    expect "busy: $verb lost nine times is repeated" call_accepted_after "$verb" 9
    expect "busy: $verb always lost is named after ten tries, a rerun repairs" call_never_accepted "$verb" 'yes\n' 'the files are in place'
    expect "busy: $verb always lost after a stop says the agent is stopped" call_never_accepted "$verb" 'no\n' 'the files are in place, the agent is stopped'
done
for change in byte owner mode; do
    expect "dirs: one changed $change of the binary replaces that file only" changed_file_alone_is_replaced "$change" /usr/local/bin/ostyr-agent-linux 755
    expect "dirs: one changed $change of the object licence replaces that file only" changed_file_alone_is_replaced "$change" /usr/lib/ostyr/ebpf/LICENSE-exec.o 644
done
expect "object: a first install places none, nor one left in the stage directory" object_never_placed
expect "object: an update leaves the old one, its bytes and its date, and says so once" old_object_is_left
expect "object: a stage of the old form is refused with what to do, nothing changes" other_stage_refused 'has the old form, with a separate kernel object: build it again with the build.sh of this version' usr/lib/ostyr/ebpf/exec.o
expect "object: a stage with one more file is refused, nothing changes" other_stage_refused 'does not name exactly the two installed files' usr/lib/ostyr/ebpf/extra
expect "object: a run killed between the program and the unit, then the same command leaves a full install" killed_after_the_program
for form in bundle stage; do
    expect "dirs: a first $form with no /usr/local makes the four directories root 0755" first_install_makes_the_directories "$form"
    expect "dirs: a 2755 /usr/local/lib passes with $form, twice" setgid_library_passes "$form"
    expect "dirs: a directory opened while $form makes them is refused before any file" directory_opened_meanwhile_is_refused "$form"
done
for path in /usr/local /usr/local/bin /usr/local/lib /usr/local/lib/ostyr; do
    for kind in link dangling file foreign staff group other; do expect "dirs: $path as $kind is refused by name, nothing changes" component_refused "$kind" "$path"; done
done
expect "dirs: a group-writable /usr is refused by name, nothing changes" refused_untouched '/usr is group- or other-writable (mode 775)' plant_usr 0775 0:0
expect "dirs: a /usr of uid 1000 is refused by name, nothing changes" refused_untouched '/usr is not owned by root' plant_usr 0755 1000:1000
for kind in foreign group other link dangling two-links directory fifo; do expect "previous: $kind is refused by name, nothing changes" previous_refused "$kind"; done
expect "previous: a valid one keeps its inode, bytes and date and is never run" valid_previous_is_kept
expect "previous: the installer never makes one" previous_is_never_made
for kind in state-link state-open state-foreign; do expect "update: $kind is refused by name, nothing changes" update_refused '/var/lib/ostyr-agent is not a root 0700 directory' "$kind"; done
for kind in source-link source-dangling source-open source-foreign; do expect "update: $kind is refused by name, nothing changes" update_refused '/var/lib/ostyr-agent/source is not a root 0700 directory' "$kind"; done
for kind in update-link update-dangling update-open update-foreign update-file; do expect "update: $kind is refused by name, nothing changes" update_refused '/var/lib/ostyr-agent/source/update is not a root 0700 directory' "$kind"; done
for kind in lock-link lock-dangling; do expect "update: $kind is refused by name, nothing changes" update_refused '/var/lib/ostyr-agent/source/update/lock is a symbolic link' "$kind"; done
for kind in lock-fifo lock-directory lock-group lock-foreign lock-two-links; do
    expect "update: $kind is refused by name, nothing changes" update_refused '/var/lib/ostyr-agent/source/update/lock is not a regular root 0600 file with one link' "$kind"
done
for kind in pending pending-garbage pending-dangling pending-directory pending-no-lock; do
    expect "update: $kind is refused by name and left as it is" update_refused 'an update is waiting for its confirmation: see "Interrupted update" in README.md' "$kind"
done
expect "update: a held lock is refused, no stop, nothing changes" update_lock_held_refused good
expect "update: a held lock with a marker says the lock, not the marker" update_lock_held_refused pending
expect "update: a free lock passes and is free afterwards" update_lock_free_passes
expect "update: the lock is held at the start and at every call after it" update_lock_held_to_the_end
expect "update: the installer never makes update/ or its lock" update_directory_is_never_made
expect "update: a waiting update is refused before the bundle is read" refused_before_the_bundle
expect "path: both units and the lock use the parent of the installed cursor_file" update_paths_follow_the_cursor_file
expect "path: update, lock and pending are the names the agent uses" names_are_the_agents
for text in '/srv/agent/cursor' '"/srv/agent/cursor"' '/var/lib/ostyr-agent/cursor' '/var/lib/ostyr-agent/source/deeper/cursor' '/var/lib/ostyr-agent/source/../cursor' '/var/lib/ostyr-agent/source/'; do
    expect "path: cursor_file $text is refused by name, nothing changes" refused_untouched 'linux.yaml has its cursor_file outside /var/lib/ostyr-agent/source' plant_settings text "cursor_file: $text"
done
expect "path: two cursor_file lines are refused, nothing changes" refused_untouched 'linux.yaml has its cursor_file outside' plant_settings text "cursor_file: $GOOD_CURSOR\\ncursor_file: /srv/agent/cursor"
expect "path: two cursor_file lines are refused in the other order too" refused_untouched 'linux.yaml has its cursor_file outside' plant_settings text "cursor_file: /srv/agent/cursor\\ncursor_file: $GOOD_CURSOR"
for text in '# none' '"cursor_file": /srv/agent/cursor' 'cursor_file: >-' 'cursor_file: relative/cursor' "  cursor_file: $GOOD_CURSOR" "cursor_file: \"$GOOD_CURSOR'" "cursor_file: $GOOD_CURSOR#x"; do
    expect "path: '$text' cannot be read and is refused, nothing changes" refused_untouched 'linux.yaml has no cursor_file line this installer can read' plant_settings text "$text"
done
for text in "$GOOD_CURSOR" "\"$GOOD_CURSOR\"" "'$GOOD_CURSOR'" "$GOOD_CURSOR # ours" '/var/lib/ostyr-agent/source/other-name'; do expect "path: cursor_file $text passes" settings_accepted "cursor_file: $text"; done
for kind in link fifo foreign; do expect "path: linux.yaml as $kind is refused by name, nothing changes" refused_untouched 'linux.yaml is not a regular root-owned file' plant_settings "$kind" "cursor_file: $GOOD_CURSOR"; done
expect "path: a group-writable /etc/ostyr is refused by name, nothing changes" refused_untouched '/etc/ostyr is not a root directory closed to group and other writes' plant_settings directory-open "cursor_file: $GOOD_CURSOR"
expect "path: another cursor_file is refused before the marker and the bundle are read" settings_refused_first
expect "units: the agent unit and the timer pair are exact, root 0644" three_units_are_exact
expect "units: daemon-reload, the timer, then the agent" timer_starts_before_the_agent
expect "units: a rerun replaces the units of the version before, reloads once first and restarts no agent" units_of_before_are_replaced bundle ''
expect "units: a rerun with --restart-running over the units of the version before restarts the agent last" units_of_before_are_replaced restart "$STUB_KILL_LINE"
for change in byte owner mode; do
    expect "units: one changed $change of the rollback service replaces that file only" changed_unit_alone_is_replaced "$change"
done
expect "units: the stage alone writes no unit and calls no systemctl" stage_form_has_no_unit
expect "stub: it answers like systemd 255, unit by unit" stub_answers_like_systemd
expect "stub: one that ignores the unit is caught" blind_stub_is_caught
expect "restart: a new process stable at once passes" restart_stable_after 0
expect "restart: stable on the last try passes" restart_stable_after 9
expect "restart: a pid and NRestarts that change at every reading fail" restart_never_stable
expect "restart: a process that dies after the stable reading fails" restart_dies_after_the_stable_reading
expect "release: a first install places the file root 0600 with one link and prints its digest and ids" release_first_install
expect "release: a rerun with the option adds the file" release_rerun_adds_the_file
expect "release: an identical rerun keeps every inode and date" release_rerun_keeps_the_inode
expect "release: an equal 0644 file becomes 0600" release_open_mode_is_closed
expect "release: without the option the file is neither made, opened nor named" release_absent_without_the_option
expect "release: the option follows --restart-running" release_passes_with 'restarted with the new binary' --restart-running
expect "release: the option comes before --with-remote-desktop" release_before_remote_desktop
expect "release: the README recipe gives a file the agent's parser accepts once placed" recipe_reaches_the_agent
for text in recipe_padded recipe_and_others recipe_flat recipe_deep recipe_dash_alone recipe_long_id recipe_dash_wide recipe_two_spaces recipe_trailing_space; do expect "release: ${text//_/ } passes the installer and the agent's parser" both_accept "$text"; done
release_file < <(release_text 1)
release_digest="$(sha_of "$RELEASE_FILE")"
good_digest="$(digest_of "$GOOD")"
expect "release: --release-keys alone is a usage refusal" release_usage 'usage: install.sh' --release-keys "$RELEASE_FILE" "$STAGE" "$GOOD" "$good_digest"
expect "release: --release-keys alone with three arguments is a usage refusal" release_usage 'usage: install.sh' --release-keys "$RELEASE_FILE" "$STAGE"
expect "release: another word in the place of the digest option is a usage refusal" release_usage 'usage: install.sh' --release-keys "$RELEASE_FILE" --digest "$release_digest" "$STAGE" "$GOOD" "$good_digest"
expect "release: the digest option alone is a usage refusal" release_usage 'usage: install.sh' --release-keys-digest "$release_digest" "$STAGE" "$GOOD" "$good_digest"
expect "release: the digest option as the first of three arguments is a usage refusal" release_usage 'usage: install.sh' --release-keys-digest "$release_digest" "$STAGE"
expect "release: swapped options are a usage refusal" release_usage 'usage: install.sh' --release-keys-digest "$release_digest" --release-keys "$RELEASE_FILE" "$STAGE" "$GOOD" "$good_digest"
expect "release: the options twice are a usage refusal" release_usage 'usage: install.sh' --release-keys "$RELEASE_FILE" --release-keys-digest "$release_digest" --release-keys "$RELEASE_FILE" --release-keys-digest "$release_digest" "$STAGE" "$GOOD" "$good_digest"
expect "release: the options twice and no bundle are a usage refusal" release_usage 'usage: install.sh' --release-keys "$RELEASE_FILE" --release-keys-digest "$release_digest" --release-keys "$RELEASE_FILE" "$STAGE"
expect "release: the options after --with-remote-desktop are a usage refusal" release_usage 'usage: install.sh' --with-remote-desktop b h:1 r:1 k --release-keys "$RELEASE_FILE" --release-keys-digest "$release_digest" "$STAGE" "$GOOD" "$good_digest"
expect "release: the options as the values of --with-remote-desktop are a usage refusal" release_usage 'usage: install.sh' --with-remote-desktop --release-keys "$RELEASE_FILE" --release-keys-digest "$release_digest" "$STAGE" "$GOOD" "$good_digest"
expect "release: the options before --restart-running are a usage refusal" release_usage 'usage: install.sh' --release-keys "$RELEASE_FILE" --release-keys-digest "$release_digest" --restart-running "$STAGE" "$GOOD"
expect "release: the options after the stage are a usage refusal" release_usage 'usage: install.sh' "$STAGE" --release-keys "$RELEASE_FILE"
expect "release: the options without a bundle are a usage refusal" release_usage 'usage: install.sh' --release-keys "$RELEASE_FILE" --release-keys-digest "$release_digest" "$STAGE"
expect "release: --release-keys=<file> is a usage refusal" release_usage 'usage: install.sh' "--release-keys=$RELEASE_FILE" "$STAGE" "$GOOD"
expect "release: the options with the uninstall are a usage refusal" release_usage 'usage: install.sh' --uninstall-remote-desktop --release-keys "$RELEASE_FILE" --release-keys-digest "$release_digest"
expect "release: a digest in upper case is refused" release_usage 'the release keys digest is not 64 lowercase hex digits' --release-keys "$RELEASE_FILE" --release-keys-digest "${NO_DIGEST/0/A}" "$STAGE" "$GOOD" "$good_digest"
for text in "${release_digest:1}" "${release_digest}0" ''; do
    expect "release: a digest of ${#text} characters is refused" release_usage 'the release keys digest is not 64 lowercase hex digits' --release-keys "$RELEASE_FILE" --release-keys-digest "$text" "$STAGE" "$GOOD" "$good_digest"
done
expect "release: a file that is a link is refused" release_path_refused 'is a symbolic link' path_link
expect "release: a file with two links is refused" release_path_refused 'is not root-owned with one link' path_hard_link
expect "release: a file of uid 1000 is refused" release_path_refused 'is not root-owned with one link' path_foreign
expect "release: a 0620 file is refused" release_path_refused 'is group- or other-writable' path_group
expect "release: a 0602 file is refused" release_path_refused 'is group- or other-writable' path_other
for text in fifo device directory missing; do expect "release: a $text is refused, never opened" release_path_refused 'is not a regular file' "path_$text"; done
expect "release: a file in a group-writable directory is refused" release_open_parent_refused
expect "release: another digest is refused" wrong_digest_refused
expect "release: 16385 bytes are refused" release_text_refused 'release-keys.yaml is larger than 16384 bytes' release_padded_text 16385
expect "release: a file swapped after the check is refused by its digest" release_swapped_after_the_check 'the release keys file does not match the digest given' other
expect "release: a file that grew after the check is refused by its size" release_swapped_after_the_check 'the release keys file is larger than 16384 bytes' big
expect "release: at most 16385 bytes are copied" release_copy_is_capped
expect "release: the path is not read again after the copy" release_path_unread_after_the_copy
expect "release: a NUL is refused" release_line_refused "$RELEASE_PLAIN" '\0'
expect "release: a tab is refused" release_line_refused "$RELEASE_PLAIN" '\t'
expect "release: a DEL is refused" release_line_refused "$RELEASE_PLAIN" '\0177'
expect "release: a CR is refused" release_line_refused "$RELEASE_PLAIN" '\r'
expect "release: an ESC is refused" release_line_refused "$RELEASE_PLAIN" '\033'
expect "release: a non-ASCII byte is refused" release_line_refused "$RELEASE_PLAIN" '\0303\0251'
for text in '!' '&' '*' '|' '>' "\\" '#' '[' ']' '{' '}' '?'; do expect "release: the byte $text is refused" release_line_refused 'holds a character the agent refuses' "${text/\\/\\\\}"; done
for text in '<<' '---' '...'; do expect "release: the sequence $text is refused" release_line_refused 'holds a sequence the agent refuses' "$text"; done
expect "release: no key is refused" release_text_refused "$RELEASE_COUNT" release_text 0
expect "release: 17 keys are refused" release_text_refused "$RELEASE_COUNT" release_text 17
expect "release: 17 keys with the dash in the first column are refused" release_text_refused "$RELEASE_COUNT" release_flat_text 17 ''
expect "release: 17 keys with the dash in the seventh column are refused" release_text_refused "$RELEASE_COUNT" release_flat_text 17 '      '
expect "release: a key of 31 bytes is refused" release_text_refused "$RELEASE_ONE_KEY" entry_with key-1 "$(base64_of_bytes 31)"
expect "release: a key of 33 bytes is refused" release_text_refused "$RELEASE_ONE_KEY" entry_with key-1 "$(base64_of_bytes 33)"
expect "release: a key of 35 bytes is refused" release_text_refused "$RELEASE_ONE_KEY" entry_with key-1 "$(base64_of_bytes 35)"
expect "release: a key with a last character that is not canonical is refused" release_text_refused "$RELEASE_ONE_KEY" entry_with key-1 "$(not_canonical_key)"
expect "release: a quoted key is refused" release_text_refused "$RELEASE_ONE_KEY" entry_with key-1 "\"$(release_key 1)\""
expect "release: a missing public_key line is refused" release_text_refused "$RELEASE_ONE_KEY" without_line public_key
for text in '-key' '.key' '"key-1"' "'key-1'" 'key 1' 'key;1' '' "$(printf 'a%.0s' $(seq 65))"; do expect "release: the id ${text:0:20} (${#text} characters) is refused" release_text_refused "$RELEASE_ONE_ID" entry_with "$text"; done
expect "release: a missing id line is refused" release_text_refused "$RELEASE_ONE_ID" release_without_id
expect "release: a second id line is refused" release_text_refused "$RELEASE_ONE_ID" with_two_ids
for text in id public_key; do expect "release: an extra quoted $text line is refused" release_text_refused "valid, unquoted $text for each key" with_quoted_line "$text"; done
expect "release: an extra id line with a space before its colon is refused" release_text_refused "$RELEASE_ONE_ID" with_spaced_colon_id
expect "release: exactly 16 ids are printed with no count of others" release_sixteen_ids_are_not_counted
expect "release: a different installed file is refused with its digest, its ids and the fix, nothing changes" different_release_file_is_refused
expect "release: rm, then the same command installs the new file" release_replaced_after_rm
expect "release: hostile text of an installed file is never printed" hostile_release_file_is_never_printed
expect "release: at most 16 ids of an installed file are printed, the rest counted" existing_release_refused 'many-15 many-16 and 3 more)' place_many
expect "release: an installed file over the cap is named as such" existing_release_refused '(larger than 16384 bytes, key ids: other-1)' place_huge
expect "release: an empty installed file is another file" existing_release_refused 'key ids: none)' place_empty
for text in link group foreign two_links fifo; do expect "release: an installed file as $text is refused by name, nothing changes" existing_release_refused 'release-keys.yaml is not a regular root-owned file with one link' "place_$text"; done
expect "release: older command keys are refused first, no release keys file is written" older_command_keys_come_first release_text
expect "release: older command keys are refused before a bad release keys file" older_command_keys_come_first echo
expect "release: the printed digest and ids are those of the placed file" release_prints_the_placed_file
expect "release: the file is placed under both locks" release_placed_under_both_locks
expect "release: the file is placed right after the command keys" release_placed_after_the_command_keys

expect "settings: a rerun with nothing of the owner's changes no file, says nothing, makes no copy" settings_rerun_is_silent
expect "settings: journal off stays off, is said, the others stay on" settings_off_is_kept journal false 'enabled: true' 'sources: journal=off packages=on updates=apt'
expect "settings: packages off stays off, is said, the others stay on" settings_off_is_kept packages false 'enabled: true' 'sources: journal=on packages=off updates=apt'
expect "settings: updates off stays off, is said, the others stay on" settings_off_is_kept updates none 'manager: apt' 'sources: journal=on packages=on updates=none'
expect "settings: the exec probe off stays off with its warning, no decoy is planted, no trap is named" settings_probe_off
expect "settings: a section that is not there is as the machine gives, and is said" settings_absent_section_is_named
expect "settings: a section without enabled is off" settings_section_without_enabled_is_off
expect "settings: another package manager is named, copy kept" settings_other_manager_is_named
expect "settings: an off with a comment behind it stays off, the comment is named" settings_off_with_a_comment
for text in '{enabled: false}' '{enabled: true}' 'null' '&a'; do expect "settings: journal: $text is refused, or reset with a copy" settings_form_refused 11 "s/^journal:\$/journal: $text/"; done
for text in 'enabled: False' 'enabled: FALSE' 'enabled: True' 'enabled: no' 'enabled: "false"' "enabled: 'false'" 'enabled: false#x' 'enabled:' 'enabled: # x' 'enabled : false' 'enabled : true' '  enabled: false' '"enabled": false' 'enabled: [false' '- enabled'; do
    expect "settings: '$text' in journal is refused, or reset with a copy" settings_form_refused 12 "/^journal:\$/{n;s/.*/  $text/}"
done
expect "settings: enabled twice is refused, or reset with a copy" settings_form_refused 13 '/^journal:$/{n;s/.*/  enabled: false\n  enabled: true/}'
expect "settings: exec_probe on one line is refused, or reset with a copy" settings_form_refused 5 '/^exec_probe:$/,/passwords/c\exec_probe: {enabled: false}'
expect "settings: sensor on one line is refused, or reset with a copy" settings_form_refused 17 '/^sensor:$/,$c\sensor: {window_seconds: 10}'
for text in None '"none"' '' yum; do expect "settings: manager: $text is refused, or reset with a copy" settings_form_refused 16 "s/^  manager: .*\$/  manager: $text/"; done
expect "settings: a second line of a path is refused, or reset with a copy" settings_form_refused 2 '1s/$/\n  more/'
expect "settings: a first line with a space in front is refused, or reset with a copy" settings_form_refused 1 '1s/^/ /'
for text in '---' '...' '{a: 1}' '- a' 'text' '? a' '<<: x' '%YAML 1.2' '!!str a: 1' '&a b: 1' 'a:b' 'journal:' '"journal":' "'agent_file': /x" 'fim: |' 'fim: >-' 'fim: *a' 'fim: !!map {}' 'fim: "x' 'fim: [a' 'fim: {a: b,' 'fim: ]' 'fim:\t' 'fim:\r' \
    'fim: \0' 'fim: \0177' 'fim: \0033[31m' 'fim: x\0302\0205y' 'fim: x\0342\0200\0250y' '\0357\0273\0277fim: x' 'fim: {a: b\njournal2: c}' "$(printf 'a%.0s' $(seq 65)):"; do
    expect "settings: the line ${text:0:30} at the margin is refused, or reset with a copy" settings_tail_refused 1 "$text\\n"
done
for text in 'note: |' 'note: >' 'note: &a 1' 'note: *a' 'note: "a' "note: 'it''s" 'dns: [a, b' '- - "x' '\tenabled: true'; do
    expect "settings: the inner line $text is refused, or reset with a copy" settings_tail_refused 2 "suricata:\\n  $text\\nother: 1\\n"
done
expect "settings: the known sections are carried byte for byte, once, in a second run too" settings_sections_carried
expect "settings: sections in another place are carried whole, once" settings_sections_moved
expect "settings: comments and empty lines stay with the section in front" settings_comments_kept
expect "settings: a comment that goes is named, copy kept" settings_dropped_comments_are_named
expect "settings: an unknown section is not carried but named, copy kept" settings_unknown_section_is_named
expect "settings: the owner's keys in our sections are named with a plain value, copy kept" settings_inner_keys_are_named
expect "settings: a value of 64 characters is printed" settings_long_value_is_not_printed 64 " (was $(printf 'a%.0s' $(seq 64)))"
expect "settings: a value of 65 characters is not printed" settings_long_value_is_not_printed 65 ''
expect "settings: quotes around our own value are no change" settings_quotes_are_no_change
expect "settings: journal.scope is kept" settings_scope_is_kept
expect "settings: --reset-settings on a file it reads names all that goes, copy kept" settings_reset_names_all
expect "settings: --reset-settings on our own file makes no copy" settings_reset_of_ours_keeps_no_copy
expect "settings: the same loss twice gives one copy" settings_same_loss_one_copy
expect "settings: a ninth copy is refused with the eight names, nothing changes" settings_ninth_copy_refused
expect "settings: other text under the name of the copy is refused, nothing changes" settings_planted_copy_refused other 'is not the copy its name says, nothing was changed'
for text in link foreign; do expect "settings: a $text under the name of the copy is refused, nothing changes" settings_planted_copy_refused "$text" 'is not a regular root-owned file with one link'; done
for text in two-links group other; do expect "settings: linux.yaml as $text is refused, nothing changes" settings_file_refused "$text" 'linux.yaml is not a regular root-owned file with one link'; done
expect "settings: linux.yaml of 65537 bytes is refused, nothing changes" settings_file_refused big 'linux.yaml is larger than 65536 bytes'
expect "settings: linux.yaml of 65536 bytes is carried" settings_of_64_kib_pass
expect "settings: a file changed or made during the run is kept" settings_changed_meanwhile_are_kept
expect "settings: a run killed after the copy leaves the old file whole, the next one ends it" settings_killed_before_the_new_file
expect "settings: the three lists are the fields of the agent's LinuxFile" settings_list_is_the_agents
expect "settings: a field added to LinuxFile is seen" settings_new_field_is_seen
expect "settings: --reset-settings needs a bundle" flag_usage_refused --reset-settings "$STAGE"
expect "settings: --reset-settings comes before the stage" flag_usage_refused "$STAGE" --reset-settings "$GOOD" "$NO_DIGEST"
expect "settings: --reset-settings comes after --restart-running" flag_usage_refused --reset-settings --restart-running "$STAGE" "$GOOD" "$NO_DIGEST"

REPLACE_DIGEST="$(digest_of "$GOOD5")"
readonly REPLACE_DIGEST
expect "replace: newer keys, the marker, nothing else, the unit is not touched" replace_succeeds "$(keys_text)"
expect "replace: keys: [] is replaced" replace_succeeds 'keys: []'
expect "replace: a routine-only file is replaced" replace_succeeds "$(keys_text | head -n 7)"
expect "replace: the option after --restart-running is a usage refusal" replace_usage --restart-running --replace-keys "$GOOD5" "$REPLACE_DIGEST"
expect "replace: the option behind a stage is a usage refusal" replace_usage "$STAGE" --replace-keys "$GOOD5"
expect "replace: a fourth argument is a usage refusal" replace_usage --replace-keys "$STAGE" "$GOOD5" "$REPLACE_DIGEST"
expect "replace: the option twice is a usage refusal" replace_usage --replace-keys --replace-keys "$REPLACE_DIGEST"
expect "replace: no digest is a usage refusal" replace_usage --replace-keys "$GOOD5"
expect "replace: the option alone is a usage refusal" replace_usage --replace-keys
expect "replace: the option before --restart-running is a usage refusal" replace_usage --replace-keys --restart-running "$GOOD5"
expect "replace: --replace-keys=<dir> is a usage refusal" replace_usage "--replace-keys=$GOOD5" "$GOOD5" "$REPLACE_DIGEST"
expect "replace: a bundle of another agent is refused" other_agent_refused agent_id "$TENANT" host-2
expect "replace: a bundle of another tenant is refused" other_agent_refused tenant other "$AGENT"
expect "replace: a tenant line in another form is refused" replace_refused 'its tenant is not the one of the installed agent.yaml' "$NEW_BUNDLE" plant_spaced_tenant
expect "replace: a second tenant line is refused" replace_refused 'its tenant is not the one of the installed agent.yaml' "$NEW_BUNDLE" plant_second_tenant
expect "replace: a host without an agent is refused" replace_refused 'no agent is installed here' "$NEW_BUNDLE" plant_no_agent
expect "replace: a bundle without keys is refused" replace_refused 'the bundle holds no command-keys.yaml: reissue it' "$GOOD" plant_nothing
expect "replace: a file edited by hand is refused" replace_refused 'holds keys that this script did not place' "$NEW_BUNDLE" plant_edited
expect "replace: a missing keys file without a copy names the full install" replace_refused 'is missing and no copy of it is left: run the full install' "$NEW_BUNDLE" plant_no_keys
expect "replace: a stopped unit is refused" replace_refused 'is not running: only a running agent takes new keys' "$NEW_BUNDLE" plant_stopped
NO_SUFFIX='nothing was changed'
expect "replace: an update that waits is refused" replace_refused 'an update is waiting for its confirmation' "$NEW_BUNDLE" plant_waiting_update
expect "replace: a group-writable /etc is refused" replace_refused 'is group- or other-writable' "$NEW_BUNDLE" plant_open_etc
expect "replace: a group-writable /etc/ostyr is refused" replace_refused 'is not a root directory closed to group and other writes' "$NEW_BUNDLE" plant_open_config
expect "replace: a link in place of the keys file is refused" replace_refused 'command-keys.yaml is not a regular root-owned file with one link' "$NEW_BUNDLE" plant_keys_link
expect "replace: a damaged marker is refused" replace_refused 'is not a 64 hex digit digest and one LF' "$NEW_BUNDLE" plant_bad_marker
expect "replace: an older bundle is refused" replace_refused "the bundle's key routine-1" "$NEW_BUNDLE" plant_newest
make_keys_bundle "$HARNESS/bundle-policy" < <(keys_text "$KEY_TWO" 1700000001 1800000000 "$ROUTINE_SCOPE" 1700000001 1699999999)
expect "replace: only policy-1 older is refused" replace_refused "the bundle's key policy-1" "$HARNESS/bundle-policy" plant_nothing
make_keys_bundle "$HARNESS/bundle-same-date" < <(keys_text '' '' '' '' '' '' '' "$KEY_POLICY_NEW")
expect "replace: another key of the same date is refused" replace_refused "the bundle's key policy-1" "$HARNESS/bundle-same-date" plant_nothing
NO_SUFFIX=''
expect "replace: a host with a shell.yaml gets its keys" replace_with_shell_yaml
expect "replace: another run is refused, the next one passes" replace_busy install 'another install.sh is running: run the same command again later'
expect "replace: an update that runs is refused, the next run passes" replace_busy update 'update in progress: run the same command again later'
expect "replace: refused: the old file, marker and mode are back, a full install passes" replace_put_back "$REFUSED_TEXT" 3 644 agent_refuses_new
expect "replace: no record: 60 reads, the old file is back, the marker unchanged" replace_put_back "$NO_PROOF_TEXT" 59 600 agent_is_silent
expect "replace: no audit file is no record" replace_put_back "$NO_PROOF_TEXT" 59 644 agent_without_audit
expect "replace: applied, then refused is refused at the first read" replace_put_back "$REFUSED_TEXT" 0 644 agent_applied_then_refused
expect "replace: an order that carries the words is no record" replace_put_back "$NO_PROOF_TEXT" 59 644 agent_order_with_the_words
expect "replace: a line without its end is no record" replace_put_back "$NO_PROOF_TEXT" 59 644 agent_half_a_line
expect "replace: a record more than 1 MiB back is no record" replace_put_back "$NO_PROOF_TEXT" 59 644 agent_far_record
expect "replace: an audit that is a link is not read" replace_put_back "$NO_PROOF_TEXT" 59 644 agent_audit_link
expect "replace: a record behind 1 MB and raw bytes is read" replace_reads_near_record
expect "replace: a record at the last read is taken" replace_proof_on_the_last_read
expect "replace: a file changed after the record is put back" replace_file_changed_meanwhile
expect "replace: a put-back that fails names the NEW file and keeps the copy" replace_put_back_fails
expect "replace: the same bundle again changes no file" same_bundle_again applied
expect "replace: the same bundle again without a record is exit 1, nothing changes" same_bundle_again silent
expect "replace: the same bundle again, refused, is exit 1, nothing changes" same_bundle_again refused
expect "replace: the same bundle again, the running program refuses the file" same_bundle_again deaf "$RUN_REFUSED_LINE"
expect "replace: the same bundle again, the running program refused its reload" same_bundle_again deaf "$RELOAD_REFUSED_LINE"
expect "replace: the same bundle again, refused before it was taken" same_bundle_again recovered
expect "replace: the same bundle again, another process refused the file" same_bundle_again other-process
expect "replace: the same bundle again, a journal that cannot be read" same_bundle_again unread
for text in INT TERM HUP QUIT; do
    expect "replace: stopped by $text while it waits: the old file is back and it says so" replace_stopped_by "$text"
done
expect "replace: stopped right after the new file: the old one is back" replace_stopped_after_the_file
expect "replace: stopped twice: the second stop does nothing" replace_stopped_twice
expect "replace: stopped and no way back: the line names both files" replace_stopped_no_way_back
expect "replace: stopped after the answer: the new keys stay" stop_after_the_answer
expect "replace: stopped after the answer to an earlier run: the run goes on" stop_after_the_earlier_answer
expect "replace: a full run after a cut one can be stopped" stop_of_a_full_run
expect "replace: an output that cannot be written: the run goes on" replace_without_an_output
expect "replace: a closed pipe: the old file is back" replace_into_a_closed_pipe
expect "replace: a run cut after the keys, the same command stopped: the old file is back" cut_then_stopped "$NEW_BUNDLE" 3
expect "replace: a run cut after the keys, a newer bundle stopped in the first wait: the old file is back" cut_then_stopped "$NEWEST_BUNDLE" 3
expect "replace: a run cut after the keys, a newer bundle stopped in the second wait: the old file is back" cut_then_stopped "$NEWEST_BUNDLE" 70
for text in copy keys proof mark removed back; do
    expect "replace: a run cut after $text, then the same command, then a newer bundle" cut_then_replace "$text"
    expect "replace: a run cut after $text, then an install with the unit stopped" cut_then_install "$text"
    expect "replace: keys: [] and a run cut after $text, then the same command" cut_then_replace "$text" 'keys: []'
    expect "replace: keys: [] and a run cut after $text, then an install" cut_then_install "$text" 'keys: []'
done
expect "replace: cut after the keys, then a bundle older than the copy is refused" cut_then_older_bundle replace "$(keys_text '' 1600000000)"
expect "replace: cut after the keys, then a bundle between the two is refused" cut_then_older_bundle replace "$(recovered_keys_text)"
expect "replace: cut after the keys, then an install between the two is refused, nothing written" cut_then_older_bundle install "$(recovered_keys_text)"
expect "replace: B taken, cut before the marker, then a bundle that is refused: B is back" proved_keys_come_back
expect "replace: B taken, cut before the marker, then an install without keys: B stays" proved_keys_stay_in_an_install
expect "replace: B not taken, then an install without keys: the first file is back" unproved_keys_go_in_an_install
expect "replace: B without a record, then a bundle without one: the first file is back" unproved_keys_keep_the_first_copy
expect "replace: a lost keys file comes from the copy" lost_keys_come_from_the_copy replace
expect "replace: a lost keys file comes from the copy in an install" lost_keys_come_from_the_copy install
expect "replace: a lost keys file, then a bundle older than the copy is refused" lost_keys_older_bundle
for text in link dangling fifo two-links foreign group; do
    expect "replace: a copy as $text is refused by name" copy_refused replace "$text" 'is not a regular root-owned file with one link'
    expect "replace: a copy as $text is refused by an install" copy_refused install "$text" 'is not a regular root-owned file with one link'
done
expect "replace: a copy that the marker does not name is refused" copy_refused replace other 'is not a keys file that command-keys.issued names'
expect "replace: a copy that the marker does not name is refused by an install" copy_refused install other 'is not a keys file that command-keys.issued names'
expect "replace: keys: [] as the copy beside a marker is refused" copy_refused replace no-keys 'is not a keys file that command-keys.issued names'
expect "replace: a copy of a bad shape is refused with the rm" copy_refused replace shape 'an earlier run was cut: remove that copy with rm'
expect "replace: an empty copy is refused, the printed rm, then the same command passes" damaged_copy_is_left_behind
expect "replace: keys: [] with a marker of before: a cut run is ended" stale_marker_of_no_keys
expect "replace: keys: [] comes back without a marker" no_keys_come_back

expect "six: 19 lines are installed" keys_file_installs keys_text
expect "six: 37 lines are installed" keys_file_installs six_text
expect "six: the rows are 1200 bytes in 37 lines" test "$(six_text | wc -lc | tr -s ' ')" = ' 37 1200'
for text in 13 18 20 25 31 36 38 43; do
    expect "six: $text lines are refused" keys5_raw_mutant "lines_$text" 'command-keys.yaml is not exactly 19 or 37 LF-terminated lines' "$(seven_text | head -n "$text")\n"
done
for text in '20 scan-1 av_scan' '26 deploy-1 deploy_package' '32 shell-1 open_shell'; do
    read -r line key action <<<"$text"
    expect "six: another id for $key" six_mutant "id_$key" "line $line is not the id $key" "${line}s/$key/other-1/"
    expect "six: a longer id for $key" six_mutant "long_id_$key" "line $line is not the id $key" "${line}s/$key/${key}2/"
    expect "six: another class for $key" six_mutant "class_$key" "line $((line + 1)) is not the class sensitive" "$((line + 1))s/sensitive/routine/"
    expect "six: a wider scope for $key" six_mutant "scope_$key" "line $((line + 5)) is not the scope [$action]" "$((line + 5))s/\\]/, update]/"
    expect "six: a short public key for $key" six_mutant "short_$key" "line $((line + 2)) is not a 64 hex digit public_key" "$((line + 2))s/.\$//"
    expect "six: reversed dates for $key" six_mutant "dates_$key" "not_before is not before not_after for $key" "$((line + 3))s/: .*/: 1800000001/"
done
expect "six: scan-1 and deploy-1 swapped" six_mutant swapped 'line 20 is not the id scan-1' '20s/scan-1/deploy-1/; 26s/deploy-1/scan-1/'
expect "six: routine-1 with the scope of scan-1" six_mutant routine_scan 'line 7 is not the scope [ping, collect_status]' '7s/\]/, av_scan]/'
for text in '0 1' '0 2' '0 3' '0 4' '0 5' '1 2' '1 3' '1 4' '1 5' '2 3' '2 4' '2 5' '3 4' '3 5' '4 5'; do
    read -r line key <<<"$text"
    expect "six: keys $line and $key are one public key" six_same_key "$line" "$key"
done
expect "six: 2048 bytes are read" six_padded 2048 'is not exactly 19 or 37 LF-terminated lines'
expect "six: 2049 bytes are refused" six_padded 2049 'is larger than 2048 bytes'
expect "six: a CR in the last key" six_mutant cr 'holds a byte outside the allowed set' '32s/$/\\r/'
expect "six: a tab in the last key" six_mutant tab 'holds a byte outside the allowed set' '32s/$/\\t/'
expect "six: a comment in the last key" six_mutant comment 'holds a byte outside the allowed set' '37s/$/ # c/'
expect "six: an alias in the last key" six_mutant alias 'holds a byte outside the allowed set' '33s/sensitive/*c/'
expect "six: a zero byte in the last key" six_mutant nul 'holds a byte outside the allowed set' '37s/$/\\0000/'
expect "six: a byte order mark" six_mutant bom 'holds a byte outside the allowed set' '1s/^/\\0357\\0273\\0277/'
expect "six: no last LF" keys5_raw_mutant six_no_lf 'command-keys.yaml is not exactly 19 or 37 LF-terminated lines' "$(six_text)"
expect "six: routine-only, then 37 lines" order_accepts "$(keys_text | head -n 7)" "$(six_text)"
expect "six: 19 lines, then 37 with the same first three" order_accepts "$(keys_text)" "$(six_text)"
expect "six: 19 lines, then 37 newer" order_accepts "$(keys_text)" "$(newer_six_text)"
expect "six: 37 lines, then the same" order_accepts "$(six_text)" "$(six_text)"
expect "six: 37 lines, then 37 newer" order_accepts "$(six_text)" "$(newer_six_text)"
expect "six: 19 lines, then 37 with an older first key" order_refuses "the bundle's key routine-1" "$(keys_text)" "$(six_text "$(keys_text '' 1600000000)")"
expect "six: 37 lines, then newer ones with an older scan-1" order_refuses "the bundle's key scan-1" "$(six_text)" "$(six_text "$(recovered_keys_text)" 1600000000)"
expect "six: 37 lines, then newer ones with an older shell-1" order_refuses "the bundle's key shell-1" "$(six_text)" "$(six_text "$(recovered_keys_text)" 1700000001 1700000001 1600000000)"
expect "six: 37 lines, then another shell-1 of the same date" order_refuses "the bundle's key shell-1" "$(six_text)" "$(six_text '' '' '' '' "$KEY_SHELL_NEW")"
expect "six: 37 lines, then 19 newer are refused" order_refuses 'the bundle holds fewer command keys than the installed ' "$(six_text)" "$(recovered_keys_text)"
expect "six: 37 lines, then the same first 19 are refused" order_refuses 'the bundle holds fewer command keys than the installed ' "$(six_text)" "$(keys_text)"
expect "six: an installed file of 25 lines is named" order_refuses 'command-keys.yaml is not 7, 19 or 37 LF-terminated lines' "$(six_text | head -n 25)" "$(newer_six_text)"
expect "six: replace: 19 lines, then 37" replace_with "$(keys_text)" "$(six_text)"
expect "six: replace: routine-only, then 37" replace_with "$(keys_text | head -n 7)" "$(newer_six_text)"
expect "six: replace: 37 lines, then 37 newer" replace_with "$(six_text)" "$(newer_six_text)"
expect "six: replace: the agent refuses 37 lines, the 19 are back" replace_six_refused_by_the_agent
NO_SUFFIX='nothing was changed'
make_keys_bundle "$HARNESS/bundle-older-sixth" < <(six_text "$(recovered_keys_text)" 1700000001 1700000001 1600000000)
make_keys_bundle "$HARNESS/bundle-three" < <(recovered_keys_text)
expect "six: replace: 37 lines, then 19 newer are refused" replace_refused 'the bundle holds fewer command keys than the installed ' "$HARNESS/bundle-three" plant_six
expect "six: replace: only an older shell-1 is refused" replace_refused "the bundle's key shell-1" "$HARNESS/bundle-older-sixth" plant_six
NO_SUFFIX=''
expect "six: a running agent, 19 to 37 lines without the option: refused, nothing written" added_keys_refused "$(keys_text)" "$(six_text)"
expect "six: a running agent, routine-only to 19 lines without the option: refused" added_keys_refused "$(keys_text | head -n 7)" "$(keys_text)"
expect "six: a running agent, keys: [] to 19 lines without the option: refused" added_keys_refused 'keys: []' "$(keys_text)"
expect "six: a running agent, no keys file, without the option: refused" no_keys_file_refused
expect "six: a running agent, 19 to 37 lines after a cut run: refused" added_keys_after_a_cut_run open
expect "six: a running agent, 19 to 37 lines after a cut run and a lost file: refused" added_keys_after_a_cut_run lost
expect "six: a running agent, 19 to 37 lines with the option" added_keys_with_the_option "$(keys_text)" "$(six_text)"
expect "six: a running agent, 19 to 37 lines with the option and a drop-in: refused, nothing written" drop_in_refused "$(keys_text)" "$(six_text)" known
expect "six: a running agent, 19 to 37 lines with the option and a drop-in on the disk: refused" drop_in_refused "$(keys_text)" "$(six_text)" disk
expect "six: a running agent, newer 19 lines with the option and a drop-in: refused" drop_in_refused "$(keys_text)" "$(recovered_keys_text)" known
expect "six: a running agent, newer 19 lines and a drop-in without the option" drop_in_does_not_matter_without_the_option
expect "six: a running agent, 37 to newer 37 lines without the option" same_number_without_the_option "$(six_text)" "$(newer_six_text)"
expect "six: a running agent, 19 to newer 19 lines without the option" same_number_without_the_option "$(keys_text)" "$(recovered_keys_text)"
expect "six: a running agent, the same 19 lines without the option" same_number_without_the_option "$(keys_text)" "$(keys_text)"
expect "six: a stopped agent gets 37 lines without the option" added_keys_to_a_stopped_unit
expect "six: a running agent keeps a file that no bundle placed" added_keys_to_a_foreign_file
expect "started: a new agent takes its keys" started_fresh_takes
expect "started: a new agent refuses its keys" started_fresh_deaf
expect "started: a restarted agent takes the new keys" started_says "$AGENT_TOOK" 0 kill 'records 1' --restart-running
expect "started: the running agent takes the new keys" started_says "$AGENT_TOOK" 0 start 'records 1'
expect "started: an answer at the last read counts" started_says "$AGENT_TOOK" 9 wait 'if [ "$(grep -c "^answer" "$state/calls")" -eq 9 ]; then records 1; fi'
expect "started: no answer is no proof" started_says "$NOT_SAID" 9 start ':'
expect "started: a line that names the file without a refusal" started_says "$NOT_SAID" 9 start "says 111 '$NO_REFUSAL_LINE'"
expect "started: the refusal of another file" started_says "$NOT_SAID" 9 start "says 111 '$OTHER_REFUSED_LINE'"
expect "started: a refusal of the program that was replaced" started_says "$NOT_SAID" 9 kill "says 111 '$RUN_REFUSED_LINE'" --restart-running
expect "started: the running agent refused the old file, then takes the new one" started_says "$AGENT_TOOK" 0 start "says 111 '$RUN_REFUSED_LINE'; records 1"
expect "started: the program that was replaced took them, the new one says nothing" started_says "$NOT_SAID" 9 start 'records 1' --restart-running
expect "started: a refusal of before this run" started_old_refusal
expect "started: a restarted agent refuses the new keys" started_deaf kill "says 222 '$RUN_REFUSED_LINE'" --restart-running
expect "started: the running agent refuses the new keys" started_deaf start "says 111 '$RELOAD_REFUSED_LINE'"
expect "started: only the record holds the refusal" started_deaf kill 'records 2' --restart-running
expect "started: the old program took them, the new one refuses them" started_deaf kill "records 1; says 222 '$RUN_REFUSED_LINE'" --restart-running
expect "started: a journal over 1 MiB is not read to its end" started_long_silent
expect "started: a journal of 1 MiB is read to its end" started_journal_of 131072 "$NOT_SAID"
expect "started: a journal of 1 MiB and 8 bytes is not" started_journal_of 131073 "$NOT_READ"
expect "started: a refusal at the start of a journal over 1 MiB" started_long_deaf
expect "started: a journal that cannot be read" started_without_a_journal
expect "started: no cursor, the running process is asked" started_without_a_cursor
expect "started: the same file, the running agent took it before" started_same_file "$AGENT_TOOK" 0
expect "started: the same file, refused before the run by the program that runs" started_same_file_deaf "$AFTER_THE_RECORD" "$RUN_REFUSED_LINE"
expect "started: the same file, refused before it was taken" started_same_file_taken "$BEFORE_THE_RECORD" "$RUN_REFUSED_LINE"
expect "started: the same file, refused during the run" started_same_file_deaf "$AFTER_THE_RECORD" "$NO_REFUSAL_LINE" "says 111 '$RUN_REFUSED_LINE'"
expect "started: the same file, refused during the run by a clock that was set back" started_same_file_deaf "$BEFORE_THE_RECORD" "$NO_REFUSAL_LINE" "says 111 '$RUN_REFUSED_LINE'"
expect "started: the same file, a journal that cannot be read" started_same_file_unread
expect "started: the same file, a restarted agent has not said" started_same_file "$NOT_SAID" 9 --restart-running
expect "started: a new audit file is read from its start" started_audit_replaced

if [ "$failures" -ne 0 ]; then
    echo "$failures check(s) failed" >&2
    exit 1
fi
echo "all checks passed"
