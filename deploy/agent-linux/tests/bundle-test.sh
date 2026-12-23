#!/bin/bash -p
# Usage: deploy/agent-linux/tests/bundle-test.sh [mutants]      (by hand, as root; it is not part of the gate)
# Checks of the bundle mode of install.sh (T1054) by behaviour: a scratch PKI made with openssl, a fake stage, and install.sh run with
# AGENT_INSTALL_ROOT in a scratch root (no systemctl call). Every refusal is a mutant of the good bundle and must be refused by name with nothing installed.
# ONLY=<text> runs only the checks whose description holds the text. FILE_INSTALL points the checks at a mutated copy of install.sh, which must fail named checks.
# LA4CK, LA4CU1: `mutants` runs the mutants of the key order, the start check, the lock and the systemctl retries, each against the one check meant to kill it (MUTANTS=<regex> picks some by name). The stub
# systemctl replays fixtures/systemctl-show-255.txt: the output of systemd 255 (Ubuntu 24.04), one `show` every 3 s, one reading a line; it prints only the properties asked for.
# LA4CU1: fixtures/systemctl-lost-255.txt holds what systemd 255 wrote on stderr, with exit 1 and no output, while it re-executed itself; the stub writes the same.
set -euo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AGENT_DIR="$(dirname "$TESTS_DIR")"
REPO_DIR="$(dirname "$(dirname "$AGENT_DIR")")"
readonly FILE_INSTALL="${FILE_INSTALL:-$AGENT_DIR/install.sh}"
readonly RECORDED_READINGS="$TESTS_DIR/fixtures/systemctl-show-255.txt"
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

make_bundle_keys() {
    make_bundle "$1"
    keys_text "${@:2}" >"$1/command-keys.yaml"
    chmod 0644 "$1/command-keys.yaml"
}

make_stage() {
    mkdir -p "$STAGE/usr/lib/ostyr/ebpf" "$STAGE/usr/local/bin"
    printf 'object' >"$STAGE/usr/lib/ostyr/ebpf/exec.o"
    printf 'licence' >"$STAGE/usr/lib/ostyr/ebpf/LICENSE-exec.o"
    printf '#!/bin/sh\n' >"$STAGE/usr/local/bin/ostyr-agent-linux"
    chmod 0755 "$STAGE/usr/local/bin/ostyr-agent-linux"
    (cd "$STAGE" && sha256sum usr/lib/ostyr/ebpf/LICENSE-exec.o usr/lib/ostyr/ebpf/exec.o usr/local/bin/ostyr-agent-linux >SHA256SUMS)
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

unit_template_has_no_variable() {
    ! sed -n "/<<'UNIT'/,/^UNIT\$/p" "$FILE_INSTALL" | sed '1d;$d' | grep -q '\$'
}

key_never_printed() {
    local body
    body="$(sed -n '2p' "$GOOD/agent.key")"
    ! grep -Fq -- "$body" "$HARNESS/last.out"
}

stage_installed() {
    [ "$(stat -c '%U:%G %a' "$ROOT/usr/local/bin/ostyr-agent-linux")" = 'root:root 755' ]
}

rerun_changes_nothing() {
    local before after
    before="$(find "$ROOT/etc" "$ROOT/var" -type f -printf '%p %i %T@ %m\n' | sort)"
    run_install "$GOOD" "$(digest_of "$GOOD")" >"$HARNESS/last.out" 2>&1
    after="$(find "$ROOT/etc" "$ROOT/var" -type f -printf '%p %i %T@ %m\n' | sort)"
    [ "$before" = "$after" ]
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
readonly SECOND_STAGE="$HARNESS/stage-second"
readonly NOT_STARTED="ostyr-agent-linux did not start: the agent's files are in place, the same command can be run again (see journalctl -u ostyr-agent-linux)"
readonly STUB_KILL_LINE='kill --kill-whom=main --signal=SIGTERM ostyr-agent-linux.service'

write_stub() {
    mkdir -p "$ROOT/usr/bin" "$ROOT/proc/222"
    cat >"$ROOT/usr/bin/systemctl" <<'STUB'
#!/bin/bash
state="$STUB_STATE"
lock="$(dirname "$0")/../../run/ostyr-agent-install/lock"
unit="${*: -1}"
echo "$*" >>"$state/calls"
if /usr/bin/flock -n "$lock" true; then echo free; else echo held; fi >>"$state/lock"
lost() {
    local left
    if [ -e "$state/hang-$1" ]; then rm "$state/hang-$1"; exec sleep 60; fi
    left="$(cat "$state/lost-$1" 2>/dev/null || echo 0)"
    if [ "$left" -gt 0 ]; then
        echo $((left - 1)) >"$state/lost-$1"
        sed -n "s/^$1: //p" "$STUB_LOSSES" | sed -n "$((left % 2 + 1))p" >&2
        exit 1
    fi
}
state_of() {
    if [ "$unit" != ostyr-agent-linux.service ]; then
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
    daemon-reload | enable) lost "$1" ;;
    start)
        [ ! -e "$state/startfail" ] || exit 1
        [ "$unit" != ostyr-agent-linux.service ] || touch "$state/active"
        ;;
    show)
        case "$3 $4" in
            'ActiveState -p')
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
        case "$3" in
            LoadState) echo not-found ;;
            RefuseManualStop) cat "$state/refuse" ;;
            Restart) cat "$state/restart" ;;
            DropInPaths) cat "$state/dropin" ;;
            ActiveState) lost show; state_of ;;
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
    flag_refused_with 'has drop-in files' always '/etc/systemd/system/ostyr-agent-linux.service.d/x.conf' "$GOOD_EXE" && never_called kill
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
    (cd "$stage2" && sha256sum usr/lib/ostyr/ebpf/LICENSE-exec.o usr/lib/ostyr/ebpf/exec.o usr/local/bin/ostyr-agent-linux >SHA256SUMS)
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
    printf '#!/bin/bash\necho "limit $1" >>"$STUB_STATE/limits"\nexec /usr/bin/timeout 1 "${@:2}"\n' >"$SHORT_TIMEOUT"
    sed -E 's/^( +)sleep "\$START_WAIT_SECONDS"$/\1echo "sleep $START_WAIT_SECONDS" >>"$STUB_STATE\/calls"/
        s/^( +)sleep "\$SYSTEMCTL_WAIT_SECONDS"$/\1echo "pause $SYSTEMCTL_WAIT_SECONDS" >>"$STUB_STATE\/calls"/
        s/^( +)sleep "\$RESTART_POLL_SECONDS"$/\1echo "poll $RESTART_POLL_SECONDS" >>"$STUB_STATE\/calls"/
        s#^readonly TIMEOUT_PROGRAM=/usr/bin/timeout$#readonly TIMEOUT_PROGRAM='"$SHORT_TIMEOUT"'#' "$FILE_INSTALL" >"$FAST_INSTALL"
    chmod 0755 "$FAST_INSTALL" "$SHORT_TIMEOUT"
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
    (cd "$SECOND_STAGE" && sha256sum usr/lib/ostyr/ebpf/LICENSE-exec.o usr/lib/ostyr/ebpf/exec.o usr/local/bin/ostyr-agent-linux >SHA256SUMS)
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
    install_issued_keys < <(keys_text; printf '  - id: x') && refused_before_any_change 'command-keys.yaml is not 7 or 19 LF-terminated lines' "$(recovered_keys_text)"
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
    sed '/^        place_file "\$BUNDLE_COPY\/render\/\$KEYS_NAME" "\$keys" 644$/a\        exit 9' "$FAST_INSTALL" >"$cut"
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
    local form="$1" held status=0 before
    prepare_lock
    mkdir -m 0700 "$WORK/stage.live"
    echo live >"$WORK/stage.live/file"
    before="$(whole_root)"
    exec {held}<"$WORK/lock"
    /usr/bin/flock -n "$held" || return 1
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

no_old_directory_no_warning() {
    prepare_lock
    install_as bundle && ! grep -Fq 'left by an older' "$HARNESS/last.out"
}

tried() {
    called_times "$1" "$2" && called_times "$(($1 - 1))" 'pause 3' && [ "$(sort -u "$STUB_DIR/limits")" = 'limit 30' ]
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
    if [ "$1" = enable ]; then echo "enable $MAIN_UNIT"; else echo "$1"; fi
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
        grep -Fxq "agent-linux-install: systemd did not accept $verb (a system update may be running): $facts, run the same command again" "$HARNESS/last.out" || return 1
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
    printf '%b' "$1" >"$ROOT/etc/ostyr/linux.yaml"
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

run_mutants() {
    local old='keys: a bundle older than the recovery is refused' compare='^ +number_is_below "\$\{installed_not_before\[j\]\}" "\$\{READ_NOT_BEFORE\[j\]\}" \|\|$'
    mutant_is_caught compare_always_true "$old" "s/$compare/true ||/"
    mutant_is_caught compare_always_false 'keys: a recovery replaces the installed keys' "s/$compare/false ||/"
    mutant_is_caught same_time_allowed 'keys: another routine-1 of the same time is refused' "s/$compare/! number_is_below \"\${READ_NOT_BEFORE[j]}\" \"\${installed_not_before[j]}\" ||/"
    mutant_is_caught only_first_id 'keys: only policy-1 older is refused' 's/^        for \(\(j = 0; j < count; j\+\+\)\); do$/        for ((j = 0; j < 1; j++)); do/'
    mutant_is_caught last_id_skipped 'keys: only policy-1 older is refused' 's/^        for \(\(j = 0; j < count; j\+\+\)\); do$/        for ((j = 0; j < count - 1; j++)); do/'
    mutant_is_caught first_id_skipped 'keys: only routine-1 older is refused' 's/^        for \(\(j = 0; j < count; j\+\+\)\); do$/        for ((j = 1; j < count; j++)); do/'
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
    mutant_is_caught legacy_counted_as_three 'keys: a routine-only file with the same routine-1 is upgraded' 's/"\$LEGACY_KEYS_LINE_COUNT"\) count=1 ;;/"$LEGACY_KEYS_LINE_COUNT") count=3 ;;/'
    mutant_is_caught legacy_not_compared 'keys: a routine-only file with a newer routine-1 refuses' 's/"\$LEGACY_KEYS_LINE_COUNT"\) count=1 ;;/"$LEGACY_KEYS_LINE_COUNT") count=0 ;;/'
    mutant_is_caught any_line_count 'keys: a damaged installed file of 8 lines' 's/^            \*\) fail "\$label is not .*$/            *) count=1 ;;/'
    mutant_is_caught installed_tail_unchecked 'keys: an installed file with a piece of a line' '/^        \[ "\$\(tail -c 1 "\$keys" \| wc -l\)" -eq 1 \] \|\| lines_in_file=0$/d'
    mutant_is_caught installed_bytes_unchecked 'keys: an installed file holding a NUL' '/^        check_keys_bytes "\$keys" "\$label"$/d'
    mutant_is_caught size_unchecked 'keys: an installed file over 1024 bytes' '/larger than \$MAX_KEYS_BYTES bytes"$/d'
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
    mutant_is_caught marker_before_keys 'keys: a run cut between the keys file and its marker' '/^        if \[ "\$HAS_KEYS" -eq 1 \]; then place_file .*KEYS_MARKER_NAME/d; s/^        place_file "\$BUNDLE_COPY\/render\/\$KEYS_NAME" "\$keys" 644$/        if [ "$HAS_KEYS" -eq 1 ]; then place_file "$BUNDLE_COPY\/render\/$KEYS_MARKER_NAME" "$marker" 644; fi\n&/'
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
    mutant_is_caught lock_after_the_uninstall 'lock: uninstall is refused while another run holds the lock' '/^take_install_lock$/d; s/^SOURCE="\$\(realpath .*$/take_install_lock\n&/'
    mutant_is_caught lock_after_the_first_copy "$held" '/^take_install_lock$/d; s/^BUNDLE_COPY=""$/take_install_lock\n&/'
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
    mutant_is_caught kill_repeated 'the flag when systemctl kill fails is fatal' 's/^    "\$SYSTEMCTL" kill (.*) \|\| fail/    repeat_until_accepted systemctl_once kill \1 || fail/'
    mutant_is_caught no_stable_wait 'restart: a pid and NRestarts that change at every reading fail' 's/ && wait_until_stable && agent_is_replaced/ \&\& agent_is_replaced/'
    mutant_is_caught last_check_dropped 'restart: a process that dies after the stable reading fails' 's/ && wait_until_stable && agent_is_replaced [^;]*;/ \&\& wait_until_stable;/'
    mutant_is_caught last_check_too_early 'restart: a process that dies after the stable reading fails' 's/ && wait_until_stable && (agent_is_replaced [^;]*);/ \&\& \1 \&\& wait_until_stable;/'
}

make_pki
make_certificates
make_second_pki
make_stage
make_bundle "$GOOD"
make_bundle_keys "$GOOD5"
plant_evil_tools

if [ "${1:-}" = mutants ]; then
    run_mutants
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
expect "the unit template holds no dollar sign" unit_template_has_no_variable
expect "the stage binary is installed too" stage_installed
expect "the key text is never printed" key_never_printed
expect "no systemctl call is made under AGENT_INSTALL_ROOT" no_systemctl_with_install_root
expect "a rerun with the same bundle changes no file, inode or time" rerun_changes_nothing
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
expect "keys: a damaged installed file of 8 lines is refused by name" order_refuses 'command-keys.yaml is not 7 or 19 LF-terminated lines' "$(keys_text | head -n 8)" "$(recovered_keys_text)"
expect "keys: an installed file holding keys: [] and another line is refused by name" order_refuses 'command-keys.yaml is not 7 or 19 LF-terminated lines' $'keys: []\nkeys: []' "$(recovered_keys_text)"
expect "keys: an installed file with a piece of a line after the last LF is refused by name" damaged_with_tail
expect "keys: a damaged installed first line is refused by name" order_refuses "command-keys.yaml line 1 is not 'keys:'" "$(keys_text | sed '1s/.*/keys :/')" "$(recovered_keys_text)"
expect "keys: a damaged installed public key is refused by name" order_refuses 'command-keys.yaml line 16 is not a 64 hex digit public_key' "$(keys_text | sed '16s/7*$/x/;16s/.x$//')" "$(recovered_keys_text)"
expect "keys: a damaged installed time is refused by name" order_refuses 'command-keys.yaml line 11 is not a not_before' "$(keys_text '' '' '' '' 0)" "$(recovered_keys_text)"
expect "keys: an installed file over 1024 bytes is refused by name" order_refuses 'command-keys.yaml is larger than 1024 bytes' "$(keys_text)$(printf ' %.0s' $(seq 1100))" "$(recovered_keys_text)"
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
expect "a keys file without its last LF is refused by name" keys5_raw_mutant no_lf 'command-keys.yaml is not exactly 19 LF-terminated lines' "$(keys_text | head -c -1)"
expect "a keys file with a twentieth line is refused by name" keys5_raw_mutant eight_lines 'command-keys.yaml is not exactly 19 LF-terminated lines' "$(keys_text)\n\n"
expect "a keys file over 1024 bytes is refused by name" keys5_raw_mutant big 'command-keys.yaml is larger than 1024 bytes' "$(keys_text)$(head -c 1100 /dev/zero | tr '\0' ' ')"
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
expect "a fourth key is refused by name" keys5_raw_mutant fourth_key 'command-keys.yaml is not exactly 19 LF-terminated lines' "$(keys_text)\n  - id: fourth-1\n    class: sensitive\n    public_key: $KEY_ONE\n    not_before: 1\n    not_after: 2\n    actions: [update]\n"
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
expect "decoys: an operator's exec_probe.decoys is carried over and ours not listed" decoy_operator_setting_carried
expect "decoys: a symlinked linux.yaml is refused by name before any write" decoy_linux_yaml_symlink_refused
expect "decoys: the classification never opens a decoy" decoy_installer_never_opens_a_decoy
expect "decoys: planting links the new file and can never overwrite" decoy_plant_never_overwrites
expect "decoys: the paths are consts and apt is probed, not apt-get" decoy_paths_are_consts

for form in bundle stage uninstall; do
    expect "lock: $form is refused while another run holds the lock, nothing changes, then passes" lock_held_refuses "$form"
    expect "lock: a first $form makes the directory and the lock root-only and leaves nothing else" first_run_makes_the_lock "$form"
    expect "lock: what dead runs left is removed by $form, link targets and the lock stay" dead_runs_are_removed "$form"
    expect "lock: old directories are named once and kept by $form" old_directories_are_named_and_kept "$form"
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
for verb in daemon-reload enable; do
    expect "busy: $verb lost twice is repeated" call_accepted_after "$verb" 2
    expect "busy: $verb lost nine times is repeated" call_accepted_after "$verb" 9
    expect "busy: $verb always lost is named after ten tries, a rerun repairs" call_never_accepted "$verb" 'yes\n' 'the files are in place'
    expect "busy: $verb always lost after a stop says the agent is stopped" call_never_accepted "$verb" 'no\n' 'the files are in place, the agent is stopped'
done
expect "restart: a new process stable at once passes" restart_stable_after 0
expect "restart: stable on the last try passes" restart_stable_after 9
expect "restart: a pid and NRestarts that change at every reading fail" restart_never_stable
expect "restart: a process that dies after the stable reading fails" restart_dies_after_the_stable_reading

if [ "$failures" -ne 0 ]; then
    echo "$failures check(s) failed" >&2
    exit 1
fi
echo "all checks passed"
