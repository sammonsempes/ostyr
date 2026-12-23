#!/bin/bash -p
# Usage: deploy/agent-linux/tests/rd-endpoint-test.sh      (by hand, as root; it is not part of the gate)
# RD3B-S4D: the remote desktop endpoint step of install.sh by behaviour. A scratch PKI, a fake stage and bundle, a fake endpoint binary whose SHA-256 replaces the
# pinned constant in a copy of install.sh (the real constant is tested with the wrong binary), install.sh run with AGENT_INSTALL_ROOT in a scratch root with stub
# systemctl and dpkg-query. Every refusal must name its cause and leave the scratch root without any file of the install.
# FILE_INSTALL points the checks at a mutated copy of install.sh, which must fail named checks; ONLY_PATTERN keeps the checks whose text matches.
# "rd-endpoint-test.sh mutants" runs the key pair mutants of RD3B-S4D: each mutated copy must fail the named check.
set -euo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AGENT_DIR="$(dirname "$TESTS_DIR")"
REPO_DIR="$(dirname "$(dirname "$AGENT_DIR")")"
readonly FILE_INSTALL="${FILE_INSTALL:-$AGENT_DIR/install.sh}"
failures=0
case_number=0

readonly ONLY_PATTERN="${ONLY_PATTERN:-}"

expect() {
    local description="$1"
    shift
    if [ -n "$ONLY_PATTERN" ] && ! [[ $description =~ $ONLY_PATTERN ]]; then
        :
    elif "$@"; then
        printf 'ok   %s\n' "$description"
    else
        printf 'FAIL %s\n' "$description"
        if [ -f "$HARNESS/last.out" ]; then tail -n 3 "$HARNESS/last.out" | sed 's/^/     last: /'; fi
        failures=$((failures + 1))
    fi
}

[ "$(id -u)" -eq 0 ] || { echo "rd-endpoint-test.sh needs root" >&2; exit 1; }
mkdir -p "$REPO_DIR/target"
HARNESS="$(mktemp -d "$REPO_DIR/target/agent-linux-rd.XXXXXX")"
readonly HARNESS
trap 'rm -rf "$HARNESS"' EXIT
chmod 0755 "$HARNESS"
readonly PKI="$HARNESS/pki"
readonly STAGE="$HARNESS/stage"
readonly GOOD="$HARNESS/bundle-good"
readonly FAKE_BINARY="$HARNESS/endpoint/rustdesk"
readonly WRONG_BINARY="$HARNESS/endpoint/rustdesk-wrong"
readonly KEY_FILE="$HARNESS/endpoint/hbbs-key.pub"
readonly KEY_TEXT='AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/AbCdE='
readonly RENDEZVOUS=hbbs.example.test:21116
readonly RELAY=10.20.30.41:21117
readonly INSTALL_FAKE="$HARNESS/install-fake.sh"
readonly HANG_GUARD_SECONDS=90
readonly RD_UNIT=ostyr-rd-endpoint.service
readonly RD_STATE_CALL='show -p ActiveState --value ostyr-rd-endpoint.service'
readonly EXPECTED_UNIT='[Unit]
Description=Ostyr remote desktop endpoint
After=network-online.target
Wants=network-online.target

[Service]
User=root
ExecStart=/opt/ostyr/rd-endpoint/rustdesk --service
Restart=always
RestartSec=2
KillMode=control-group
PrivateTmp=yes
ProtectSystem=strict
ReadWritePaths=/root/.config/rustdesk /root/.local/share/logs -/home -/run/user

[Install]
WantedBy=multi-user.target'

make_pki() {
    mkdir -p "$PKI"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$PKI/ca.key" -out "$PKI/ca.pem" -subj /CN=ca -days 30 \
        -addext basicConstraints=critical,CA:TRUE 2>/dev/null
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$PKI/agent.key" 2>/dev/null
    printf 'subjectAltName=URI:urn:ostyr:agent:acme:host-1\n' >"$PKI/ext"
    openssl req -new -key "$PKI/agent.key" -subj /CN=agent -out "$PKI/csr" 2>/dev/null
    openssl x509 -req -in "$PKI/csr" -CA "$PKI/ca.pem" -CAkey "$PKI/ca.key" -CAcreateserial -days 30 -extfile "$PKI/ext" -out "$PKI/agent.crt" 2>/dev/null
}

make_bundle() {
    rm -rf "$GOOD"
    mkdir -m 0700 "$GOOD"
    cp "$PKI/agent.crt" "$PKI/agent.key" "$GOOD/"
    cp "$PKI/ca.pem" "$GOOD/platform-ca.pem"
    printf 'server: 10.20.30.40:7443\nserver_name: gateway\ntenant: acme\nagent_id: host-1\n' >"$GOOD/enrol.yaml"
    chmod 0600 "$GOOD/agent.key"
    chmod 0644 "$GOOD/agent.crt" "$GOOD/platform-ca.pem" "$GOOD/enrol.yaml"
    DIGEST="$(cd "$GOOD" && sha256sum agent.crt agent.key platform-ca.pem enrol.yaml | sha256sum | cut -d' ' -f1)"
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

make_endpoint_files() {
    mkdir -p "$HARNESS/endpoint"
    printf '#!/bin/sh\necho fake endpoint\n' >"$FAKE_BINARY"
    printf '#!/bin/sh\necho wrong endpoint\n' >"$WRONG_BINARY"
    printf '%s\n' "$KEY_TEXT" >"$KEY_FILE"
    chmod 0755 "$FAKE_BINARY" "$WRONG_BINARY"
    chmod 0644 "$KEY_FILE"
    chmod 0755 "$HARNESS/endpoint"
    sed "s/^readonly RD_BINARY_SHA256=.*/readonly RD_BINARY_SHA256=$(sha256sum <"$FAKE_BINARY" | cut -d' ' -f1)/" "$FILE_INSTALL" >"$INSTALL_FAKE"
    chmod 0755 "$INSTALL_FAKE"
}

fresh_root() {
    case_number=$((case_number + 1))
    ROOT="$HARNESS/root-$case_number"
    rm -rf "$ROOT"
    mkdir -p "$ROOT/usr/bin" "$ROOT/etc/systemd/system" "$ROOT/run"
    chmod 0755 "$ROOT" "$ROOT/usr" "$ROOT/usr/bin" "$ROOT/etc" "$ROOT/etc/systemd" "$ROOT/etc/systemd/system"
}

stub_tools() {
    cat >"$ROOT/usr/bin/systemctl" <<'STUB'
#!/bin/bash
root="$(cd "$(dirname "$0")/../.." && pwd)"
echo "$*" >>"$root/systemctl.log"
unit="${*: -1}"
lost() {
    local left
    left="$(cat "$root/lost-$1-$unit" 2>/dev/null || echo 0)"
    if [ "$left" -gt 0 ]; then
        echo $((left - 1)) >"$root/lost-$1-$unit"
        echo "$2: Connection reset by peer" >&2
        exit 1
    fi
}
case "$1" in
    show)
        if [ "$3 $4" = 'ActiveState --value' ]; then
            lost show 'Failed to get properties'
            if [ -e "$root/active-$unit" ]; then echo active; else echo inactive; fi
            exit 0
        fi
        case "$unit:$3" in
            ostyr-agent-linux.service:ActiveState) if [ -e "$root/active-$unit" ]; then printf 'MainPID=111\nNRestarts=0\nActiveState=active\n'; else printf 'MainPID=0\nNRestarts=0\nActiveState=inactive\n'; fi ;;
            ostyr-rd-endpoint.service:LoadState) if [ -e "$root/etc/systemd/system/ostyr-rd-endpoint.service" ]; then echo loaded; else echo not-found; fi ;;
            ostyr-rd-endpoint.service:FragmentPath) echo /etc/systemd/system/ostyr-rd-endpoint.service ;;
            *:NeedDaemonReload) echo no ;;
            *:RefuseManualStop) echo no ;;
            *:LoadState) echo not-found ;;
            *) echo ;;
        esac
        ;;
    is-active) lost show 'Failed to retrieve unit state'; [ -e "$root/active-$unit" ] ;;
    is-enabled) grep -Fxq "enable $unit" "$root/systemctl.log" ;;
    enable) lost enable 'Failed to enable unit' ;;
    daemon-reload) if [ "$(grep -Fxc daemon-reload "$root/systemctl.log")" -gt "$(cat "$root/reloads-before-loss" 2>/dev/null || echo 1000)" ]; then lost reload 'Reload daemon failed'; fi ;;
    start) : >"$root/active-$unit" ;;
    stop)
        echo "stop saw: $(head -n 1 "$root/root/.config/rustdesk/RustDesk.toml" 2>/dev/null || true)" >>"$root/systemctl.log"
        [ -e "$root/unstoppable" ] || rm -f "$root/active-$unit"
        ;;
esac
STUB
    chmod 0755 "$ROOT/usr/bin/systemctl"
    cat >"$ROOT/usr/bin/dpkg-query" <<'STUB'
#!/bin/bash
root="$(cd "$(dirname "$0")/../.." && pwd)"
if [ -e "$root/dpkg-rustdesk-installed" ]; then printf installed; else exit 1; fi
STUB
    chmod 0755 "$ROOT/usr/bin/dpkg-query"
}

run_rd() {
    local binary="$1" rendezvous="$2" relay="$3" key="$4"
    shift 4
    AGENT_INSTALL_ROOT="$ROOT" "$INSTALL_FAKE" --with-remote-desktop "$binary" "$rendezvous" "$relay" "$key" "$@" "$STAGE" "$GOOD" "$DIGEST"
}

install_good() {
    fresh_root
    stub_tools
    run_rd "$FAKE_BINARY" "$RENDEZVOUS" "$RELAY" "$KEY_FILE" >"$HARNESS/last.out" 2>&1
}

nothing_written() {
    [ ! -e "$ROOT/etc/ostyr/agent.yaml" ] && [ ! -e "$ROOT/etc/ostyr/rd-peer-id" ] && [ ! -e "$ROOT/opt/ostyr/rd-endpoint/rustdesk" ] && [ ! -e "$ROOT/elsewhere/ostyr" ] && [ ! -e "$ROOT/root/.config/rustdesk/RustDesk.toml" ] &&
        [ ! -e "$ROOT/root/.config/rustdesk/RustDesk2.toml" ] && [ ! -e "$ROOT/usr/local/bin/ostyr-agent-linux" ] &&
        [ ! -e "$ROOT/etc/systemd/system/ostyr-rd-endpoint.service" ] && [ ! -e "$ROOT/etc/systemd/system/ostyr-agent-linux.service" ] &&
        [ ! -e "$ROOT/var/lib/ostyr-agent" ] && ! grep -Eq '^(start|enable|stop|daemon-reload)' "$ROOT/systemctl.log" 2>/dev/null
}

refused_rd() {
    local needle="$1" binary="$2" rendezvous="$3" relay="$4" key="$5"
    ! run_rd "$binary" "$rendezvous" "$relay" "$key" >"$HARNESS/last.out" 2>&1 && grep -Fq -- "$needle" "$HARNESS/last.out" && nothing_written
}

refused_after() {
    local needle="$1"
    shift
    fresh_root
    stub_tools
    "$@"
    refused_rd "$needle" "$FAKE_BINARY" "$RENDEZVOUS" "$RELAY" "$KEY_FILE"
}

mode_of() { stat -c '%U:%G %a' "$ROOT$1"; }

plant_stock_package() { : >"$ROOT/dpkg-rustdesk-installed"; }
plant_stock_unit() { mkdir -p "$ROOT/usr/lib/systemd/system"; : >"$ROOT/usr/lib/systemd/system/rustdesk.service"; }
plant_stock_dropin() { mkdir -p "$ROOT/etc/systemd/system/rustdesk.service.d"; }
plant_own_dropin() { mkdir -p "$ROOT/etc/systemd/system/ostyr-rd-endpoint.service.d"; }
plant_own_unit_elsewhere() { mkdir -p "$ROOT/run/systemd/system"; : >"$ROOT/run/systemd/system/ostyr-rd-endpoint.service"; }
plant_opt_symlink() { mkdir -p "$ROOT/elsewhere"; ln -s "$ROOT/elsewhere" "$ROOT/opt"; }
plant_opt_ostyr_symlink() { mkdir -p "$ROOT/opt" "$ROOT/elsewhere"; ln -s "$ROOT/elsewhere" "$ROOT/opt/ostyr"; }
plant_install_dir_symlink() { mkdir -p "$ROOT/opt/ostyr" "$ROOT/elsewhere"; ln -s "$ROOT/elsewhere" "$ROOT/opt/ostyr/rd-endpoint"; }
plant_install_dir_writable() { mkdir -p "$ROOT/opt/ostyr/rd-endpoint"; chmod 0777 "$ROOT/opt/ostyr/rd-endpoint"; }
plant_install_dir_foreign() { mkdir -p "$ROOT/opt/ostyr/rd-endpoint"; chown 1000:1000 "$ROOT/opt/ostyr/rd-endpoint"; }
plant_binary_symlink_dir() { mkdir -p "$ROOT/opt/ostyr/rd-endpoint" "$ROOT/elsewhere"; ln -s "$ROOT/elsewhere/x" "$ROOT/opt/ostyr/rd-endpoint/rustdesk"; }
plant_config_symlink() { mkdir -p "$ROOT/root/.config" "$ROOT/elsewhere"; chmod 0700 "$ROOT/root" "$ROOT/root/.config"; ln -s "$ROOT/elsewhere" "$ROOT/root/.config/rustdesk"; }
plant_config_toml_symlink() {
    mkdir -p "$ROOT/root/.config/rustdesk" "$ROOT/elsewhere"
    ln -s "$ROOT/elsewhere/x" "$ROOT/root/.config/rustdesk/RustDesk2.toml"
}
plant_config_group_writable() { mkdir -p "$ROOT/root/.config/rustdesk"; chmod 0770 "$ROOT/root/.config/rustdesk"; }
plant_peer_symlink() { mkdir -p "$ROOT/etc/ostyr" "$ROOT/elsewhere"; ln -s "$ROOT/elsewhere/x" "$ROOT/etc/ostyr/rd-peer-id"; }

key_variant() {
    local name="$1" text="$2"
    printf '%b' "$text" >"$HARNESS/endpoint/$name"
    chmod 0644 "$HARNESS/endpoint/$name"
}

key_refused() {
    key_variant "$1" "$2"
    fresh_root
    stub_tools
    refused_rd 'hbbs key file' "$FAKE_BINARY" "$RENDEZVOUS" "$RELAY" "$HARNESS/endpoint/$1"
}

host_refused() {
    fresh_root
    stub_tools
    refused_rd "$1" "$FAKE_BINARY" "$2" "$3" "$KEY_FILE"
}

good_install_holds() {
    install_good && [ "$(mode_of /opt/ostyr/rd-endpoint/rustdesk)" = "root:root 755" ] && [ "$(mode_of /opt/ostyr/rd-endpoint)" = "root:root 755" ] &&
        [ "$(mode_of /root/.config/rustdesk)" = "root:root 700" ] && [ "$(mode_of /root/.config/rustdesk/RustDesk.toml)" = "root:root 600" ] &&
        [ "$(mode_of /root/.config/rustdesk/RustDesk2.toml)" = "root:root 600" ] && [ "$(mode_of /etc/ostyr/rd-peer-id)" = "root:root 644" ] &&
        [ "$(mode_of /etc/systemd/system/ostyr-rd-endpoint.service)" = "root:root 644" ] && cmp -s "$FAKE_BINARY" "$ROOT/opt/ostyr/rd-endpoint/rustdesk"
}

readonly BYTE='(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])'
readonly KEY_PAIR_RE="^key_pair = \\[\\[($BYTE, ){63}$BYTE\\], \\[($BYTE, ){31}$BYTE\\]\\]\$"
readonly SEED_PREFIX='302e020100300506032b657004220420'

toml_file() { printf '%s/root/.config/rustdesk/RustDesk.toml' "$ROOT"; }

key_pair_lines_hold() {
    local file="$1" peer="$2"
    local -a lines
    [ -f "$file" ] || return 1
    mapfile -t lines <"$file"
    [ "${#lines[@]}" -eq 2 ] && [ "${lines[0]}" = "id = '$peer'" ] && [[ ${lines[1]} =~ $KEY_PAIR_RE ]]
}

pair_hex() {
    local part="$1" count="$2"
    local -a numbers
    mapfile -t numbers < <(sed -n 's/^key_pair = \[\[\(.*\)\], \[\(.*\)\]\]$/\'"$part"'/p' "$(toml_file)" | tr -d ' ' | tr ',' '\n' | head -n "$count")
    printf '%02x' "${numbers[@]}"
}

pair_halves_agree() {
    local seed_hex whole_hex pk_hex derived
    seed_hex="$(pair_hex 1 32)"
    whole_hex="$(pair_hex 1 64)"
    pk_hex="$(pair_hex 2 32)"
    derived="$(printf '%s%s' "$SEED_PREFIX" "$seed_hex" | xxd -r -p | openssl pkey -inform DER -pubout -outform DER | tail -c 32 | xxd -p -c 64)"
    [ "${#whole_hex}" -eq 128 ] && [ "${#pk_hex}" -eq 64 ] && [ "${whole_hex:64:64}" = "$pk_hex" ] && [ "$derived" = "$pk_hex" ]
}

config_is_golden() {
    local peer
    install_good
    peer="$(cat "$ROOT/etc/ostyr/rd-peer-id" 2>/dev/null || true)"
    key_pair_lines_hold "$(toml_file)" "$peer" && pair_halves_agree &&
        [ "$(cat "$ROOT/root/.config/rustdesk/RustDesk2.toml")" = "[options]
custom-rendezvous-server = '$RENDEZVOUS'
relay-server = '$RELAY'
key = '$KEY_TEXT'
approve-mode = 'password'
verification-method = 'use-temporary-password'" ]
}

key_pairs_differ_without_keep() {
    local first second
    install_good
    first="$(sed -n 2p "$(toml_file)")"
    run_rd "$FAKE_BINARY" "$RENDEZVOUS" "$RELAY" "$KEY_FILE" >"$HARNESS/last.out" 2>&1
    second="$(sed -n 2p "$(toml_file)")"
    [ "$first" != "$second" ] && pair_halves_agree
}

no_key_text_on_output() {
    install_good
    ! grep -Eq '[0-9]+, [0-9]+, [0-9]+' "$HARNESS/last.out" && ! grep -Fq key_pair "$HARNESS/last.out"
}

keep_leaves_config_unchanged() {
    local before
    install_good
    before="$(sha256sum <"$(toml_file)")"
    run_rd "$FAKE_BINARY" "$RENDEZVOUS" "$RELAY" "$KEY_FILE" --keep-peer-id >"$HARNESS/last.out" 2>&1 && [ "$(sha256sum <"$(toml_file)")" = "$before" ]
}

keep_config_refused() {
    local mutation="$1" needle="$2"
    install_good
    "$mutation"
    ! run_rd "$FAKE_BINARY" "$RENDEZVOUS" "$RELAY" "$KEY_FILE" --keep-peer-id >"$HARNESS/last.out" 2>&1 && grep -Fq -- "$needle" "$HARNESS/last.out"
}

mutate_no_key_pair() { printf "id = 'x'\n" >"$(toml_file)"; }
mutate_group_readable() { chmod 0640 "$(toml_file)"; }
mutate_big() { head -c 5000 /dev/zero | tr '\0' 'a' >>"$(toml_file)"; }
mutate_link() { mv "$(toml_file)" "$ROOT/elsewhere-toml"; ln -s "$ROOT/elsewhere-toml" "$(toml_file)"; }
mutate_missing() { rm -f "$(toml_file)"; }
mutate_two_links() { ln "$(toml_file)" "$ROOT/second-link"; }

config_dir_0755_is_reset() {
    fresh_root
    stub_tools
    mkdir -p "$ROOT/root/.config/rustdesk"
    chmod 0700 "$ROOT/root" "$ROOT/root/.config"
    chmod 0755 "$ROOT/root/.config/rustdesk"
    run_rd "$FAKE_BINARY" "$RENDEZVOUS" "$RELAY" "$KEY_FILE" >"$HARNESS/last.out" 2>&1 && [ "$(mode_of /root/.config/rustdesk)" = "root:root 700" ]
}

install_with_openssl() {
    local openssl_path="$1" copy="$HARNESS/install-openssl.sh"
    fresh_root
    stub_tools
    sed "s#^readonly RD_OPENSSL=.*#readonly RD_OPENSSL=$openssl_path#" "$INSTALL_FAKE" >"$copy"
    chmod 0755 "$copy"
    AGENT_INSTALL_ROOT="$ROOT" "$copy" --with-remote-desktop "$FAKE_BINARY" "$RENDEZVOUS" "$RELAY" "$KEY_FILE" "$STAGE" "$GOOD" "$DIGEST" >"$HARNESS/last.out" 2>&1
}

no_openssl_refused() {
    ! install_with_openssl /nonexistent/openssl && grep -Fq 'is not executable' "$HARNESS/last.out" && nothing_written
}

broken_openssl_refused() {
    local fake="$HARNESS/fake-openssl"
    printf '#!/bin/sh\nexit 1\n' >"$fake"
    chmod 0755 "$fake"
    ! install_with_openssl "$fake" && grep -Fxq 'agent-linux-install: could not generate a key pair' "$HARNESS/last.out" && nothing_written
}

unit_is_golden() {
    install_good
    [ "$(cat "$ROOT/etc/systemd/system/ostyr-rd-endpoint.service")" = "$EXPECTED_UNIT" ]
}

peer_id_grammar() {
    local peer
    install_good
    peer="$(cat "$ROOT/etc/ostyr/rd-peer-id")"
    [[ $peer =~ ^o[A-Za-z0-9_-]{11}$ ]] && [ "$(grep -c "$peer" "$HARNESS/last.out")" -eq 1 ] && [ "$(wc -l <"$ROOT/etc/ostyr/rd-peer-id")" -eq 1 ]
}

peer_ids_differ_without_keep() {
    local first second
    install_good
    first="$(cat "$ROOT/etc/ostyr/rd-peer-id")"
    run_rd "$FAKE_BINARY" "$RENDEZVOUS" "$RELAY" "$KEY_FILE" >"$HARNESS/last.out" 2>&1
    second="$(cat "$ROOT/etc/ostyr/rd-peer-id")"
    [ "$first" != "$second" ] && key_pair_lines_hold "$(toml_file)" "$second"
}

peer_id_kept_with_flag() {
    local first
    install_good
    first="$(cat "$ROOT/etc/ostyr/rd-peer-id")"
    run_rd "$FAKE_BINARY" "$RENDEZVOUS" "$RELAY" "$KEY_FILE" --keep-peer-id >"$HARNESS/last.out" 2>&1
    [ "$(cat "$ROOT/etc/ostyr/rd-peer-id")" = "$first" ] && key_pair_lines_hold "$(toml_file)" "$first"
}

keep_without_file_refused() {
    fresh_root
    stub_tools
    ! run_rd "$FAKE_BINARY" "$RENDEZVOUS" "$RELAY" "$KEY_FILE" --keep-peer-id >"$HARNESS/last.out" 2>&1 && grep -Fq -- '--keep-peer-id needs a valid' "$HARNESS/last.out" &&
        nothing_written
}

keep_with_bad_file() {
    local content="$1" needle="$2"
    fresh_root
    stub_tools
    mkdir -p "$ROOT/etc/ostyr"
    chmod 0755 "$ROOT/etc/ostyr"
    printf '%b' "$content" >"$ROOT/etc/ostyr/rd-peer-id"
    chmod 0644 "$ROOT/etc/ostyr/rd-peer-id"
    ! run_rd "$FAKE_BINARY" "$RENDEZVOUS" "$RELAY" "$KEY_FILE" --keep-peer-id >"$HARNESS/last.out" 2>&1 && grep -Fq -- "$needle" "$HARNESS/last.out" &&
        [ ! -e "$ROOT/opt" ] && [ ! -e "$ROOT/root/.config" ]
}

no_flag_writes_nothing() {
    fresh_root
    stub_tools
    AGENT_INSTALL_ROOT="$ROOT" "$INSTALL_FAKE" "$STAGE" "$GOOD" "$DIGEST" >"$HARNESS/last.out" 2>&1 && [ ! -e "$ROOT/opt" ] && [ ! -e "$ROOT/root" ] &&
        [ ! -e "$ROOT/etc/ostyr/rd-peer-id" ] && [ ! -e "$ROOT/etc/systemd/system/ostyr-rd-endpoint.service" ] && ! grep -Fq ostyr-rd-endpoint "$ROOT/systemctl.log"
}

real_digest_refuses_other_binary() {
    fresh_root
    stub_tools
    ! AGENT_INSTALL_ROOT="$ROOT" "$FILE_INSTALL" --with-remote-desktop "$FAKE_BINARY" "$RENDEZVOUS" "$RELAY" "$KEY_FILE" "$STAGE" "$GOOD" "$DIGEST" >"$HARNESS/last.out" 2>&1 &&
        grep -Fq 'does not match the pinned SHA-256' "$HARNESS/last.out" && nothing_written
}

wrong_binary_refused() {
    fresh_root
    stub_tools
    refused_rd 'does not match the pinned SHA-256' "$WRONG_BINARY" "$RENDEZVOUS" "$RELAY" "$KEY_FILE"
}

binary_symlink_refused() {
    ln -sfn "$FAKE_BINARY" "$HARNESS/endpoint/link"
    fresh_root
    stub_tools
    refused_rd 'is a symbolic link' "$HARNESS/endpoint/link" "$RENDEZVOUS" "$RELAY" "$KEY_FILE"
}

binary_writable_refused() {
    cp "$FAKE_BINARY" "$HARNESS/endpoint/loose"
    chmod 0777 "$HARNESS/endpoint/loose"
    fresh_root
    stub_tools
    refused_rd 'group- or other-writable' "$HARNESS/endpoint/loose" "$RENDEZVOUS" "$RELAY" "$KEY_FILE"
}

binary_foreign_refused() {
    cp "$FAKE_BINARY" "$HARNESS/endpoint/foreign"
    chown 1000:1000 "$HARNESS/endpoint/foreign"
    fresh_root
    stub_tools
    refused_rd 'not root-owned' "$HARNESS/endpoint/foreign" "$RENDEZVOUS" "$RELAY" "$KEY_FILE"
}

binary_parent_writable_refused() {
    mkdir -p "$HARNESS/loose-parent"
    chmod 0775 "$HARNESS/loose-parent"
    cp "$FAKE_BINARY" "$HARNESS/loose-parent/rustdesk"
    fresh_root
    stub_tools
    refused_rd 'group- or other-writable' "$HARNESS/loose-parent/rustdesk" "$RENDEZVOUS" "$RELAY" "$KEY_FILE"
}

key_symlink_refused() {
    ln -sfn "$KEY_FILE" "$HARNESS/endpoint/key-link"
    fresh_root
    stub_tools
    refused_rd 'is a symbolic link' "$FAKE_BINARY" "$RENDEZVOUS" "$RELAY" "$HARNESS/endpoint/key-link"
}

key_foreign_refused() {
    key_variant key-foreign "$KEY_TEXT\n"
    chown 1000:1000 "$HARNESS/endpoint/key-foreign"
    fresh_root
    stub_tools
    refused_rd 'not root-owned' "$FAKE_BINARY" "$RENDEZVOUS" "$RELAY" "$HARNESS/endpoint/key-foreign"
}

key_without_lf_accepted() {
    key_variant key-nolf "$KEY_TEXT"
    fresh_root
    stub_tools
    run_rd "$FAKE_BINARY" "$RENDEZVOUS" "$RELAY" "$HARNESS/endpoint/key-nolf" >"$HARNESS/last.out" 2>&1 && grep -Fq "key = '$KEY_TEXT'" "$ROOT/root/.config/rustdesk/RustDesk2.toml"
}

second_run_stops_unit_before_config() {
    local first second
    install_good
    first="$(cat "$ROOT/etc/ostyr/rd-peer-id")"
    : >"$ROOT/active-ostyr-rd-endpoint.service"
    run_rd "$FAKE_BINARY" "$RENDEZVOUS" "$RELAY" "$KEY_FILE" >"$HARNESS/last.out" 2>&1
    second="$(cat "$ROOT/etc/ostyr/rd-peer-id")"
    grep -Fxq "stop saw: id = '$first'" "$ROOT/systemctl.log" && [ "$first" != "$second" ] && [ -e "$ROOT/active-ostyr-rd-endpoint.service" ] &&
        [ "$(grep -c '^start ostyr-rd-endpoint.service$' "$ROOT/systemctl.log")" -eq 2 ]
}

systemd_readback_runs() {
    install_good
    grep -Fxq 'daemon-reload' "$ROOT/systemctl.log" && grep -Fxq 'show -p FragmentPath --value ostyr-rd-endpoint.service' "$ROOT/systemctl.log" &&
        grep -Fxq 'show -p DropInPaths --value ostyr-rd-endpoint.service' "$ROOT/systemctl.log" &&
        grep -Fxq 'show -p NeedDaemonReload --value ostyr-rd-endpoint.service' "$ROOT/systemctl.log" && grep -Fxq 'enable ostyr-rd-endpoint.service' "$ROOT/systemctl.log"
}

uninstall_leaves_nothing() {
    install_good
    mkdir -p "$ROOT/tmp/RustDesk-1000" "$ROOT/run/user/1000" "$ROOT/home/user/.config/rustdesk" "$ROOT/root/.local/share/logs/RustDesk"
    : >"$ROOT/run/user/1000/ostyr-rd-handoff"
    : >"$ROOT/home/user/.config/rustdesk/RustDesk.toml"
    : >"$ROOT/root/.local/share/logs/RustDesk/x.log"
    AGENT_INSTALL_ROOT="$ROOT" "$INSTALL_FAKE" --uninstall-remote-desktop >"$HARNESS/last.out" 2>&1 && [ ! -e "$ROOT/opt/ostyr" ] && [ ! -e "$ROOT/root/.config/rustdesk" ] &&
        [ ! -e "$ROOT/root/.local/share/logs/RustDesk" ] && [ ! -e "$ROOT/etc/ostyr/rd-peer-id" ] && [ ! -e "$ROOT/etc/systemd/system/ostyr-rd-endpoint.service" ] &&
        [ -d "$ROOT/tmp/RustDesk-1000" ] && [ -e "$ROOT/run/user/1000/ostyr-rd-handoff" ] && [ -e "$ROOT/home/user/.config/rustdesk/RustDesk.toml" ] &&
        grep -Fxq 'stop ostyr-rd-endpoint.service' "$ROOT/systemctl.log" && grep -Fxq 'disable ostyr-rd-endpoint.service' "$ROOT/systemctl.log" &&
        [ -e "$ROOT/etc/ostyr/agent.yaml" ]
}

prepare_quick() {
    install_good || return 1
    sed -E 's/^( +)sleep "\$(SYSTEMCTL|RD_STOP)_WAIT_SECONDS"$/\1echo "pause $\2_WAIT_SECONDS" >>"$DEST\/systemctl.log"/' "$INSTALL_FAKE" >"$HARNESS/install-quick.sh"
    chmod 0755 "$HARNESS/install-quick.sh"
    : >"$ROOT/systemctl.log"
}

quick_uninstall() {
    AGENT_INSTALL_ROOT="$ROOT" timeout "$HANG_GUARD_SECONDS" "$HARNESS/install-quick.sh" --uninstall-remote-desktop >"$HARNESS/last.out" 2>&1
}

quick_install() {
    AGENT_INSTALL_ROOT="$ROOT" timeout "$HANG_GUARD_SECONDS" "$HARNESS/install-quick.sh" --with-remote-desktop "$FAKE_BINARY" "$RENDEZVOUS" "$RELAY" "$KEY_FILE" "$STAGE" "$GOOD" "$DIGEST" \
        >"$HARNESS/last.out" 2>&1
}

logged_times() {
    [ "$(grep -Fxc -- "$2" "$ROOT/systemctl.log")" -eq "$1" ]
}

uninstall_stops_after_a_lost_connection() {
    prepare_quick || return 1
    echo 2 >"$ROOT/lost-show-$RD_UNIT"
    quick_uninstall && logged_times 1 "stop $RD_UNIT" && logged_times 2 'pause 3' && [ ! -e "$ROOT/active-$RD_UNIT" ]
}

uninstall_with_no_state_removes_nothing() {
    prepare_quick || return 1
    echo 1000 >"$ROOT/lost-show-$RD_UNIT"
    ! quick_uninstall && logged_times 10 "$RD_STATE_CALL" && logged_times 0 "stop $RD_UNIT" && [ -e "$ROOT/opt/ostyr/rd-endpoint/rustdesk" ] && [ -e "$ROOT/etc/ostyr/rd-peer-id" ] &&
        grep -Fxq "agent-linux-install: systemd did not give the state of $RD_UNIT (a system update may be running): nothing was removed, run the same command again" "$HARNESS/last.out"
}

uninstall_reload_is_named() {
    prepare_quick || return 1
    echo 0 >"$ROOT/reloads-before-loss"
    echo 1000 >"$ROOT/lost-reload-daemon-reload"
    ! quick_uninstall && logged_times 10 daemon-reload && [ ! -e "$ROOT/opt/ostyr" ] &&
        grep -Fxq 'agent-linux-install: systemd did not accept daemon-reload (a system update may be running): the endpoint is stopped and its files are removed, run the same command again' "$HARNESS/last.out" || return 1
    echo 0 >"$ROOT/lost-reload-daemon-reload"
    quick_uninstall && grep -Fxq 'remote desktop endpoint removed' "$HARNESS/last.out"
}

install_stops_after_a_lost_connection() {
    prepare_quick || return 1
    echo 2 >"$ROOT/lost-show-$RD_UNIT"
    quick_install && logged_times 1 "stop $RD_UNIT" && logged_times 2 'pause 3' && logged_times 1 "start $RD_UNIT"
}

install_with_no_state_is_named() {
    local before
    prepare_quick || return 1
    before="$(cat "$(toml_file)")"
    echo 1000 >"$ROOT/lost-show-$RD_UNIT"
    ! quick_install && logged_times 10 "$RD_STATE_CALL" && logged_times 0 "stop $RD_UNIT" && [ "$(cat "$(toml_file)")" = "$before" ] &&
        grep -Fxq "agent-linux-install: systemd did not give the state of $RD_UNIT (a system update may be running): the agent is installed and the endpoint is unchanged, run the same command again" "$HARNESS/last.out"
}

install_calls_are_repeated() {
    prepare_quick || return 1
    echo 1 >"$ROOT/reloads-before-loss"
    echo 2 >"$ROOT/lost-reload-daemon-reload"
    echo 2 >"$ROOT/lost-enable-$RD_UNIT"
    quick_install && logged_times 4 daemon-reload && logged_times 3 "enable $RD_UNIT" && logged_times 1 "start $RD_UNIT"
}

install_call_never_accepted() {
    local verb="$1" unit="$2"
    prepare_quick || return 1
    echo 1 >"$ROOT/reloads-before-loss"
    echo 1000 >"$ROOT/lost-$unit"
    ! quick_install && logged_times 0 "start $RD_UNIT" &&
        grep -Fxq "agent-linux-install: systemd did not accept $verb (a system update may be running): the files are in place, run the same command again" "$HARNESS/last.out"
}

unit_that_never_stops_is_named() {
    prepare_quick || return 1
    : >"$ROOT/unstoppable"
    ! quick_install && logged_times 1 "stop $RD_UNIT" && logged_times 30 'pause 1' && grep -Fxq "agent-linux-install: $RD_UNIT did not stop" "$HARNESS/last.out"
}

uninstall_twice_is_clean() {
    fresh_root
    stub_tools
    AGENT_INSTALL_ROOT="$ROOT" "$INSTALL_FAKE" --uninstall-remote-desktop >"$HARNESS/last.out" 2>&1 && grep -Fq 'remote desktop endpoint removed' "$HARNESS/last.out"
}

uninstall_extra_argument_refused() {
    fresh_root
    stub_tools
    ! AGENT_INSTALL_ROOT="$ROOT" "$INSTALL_FAKE" --uninstall-remote-desktop "$STAGE" >"$HARNESS/last.out" 2>&1 && grep -Fq 'usage: install.sh --uninstall-remote-desktop' "$HARNESS/last.out"
}

uninstall_keeps_symlink_target() {
    install_good
    mkdir -p "$ROOT/elsewhere"
    : >"$ROOT/elsewhere/keep"
    rm -rf "$ROOT/root/.config/rustdesk"
    ln -s "$ROOT/elsewhere" "$ROOT/root/.config/rustdesk"
    AGENT_INSTALL_ROOT="$ROOT" "$INSTALL_FAKE" --uninstall-remote-desktop >"$HARNESS/last.out" 2>&1 && [ -e "$ROOT/elsewhere/keep" ] && [ ! -L "$ROOT/root/.config/rustdesk" ]
}

flag_needs_bundle_refused() {
    fresh_root
    stub_tools
    ! AGENT_INSTALL_ROOT="$ROOT" "$INSTALL_FAKE" --with-remote-desktop "$FAKE_BINARY" "$RENDEZVOUS" "$RELAY" "$KEY_FILE" "$STAGE" >"$HARNESS/last.out" 2>&1 &&
        grep -Fq 'usage: install.sh' "$HARNESS/last.out" && [ ! -e "$ROOT/usr/local/bin/ostyr-agent-linux" ]
}

flag_with_restart_running_accepted() {
    fresh_root
    stub_tools
    AGENT_INSTALL_ROOT="$ROOT" "$INSTALL_FAKE" --restart-running --with-remote-desktop "$FAKE_BINARY" "$RENDEZVOUS" "$RELAY" "$KEY_FILE" "$STAGE" "$GOOD" "$DIGEST" \
        >"$HARNESS/last.out" 2>&1 && [ -e "$ROOT/opt/ostyr/rd-endpoint/rustdesk" ]
}

installer_never_runs_the_endpoint() {
    ! grep -nE '^[^#]*(\$RD_BINARY|\$RD_EXECUTABLE_ARG|/opt/ostyr/rd-endpoint/rustdesk)[^"]*"?[[:space:]]+"?--' "$FILE_INSTALL" | grep -v 'ExecStart='
}

mutant_run() {
    local name="$1" pattern="$2" expression="$3"
    local copy="$HARNESS/mutant-$name.sh" output
    sed "$expression" "$FILE_INSTALL" >"$copy"
    chmod 0755 "$copy"
    cmp -s "$copy" "$FILE_INSTALL" && { printf 'FAIL mutant %s changed nothing\n' "$name"; return 1; }
    output="$(env FILE_INSTALL="$copy" ONLY_PATTERN="$pattern" bash "${BASH_SOURCE[0]}" 2>&1 || true)"
    if grep -q '^FAIL ' <<<"$output" && ! grep -q 'all checks passed' <<<"$output"; then printf 'ok   mutant %s fails: %s\n' "$name" "$(grep -m1 '^FAIL ' <<<"$output")"; else printf 'FAIL mutant %s survived\n' "$name"; return 1; fi
}

run_mutants() {
    local constant_pem="$HARNESS/constant.pem" bad=0
    openssl genpkey -algorithm ed25519 -out "$constant_pem" 2>/dev/null
    mutant_run seed-from-first-bytes 'root.s two toml|different key pairs' 's/RD_BYTES_OUT=("${all_bytes\[@\]:prefix_count:RD_KEY_LENGTH}")/RD_BYTES_OUT=("${all_bytes[@]:0:RD_KEY_LENGTH}")/' || bad=1
    mutant_run pk-from-another-key 'root.s two toml|different key pairs' 's/^    printf -v joined_public .*/    printf -v joined_public "%s, " "${seed[@]}"/' || bad=1
    mutant_run constant-key 'different key pairs' "s#genpkey -algorithm ed25519 -out \"\$RD_RENDER/device.pem\"#pkey -in $constant_pem -out \"\$RD_RENDER/device.pem\"#" || bad=1
    mutant_run keep-renders-again 'byte for byte' 's/RD_KEEP_PEER_ID" -eq 0 \]; then render_rd_id_toml/RD_KEEP_PEER_ID" -ge 0 ]; then render_rd_id_toml/;s/RD_KEEP_PEER_ID" -eq 0 \]; then place_file/RD_KEEP_PEER_ID" -ge 0 ]; then place_file/' || bad=1
    mutant_run keep-no-config-check 'huge config|no key pair' 's/^    \[ "$RD_KEEP_PEER_ID" -eq 0 \] || check_rd_kept_config$/    :/' || bad=1
    mutant_run key-text-printed 'no key text' 's/^    rm -f "$RD_RENDER\/device.pem"$/    echo "$RD_KEY_PAIR_LINE"/' || bad=1
    mutant_run uninstall-reads-is-active 'uninstall stops the endpoint after two lost' 's/if unit_is_running "$RD_UNIT_NAME" "nothing was removed"; then/if "$SYSTEMCTL" is-active --quiet "$RD_UNIT_NAME"; then/' || bad=1
    mutant_run uninstall-ignores-no-state 'cannot read the state removes nothing' 's/if unit_is_running "$RD_UNIT_NAME" "nothing was removed"; then/if (unit_is_running "$RD_UNIT_NAME" "nothing was removed"); then/' || bad=1
    mutant_run stop-reads-is-active 'install stops the old endpoint after two lost' 's/if service_managed \&\& unit_is_running "$RD_UNIT_NAME" "$facts"; then/if service_managed \&\& "$SYSTEMCTL" is-active --quiet "$RD_UNIT_NAME"; then/' || bad=1
    mutant_run stop-never-checked 'never stops is named' '/^        ! unit_is_running "$RD_UNIT_NAME" "$facts" || fail/d' || bad=1
    mutant_run reload-once 'daemon-reload and enable are repeated' 's/systemd_accepts "the files are in place" daemon-reload$/"$SYSTEMCTL" daemon-reload/' || bad=1
    mutant_run enable-once 'daemon-reload and enable are repeated' 's/systemd_accepts "the files are in place" enable /"$SYSTEMCTL" enable /' || bad=1
    mutant_run uninstall-reload-once 'uninstall whose daemon-reload is always lost' 's/systemd_accepts "the endpoint is stopped and its files are removed" daemon-reload/"$SYSTEMCTL" daemon-reload/' || bad=1
    [ "$bad" -eq 0 ]
}

[ -x "$FILE_INSTALL" ] || [ -f "$FILE_INSTALL" ]
make_pki
make_bundle
make_stage
make_endpoint_files

if [ "${1:-}" = mutants ]; then
    run_mutants
    exit $?
fi

expect "a good install holds every owner, mode and the binary bytes" good_install_holds
expect "root's two toml files are the golden rendering" config_is_golden
expect "two installs give different key pairs and each pair is self-consistent" key_pairs_differ_without_keep
expect "no key text reaches the output" no_key_text_on_output
expect "--keep-peer-id leaves root's RustDesk.toml byte for byte" keep_leaves_config_unchanged
expect "--keep-peer-id with no config file is refused" keep_config_refused mutate_missing 'needs root'
expect "--keep-peer-id with no key pair is refused" keep_config_refused mutate_no_key_pair 'holds no key pair'
expect "--keep-peer-id with a group-readable config is refused" keep_config_refused mutate_group_readable 'mode 600'
expect "--keep-peer-id with a huge config is refused" keep_config_refused mutate_big 'larger than'
expect "--keep-peer-id with a symlinked config is refused" keep_config_refused mutate_link 'not a regular file'
expect "--keep-peer-id with a hard-linked config is refused" keep_config_refused mutate_two_links 'one link'
expect "a 0755 config directory is reset to 0700" config_dir_0755_is_reset
expect "a missing openssl is refused before any write" no_openssl_refused
expect "an openssl that fails is a fixed refusal with no key text" broken_openssl_refused
expect "the unit is the golden text" unit_is_golden
expect "the peer id is o plus 11 base64url characters, printed once, one LF in its file" peer_id_grammar
expect "the stub systemd read-back (reload, fragment, drop-ins, reload flag) runs" systemd_readback_runs
expect "no flag writes nothing about the endpoint" no_flag_writes_nothing
expect "the real pinned digest refuses another binary and nothing is written or started" real_digest_refuses_other_binary
expect "a binary of another digest is refused by name, nothing written" wrong_binary_refused
expect "a symlinked binary is refused" binary_symlink_refused
expect "a group-writable binary is refused" binary_writable_refused
expect "a user-owned binary is refused" binary_foreign_refused
expect "a binary under a group-writable directory is refused" binary_parent_writable_refused
expect "a symlinked key file is refused" key_symlink_refused
expect "a user-owned key file is refused" key_foreign_refused
expect "a key with a quote is refused" key_refused key-quote "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/AbC'E=\n"
expect "a key with an embedded newline is refused" key_refused key-newline "AbCdEfGhIjKlMnOpQrStUvWx\nz0123456789+/AbCdE=\n"
expect "a key with a leading dash is refused" key_refused key-dash "-bCdEfGhIjKlMnOpQrStUvWxYz0123456789+/AbCdE=\n"
expect "a key with two lines is refused" key_refused key-two "$KEY_TEXT\n$KEY_TEXT\n"
expect "a key with a CR is refused" key_refused key-cr "$KEY_TEXT\r\n"
expect "a 43 character key is refused" key_refused key-short "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/AbCd=\n"
expect "an empty key file is refused" key_refused key-empty ""
expect "a key without the final LF is accepted" key_without_lf_accepted
expect "a rendezvous host with a quote is refused" host_refused 'rendezvous server' "a'b.example:21116" "$RELAY"
expect "a rendezvous host with a newline is refused" host_refused 'rendezvous server' $'a.example\nb:21116' "$RELAY"
expect "a rendezvous host with a leading dash is refused" host_refused 'rendezvous server' "-a.example:21116" "$RELAY"
expect "a relay with no port is refused" host_refused 'relay server' "$RENDEZVOUS" "relay.example"
expect "a relay with port 0 is refused" host_refused 'relay server' "$RENDEZVOUS" "relay.example:0"
expect "a relay with port 65536 is refused" host_refused 'relay server' "$RENDEZVOUS" "relay.example:65536"
expect "a relay with the IPv4 octet 256 is refused" host_refused 'relay server' "$RENDEZVOUS" "10.0.0.256:21117"
expect "a relay at 0.0.0.0 is refused" host_refused 'relay server' "$RENDEZVOUS" "0.0.0.0:21117"
expect "a relay with a numeric last label is refused" host_refused 'relay server' "$RENDEZVOUS" "relay.123:21117"
expect "a relay with a space is refused" host_refused 'relay server' "$RENDEZVOUS" "re lay.example:21117"
expect "a stock rustdesk package is refused by name" refused_after 'stock rustdesk package' plant_stock_package
expect "a rustdesk.service fragment is refused by name" refused_after 'rustdesk.service is installed' plant_stock_unit
expect "a rustdesk.service drop-in is refused by name" refused_after 'has a drop-in directory' plant_stock_dropin
expect "an ostyr-rd-endpoint.service drop-in is refused by name" refused_after 'has a drop-in directory' plant_own_dropin
expect "an ostyr-rd-endpoint.service in /run/systemd/system is refused by name" refused_after 'is installed in /run/systemd/system' plant_own_unit_elsewhere
expect "a symlink at /opt is refused" refused_after 'group- or other-writable' plant_opt_symlink
expect "a symlink at /opt/ostyr is refused" refused_after 'is not a root directory' plant_opt_ostyr_symlink
expect "a symlink at the install directory is refused" refused_after 'is not a root directory' plant_install_dir_symlink
expect "a world-writable install directory is refused" refused_after 'is not a root directory' plant_install_dir_writable
expect "a user-owned install directory is refused" refused_after 'is not a root directory' plant_install_dir_foreign
expect "a symlink at the binary name is refused" refused_after 'is not a regular file' plant_binary_symlink_dir
expect "a symlink at /root/.config/rustdesk is refused" refused_after 'is not a root directory' plant_config_symlink
expect "a symlink at RustDesk2.toml is refused" refused_after 'is not a regular file' plant_config_toml_symlink
expect "a group-writable config directory is refused" refused_after 'is not a root directory' plant_config_group_writable
expect "a symlink at the peer id file is refused" refused_after 'is not a regular root-owned file' plant_peer_symlink
expect "a rerun makes a new peer id when --keep-peer-id is absent" peer_ids_differ_without_keep
expect "--keep-peer-id keeps the id and writes it into the config again" peer_id_kept_with_flag
expect "--keep-peer-id with no file is refused" keep_without_file_refused
expect "--keep-peer-id with a leading dash is refused" keep_with_bad_file '-abcdefghijk\n' 'does not hold a valid peer id'
expect "--keep-peer-id with a 5 byte id is refused" keep_with_bad_file 'oabcd\n' 'does not hold a valid peer id'
expect "--keep-peer-id with a 17 byte id is refused" keep_with_bad_file 'oabcdefghijklmnop\n' 'is not one id and one LF'
expect "--keep-peer-id with two lines is refused" keep_with_bad_file 'oabcdefghijk\noabcdefghijk\n' 'is not one id and one LF'
expect "--keep-peer-id with no final LF is refused" keep_with_bad_file 'oabcdefghijk' 'is not one id and one LF'
expect "a second run with the unit up stops it before the config is rewritten and starts it again" second_run_stops_unit_before_config
expect "the flag without a bundle is refused" flag_needs_bundle_refused
expect "--restart-running comes before the flag and is accepted" flag_with_restart_running_accepted
expect "the uninstall removes unit, binary, config, logs and peer id and keeps /tmp, /run/user and other homes" uninstall_leaves_nothing
expect "busy: the uninstall stops the endpoint after two lost connections" uninstall_stops_after_a_lost_connection
expect "busy: an uninstall that cannot read the state removes nothing" uninstall_with_no_state_removes_nothing
expect "busy: an uninstall whose daemon-reload is always lost is named, a rerun ends it" uninstall_reload_is_named
expect "busy: an install stops the old endpoint after two lost connections" install_stops_after_a_lost_connection
expect "busy: an install that cannot read the endpoint state is named, its files unchanged" install_with_no_state_is_named
expect "busy: the endpoint's daemon-reload and enable are repeated" install_calls_are_repeated
expect "busy: an endpoint daemon-reload always lost is named" install_call_never_accepted daemon-reload reload-daemon-reload
expect "busy: an endpoint enable always lost is named" install_call_never_accepted enable "enable-$RD_UNIT"
expect "busy: an endpoint that never stops is named" unit_that_never_stops_is_named
expect "the uninstall on a clean root succeeds" uninstall_twice_is_clean
expect "the uninstall refuses an extra argument" uninstall_extra_argument_refused
expect "the uninstall removes a symlinked config directory and leaves its target" uninstall_keeps_symlink_target
expect "install.sh never runs the endpoint itself" installer_never_runs_the_endpoint

if [ "$failures" -ne 0 ]; then
    echo "$failures check(s) failed" >&2
    exit 1
fi
echo "all checks passed"
