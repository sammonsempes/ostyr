#!/usr/bin/env bash
# Usage: deploy/compose/tests/issue-agent-test.sh            (as root: runs the real init.sh and issue-agent.sh copies in a scratch directory under target/)
#        deploy/compose/tests/issue-agent-test.sh mutants    (each mutated copy of issue-agent.sh must fail the behaviour checks)
# Checks the bundle (files, modes, enrol.yaml bytes, certificate profile, digest, serial, ledger) and the refusals (names, relay address, out-dir, caller).
set -euo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_DIR="$(dirname "$TESTS_DIR")"
readonly TESTS_DIR COMPOSE_DIR
readonly MODE="${1:-checks}"
readonly SCRIPT_UNDER_TEST="${ISSUE_AGENT_TEST_SCRIPT:-$COMPOSE_DIR/issue-agent.sh}"
failures=0

expect() {
    local description="$1"
    shift
    if "$@"; then
        printf 'ok   %s\n' "$description"
    else
        printf 'FAIL %s\n' "$description"
        failures=$((failures + 1))
    fi
}

refused() {
    local needle="$1" log
    shift
    log="$("$@" 2>&1)" && return 1
    grep -qF -- "$needle" <<<"$log"
}

setup() {
    mkdir -p "$COMPOSE_DIR/../../target"
    work="$(mktemp -d "$COMPOSE_DIR/../../target/issue-agent.XXXXXX")"
    mkdir "$work/secrets" "$work/out"
    chmod 0700 "$work/secrets"
    cp "$COMPOSE_DIR/init.sh" "$work/init.sh"
    cp "$SCRIPT_UNDER_TEST" "$work/issue-agent.sh"
    "$work/init.sh" issue.example >"$work/init.log" 2>&1
    issue="$work/issue-agent.sh"
}

bundle_is_right() {
    local out="$work/out/b1" log serial digest
    log="$("$issue" tenant-a agent_1-x "$out" 10.20.30.40)" || return 1
    [[ "$(stat -c %a "$out")" == 700 && "$(ls -A "$out" | tr '\n' ' ')" == "agent.crt agent.key command-keys.yaml enrol.yaml platform-ca.pem " ]] || return 1
    [[ "$(stat -c %a:%u "$out/agent.key")" == 600:0 && "$(cat "$out/enrol.yaml")" == $'server: 10.20.30.40:7443\nserver_name: gateway\ntenant: tenant-a\nagent_id: agent_1-x' ]] || return 1
    cmp -s "$out/platform-ca.pem" "$work/secrets/ca.crt" || return 1
    digest="$(cd "$out" && sha256sum agent.crt agent.key platform-ca.pem enrol.yaml command-keys.yaml | sha256sum | cut -d' ' -f1)"
    cmp -s "$out/command-keys.yaml" "$work/secrets/command-keys.yaml" || return 1
    [[ "$(stat -c %a:%u "$out/command-keys.yaml")" == 600:0 ]] || return 1
    grep -qx "manifest_digest: $digest" <<<"$log" || return 1
    serial="$(openssl x509 -in "$out/agent.crt" -noout -serial)"
    serial="${serial#serial=}"
    serial="${serial,,}"
    grep -qx "serial: $serial" <<<"$log" || return 1
    [[ "$serial" =~ ^[1-7][0-9a-f]{31}$ ]] || return 1
    grep -qx "fingerprint_sha256: $(openssl x509 -in "$out/agent.crt" -outform DER | sha256sum | cut -d' ' -f1)" <<<"$log" || return 1
    [[ "$(openssl x509 -in "$out/agent.crt" -noout -ext subjectAltName | grep -o 'URI:.*')" == "URI:urn:ostyr:agent:tenant-a:agent_1-x" ]] || return 1
    openssl x509 -in "$out/agent.crt" -noout -ext extendedKeyUsage | grep -q 'TLS Web Client Authentication' || return 1
    openssl x509 -in "$out/agent.crt" -noout -ext basicConstraints | grep -q 'CA:FALSE' || return 1
    openssl verify -CAfile "$work/secrets/agent_ca.crt" -purpose sslclient "$out/agent.crt" >/dev/null || return 1
    [[ "$(stat -c %a:%u "$work/secrets/issued-agents")" == 600:0 && "$(cut -d' ' -f1-3 "$work/secrets/issued-agents")" == "$serial tenant-a agent_1-x" ]] || return 1
    ! grep -rqF -- "$(sed -n '2p' "$work/secrets/agent_ca.key")" "$out" "$work/init.log" <<<"$log"
}

serials_differ() {
    local first second
    "$issue" t a "$work/out/s1" 10.0.0.1 >/dev/null
    "$issue" t a "$work/out/s2" 10.0.0.1 >/dev/null
    first="$(openssl x509 -in "$work/out/s1/agent.crt" -noout -serial)"
    second="$(openssl x509 -in "$work/out/s2/agent.crt" -noout -serial)"
    [[ "$first" != "$second" && "$(wc -l <"$work/secrets/issued-agents")" -ge 2 ]]
}

agent_ca_is_constrained() {
    openssl x509 -in "$work/secrets/agent_ca.crt" -noout -ext basicConstraints | grep -q 'pathlen:0'
}

refuses_names() {
    local bad long ok=0
    long="$(printf 'a%.0s' {1..65})"
    for bad in -x a:b a/b 'a b' $'a\nb' "$long" '' all ALL platform .x _x a.b pc02.corp; do
        refused 'tenant' "$issue" "$bad" ok "$work/out/n1" 10.0.0.1 || ok=1
        case "${bad,,}" in
            all | platform) ;;
            *) refused 'agent-id' "$issue" ok "$bad" "$work/out/n2" 10.0.0.1 || ok=1 ;;
        esac
    done
    [[ ! -e "$work/out/n1" && ! -e "$work/out/n2" ]] || ok=1
    [[ "$ok" -eq 0 ]]
}

grammar_is_the_gateways() {
    local ok=0 good i=0
    local siem="$COMPOSE_DIR/../../crates/siem-ingest/src/tenant.rs" audit="$COMPOSE_DIR/../../crates/core-audit/src/tenant.rs"
    local gateway="$COMPOSE_DIR/../../crates/event-gateway/src/publish.rs"
    grep -qF "character.is_ascii_alphanumeric() || character == '-' || character == '_'" "$siem" || ok=1
    grep -qF "tenant.contains('.')" "$siem" || ok=1
    grep -qF "identity.agent_id.chars().all(is_tenant_char)" "$gateway" || ok=1
    grep -qF "pub const MAX_TENANT_BYTES: usize = 64;" "$audit" || ok=1
    grep -qF "first.is_ascii_alphanumeric()" "$audit" || ok=1
    grep -qF "readonly NAME_RE='^[A-Za-z0-9][A-Za-z0-9_-]{0,63}\$'" "$SCRIPT_UNDER_TEST" || ok=1
    for good in a A0 a-b a_b "$(printf 'a%.0s' {1..64})"; do
        i=$((i + 1))
        "$issue" "$good" "$good" "$work/out/g$i" 10.0.0.1 >/dev/null || ok=1
    done
    [[ "$ok" -eq 0 ]]
}

refuses_relays() {
    local bad ok=0
    for bad in relay.example 10.0.0 10.0.0.256 010.0.0.1 10.0.0.1:7443 0.0.0.0 255.255.255.255 '' -1.0.0.1 $'10.0.0.1\n'; do
        refused 'relay address' "$issue" t a "$work/out/r1" "$bad" || ok=1
    done
    [[ ! -e "$work/out/r1" ]] || ok=1
    [[ "$ok" -eq 0 ]]
}

refuses_out_dirs() {
    local ok=0 target
    mkdir "$work/out/exists"
    refused 'exists' "$issue" t a "$work/out/exists" 10.0.0.1 || ok=1
    target="$work/out/elsewhere"
    mkdir "$target"
    ln -s "$target" "$work/out/link"
    refused 'exists' "$issue" t a "$work/out/link" 10.0.0.1 || ok=1
    ln -s "$work/out/nowhere" "$work/out/dangling"
    refused 'exists' "$issue" t a "$work/out/dangling" 10.0.0.1 || ok=1
    [[ -z "$(ls -A "$target")" && ! -e "$work/out/nowhere" ]] || ok=1
    refused 'absolute path' "$issue" t a relative 10.0.0.1 || ok=1
    refused 'absolute path' "$issue" t a "$work/out/../x y" 10.0.0.1 || ok=1
    refused 'name a new directory' "$issue" t a "$work/out/.." 10.0.0.1 || ok=1
    refused 'parent of the out-dir does not exist' "$issue" t a "$work/missing/x" 10.0.0.1 || ok=1
    [[ "$ok" -eq 0 ]]
}

refuses_writable_parent() {
    local ok=0 outside
    mkdir -m 0777 "$work/out/open"
    refused 'is not owned by root or is group- or other-writable' "$issue" t a "$work/out/open/b" 10.0.0.1 || ok=1
    mkdir -m 0770 "$work/out/grp"
    ln -s "$work/out/grp" "$work/out/grplink"
    refused 'is not owned by root or is group- or other-writable' "$issue" t a "$work/out/grplink/b" 10.0.0.1 || ok=1
    outside="$(mktemp -d "$COMPOSE_DIR/../../target/issue-agent-out.XXXXXX")"
    chmod 0775 "$work"
    refused 'is not owned by root or is group- or other-writable' "$issue" t a "$outside/b" 10.0.0.1 || ok=1
    chmod 0755 "$work"
    rm -rf "$outside"
    mkdir "$work/out/owned"
    chown 1234 "$work/out/owned"
    refused 'is not owned by root or is group- or other-writable' "$issue" t a "$work/out/owned/b" 10.0.0.1 || ok=1
    [[ ! -e "$work/out/open/b" && ! -e "$work/out/grp/b" && ! -e "$work/out/owned/b" ]] || ok=1
    [[ "$ok" -eq 0 ]]
}

refuses_non_root() {
    refused 'run as root' setpriv --reuid 65534 --regid 65534 --clear-groups "$issue" t a "$work/out/nr" 10.0.0.1 ||
        refused 'Permission denied' setpriv --reuid 65534 --regid 65534 --clear-groups "$issue" t a "$work/out/nr" 10.0.0.1
}

refuses_missing_key() {
    local ok=0
    mv "$work/secrets/agent_ca.key" "$work/agent_ca.key.moved"
    refused 'agent_ca.key is missing' "$issue" t a "$work/out/mk" 10.0.0.1 || ok=1
    [[ ! -e "$work/out/mk" ]] || ok=1
    cp "$work/agent_ca.key.moved" "$work/secrets/agent_ca.key"
    chmod 0644 "$work/secrets/agent_ca.key"
    refused 'agent_ca.key must be a regular file owned by root, mode 600' "$issue" t a "$work/out/mk" 10.0.0.1 || ok=1
    chmod 0600 "$work/secrets/agent_ca.key"
    ln "$work/secrets/agent_ca.key" "$work/secrets/extra-link"
    refused 'with one link' "$issue" t a "$work/out/mk" 10.0.0.1 || ok=1
    rm "$work/secrets/extra-link"
    [[ "$ok" -eq 0 ]]
}

names_a_mismatched_ca_key() {
    local ok=0
    cp "$work/secrets/agent_ca.key" "$work/agent_ca.key.keep"
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 -out "$work/secrets/agent_ca.key"
    refused 'the agent CA certificate does not match its key' "$issue" t a "$work/out/mm" 10.0.0.1 || ok=1
    cp "$work/agent_ca.key.keep" "$work/secrets/agent_ca.key"
    [[ ! -e "$work/out/mm" ]] || ok=1
    [[ "$ok" -eq 0 ]]
}

leaves_no_ledger_line_on_failure() {
    local ok=0 before log
    cat >"$work/openssl-wrap" <<'WRAP'
#!/bin/bash
if [[ "${WRAP_FAIL:-}" == sign && "$1" == x509 && " $* " == *" -req "* ]]; then
    echo "forced signing failure" >&2
    exit 1
fi
if [[ "${WRAP_FAIL:-}" == verify && "$1" == verify ]]; then
    exit 1
fi
exec /usr/bin/openssl "$@"
WRAP
    chmod 0755 "$work/openssl-wrap"
    sed "s|^readonly OPENSSL=/usr/bin/openssl\$|readonly OPENSSL=$work/openssl-wrap|" "$issue" >"$work/issue-wrapped.sh"
    chmod 0755 "$work/issue-wrapped.sh"
    if cmp -s "$issue" "$work/issue-wrapped.sh"; then
        return 1
    fi
    before="$(cat "$work/secrets/issued-agents" 2>/dev/null || true)"
    log="$(WRAP_FAIL=sign "$work/issue-wrapped.sh" t a "$work/out/sg" 10.0.0.1 2>&1)" && ok=1
    grep -qF 'signing the agent certificate failed: forced signing failure' <<<"$log" || ok=1
    ! grep -qF 'does not match its key' <<<"$log" || ok=1
    log="$(WRAP_FAIL=verify "$work/issue-wrapped.sh" t a "$work/out/vf" 10.0.0.1 2>&1)" && ok=1
    grep -qF 'does not verify against the agent CA' <<<"$log" || ok=1
    [[ ! -e "$work/out/sg" && ! -e "$work/out/vf" ]] || ok=1
    [[ "$(cat "$work/secrets/issued-agents" 2>/dev/null || true)" == "$before" ]] || ok=1
    [[ "$(grep -n 'sha256sum "${BUNDLE_FILES' "$issue" | cut -d: -f1)" -lt "$(grep -n '>&"$ledger_fd"' "$issue" | cut -d: -f1)" ]] || ok=1
    [[ "$ok" -eq 0 ]]
}

leaves_no_bundle_on_failure() {
    local ok=0
    rm "$work/secrets/ca.crt"
    ! "$issue" t a "$work/out/fail" 10.0.0.1 >/dev/null 2>&1 || ok=1
    [[ ! -e "$work/out/fail" ]] || ok=1
    [[ "$ok" -eq 0 ]]
}

ledger_must_be_private() {
    local ok=0
    rm -f "$work/secrets/issued-agents"
    ln -s "$work/out/ledger-target" "$work/secrets/issued-agents"
    refused 'issued-agents' "$issue" t a "$work/out/lg" 10.0.0.1 || ok=1
    [[ ! -e "$work/out/ledger-target" && ! -e "$work/out/lg" ]] || ok=1
    [[ "$ok" -eq 0 ]]
}

init_old_stack_message() {
    local ok=0
    rm "$work/secrets/agent_ca.key"
    refused 'agent_ca.key is missing' "$work/init.sh" issue.example || ok=1
    rm "$work/secrets/agent_ca.crt" "$work/secrets/agent.key" "$work/secrets/agent.crt"
    "$work/init.sh" issue.example >/dev/null 2>&1 || ok=1
    [[ "$(stat -c %a:%u "$work/secrets/agent_ca.key")" == 600:0 ]] || ok=1
    "$issue" t a "$work/out/after" 10.0.0.1 >/dev/null || ok=1
    [[ "$ok" -eq 0 ]]
}

plant_keys() {
    printf '%b\n' "$1" >"$work/secrets/command-keys.yaml"
    chmod 0644 "$work/secrets/command-keys.yaml"
}

keys_with() {
    local key='0000000000000000000000000000000000000000000000000000000000000000'
    printf 'keys:\n  - id: routine-1\n    class: routine\n    public_key: %s\n    not_before: %s\n    not_after: %s\n    actions: %s\n' \
        "${4:-$key}" "$1" "$2" "$3"
}

refuses_bad_keys() {
    local ok=0 good needle line other ids=(routine-1 update-1 policy-1 scan-1 deploy-1 shell-1)
    good="$(cat "$work/secrets/command-keys.yaml")"
    refuses_keys() {
        needle="$1"
        plant_keys "$2"
        refused "$needle" "$issue" t a "$work/out/bk" 10.0.0.1 || { echo "not refused: $needle" >&2; ok=1; }
        [[ ! -e "$work/out/bk" ]] || ok=1
    }
    refuses_keys 'is the file of an older version (7 lines, 37 now)' "$(keys_with 1 2 '[ping, collect_status]')"
    refuses_keys 'is the file of an older version (7 lines, 37 now)' "$(sed '8,$d' <<<"$good")"
    refuses_keys 'is the file of an older version (19 lines, 37 now): run the block of "Upgrade" in deploy/compose/README.md (rerun init.sh), then issue again' "$(sed '20,$d' <<<"$good")"
    refuses_keys 'scope [ping, collect_status]' "$(sed '7s/.*/    actions: [ping, collect_status, update]/' <<<"$good")"
    refuses_keys 'scope [ping, collect_status]' "$(sed '7s/.*/    actions: [update]/' <<<"$good")"
    refuses_keys 'scope [update]' "$(sed '13s/.*/    actions: [update, change_policy]/' <<<"$good")"
    refuses_keys 'scope [update]' "$(sed '13s/.*/    actions: []/' <<<"$good")"
    refuses_keys 'scope [change_policy]' "$(sed '19s/.*/    actions: [update]/' <<<"$good")"
    refuses_keys 'scope [av_scan]' "$(sed '25s/.*/    actions: [av_scan, deploy_package]/' <<<"$good")"
    refuses_keys 'scope [deploy_package]' "$(sed '31s/.*/    actions: [open_shell]/' <<<"$good")"
    refuses_keys 'scope [open_shell]' "$(sed '37s/.*/    actions: [open_shell, run_script]/' <<<"$good")"
    refuses_keys 'outside the allowed set' "$(sed '13s/.*/    actions: [*]/' <<<"$good")"
    refuses_keys 'outside the allowed set' "$(sed '13s/.*/    actions: [update, *]/' <<<"$good")"
    refuses_keys 'is not the id update-1' "$(sed '8s/.*/  - id: routine-1/' <<<"$good")"
    refuses_keys 'is not the id policy-1' "$(sed '14s/.*/  - id: update-1/' <<<"$good")"
    refuses_keys 'is not the id update-1' "$(sed '8s/.*/  - id: policy-1/;14s/.*/  - id: update-1/' <<<"$good")"
    refuses_keys 'is not the id scan-1' "$(sed '20s/.*/  - id: deploy-1/;26s/.*/  - id: scan-1/' <<<"$good")"
    refuses_keys 'is not the id shell-1' "$(sed '32s/.*/  - id: seventh-1/' <<<"$good")"
    refuses_keys 'is not the class routine' "$(sed '3s/.*/    class: sensitive/' <<<"$good")"
    for ((line = 9; line <= 33; line += 6)); do
        refuses_keys "line $line is not the class sensitive" "$(sed "${line}s/.*/    class: routine/" <<<"$good")"
    done
    for ((line = 4; line <= 34; line += 6)); do
        for ((other = line + 6; other <= 34; other += 6)); do
            refuses_keys "names one public key twice (${ids[(line - 4) / 6]} and ${ids[(other - 4) / 6]})" "$(sed "${other}s/.*/$(sed -n "${line}p" <<<"$good")/" <<<"$good")"
        done
    done
    refuses_keys 'LF-terminated' "$(sed '37d' <<<"$good")"
    refuses_keys 'LF-terminated' "$(sed '14,25d' <<<"$good")"
    refuses_keys 'LF-terminated' "$(sed '7,37d' <<<"$good")"
    refuses_keys 'LF-terminated' "$(sed '37a\  - id: seventh-1' <<<"$good")"
    refuses_keys 'LF-terminated' "$(sed '1a\  - id: routine-1' <<<"$good")"
    refuses_keys 'larger than 2048 bytes' "$good\n$(head -c "$((2049 - ${#good} - 2))" /dev/zero | tr '\0' ' ')"
    refuses_keys 'LF-terminated' "$good\n$(head -c "$((2048 - ${#good} - 2))" /dev/zero | tr '\0' ' ')"
    refuses_keys 'outside the allowed set' "${good//$'\n'/\\r\\n}"
    refuses_keys 'outside the allowed set' "$(sed '1s/.*/keys: !!map/' <<<"$good")"
    refuses_keys 'outside the allowed set' "$(sed '9s/$/ \&anchor/' <<<"$good")"
    refuses_keys 'outside the allowed set' "$(sed '9s/$/ *anchor/' <<<"$good")"
    refuses_keys 'outside the allowed set' "$(sed '9s/.*/    <<: *x/' <<<"$good")"
    refuses_keys 'outside the allowed set' "$(sed '9s/.*/\tclass: sensitive/' <<<"$good")"
    refuses_keys 'outside the allowed set' "$(sed '9s/.*/    class: sensitive#c/' <<<"$good")"
    refuses_keys 'outside the allowed set' "$(sed '9s/.*/    class: sensitivé/' <<<"$good")"
    refuses_keys 'is not a not_before' "$(sed '5s/.*/    not_before: 01/' <<<"$good")"
    refuses_keys 'not_before is not before not_after for update-1' "$(sed '11s/.*/    not_before: 99999999999/' <<<"$good")"
    refuses_keys 'public_key' "$(sed '16s/.*/    public_key: 0000/' <<<"$good")"
    refuses_keys 'LF-terminated' "$good\n"
    printf '%s' "$good" >"$work/secrets/command-keys.yaml"
    refused 'LF-terminated' "$issue" t a "$work/out/bk" 10.0.0.1 || { echo "not refused: no final LF" >&2; ok=1; }
    printf '%s\n' "$good" >"$work/secrets/command-keys.yaml"
    chmod 0600 "$work/secrets/command-keys.yaml"
    refused 'must be a regular file owned by root, mode 644' "$issue" t a "$work/out/bk" 10.0.0.1 || ok=1
    rm "$work/secrets/command-keys.yaml"
    refused 'command-keys.yaml is missing: rerun init.sh' "$issue" t a "$work/out/bk" 10.0.0.1 || ok=1
    [[ ! -e "$work/out/bk" ]] || ok=1
    printf '%s\n' "$good" >"$work/secrets/command-keys.yaml"
    chmod 0644 "$work/secrets/command-keys.yaml"
    "$issue" t a "$work/out/bk-good" 10.0.0.1 >/dev/null || ok=1
    [[ "$ok" -eq 0 ]]
}

run_checks() {
    setup
    expect "the bundle holds exactly five files with the V0 bytes, digest, serial, profile and ledger line" bundle_is_right
    expect "two issues give two different serials and two ledger lines" serials_differ
    expect "the agent CA has pathlen 0" agent_ca_is_constrained
    expect "a tenant or id with a dash, colon, slash, space, newline, 65 characters, empty or reserved is refused and creates nothing" refuses_names
    expect "the name grammar is the gateway's: pinned to its character class and accepting a corpus of valid names" grammar_is_the_gateways
    expect "a host name, a short, long, zero-padded or port-carrying relay address is refused and creates nothing" refuses_relays
    expect "an existing, symlinked or dangling out-dir, a relative path and a missing parent are refused and written through nowhere" refuses_out_dirs
    expect "an out-dir parent that is world-writable, group-writable behind a link or not root-owned is refused" refuses_writable_parent
    expect "a non-root caller is refused" refuses_non_root
    expect "a missing, 0644 or hard-linked agent CA key is refused by name" refuses_missing_key
    expect "an agent CA certificate that does not match its key is named and leaves no out-dir" names_a_mismatched_ca_key
    expect "a failed issue leaves no out-dir" leaves_no_bundle_on_failure
    rm -rf "$work"
    setup
    expect "a keys file with a widened, swapped, duplicated or missing key, another scope, an anchor, a short key, a leading zero, a bad order, a CR, a tab, a comment, no final LF, 2049 bytes, an older version, mode 0600 or absent makes no bundle" refuses_bad_keys
    rm -rf "$work"
    setup
    expect "a signing failure is named apart from a key mismatch, and a failure before the bundle is complete leaves no ledger line" leaves_no_ledger_line_on_failure
    rm -rf "$work"
    setup
    expect "a ledger that is a symlink is refused and the bundle removed" ledger_must_be_private
    rm -rf "$work"
    setup
    expect "init.sh names an old stack without agent_ca.key and regenerates only the agent set after the three files are removed" init_old_stack_message
    rm -rf "$work"
}

run_mutants() {
    local entry name check old new mutated count=0
    local -a mutants=(
        'no_root@@a non-root caller is refused@@[ "$(id -u)" -eq 0 ] || fail "run as root"@@true'
        'no_parent_check@@an out-dir parent that is world-writable@@refuse_unsafe_ancestors "$OUT_PARENT"@@true'
        'no_compose_check@@an out-dir parent that is world-writable@@refuse_unsafe_ancestors "$COMPOSE_DIR"@@true'
        'mkdir_p@@an existing, symlinked or dangling out-dir@@mkdir -m 0700 --@@mkdir -p -m 0700 --'
        'no_name_check@@a tenant or id with a dash@@check_name tenant "$TENANT"@@true'
        'no_reserved@@a tenant or id with a dash@@all | platform)@@zzzz)'
        'host_name_ok@@a host name, a short@@[[ $RELAY_ADDRESS =~ $IPV4_RE ]] || fail "$message"@@true'
        'dot_in_name@@the name grammar is the gateway@@[A-Za-z0-9_-]{0,63}@@[A-Za-z0-9_.-]{0,63}'
        'silent_mismatch@@an agent CA certificate that does not match its key@@fail "the agent CA certificate does not match its key"@@exit 1'
        'sign_failure_unnamed@@a signing failure is named apart@@fail "signing the agent certificate failed:@@fail "the agent CA certificate does not match its key:'
        'octet_cap@@a host name, a short@@-le "$MAX_OCTET"@@-le 999'
        'serial_negative@@the bundle holds exactly five files@@serial_hex="1$(@@serial_hex="f$('
        'no_cleanup@@and leaves no out-dir@@rm -rf -- "$created"@@true'
        'key_mode@@a missing, 0644 or hard-linked agent CA key@@refuse_unsafe_file "$SECRETS_DIR/agent_ca.key" 600@@true'
        'ledger_unchecked@@a ledger that is a symlink@@refuse_unsafe_file "$LEDGER" 600@@true'
        'ledger_before_verify@@a signing failure is named apart@@"$OPENSSL" verify -CAfile@@printf "early\n" >>"$LEDGER"; "$OPENSSL" verify -CAfile'
        'digest_order@@the bundle holds exactly five files@@sha256sum "${BUNDLE_FILES[@]}"@@sha256sum agent.key agent.crt platform-ca.pem enrol.yaml command-keys.yaml'
        'server_name@@the bundle holds exactly five files@@SERVER_NAME=gateway@@SERVER_NAME=platform'
        'port@@the bundle holds exactly five files@@RELAY_PORT=7443@@RELAY_PORT=7444'
        'eku_server@@the bundle holds exactly five files@@extendedKeyUsage=clientAuth@@extendedKeyUsage=serverAuth'
        'digest_four_files@@the bundle holds exactly five files@@sha256sum "${BUNDLE_FILES[@]}"@@sha256sum "${BUNDLE_FILES[@]:0:4}"'
        'keys_scope_unchecked@@a keys file with a widened@@[ "${lines[base + 5]}" = "    actions: ${KEY_ACTIONS[j]}" ] || fail@@true || fail'
        'keys_cap_raised@@a keys file with a widened@@readonly MAX_KEYS_BYTES=2048@@readonly MAX_KEYS_BYTES=2048000'
        'keys_routine_widened@@the bundle holds exactly five files@@readonly KEY_ACTIONS=('"'"'[ping, collect_status]'"'"'@@readonly KEY_ACTIONS=('"'"'[ping, collect_status, update]'"'"''
        'keys_swapped@@the bundle holds exactly five files@@readonly KEY_IDS=(routine-1 update-1 policy-1 scan-1 deploy-1 shell-1)@@readonly KEY_IDS=(routine-1 update-1 policy-1 deploy-1 scan-1 shell-1)'
        'keys_class_changed@@the bundle holds exactly five files@@readonly KEY_CLASSES=(routine sensitive sensitive sensitive sensitive sensitive)@@readonly KEY_CLASSES=(routine sensitive sensitive sensitive sensitive routine)'
        'keys_class_unchecked@@a keys file with a widened@@[ "${lines[base + 1]}" = "    class: ${KEY_CLASSES[j]}" ] || fail@@true || fail'
        'keys_id_unchecked@@a keys file with a widened@@[ "${lines[base]}" = "  - id: ${KEY_IDS[j]}" ] || fail@@true || fail'
        'keys_duplicate_unchecked@@a keys file with a widened@@[ "${public_keys[i]}" != "${public_keys[j]}" ] || fail@@true || fail'
        'keys_pairs_of_the_first_three@@a keys file with a widened@@for ((i = 0; i < KEY_COUNT; i++)); do@@for ((i = 0; i < 3; i++)); do'
        'keys_pairs_with_the_first_only@@a keys file with a widened@@for ((i = 0; i < KEY_COUNT; i++)); do@@for ((i = 0; i < 1; i++)); do'
        'keys_legacy_accepted@@a keys file with a widened@@[ "${#lf_only}" -ne "$LEGACY_KEYS_LINE_COUNT" ] && @@true && '
        'keys_first_three_unnamed@@a keys file with a widened@@ && [ "${#lf_only}" -ne "$FIRST_KEYS_LINE_COUNT" ] ||@@ ||'
        'keys_older_file_issued@@a keys file with a widened@@readonly KEY_COUNT=6
readonly KEY_LINES=6
readonly KEYS_LINE_COUNT=37
readonly FIRST_KEYS_LINE_COUNT=19@@readonly KEY_COUNT=3
readonly KEY_LINES=6
readonly KEYS_LINE_COUNT=19
readonly FIRST_KEYS_LINE_COUNT=37'
        'keys_count_two@@a keys file with a widened@@readonly KEY_COUNT=6@@readonly KEY_COUNT=2'
        'keys_order_unchecked@@a keys file with a widened@@number_is_below "$not_before" "$not_after" || fail@@true || fail'
        'keys_check_dropped@@a keys file with a widened@@check_keys_text "$keys_text"@@true'
        'keys_mode_unchecked@@a keys file with a widened@@refuse_unsafe_file "$SECRETS_DIR/$KEYS_NAME" 644@@true'
        'ca_leaf@@the bundle holds exactly five files@@CA:FALSE@@CA:TRUE'
    )
    setup
    for entry in "${mutants[@]}"; do
        name="${entry%%@@*}"
        [[ -z "${ISSUE_AGENT_MUTANT_ONLY:-}" || "$name" =~ $ISSUE_AGENT_MUTANT_ONLY ]] || continue
        entry="${entry#*@@}"
        check="${entry%%@@*}"
        entry="${entry#*@@}"
        old="${entry%%@@*}"
        new="${entry#*@@}"
        mutated="$work/mutant-$name.sh"
        if ! python3 -I "$TESTS_DIR/replace-once.py" "$SCRIPT_UNDER_TEST" "$mutated" "$old" "$new"; then
            printf 'FAIL mutant %s: the text to mutate is not in the script\n' "$name"
            failures=$((failures + 1))
            continue
        fi
        chmod 0755 "$mutated"
        if ISSUE_AGENT_TEST_SCRIPT="$mutated" "$TESTS_DIR/issue-agent-test.sh" >"$work/mutant-$name.log" 2>&1; then
            printf 'FAIL mutant %s survived\n' "$name"
            failures=$((failures + 1))
        elif ! grep '^FAIL' "$work/mutant-$name.log" | grep -qF -- "$check"; then
            printf 'FAIL mutant %s was not refused by its own check (%s): %s\n' "$name" "$check" "$(grep -m1 '^FAIL' "$work/mutant-$name.log" | cut -c1-90)"
            failures=$((failures + 1))
        else
            printf 'ok   mutant %s refused by: %s\n' "$name" "$check"
        fi
        count=$((count + 1))
    done
    rm -rf "$work"
    printf '%s mutants run\n' "$count"
}

if [[ "$MODE" == mutants ]]; then
    run_mutants
else
    run_checks
fi
if [[ "$failures" -ne 0 ]]; then
    printf '%s check(s) failed\n' "$failures" >&2
    exit 1
fi
printf 'all checks passed\n'
