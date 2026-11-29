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
    [[ "$(stat -c %a "$out")" == 700 && "$(ls -A "$out" | tr '\n' ' ')" == "agent.crt agent.key enrol.yaml platform-ca.pem " ]] || return 1
    [[ "$(stat -c %a:%u "$out/agent.key")" == 600:0 && "$(cat "$out/enrol.yaml")" == $'server: 10.20.30.40:7443\nserver_name: gateway\ntenant: tenant-a\nagent_id: agent_1-x' ]] || return 1
    cmp -s "$out/platform-ca.pem" "$work/secrets/ca.crt" || return 1
    digest="$(cd "$out" && sha256sum agent.crt agent.key platform-ca.pem enrol.yaml | sha256sum | cut -d' ' -f1)"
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

run_checks() {
    setup
    expect "the bundle holds exactly four files with the V0 bytes, digest, serial, profile and ledger line" bundle_is_right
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
    expect "a ledger that is a symlink is refused and the bundle removed" ledger_must_be_private
    rm -rf "$work"
    setup
    expect "init.sh names an old stack without agent_ca.key and regenerates only the agent set after the three files are removed" init_old_stack_message
    rm -rf "$work"
}

run_mutants() {
    local entry name pattern replacement mutated count=0
    local -a mutants=(
        'no_root|[ "$(id -u)" -eq 0 ] \|\| fail "run as root"|true'
        'no_parent_check|^refuse_unsafe_ancestors "\$OUT_PARENT"|true'
        'no_compose_check|^refuse_unsafe_ancestors "\$COMPOSE_DIR"|true'
        'mkdir_p|mkdir -m 0700 --|mkdir -p -m 0700 --'
        'no_name_check|^check_name tenant.*|true'
        'no_reserved|all \| platform|zzzz'
        'host_name_ok|\[\[ \$RELAY_ADDRESS =~ \$IPV4_RE \]\] \|\| fail "\$message"|true'
        'dot_in_name|_-\]\{0,63\}|_.-]{0,63}'
        'silent_mismatch|fail "the agent CA certificate does not match its key"|exit 1'
        'octet_cap|-le "\$MAX_OCTET"|-le 999'
        'serial_negative|serial_hex="1\$|serial_hex="f$'
        'no_cleanup|rm -rf -- "\$created"|true'
        'key_mode|^refuse_unsafe_file "\$SECRETS_DIR/agent_ca.key" 600|true'
        'ledger_unchecked|refuse_unsafe_file "\$LEDGER" 600|true'
        'digest_order|sha256sum "\$\{BUNDLE_FILES\[@\]\}"|sha256sum agent.key agent.crt platform-ca.pem enrol.yaml'
        'server_name|SERVER_NAME=gateway|SERVER_NAME=platform'
        'port|RELAY_PORT=7443|RELAY_PORT=7444'
        'eku_server|extendedKeyUsage=clientAuth|extendedKeyUsage=serverAuth'
        'ca_leaf|CA:FALSE|CA:TRUE'
    )
    setup
    for entry in "${mutants[@]}"; do
        name="${entry%%|*}"
        entry="${entry#*|}"
        pattern="${entry%|*}"
        replacement="${entry##*|}"
        mutated="$work/mutant-$name.sh"
        sed -E "s|$pattern|$replacement|" "$SCRIPT_UNDER_TEST" >"$mutated"
        chmod 0755 "$mutated"
        if cmp -s "$mutated" "$SCRIPT_UNDER_TEST"; then
            printf 'FAIL mutant %s changed nothing\n' "$name"
            failures=$((failures + 1))
        elif ISSUE_AGENT_TEST_SCRIPT="$mutated" "$TESTS_DIR/issue-agent-test.sh" >"$work/mutant-$name.log" 2>&1; then
            printf 'FAIL mutant %s survived\n' "$name"
            failures=$((failures + 1))
        else
            printf 'ok   mutant %s refused by: %s\n' "$name" "$(grep -m1 '^FAIL' "$work/mutant-$name.log" | cut -c1-90)"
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
