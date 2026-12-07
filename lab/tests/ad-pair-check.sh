#!/usr/bin/env bash
# Usage: lab/tests/ad-pair-check.sh <task-id>      (MUTANT=no-san: first reissues the dc certificate without subjectAltName; the check must then fail)
# On a booted ad-pair lab: the hosts entries, the certificate SAN, a TLS handshake from client that checks the host name against the SAN only,
# ldapsearch over LDAPS as ostyr-ro (domain object read back, a write refused, plain ldap:// not used), the planted weaknesses, eve's
# create-child right on OU=Helpdesk only, the plant and clock hooks, and the two password files (mode 600, no other state file holds them).
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

readonly BASE_DN="DC=lab,DC=test"
readonly RO_DN="CN=ostyr-ro,CN=Users,$BASE_DN"
readonly CLOCK_SKEW_SECONDS=3600
readonly CLOCK_TOLERANCE_SECONDS=120
readonly CLIENT_CA="/usr/local/share/ostyr-lab/ad/ca.pem"
readonly DC_SAM="/var/lib/samba/private/sam.ldb"

task_id="${1:?usage: ad-pair-check.sh <task-id>}"
lab_state="$(state_dir "$task_id")"
read -r _ dc_user dc_address < <(awk '$1 == "dc"' "$lab_state/vms.txt" || true)
read -r _ client_user client_address < <(awk '$1 == "client"' "$lab_state/vms.txt" || true)
[[ -n "${dc_address:-}" && -n "${client_address:-}" ]] || die "vms.txt lacks the dc and client VMs"
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
on_dc() { ssh -n "${ssh_options[@]}" "$dc_user@$dc_address" "$@"; }
on_client() { ssh -n "${ssh_options[@]}" "$client_user@$client_address" "$@"; }
failures=0
step() { printf 'ok %s\n' "$1"; }
fail() { printf 'FAIL %s\n' "$1" >&2; failures=$((failures + 1)); }
expect() {
    local description="$1"
    shift
    if "$@"; then step "$description"; else fail "$description"; fi
}

restore_cert() { on_dc "sudo /usr/local/sbin/ostyr-ad-cert san" >/dev/null 2>&1 || log "could not restore the dc certificate"; }
if [[ "${MUTANT:-}" == "no-san" ]]; then
    trap restore_cert EXIT
    on_dc "sudo /usr/local/sbin/ostyr-ad-cert nosan" >/dev/null
    log "MUTANT=no-san: the dc certificate has no subjectAltName"
fi

ro_password="$(cat "$lab_state/ro_password")"
ro_ldap() {
    printf "%s" "$ro_password" | ssh "${ssh_options[@]}" "$client_user@$client_address" \
        "cat >/tmp/ro.pw; chmod 600 /tmp/ro.pw; export LDAPTLS_CACERT=$CLIENT_CA; $1; status=\$?; rm -f /tmp/ro.pw; exit \$status"
}
ro_ldaps() { ro_ldap "ldapsearch -LLL -x -H ldaps://dc.lab.test -D '$RO_DN' -y /tmp/ro.pw $*"; }

check_hosts() {
    on_dc "grep -q client.lab.test /etc/hosts && grep -q dc.lab.test /etc/hosts" && on_client "grep -q client.lab.test /etc/hosts && grep -q dc.lab.test /etc/hosts"
}
check_san() { on_dc "sudo openssl x509 -in /var/lib/samba/private/tls/cert.pem -noout -ext subjectAltName | grep -q 'DNS:dc.lab.test'"; }
check_strict_tls() {
    on_client "python3 -c '
import socket, ssl
context = ssl.create_default_context(cafile=\"$CLIENT_CA\")
context.hostname_checks_common_name = False
with socket.create_connection((\"dc.lab.test\", 636), timeout=10) as raw:
    with context.wrap_socket(raw, server_hostname=\"dc.lab.test\") as tls:
        print(tls.version())
'"
}
check_ro_domain() { ro_ldaps "-b '$BASE_DN' -s base distinguishedName" | grep -q "^distinguishedName: $BASE_DN"; }
check_weaknesses() {
    local out
    out="$(ro_ldaps "-b '$BASE_DN' '(|(sAMAccountName=svc-roast)(sAMAccountName=nopre)(sAMAccountName=srvdeleg\$)(sAMAccountName=clean))' sAMAccountName servicePrincipalName userAccountControl")"
    grep -q 'servicePrincipalName: http/web.lab.test' <<<"$out" && grep -q 'userAccountControl: 4194816' <<<"$out" &&
        grep -q 'userAccountControl: 528384' <<<"$out" && grep -q 'sAMAccountName: clean' <<<"$out"
}
check_ro_cannot_add() {
    local out
    out="$(ro_ldap "printf 'dn: CN=ro-probe,CN=Users,$BASE_DN\nobjectClass: user\n' | ldapadd -x -H ldaps://dc.lab.test -D '$RO_DN' -y /tmp/ro.pw" 2>&1 || true)"
    grep -q 'Insufficient access' <<<"$out"
}
check_ro_cannot_modify() {
    local out
    out="$(ro_ldap "printf 'dn: CN=clean,CN=Users,$BASE_DN\nchangetype: modify\nreplace: description\ndescription: x\n' | ldapmodify -x -H ldaps://dc.lab.test -D '$RO_DN' -y /tmp/ro.pw" 2>&1 || true)"
    grep -q 'Insufficient access' <<<"$out"
}
check_ro_not_admin() {
    on_dc "! sudo samba-tool group listmembers 'Domain Admins' | grep -q ostyr-ro && ! sudo samba-tool group listmembers 'Enterprise Admins' | grep -q ostyr-ro"
}
check_eve_scope() {
    on_dc "sid=\$(sudo ldbsearch -H $DC_SAM '(sAMAccountName=eve)' objectSid | sed -n 's/^objectSid: //p'); [ -n \"\$sid\" ] &&
        sudo samba-tool dsacl get --objectdn='OU=Helpdesk,$BASE_DN' | grep -qF \"\$sid\" && ! sudo samba-tool dsacl get --objectdn='$BASE_DN' | grep -qF \"\$sid\""
}
check_ldap_plain_unused() {
    local out
    out="$(ro_ldap "ldapsearch -LLL -x -H ldap://dc.lab.test -D '$RO_DN' -y /tmp/ro.pw -b '$BASE_DN' -s base 2>&1 || true")"
    grep -q 'Strong(er) authentication required' <<<"$out" && ! grep -q '^distinguishedName:' <<<"$out"
}
check_hooks_exist() { test -x "$lab_state/plant-eve.sh" && test -x "$lab_state/dc-clock.sh"; }
check_plant() {
    local count
    "$lab_state/plant-eve.sh" bidi-cn 2>/dev/null || true
    count="$(on_dc "sudo ldbsearch -H $DC_SAM -b 'OU=Helpdesk,$BASE_DN' '(objectClass=user)' dn | grep -c '^dn:' || true")"
    [[ "$count" -ge 1 ]]
}
check_clock() {
    local moved restored
    moved="$("$lab_state/dc-clock.sh" "$CLOCK_SKEW_SECONDS")"
    restored="$("$lab_state/dc-clock.sh" reset)"
    [[ $((moved - $(date +%s))) -ge $((CLOCK_SKEW_SECONDS - CLOCK_TOLERANCE_SECONDS)) ]] && [[ $((restored - $(date +%s))) -le $CLOCK_TOLERANCE_SECONDS ]]
}
check_modes() { [[ "$(stat -c %a "$lab_state/domain_admin_password")$(stat -c %a "$lab_state/ro_password")" == "600600" ]]; }
check_no_leak() {
    local leaked
    leaked="$(grep -rlF -e "$(cat "$lab_state/domain_admin_password")" -e "$ro_password" "$lab_state" | grep -v -e '/domain_admin_password$' -e '/ro_password$' || true)"
    [[ -z "$leaked" ]]
}

expect "hosts entries dc.lab.test and client.lab.test on both VMs" check_hosts
expect "certificate carries subjectAltName DNS:dc.lab.test" check_san
expect "client verifies the host name against the SAN only (python ssl, no CN fallback)" check_strict_tls
expect "ldapsearch over LDAPS as ostyr-ro returns the domain object" check_ro_domain
expect "ostyr-ro reads svc-roast SPN, nopre uac 4194816, srvdeleg uac 528384 and clean" check_weaknesses
expect "ostyr-ro cannot add an object" check_ro_cannot_add
expect "ostyr-ro cannot modify an object" check_ro_cannot_modify
expect "ostyr-ro is in no admin group" check_ro_not_admin
expect "eve holds an ACE on OU=Helpdesk and none on the domain root" check_eve_scope
expect "plain ldap:// simple bind with the right password is refused (strong auth required)" check_ldap_plain_unused
expect "plant-eve.sh and dc-clock.sh are executable" check_hooks_exist
expect "plant-eve.sh bidi-cn plants an object under OU=Helpdesk" check_plant
expect "dc-clock.sh moves the dc clock and reset restores it" check_clock
expect "password files are mode 600" check_modes
expect "no other state file holds a password" check_no_leak

[[ "$failures" -eq 0 ]] || die "$failures check(s) failed"
step "all ad-pair checks passed"
