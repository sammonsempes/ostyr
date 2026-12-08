#!/bin/bash
# Run as root on the ad-pair dc VM by ad-pair.setup.sh. Standard input: the admin, ostyr-ro and eve passwords, one per line (never on a command line).
# Provisions Samba AD (realm LAB.TEST) with the live-provision.sh weaknesses, the read-only account ostyr-ro and the hostile user eve.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
readonly SAM=/var/lib/samba/private/sam.ldb
readonly BASE=DC=lab,DC=test
readonly OU="OU=Helpdesk,$BASE"
readonly EVE_PASSWORD_FILE=/root/ad-eve.pw
readonly SAMBA_START_ATTEMPTS=30
readonly UAC_DONT_REQUIRE_PREAUTH=4194816
readonly UAC_TRUSTED_FOR_DELEGATION=528384

IFS= read -r admin_password
IFS= read -r ro_password
IFS= read -r eve_password
[[ -n "$admin_password" && -n "$ro_password" && -n "$eve_password" ]] || { echo "missing password on stdin" >&2; exit 1; }

set_password() {
    printf '%s\n%s\n' "$2" "$2" | samba-tool user setpassword "$1" >/dev/null 2>&1
}

create_user() {
    printf '%s\n%s\n' "$2" "$2" | samba-tool user create "$1" >/dev/null 2>&1
}

cloud-init status --wait >/dev/null 2>&1 || true
apt-get update -qq -o DPkg::Lock::Timeout=600 >/dev/null
apt-get install -y -qq -o DPkg::Lock::Timeout=600 samba winbind smbclient ldb-tools krb5-user ldap-utils python3 openssl >/dev/null
systemctl stop smbd nmbd winbind || true
systemctl disable smbd nmbd winbind >/dev/null 2>&1 || true
systemctl unmask samba-ad-dc
rm -f /etc/samba/smb.conf
samba-tool domain provision --use-rfc2307 --realm=LAB.TEST --domain=LAB --server-role=dc --dns-backend=SAMBA_INTERNAL >/dev/null 2>&1
systemctl enable --now samba-ad-dc >/dev/null 2>&1
(for _ in $(seq "$SAMBA_START_ATTEMPTS"); do samba-tool domain level show >/dev/null 2>&1 && exit 0; sleep 2; done; exit 1) || { echo "samba did not answer" >&2; exit 1; }
set_password Administrator "$admin_password"

samba-tool user create svc-roast --random-password >/dev/null
samba-tool spn add http/web.lab.test svc-roast
samba-tool user create nopre --random-password >/dev/null
ldbmodify -H "$SAM" >/dev/null <<LDIF
dn: CN=nopre,CN=Users,$BASE
changetype: modify
replace: userAccountControl
userAccountControl: $UAC_DONT_REQUIRE_PREAUTH
LDIF
samba-tool computer create srvdeleg
samba-tool delegation for-any-service 'srvdeleg$' on
ldbmodify -H "$SAM" >/dev/null <<LDIF
dn: CN=srvdeleg,CN=Computers,$BASE
changetype: modify
replace: userAccountControl
userAccountControl: $UAC_TRUSTED_FOR_DELEGATION
LDIF
samba-tool user create clean --random-password >/dev/null

create_user ostyr-ro "$ro_password"
samba-tool ou create "$OU" >/dev/null
create_user eve "$eve_password"
eve_sid="$(ldbsearch -H "$SAM" '(sAMAccountName=eve)' objectSid | sed -n 's/^objectSid: //p')"
samba-tool dsacl set --objectdn="$OU" --sddl="(A;CI;CCLC;;;$eve_sid)" >/dev/null
install -m 600 /dev/null "$EVE_PASSWORD_FILE"
printf '%s' "$eve_password" >"$EVE_PASSWORD_FILE"
