#!/bin/bash
# Installed as /usr/local/sbin/ostyr-ad-plant on the ad-pair dc VM; run as root: ostyr-ad-plant <kind> [count].
# Plants a hostile object as the low-privilege user eve (create-child on OU=Helpdesk only) over LDAPS, the password read from a file.
# Kinds: bidi-cn, long-cn, kelvin-twin, many-memberof, many-users <count>.
set -euo pipefail
readonly BASE=DC=lab,DC=test
readonly OU="OU=Helpdesk,$BASE"
readonly EVE_PASSWORD_FILE=/root/ad-eve.pw
readonly CA_FILE=/root/ostyr-ad-ca/ca.pem
readonly LONG_CN_BYTES=2000
readonly MEMBEROF_GROUPS=1001
readonly MAX_USERS=100000

kind="${1:-}"
count="${2:-}"
export LDAPTLS_CACERT="$CA_FILE"

add_as_eve() {
    ldapadd -c -x -H ldaps://dc.lab.test -D eve@lab.test -y "$EVE_PASSWORD_FILE" >/dev/null
}

b64() {
    base64 -w0
}

user_entry() {
    printf 'dn:: %s\nobjectClass: user\n\n' "$(printf '%s' "CN=$1,$OU" | b64)"
}

case "$kind" in
bidi-cn)
    user_entry "$(printf 'evil\xe2\x80\xaepc')" | add_as_eve
    ;;
long-cn)
    user_entry "$(head -c "$LONG_CN_BYTES" /dev/zero | tr '\0' c)" | add_as_eve
    ;;
kelvin-twin)
    { user_entry KPC; user_entry "$(printf '\xe2\x84\xaaPC')"; } | add_as_eve
    ;;
many-memberof)
    victim="CN=memberof-victim,$OU"
    user_entry memberof-victim | add_as_eve
    for i in $(seq "$MEMBEROF_GROUPS"); do
        printf 'dn: CN=memberof-group-%s,%s\nobjectClass: group\nmember: %s\n\n' "$i" "$OU" "$victim"
    done | add_as_eve
    ;;
many-users)
    [[ "$count" =~ ^[0-9]+$ ]] && ((count >= 1 && count <= MAX_USERS)) || { echo "many-users needs a count of 1 to $MAX_USERS" >&2; exit 1; }
    for i in $(seq "$count"); do user_entry "bulk-$i"; done | add_as_eve
    ;;
*)
    echo "usage: ostyr-ad-plant bidi-cn|long-cn|kelvin-twin|many-memberof|many-users <count>" >&2
    exit 1
    ;;
esac
