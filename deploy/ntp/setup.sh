#!/bin/bash -p
# Usage: deploy/ntp/setup.sh <lan-cidr>      (as root, on the Ostyr host; Debian or Ubuntu only)
# Installs chrony, lets <lan-cidr> (a private IPv4 or IPv6 range) ask this host for the time, restarts chrony and reads the state back.
set -euo pipefail
export LC_ALL=C
export PATH=/usr/bin:/bin

readonly APT_GET=/usr/bin/apt-get
readonly SYSTEMCTL=/usr/bin/systemctl
readonly CHRONYC=/usr/bin/chronyc
readonly OS_RELEASE=/etc/os-release
readonly CONF_DIR=/etc/chrony/conf.d
readonly CONF_FILE="$CONF_DIR/ostyr.conf"
readonly SYNC_WAIT_SECONDS=120
readonly SYNC_POLL_SECONDS=5
readonly SYNC_ATTEMPTS=$((SYNC_WAIT_SECONDS / SYNC_POLL_SECONDS))
readonly SOURCE_LINE='^[#^=][-+*?x~] '
readonly TEMPLATE_PLACEHOLDER='@LAN_CIDR@'
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR
readonly TEMPLATE="$SCRIPT_DIR/chrony.conf"

die() {
    printf 'setup.sh: %s\n' "$1" >&2
    exit 1
}

warn() {
    printf 'setup.sh: warning: %s\n' "$1" >&2
}

check_os() {
    local release_file="$1" id
    id="$(grep -E '^ID=' "$release_file" | head -n 1 | cut -d= -f2- | tr -d "\"'" || true)"
    case "$id" in
        debian | ubuntu) ;;
        *) die "unsupported distribution ID '$id': Debian and Ubuntu only" ;;
    esac
}

ipv4_octets_ok() {
    local address="$1" octet
    local -a octets
    IFS=. read -r -a octets <<<"$address"
    [ "${#octets[@]}" -eq 4 ] || return 1
    for octet in "${octets[@]}"; do
        [[ "$octet" =~ ^(0|[1-9][0-9]{0,2})$ ]] || return 1
        [ "$octet" -le 255 ] || return 1
    done
}

ipv4_private() {
    local address="$1" prefix="$2" first second
    first="${address%%.*}"
    second="${address#*.}"
    second="${second%%.*}"
    if [ "$first" -eq 10 ]; then
        [ "$prefix" -ge 8 ]
    elif [ "$first" -eq 172 ] && [ "$second" -ge 16 ] && [ "$second" -le 31 ]; then
        [ "$prefix" -ge 12 ]
    elif [ "$first" -eq 192 ] && [ "$second" -eq 168 ]; then
        [ "$prefix" -ge 16 ]
    elif [ "$first" -eq 169 ] && [ "$second" -eq 254 ]; then
        [ "$prefix" -ge 16 ]
    else
        return 1
    fi
}

ipv6_shape_ok() {
    local address="$1" group groups_seen=0 without_gap
    local -a groups
    [[ "$address" =~ ^[0-9a-fA-F:]+$ ]] || return 1
    [[ "$address" != *:::* ]] || return 1
    without_gap="${address/::/}"
    [[ "$without_gap" != *::* ]] || return 1
    IFS=: read -r -a groups <<<"$address"
    for group in "${groups[@]}"; do
        if [ -n "$group" ]; then
            [[ "$group" =~ ^[0-9a-fA-F]{1,4}$ ]] || return 1
            groups_seen=$((groups_seen + 1))
        fi
    done
    if [[ "$address" == *::* ]]; then
        [ "$groups_seen" -le 7 ]
    else
        [ "$groups_seen" -eq 8 ] && [[ "$address" != :* ]] && [[ "$address" != *: ]]
    fi
}

ipv6_private() {
    local address="$1" prefix="$2" first
    first="${address%%:*}"
    [ -n "$first" ] || return 1
    first=$((16#$first))
    if [ "$first" -ge $((16#fc00)) ] && [ "$first" -le $((16#fdff)) ]; then
        [ "$prefix" -ge 7 ]
    elif [ "$first" -ge $((16#fe80)) ] && [ "$first" -le $((16#febf)) ]; then
        [ "$prefix" -ge 10 ]
    else
        return 1
    fi
}

validate_cidr() {
    local cidr="$1" address prefix
    [[ "$cidr" =~ ^[0-9a-fA-F:.]+/[0-9]{1,3}$ ]] || return 1
    address="${cidr%/*}"
    prefix="${cidr#*/}"
    [[ "$prefix" =~ ^(0|[1-9][0-9]{0,2})$ ]] || return 1
    if [[ "$address" == *:* ]]; then
        [ "$prefix" -le 128 ] && ipv6_shape_ok "$address" && ipv6_private "$address" "$prefix"
    else
        [ "$prefix" -le 32 ] && ipv4_octets_ok "$address" && ipv4_private "$address" "$prefix"
    fi
}

render_conf() {
    local cidr="$1" line
    while IFS= read -r line || [ -n "$line" ]; do
        printf '%s\n' "${line//$TEMPLATE_PLACEHOLDER/$cidr}"
    done <"$TEMPLATE"
}

install_conf() {
    local cidr="$1" scratch
    mkdir -p "$CONF_DIR"
    scratch="$(mktemp "$CONF_DIR/.ostyr.conf.XXXXXX")"
    trap 'rm -f "$scratch"' EXIT
    render_conf "$cidr" >"$scratch"
    chmod 0644 "$scratch"
    mv -f "$scratch" "$CONF_FILE"
    trap - EXIT
}

synchronised() {
    "$CHRONYC" -n tracking | grep -Eq '^Leap status +: Normal$'
}

wait_synchronised() {
    for _ in $(seq "$SYNC_ATTEMPTS"); do
        if synchronised; then
            return 0
        fi
        sleep "$SYNC_POLL_SECONDS"
    done
    synchronised
}

main() {
    [ "$#" -eq 1 ] || die "usage: setup.sh <lan-cidr>"
    validate_cidr "$1" || die "refused '$1': a private or link-local IPv4 or IPv6 range in CIDR form is required"
    check_os "$OS_RELEASE"
    "$APT_GET" install -y chrony
    install_conf "$1"
    "$SYSTEMCTL" restart chrony
    if wait_synchronised; then
        "$CHRONYC" -n tracking
        "$CHRONYC" -n sources
        "$CHRONYC" -n sources | grep -Eq "$SOURCE_LINE" || warn "chronyc lists no source: the clock is served from the local reference only"
    else
        "$CHRONYC" -n tracking || true
        die "leap status is not Normal after ${SYNC_WAIT_SECONDS} s"
    fi
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    main "$@"
fi
