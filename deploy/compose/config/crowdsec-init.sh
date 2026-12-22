#!/bin/sh
set -eu
umask 0277
readonly STATE=/var/lib/ostyr-crowdsec-state
readonly CREDENTIALS="$STATE/db/local_api_credentials.yaml"

bouncer_registered() {
    cscli bouncers list -o raw | cut -d, -f1 | grep -qxF "$1"
}

machine_registered() {
    cscli machines list -o raw | cut -d, -f1 | grep -qxF "$1"
}

if [ ! -f "$CREDENTIALS" ]; then
    if ! output="$(cscli machines add --auto 2>&1 >/dev/null)"; then
        echo "crowdsecinit: registering the machine failed: $output" >&2
        exit 1
    fi
else
    login="$(sed -n 's/^login: //p' "$CREDENTIALS")"
    if [ -z "$login" ] || ! machine_registered "$login"; then
        echo "crowdsecinit: the machine credentials file names a machine the database does not hold: remove the volume crowdsecstate to start again" >&2
        exit 1
    fi
fi
ensure_bouncer() {
    if [ -f "$2" ]; then
        if ! bouncer_registered "$1"; then
            echo "crowdsecinit: bouncer.key exists but the bouncer $1 is not in the database: refusing to register it again, $3" >&2
            exit 1
        fi
    else
        if bouncer_registered "$1"; then
            cscli bouncers delete "$1" >/dev/null
        fi
        rm -f "$2.new"
        cscli bouncers add "$1" -o raw >"$2.new"
        chmod 0440 "$2.new"
        mv "$2.new" "$2"
    fi
}

ensure_bouncer caddy "$STATE/bouncer/bouncer.key" "remove the volume crowdsecstate to start again"
ensure_bouncer caddy-own "$STATE/bouncer-own/bouncer.key" "remove the volumes crowdsecstate and crowdsecownkey to start again"
