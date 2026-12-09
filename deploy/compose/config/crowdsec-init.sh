#!/bin/sh
set -eu
umask 0277
readonly STATE=/var/lib/ostyr-crowdsec-state
readonly CREDENTIALS="$STATE/db/local_api_credentials.yaml"
readonly KEY="$STATE/bouncer/bouncer.key"
readonly KEY_NEW="$STATE/bouncer/bouncer.key.new"
readonly BOUNCER=caddy

bouncer_registered() {
    cscli bouncers list -o raw | cut -d, -f1 | grep -qxF "$BOUNCER"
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
if [ -f "$KEY" ]; then
    if ! bouncer_registered; then
        echo "crowdsecinit: bouncer.key exists but the bouncer $BOUNCER is not in the database: refusing to register it again, remove the volume crowdsecstate to start again" >&2
        exit 1
    fi
else
    if bouncer_registered; then
        cscli bouncers delete "$BOUNCER" >/dev/null
    fi
    rm -f "$KEY_NEW"
    cscli bouncers add "$BOUNCER" -o raw >"$KEY_NEW"
    chmod 0440 "$KEY_NEW"
    mv "$KEY_NEW" "$KEY"
fi
