#!/bin/bash
exec >/dev/null 2>&1
set -eu
readonly APPSEC_ADDRESS=172.29.75.11
readonly APPSEC_PORT=7422
readonly BOUNCER=caddy
readonly MAX_PULL_AGE_SECONDS=120

cscli lapi status
exec 3<>"/dev/tcp/$APPSEC_ADDRESS/$APPSEC_PORT"
last_pull="$(cscli bouncers list -o raw | awk -F, -v name="$BOUNCER" '$1 == name {print $4}')"
[ -n "$last_pull" ]
age=$(($(date +%s) - $(date -d "$last_pull" +%s)))
[ "$age" -le "$MAX_PULL_AGE_SECONDS" ]
