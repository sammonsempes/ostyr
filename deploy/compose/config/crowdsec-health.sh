#!/bin/bash
exec >/dev/null 2>&1
set -eu
readonly APPSEC_ADDRESS=172.29.75.11
readonly APPSEC_PORT=7422
readonly BOUNCER=caddy
readonly MAX_PULL_AGE_SECONDS=120
readonly PROBE_SECONDS=4
readonly PROBE_MAX_BYTES=64
readonly PROBE_REQUEST=$'GET / HTTP/1.1\r\nHost: 172.29.75.11\r\nConnection: close\r\n\r\n'
readonly PROBE_ANSWER=$'HTTP/1.1 401 Unauthorized\r'

cscli lapi status
exec 3<>"/dev/tcp/$APPSEC_ADDRESS/$APPSEC_PORT"
echo -n "$PROBE_REQUEST" >&3
IFS= read -r -t "$PROBE_SECONDS" -n "$PROBE_MAX_BYTES" answer <&3
[ "$answer" = "$PROBE_ANSWER" ]
last_pull="$(cscli bouncers list -o raw | awk -F, -v name="$BOUNCER" '$1 == name {print $4}')"
[ -n "$last_pull" ]
age=$(($(date +%s) - $(date -d "$last_pull" +%s)))
[ "$age" -le "$MAX_PULL_AGE_SECONDS" ]
