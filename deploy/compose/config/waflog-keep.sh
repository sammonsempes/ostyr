#!/bin/sh
set -eu
umask 0137
readonly LOG=/var/log/caddy/access.log
: >>"$LOG"
trap 'exit 0' TERM INT
while :; do
    sleep 3600 &
    wait "$!"
done
