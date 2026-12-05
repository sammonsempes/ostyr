#!/bin/sh
# shellcheck shell=dash
# Usage (lab only): docker compose run --rm -T --no-deps -v <tests>/install-proof-probe.sh:/etc/ostyr-zitadel-init/probe.sh:ro zitadeladmin /bin/sh /etc/ostyr-zitadel-init/probe.sh </dev/null
# Reads the administrator back through the instance machine key: its state and its authentication method types, one "name value" line each. It loads the helpers of the shipped
# admin.sh, cut before its mode dispatch, so the token and the calls take the same paths as the administrator creation. Nothing secret is read or printed.
set -eu
umask 077
readonly LIBRARY=/tmp/admin-library.sh
readonly ADMIN_SCRIPT=/etc/ostyr-zitadel-init/admin.sh

sed '/^case "\$MODE" in$/,$d' "$ADMIN_SCRIPT" >"$LIBRARY"
# shellcheck source=/dev/null
. "$LIBRARY"
load_settings
wait_ready
fetch_token
find_admin
[ -n "$ADMIN_ID" ] || fail 'the administrator does not exist'
must GET "/v2/users/$ADMIN_ID"
printf 'state %s\n' "$(jq -r '.user.state' "$WORK/response")"
must GET "/v2/users/$ADMIN_ID/authentication_methods"
methods="$(jq -r '[.authMethodTypes[]?] | sort | join(" ")' "$WORK/response")"
printf 'authentication_methods %s\n' "${methods:-none}"
