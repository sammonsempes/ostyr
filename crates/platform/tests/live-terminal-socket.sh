#!/bin/bash
# Run on a lab VM, never on the host: the terminal pump behind the real core-api server, against raw clients (R04T8B4).
# Usage: live-terminal-socket.sh <directory with terminal_socket_probe, ostyr-auth and live-terminal-socket.py> [parts]
set -uo pipefail
BIN=$1
PARTS=${2:-table headers memory slow silence flood}
WORK=$(mktemp -d)
SERVER=
trap '[[ -n "$SERVER" ]] && kill "$SERVER" 2>/dev/null; rm -rf "$WORK"' EXIT
umask 077
PASS="lab-quartz-harbor-77-ok"
printf 'passwordpassword\n' >"$WORK/compromised.txt"
head -c 32 /dev/urandom >"$WORK/store.key"
echo '[{"name":"shell-requester","permissions":["remote_shell.open"]}]' >"$WORK/roles.json"
printf 'rp_id: lab.test\nrp_origin: "https://lab.test"\nrp_name: Lab\n' >"$WORK/webauthn.yaml"
tool() { "$BIN/ostyr-auth" "$WORK/accounts.json" "$WORK/auth-audit.log" "$WORK/store.key" "$WORK/compromised.txt" "$WORK/webauthn.yaml" "$WORK/roles.json" "$@"; }
secret=$(tool <<<"bootstrap admin $PASS" | awk '$1 == "secret" {print $2}')
code=$(tool <<<"totp $secret")
tool >/dev/null < <(printf 'login admin %s 127.0.0.1 %s\n' "$PASS" "$code")
cat >"$WORK/module.yaml" <<EOT
name: platform
version: "1"
tenant: lab
listen: "127.0.0.1:18080"
settings:
  accounts_store: $WORK/accounts.json
  audit_log: $WORK/audit.log
  key_file: $WORK/store.key
  compromised_list: $WORK/compromised.txt
  roles_file: $WORK/roles.json
  rate_max_requests: 1000
  log_level: debug
EOT
timeout 2400 "$BIN/terminal_socket_probe" "$WORK/module.yaml" >>"$WORK/app.log" 2>>"$WORK/err.log" &
sleep 2
SERVER=$(pgrep -n -x terminal_socket)
next=$(tool <<<"totp $secret")
if [[ "$next" == "$code" ]]; then
    sleep 31
    next=$(tool <<<"totp $secret")
fi
TOKEN=$(curl -s -X POST 127.0.0.1:18080/auth/login -H 'content-type: application/json' \
    -d "{\"username\":\"admin\",\"password\":\"$PASS\",\"totp_code\":\"$next\"}" | grep -o '"token":"[^"]*' | cut -d'"' -f4)
echo "token length ${#TOKEN}"
for part in $PARTS; do
    echo "--- $part"
    : >"$WORK/err.log"
    timeout 900 python3 "$BIN/live-terminal-socket.py" 18080 "$TOKEN" "$SERVER" "$part"
    echo "--- $part, server side (ends and items, no memory column)"
    grep -v '^open' "$WORK/err.log" | sed 's/ \[.*//' | uniq -c | head -60
done
echo "--- log at debug"
echo "lines $(wc -l <"$WORK/app.log"), debug lines $(grep -c '"level":"DEBUG"' "$WORK/app.log")"
echo "tungstenite lines $(grep -c tungstenite "$WORK/app.log")"
echo "marker lines, log $(grep -c peer-bytes-marker "$WORK/app.log"), audit $(grep -c peer-bytes-marker "$WORK/audit.log")"
grep -o '"terminal_socket_end":"[a-z_]*"' "$WORK/app.log" | sort | uniq -c
