#!/usr/bin/env bash
# Usage: crates/forward-auth/tests/live-service.sh <lab-state-dir>   (expects the musl release binary and example, see below)
# Live proof of the verify service on an ubuntu-single lab (LAB_PROFILE=ubuntu-single lab/up.sh <task>): the binary behind curl, every answer printed.
# Build first: cargo build --release --target x86_64-unknown-linux-musl -p forward-auth --bin ostyr-forward-auth --example forward_auth_mint
set -euo pipefail
lab_state="${1:?usage: live-service.sh <lab-state-dir>}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
release="$here/target/x86_64-unknown-linux-musl/release"
target="ubuntu@$(awk '{print $NF}' "$lab_state/vms.txt" | head -n 1)"
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
scp "${ssh_options[@]}" "$release/ostyr-forward-auth" "$release/examples/forward_auth_mint" "$target:/tmp/"
ssh "${ssh_options[@]}" "$target" "bash -s" <<'REMOTE'
set -euo pipefail
dir="$(mktemp -d)"
cd "$dir"
head -c 32 /dev/urandom > session.key
head -c 32 /dev/urandom > store.key
chmod 600 session.key store.key
umask 022
echo passwordpassword > compromised.txt
printf 'services:\n  - name: wiki\n    hosts:\n      - wiki.example.org\n    groups:\n      - staff\n  - name: wiki-admin\n    hosts:\n      - wiki.example.org\n    paths:\n      - /admin\n    groups:\n      - admins\n' > rights.yaml
printf 'rights_file: %s/rights.yaml\nlogin_url: https://auth.example.org/login\nsession_seconds: 3600\ncurrent_key_id: cur\ncurrent_key_file: %s/session.key\n' "$dir" "$dir" > service.yaml
printf 'name: ostyr-forward-auth\nversion: 0.0.0\nlisten: 127.0.0.1:18445\nsettings:\n  accounts_store: %s/accounts.json\n  audit_log: %s/audit.log\n  key_file: %s/store.key\n  compromised_list: %s/compromised.txt\n  trusted_forwarders: 127.0.0.1\n  rate_max_requests: 6000\n  max_connections_per_source: 65536\n' "$dir" "$dir" "$dir" "$dir" > module.yaml
timeout 300 /tmp/ostyr-forward-auth module.yaml service.yaml > service.log 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT
for _ in $(seq 100); do curl -s -o /dev/null http://127.0.0.1:18445/health && break; sleep 0.2; done
staff="$(/tmp/forward_auth_mint service.yaml alice wiki.example.org staff,other)"
dev="$(/tmp/forward_auth_mint service.yaml bob wiki.example.org dev)"
call() { echo "--- $1"; shift; curl -s -i --max-time 10 "$@" | tr -d '\r' | grep -iE '^(HTTP|location|remote-|cache-control|x-auth)' || true; }
url=http://127.0.0.1:18445/verify
base=(-H 'Forwarded: for=203.0.113.9' -H 'X-Forwarded-Host: wiki.example.org' -H 'X-Forwarded-Method: GET')
call allow "${base[@]}" -H 'X-Forwarded-Uri: /' -H "Cookie: __Host-ostyr-sso=$staff" $url
call head-allow -I "${base[@]}" -H 'X-Forwarded-Uri: /' -H "Cookie: __Host-ostyr-sso=$staff" $url
call admin-needs-admins "${base[@]}" -H 'X-Forwarded-Uri: /admin/x' -H "Cookie: __Host-ostyr-sso=$staff" $url
call wrong-group-403 "${base[@]}" -H 'X-Forwarded-Uri: /' -H "Cookie: __Host-ostyr-sso=$dev" $url
call no-cookie-302 "${base[@]}" -H 'X-Forwarded-Uri: /p?x=1' $url
call post-401 -H 'Forwarded: for=203.0.113.9' -H 'X-Forwarded-Host: wiki.example.org' -H 'X-Forwarded-Method: POST' -H 'X-Forwarded-Uri: /' $url
call unknown-host-403 -H 'Forwarded: for=203.0.113.9' -H 'X-Forwarded-Host: evil.example.org' -H 'X-Forwarded-Method: GET' -H 'X-Forwarded-Uri: /' -H "Cookie: __Host-ostyr-sso=$staff" $url
call dup-host-403 "${base[@]}" -H 'X-Forwarded-Host: evil.example.org' -H 'X-Forwarded-Uri: /' -H "Cookie: __Host-ostyr-sso=$staff" $url
call encoded-slash-403 "${base[@]}" -H 'X-Forwarded-Uri: /a%2fb' -H "Cookie: __Host-ostyr-sso=$staff" $url
call dup-cookie-302 "${base[@]}" -H 'X-Forwarded-Uri: /' -H "Cookie: __Host-ostyr-sso=$staff; __Host-ostyr-sso =$staff" $url
call body-400 "${base[@]}" -H 'X-Forwarded-Uri: /' -H "Cookie: __Host-ostyr-sso=$staff" -d hello -X GET $url
call no-forwarded-400 -H 'X-Forwarded-Host: wiki.example.org' -H 'X-Forwarded-Uri: /' $url
echo "--- attacks"
call untrusted-source-403 "${base[@]}" -H 'X-Forwarded-Uri: /' -H "Cookie: __Host-ostyr-sso=$staff" --interface 127.0.0.2 $url
call host-254-bytes-403 -H 'Forwarded: for=203.0.113.9' -H "X-Forwarded-Host: $(head -c 254 /dev/zero | tr '\0' a)" -H 'X-Forwarded-Method: GET' -H 'X-Forwarded-Uri: /' $url
call uri-2049-bytes-403 "${base[@]}" -H "X-Forwarded-Uri: /$(head -c 2048 /dev/zero | tr '\0' a)" $url
call cookie-20k "${base[@]}" -H 'X-Forwarded-Uri: /' -H "Cookie: __Host-ostyr-sso=$(head -c 20000 /dev/zero | tr '\0' a)" $url
call double-forwarded-400 "${base[@]}" -H 'Forwarded: for=203.0.113.10' -H 'X-Forwarded-Uri: /' $url
call absolute-uri-403 "${base[@]}" -H 'X-Forwarded-Uri: http://evil.example/' $url
call double-slash-uri-403 "${base[@]}" -H 'X-Forwarded-Uri: //evil.example/x' $url
call crlf-in-header-rejected "${base[@]}" -H $'X-Forwarded-Uri: /\r\nRemote-User: root' $url
echo "--- live rights reload"
printf 'services:\n  - name: wiki\n    hosts:\n      - wiki.example.org\n    groups:\n      - admins\n' > rights.yaml
code=0
for _ in $(seq 100); do
  code="$(curl -s -o /dev/null -w '%{http_code}' "${base[@]}" -H 'X-Forwarded-Uri: /' -H "Cookie: __Host-ostyr-sso=$staff" $url)"
  [ "$code" = 403 ] && break
  sleep 0.2
done
echo "after reload: $code"
echo "--- 10000 slow sockets held from one source"
ulimit -n 20000
slow() { (for _ in $(seq 10000); do exec {fd}<>/dev/tcp/127.0.0.1/18445 && printf 'GET /verify HTTP/1.1\r\nHost: x\r\n' >&"$fd" || break; done; sleep 20) & }
slow
sleep 8
echo "sockets held: $(ss -tn state established '( sport = :18445 )' | wc -l)"
call during-slow "${base[@]}" -H 'X-Forwarded-Uri: /' -H "Cookie: __Host-ostyr-sso=$staff" $url
echo "--- service log tail"
tail -n 5 service.log | cut -c1-200
REMOTE
