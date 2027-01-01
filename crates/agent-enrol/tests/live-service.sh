#!/usr/bin/env bash
# Usage: crates/agent-enrol/tests/live-service.sh <lab-state-dir>   (builds nothing: expects the musl release binaries, see below)
# Live proof of the enrolment service on an ubuntu-docker lab (LAB_PROFILE=ubuntu-docker lab/up.sh <task>): PostgreSQL 16 in a container with TLS (lab CA),
# the service on its own TLS port with a leaf signed by a lab platform CA, a channel_server with agent_ca and device_ca. Every line is a check.
# Build first: cargo build --release --target x86_64-unknown-linux-musl -p agent-enrol --bin ostyr-agent-enrol -p agent-channel --example channel_server
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: live-service.sh <lab-state-dir>}"
read -r _ vm_user vm_address < <(awk 'NR == 1' "$lab_state/vms.txt")
[[ -n "$vm_address" ]] || { echo "no VM in $lab_state/vms.txt" >&2; exit 2; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
release="$here/target/x86_64-unknown-linux-musl/release"
[[ -x "$release/ostyr-agent-enrol" && -x "$release/examples/channel_server" ]] || { echo "build the binaries first" >&2; exit 2; }
target="$vm_user@$vm_address"
scp "${ssh_options[@]}" "$release/ostyr-agent-enrol" "$release/examples/channel_server" "$target:/tmp/"
ssh "${ssh_options[@]}" "$target" "ROUNDS=${ROUNDS:-30} bash -s" <<'REMOTE'
set -euo pipefail
work="$(mktemp -d)"
container="agent-enrol-svc-pg-$$"
service_pid=""
channel_pid=""
cleanup() {
    [[ -z "$service_pid" ]] || kill "$service_pid" 2>/dev/null || true
    [[ -z "$channel_pid" ]] || kill "$channel_pid" 2>/dev/null || true
    sudo docker rm -f "$container" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT
cd "$work"
failures=0
check() {
    if [[ "$2" == "$3" ]]; then echo "PASS $1: $3"; else echo "FAIL $1: expected [$2] got [$3]"; failures=$((failures + 1)); fi
}
P() { sudo docker exec "$container" psql -X -q -tA -v ON_ERROR_STOP=1 -U ostyr -d ostyr "$@"; }

for number in $(seq 1 40); do sudo ip addr add "10.99.0.$number/32" dev lo 2>/dev/null || true; done
sudo ip addr add 10.99.0.100/32 dev lo 2>/dev/null || true
for number in 1 2 3 100; do sudo ip -6 addr add "fd00:1::$number/128" dev lo nodad 2>/dev/null || true; done
sudo ip -6 addr add fd00:2::1/128 dev lo nodad 2>/dev/null || true

mkca() { openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$1.key" -out "$1.pem" -subj "/CN=$1" -days "${2:-400}" \
    -addext basicConstraints=critical,CA:TRUE,pathlen:0 -addext keyUsage=critical,keyCertSign 2>/dev/null; }
( openssl genrsa -out rsa.key 16384 2>/dev/null; touch rsa.done ) &
mkca platform
mkca device_ca
mkca agent_ca
sign_server() {
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$1.key" -out "$1.csr" -subj "/CN=$1" 2>/dev/null
    printf 'subjectAltName=IP:127.0.0.1,IP:10.99.0.100,IP:fd00:1::100,DNS:localhost\nbasicConstraints=CA:FALSE\n' >"$1.ext"
    openssl x509 -req -in "$1.csr" -CA platform.pem -CAkey platform.key -CAcreateserial -out "$1.pem" -days 30 -extfile "$1.ext" 2>/dev/null
}
sign_server enrol_tls
sign_server channel_tls
chmod 600 *.key
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout pgserver.key -out pgserver.csr -subj /CN=localhost 2>/dev/null
printf 'subjectAltName=IP:127.0.0.1,DNS:localhost\nbasicConstraints=CA:FALSE\n' >pgserver.ext
openssl x509 -req -in pgserver.csr -CA platform.pem -CAkey platform.key -CAcreateserial -out pgserver.crt -days 2 -extfile pgserver.ext 2>/dev/null
mkdir certs
mv pgserver.key pgserver.crt certs/
chmod 755 certs
sudo chown 999:999 certs/pgserver.key
sudo chmod 600 certs/pgserver.key
sudo chmod 644 certs/pgserver.crt
printf 'labpassword' >pgpass
chmod 600 pgpass
sudo docker run -d --name "$container" -e POSTGRES_USER=ostyr -e POSTGRES_PASSWORD=labpassword -e POSTGRES_DB=ostyr -v "$work/certs:/certs:ro" \
    -p 127.0.0.1:55433:5432 postgres:16 -c ssl=on -c ssl_cert_file=/certs/pgserver.crt -c ssl_key_file=/certs/pgserver.key -c max_connections=200 >/dev/null
for attempt in $(seq 1 60); do
    if sudo docker exec "$container" pg_isready -U ostyr -d ostyr -h 127.0.0.1 >/dev/null 2>&1; then break; fi
    sleep 2
done
cat >pg.yaml <<YAML
host: 127.0.0.1
port: 55433
database: ostyr
user: ostyr
password_file: $work/pgpass
ca_file: $work/platform.pem
YAML
cat >enrol.yaml <<YAML
pg_settings: $work/pg.yaml
ca_file: $work/platform.pem
audit_log: $work/cli-audit.log
YAML
cat >service.yaml <<YAML
pg_settings: $work/pg.yaml
ca_file: $work/platform.pem
device_ca_file: $work/device_ca.pem
device_ca_key_file: $work/device_ca.key
validity_days: 365
claim_seconds: 60
YAML
head -c 32 /dev/zero | tr '\0' 'k' >store.key
chmod 600 store.key
printf 'passwordpassword\n' >compromised.txt
cat >module.yaml <<YAML
name: ostyr-agent-enrol
version: 0.0.0
listen: "[::]:8444"
settings:
  tls_certificate: $work/enrol_tls.pem
  tls_key: $work/enrol_tls.key
  accounts_store: $work/accounts.json
  audit_log: $work/audit.log
  key_file: $work/store.key
  compromised_list: $work/compromised.txt
  trusted_forwarders: 192.0.2.1
YAML
C() { timeout 60 /tmp/ostyr-agent-enrol --settings "$work/enrol.yaml" "$@"; }
timeout 900 /tmp/ostyr-agent-enrol serve "$work/module.yaml" "$work/service.yaml" >service.log 2>&1 &
service_pid=$!
for attempt in $(seq 1 60); do grep -q '"serving"\|serving' service.log && break; sleep 1; done
check "01 the service listens" "yes" "$(grep -q serving service.log && echo yes || echo no)"

URL4=https://10.99.0.100:8444/enrol/device
URL6='https://[fd00:1::100]:8444/enrol/device'
make_csr() { openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$1.key" -out "$1.csr" -subj "/CN=$1" "${@:2}" 2>/dev/null; }
body() { jq -n --arg tenant "$1" --arg code "$2" --rawfile csr "$3" '{tenant: $tenant, code: $code, csr: $csr}' >"$4"; }
post() { local url="$1" file="$2"; shift 2; curl -sS --noproxy '*' -o reply.json -w '%{http_code}' --cacert platform.pem --max-time 60 "$@" -H 'content-type: application/json' --data-binary "@$file" "$url"; }
issue() { C issue-code "${1:-acme}" | sed -n 2p; }
digest_of() { printf "sha256(convert_to('%s', 'UTF8'))" "$1"; }
row() { P -c "SELECT $1 FROM agent_enrolment_codes WHERE tenant = '$2' AND code_digest = $(digest_of "$3")"; }
code_word() { jq -r '.error.code // "none"' reply.json; }

printed="$(C issue-code acme)"
CODE1="$(sed -n 2p <<<"$printed")"
check "02 issue-code prints three lines" "3" "$(wc -l <<<"$printed" | tr -d ' ')"
check "03 line 3 is the SHA-256 of the DER of the platform CA" "$(openssl x509 -in platform.pem -outform DER | sha256sum | cut -d' ' -f1)" "$(sed -n 3p <<<"$printed")"
make_csr dev1
body acme "$CODE1" dev1.csr req1.json
check "04 a good enrolment is 200" "200" "$(post "$URL4" req1.json --interface 10.99.0.1)"
jq -r .certificate reply.json >leaf1.pem
jq -r .ca reply.json >ca_reply.pem
openssl x509 -in leaf1.pem -noout -text >leaf1.txt
AGENT="$(jq -r .agent_id reply.json)"
check "05 the agent id is android- and 32 hex" "yes" "$([[ "$AGENT" =~ ^android-[0-9a-f]{32}$ ]] && echo yes || echo no)"
check "06 exactly one URI SAN with the tenant from the code row" "URI:urn:ostyr:agent:acme:$AGENT" "$(grep -A1 'Subject Alternative Name' leaf1.txt | tail -n 1 | tr -d ' ')"
check "07 one SAN entry only" "1" "$(grep -A1 'Subject Alternative Name' leaf1.txt | tail -n 1 | tr ',' '\n' | wc -l | tr -d ' ')"
check "08 clientAuth only" "TLS Web Client Authentication" "$(grep -A1 'Extended Key Usage' leaf1.txt | tail -n 1 | sed 's/^ *//')"
check "09 CA:FALSE" "yes" "$(grep -q 'CA:FALSE' leaf1.txt && echo yes || echo no)"
check "10 the issuer is device_ca" "yes" "$(grep -q 'Issuer: CN *= *device_ca' leaf1.txt && echo yes || echo no)"
SERIAL="$(openssl x509 -in leaf1.pem -noout -serial | sed 's/serial=//' | tr 'A-F' 'a-f')"
check "11 the serial is 16 bytes and positive" "yes" "$([[ "$SERIAL" =~ ^[0-7][0-9a-f]{31}$ ]] && echo yes || echo no)"
check "12 the leaf verifies under device_ca" "yes" "$(openssl verify -CAfile device_ca.pem leaf1.pem >/dev/null 2>&1 && echo yes || echo no)"
check "13 the reply holds the platform CA" "$(openssl x509 -in platform.pem -outform DER | sha256sum)" "$(openssl x509 -in ca_reply.pem -outform DER | sha256sum)"
check "14 the spent row holds the serial and the agent id" "$SERIAL $AGENT true" "$(P -c "SELECT encode(serial, 'hex') || ' ' || agent_id || ' ' || (spent_at IS NOT NULL)::text FROM agent_enrolment_codes WHERE tenant = 'acme' AND code_digest = $(digest_of "$CODE1")" | tr '|' ' ')"
check "15 the same code a second time is enrolment_not_usable" "400 enrolment_not_usable" "$(post "$URL4" req1.json --interface 10.99.0.1) $(code_word)"
check "16 the leaf is not valid past 365 days" "yes" "$(openssl x509 -in leaf1.pem -noout -checkend $((366 * 86400)) >/dev/null && echo no || echo yes)"

cat >channel.yaml <<YAML
listen: 127.0.0.1:7443
certificate: $work/channel_tls.pem
key: $work/channel_tls.key
agent_ca: $work/agent_ca.pem
device_ca: $work/device_ca.pem
revocation_file: $work/revoked.yaml
settings_file: $work/channel-settings.yaml
audit_file: $work/channel-audit.log
events_file: $work/events.log
commands_dir: $work/commands
YAML
printf 'revoked_serials: []\n' >revoked.yaml
printf '{}\n' >channel-settings.yaml
mkdir commands
chmod 600 channel.yaml
chmod 644 revoked.yaml channel-settings.yaml
CHANNEL_SERVER_DEBUG=1 timeout 900 /tmp/channel_server channel.yaml >channel.log 2>&1 &
channel_pid=$!
for attempt in $(seq 1 30); do ss -ltn | grep -q ':7443' && break; sleep 1; done
handshake() { printf '' | timeout 20 openssl s_client -tls1_3 -connect 127.0.0.1:7443 -cert "$1" -key "$2" -CAfile platform.pem -quiet 2>&1 || true; }
handshake leaf1.pem dev1.key >hs1.txt
sleep 1
check "17 the channel server (agent_ca and device_ca) lets the enrolled phone past the identity check, on to HTTP/2" "1" "$(grep -c 'no HTTP/2 request after the handshake' channel.log || true)"
check "17b no TLS alert reached the phone" "0" "$(grep -ci 'alert' hs1.txt || true)"
check "17c no identity refusal in the server log" "0" "$(grep -ci 'refus' channel.log || true)"
printf 'subjectAltName=URI:urn:ostyr:agent:acme:pc01\nbasicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n' >pc.ext
make_csr pc
openssl x509 -req -in pc.csr -CA device_ca.pem -CAkey device_ca.key -CAcreateserial -out pc.pem -days 2 -extfile pc.ext 2>/dev/null
handshake pc.pem pc.key >hs2.txt
sleep 1
check "17d control: a device_ca leaf naming pc01 is refused by the server" "yes" "$(grep -qi 'refus\|not allowed\|identity' channel.log && echo yes || echo no)"
echo "---- channel server log after the control"
sed 's/\x1b\[[0-9;]*m//g' channel.log | grep -i 'refus\|identity\|pc01' | tail -n 3 | sed 's/^/    /'

: >codes.txt
issue_logged() { local code; code="$(issue "${1:-acme}")"; echo "$code" >>codes.txt; echo "$code"; }
spent_of() { row "(spent_at IS NOT NULL)::text" "$1" "$2"; }
claims_of() { row "claims" "$1" "$2"; }
refused_csr() {
    local name="$1" csr="$2" code
    code="$(issue_logged)"
    body acme "$code" "$csr" "$name.json"
    check "$name: 400 enrolment_not_usable" "400 enrolment_not_usable" "$(post "$URL4" "$name.json" --interface 10.99.0.1) $(code_word)"
    check "$name: nothing was spent" "false" "$(spent_of acme "$code")"
    check "$name: no certificate in the reply" "0" "$(grep -c 'BEGIN CERTIFICATE' reply.json || true)"
}
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -keyout p384.key -out p384.csr -subj /CN=x 2>/dev/null
refused_csr "18 P-384 key" p384.csr
for attempt in $(seq 1 600); do [[ -f rsa.done ]] && break; sleep 1; done
openssl req -new -key rsa.key -out rsa.csr -subj /CN=x
refused_csr "19 RSA 16384 key" rsa.csr
make_csr bad
openssl req -in bad.csr -outform DER | python3 -I -c 'import sys; d = bytearray(sys.stdin.buffer.read()); d[-1] ^= 1; sys.stdout.buffer.write(d)' >bad.der
{ echo '-----BEGIN CERTIFICATE REQUEST-----'; base64 -w64 <bad.der; echo '-----END CERTIFICATE REQUEST-----'; } >bad_sig.csr
refused_csr "20 bad signature" bad_sig.csr
make_csr two
cat two.csr two.csr >two_blocks.csr
refused_csr "21 two PEM blocks" two_blocks.csr
refused_csr "22 not PEM" /etc/hostname

make_csr hostile -addext 'subjectAltName=URI:urn:ostyr:agent:beta:pc01,DNS:evil.example' -addext basicConstraints=critical,CA:TRUE -addext 'extendedKeyUsage=serverAuth,clientAuth'
code="$(issue_logged)"
body acme "$code" hostile.csr hostile.json
check "23 a CSR asking for extra SANs and a CA is signed as an ordinary phone leaf" "200" "$(post "$URL4" hostile.json --interface 10.99.0.1)"
jq -r .certificate reply.json | openssl x509 -noout -text >hostile.txt
check "23b one URI SAN, tenant acme, no beta, no pc01, no DNS" "1 0 0 0" "$(grep -c 'URI:urn:ostyr:agent:acme:android-' hostile.txt | tr -d '\n') $(grep -c 'beta' hostile.txt | tr -d '\n') $(grep -c 'pc01' hostile.txt | tr -d '\n') $(grep -c 'DNS:' hostile.txt | tr -d '\n')"
check "23c CA:FALSE and clientAuth only" "yes" "$(grep -q 'CA:FALSE' hostile.txt && ! grep -q 'Server Authentication' hostile.txt && echo yes || echo no)"

code="$(issue_logged)"
jq -n --arg tenant acme --arg code "$code" --rawfile csr <(head -c 1048576 /dev/zero | tr '\0' A) '{tenant: $tenant, code: $code, csr: $csr}' >huge.json
check "24 a 1 MiB body is refused before the handler" "413" "$(post "$URL4" huge.json --interface 10.99.0.1)"
check "24b the code was not even claimed" "0" "$(claims_of acme "$code")"

code="$(issue_logged)"
body acme "$code" dev1.csr replay.json
make_csr dev2
body acme "$code" dev2.csr replay2.json
check "25 first use" "200" "$(post "$URL4" replay.json --interface 10.99.0.1)"
check "25b replay with another key" "400 enrolment_not_usable" "$(post "$URL4" replay2.json --interface 10.99.0.1) $(code_word)"
code="$(issue_logged)"
body acme "$code" dev1.csr expired.json
P -c "UPDATE agent_enrolment_codes SET expires_at = now() - interval '1 second' WHERE tenant = 'acme' AND code_digest = $(digest_of "$code")"
check "26 an expired code" "400 enrolment_not_usable" "$(post "$URL4" expired.json --interface 10.99.0.1) $(code_word)"
code="$(issue_logged beta)"
body acme "$code" dev1.csr other.json
check "27 a code of another tenant" "400 enrolment_not_usable" "$(post "$URL4" other.json --interface 10.99.0.1) $(code_word)"
check "27b the other tenant's row was not even claimed" "0" "$(claims_of beta "$code")"
before="$(P -c "SELECT coalesce(sum(claims), 0) FROM agent_enrolment_codes")"
good="$(issue_logged)"
for bad in "-${good:1}" "$(tr 'a-f' 'A-F' <<<"${good}Z")" "${good:1}" "${good}0" ""; do
    body acme "$bad" dev1.csr grammar.json
    check "28 code [$bad] is refused" "400 enrolment_not_usable" "$(post "$URL4" grammar.json --interface 10.99.0.1) $(code_word)"
done
body "a.b" "$good" dev1.csr grammar.json
check "28b a tenant with a dot is refused" "400 enrolment_not_usable" "$(post "$URL4" grammar.json --interface 10.99.0.1) $(code_word)"
check "28c no grammar refusal claimed anything" "$before" "$(P -c "SELECT coalesce(sum(claims), 0) FROM agent_enrolment_codes")"

wins=0
for round in $(seq 1 "$ROUNDS"); do
    code="$(issue_logged)"
    body acme "$code" dev1.csr race_a.json
    body acme "$code" dev2.csr race_b.json
    curl -sS --noproxy '*' -o race_a.out -w '%{http_code}' --cacert platform.pem --interface 10.99.0.2 -H 'content-type: application/json' --data-binary @race_a.json "$URL4" >race_a.status &
    pid_a=$!
    curl -sS --noproxy '*' -o race_b.out -w '%{http_code}' --cacert platform.pem --interface 10.99.0.3 -H 'content-type: application/json' --data-binary @race_b.json "$URL4" >race_b.status &
    pid_b=$!
    wait "$pid_a" "$pid_b"
    [[ "$(cat race_a.status race_b.status | grep -o 200 | wc -l | tr -d ' ')" == "1" ]] && wins=$((wins + 1))
done
check "29 $ROUNDS races of one code from two sources: exactly one 200 each" "$ROUNDS" "$wins"

PENDING=()
lock_table() { P -c "LOCK TABLE agent_enrolment_codes IN ACCESS EXCLUSIVE MODE; SELECT pg_sleep($1)" >/dev/null & PENDING+=($!); }
finish_pending() { wait "${PENDING[@]}"; PENDING=(); }
async_post() {
    local out="$1" url="$2" file="$3" source="$4"
    curl -sS --noproxy '*' -o "$out.body" -w '%{http_code}' --cacert platform.pem --max-time 60 --interface "$source" \
        -H 'content-type: application/json' --data-binary "@$file" "$url" >"$out.status" &
    PENDING+=($!)
}
code_a="$(issue_logged)"; code_b="$(issue_logged)"; code_c="$(issue_logged)"
body acme "$code_a" dev1.csr s_a.json; body acme "$code_b" dev2.csr s_b.json; body acme "$code_c" dev1.csr s_c.json
lock_table 14
sleep 2
async_post s_a "$URL6" s_a.json fd00:1::1
sleep 2
check "30 a second claim from the same IPv6 /64 while one is in flight" "503" "$(post "$URL6" s_b.json --interface fd00:1::2)"
check "30b it is the fixed unavailable word" "enrolment_unavailable" "$(code_word)"
async_post s_c "$URL6" s_c.json fd00:2::1
finish_pending
check "30c the first claim of the /64 and a claim of another /64 both completed" "200 200" "$(cat s_a.status) $(cat s_c.status)"
check "30d the refused request touched nothing" "0 false" "$(claims_of acme "$code_b") $(spent_of acme "$code_b")"

codes=()
for number in 1 2 3 4 5 6 7 8 9; do codes+=("$(issue_logged)"); body acme "${codes[$((number - 1))]}" dev1.csr "g_$number.json"; done
lock_table 14
sleep 2
for number in 1 2 3 4 5 6 7 8; do async_post "g_$number" "$URL4" "g_$number.json" "10.99.0.$((number + 10))"; done
sleep 3
check "31 the ninth source finds all 8 permits taken" "503 enrolment_unavailable" "$(post "$URL4" g_9.json --interface 10.99.0.19) $(code_word)"
finish_pending
echo "---- 31 statuses: $(for f in g_{1..8}.status; do cat "$f"; echo -n ' '; done)"
grep -c '"which":"claim' service.log | sed 's/^/---- limit warnings in the service log: /'
check "31b the eight in flight claims all completed" "8" "$(cat g_{1..8}.status | grep -o 200 | wc -l | tr -d ' ')"
check "31c the refused ninth was not claimed and works afterwards" "0 200" "$(claims_of acme "${codes[8]}") $(post "$URL4" g_9.json --interface 10.99.0.19)"

AUDITS_BEFORE="$(grep -c '"action":"enrol.device"' audit.log)"
CLI_BEFORE="$(wc -l <cli-audit.log | tr -d ' ')"
for number in 1 2 3 4 5 6 7 8; do body acme "$(issue_logged)" dev1.csr "c_$number.json"; done
for number in 1 2 3 4 5 6 7 8; do async_post "c_$number" "$URL4" "c_$number.json" "10.99.0.$((number + 20))"; done
for number in 1 2 3 4 5 6 7 8; do C issue-code acme | sed -n 2p >>codes_cli.txt; done
finish_pending
check "32 eight enrolments answered while eight more codes were issued" "8" "$(cat c_{1..8}.status | grep -o 200 | wc -l | tr -d ' ')"
check "32b the CLI audit holds one record per issue" "16" "$(( $(wc -l <cli-audit.log | tr -d ' ') - CLI_BEFORE ))"
check "32c the service audit gained exactly 8 enrol.device records" "8" "$(( $(grep -c '"action":"enrol.device"' audit.log) - AUDITS_BEFORE ))"
check "32d both logs are valid JSON lines" "0" "$(jq -e . audit.log cli-audit.log >/dev/null 2>&1; echo $?)"

: >leaks.txt
for secret in $(cat codes.txt codes_cli.txt) "$CODE1"; do
    for file in service.log audit.log cli-audit.log; do grep -c -F "$secret" "$file" || true; done >>leaks.txt
    P -c "SELECT count(*) FROM agent_enrolment_codes t WHERE t::text LIKE '%$secret%'" >>leaks.txt
done
for csr in dev1 dev2 hostile bad two p384; do
    for file in service.log audit.log cli-audit.log; do grep -c -F "$(sed -n 2p "$csr.csr")" "$file" || true; done >>leaks.txt
done
check "33 no code, no table row text and no CSR line in the service log or either audit log" "0" "$(sort -u leaks.txt | tr '\n' ' ' | sed 's/ $//')"
check "33b the audit holds the minted identity" "yes" "$(grep -q "$AGENT" audit.log && echo yes || echo no)"
check "33c the CSR refusals are audited with the fixed reason" "yes" "$(grep -q csr_refused audit.log && echo yes || echo no)"

reload_count() { grep -c config.reload audit.log || true; }
before="$(reload_count)"
sed -i 's/validity_days: 365/validity_days: 100/' service.yaml
for attempt in $(seq 1 100); do [[ "$(reload_count)" -gt "$before" ]] && break; sleep 0.2; done
check "34 the edit of validity_days is applied live and audited" "1" "$(( $(reload_count) - before ))"
code="$(issue_logged)"
body acme "$code" dev1.csr live.json
check "34b the next leaf is issued" "200" "$(post "$URL4" live.json --interface 10.99.0.1)"
jq -r .certificate reply.json >live.pem
check "34c valid at 99 days and not at 101" "yes yes" "$(openssl x509 -in live.pem -noout -checkend $((99 * 86400)) >/dev/null && echo yes || echo no) $(openssl x509 -in live.pem -noout -checkend $((101 * 86400)) >/dev/null && echo no || echo yes)"
before="$(reload_count)"
sed -i 's/validity_days: 100/validity_days: 0/' service.yaml
for attempt in $(seq 1 100); do [[ "$(reload_count)" -gt "$before" ]] && break; sleep 0.2; done
check "35 an invalid edit is refused and audited" "yes" "$(grep config.reload audit.log | tail -n 1 | grep -qi 'failure\|refused' && echo yes || echo no)"
code="$(issue_logged)"
body acme "$code" dev1.csr live2.json
check "35b the old settings stay in force" "200" "$(post "$URL4" live2.json --interface 10.99.0.1)"
check "35c the old 100 days still apply" "yes" "$(jq -r .certificate reply.json | openssl x509 -noout -checkend $((101 * 86400)) >/dev/null && echo no || echo yes)"
sed -i 's/validity_days: 0/validity_days: 100/; s#device_ca_file: .*#device_ca_file: /tmp/other.pem#' service.yaml
before="$(reload_count)"
kill -HUP "$service_pid"
for attempt in $(seq 1 100); do [[ "$(reload_count)" -gt "$before" ]] && break; sleep 0.2; done
check "36 a changed start-only key is refused on SIGHUP" "yes" "$(grep config.reload audit.log | tail -n 1 | grep -qi 'failure\|refused' && echo yes || echo no)"
sed -i "s#device_ca_file: .*#device_ca_file: $work/device_ca.pem#" service.yaml

echo "failures=$failures"
exit "$failures"
REMOTE
