#!/usr/bin/env bash
# Usage: crates/agent-enrol/tests/live-audit-lock.sh <lab-state-dir>   (env: PREFIX_CLI=<file> builds with that file as src/cli.rs, the pre-fix binary; COUNTS="8 64")
# F012 live proof on an ubuntu-docker lab: N concurrent issue-code runs against one audit file and one PostgreSQL 16 container with TLS, then core-audit's verifier.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
lab_state="${1:?usage: live-audit-lock.sh <lab-state-dir>}"
read -r _ vm_user vm_address < <(awk 'NR == 1' "$lab_state/vms.txt")
[[ -n "$vm_address" ]] || { echo "no VM in $lab_state/vms.txt" >&2; exit 2; }
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
crate="$here/crates/agent-enrol"
release="$here/target/x86_64-unknown-linux-musl/release"

backup="$(mktemp -d "$here/target/agent-enrol-lock.XXXXXX")"
cp "$crate/src/cli.rs" "$backup/cli.rs"
restore() { cp "$backup/cli.rs" "$crate/src/cli.rs"; rm -rf "$backup"; }
trap restore EXIT
if [[ -n "${PREFIX_CLI:-}" ]]; then cp "$PREFIX_CLI" "$crate/src/cli.rs"; fi
(cd "$here" && PATH="$HOME/.cargo/bin:$PATH" cargo build --release --target x86_64-unknown-linux-musl -p agent-enrol --bin ostyr-agent-enrol \
    && PATH="$HOME/.cargo/bin:$PATH" cargo build --release --target x86_64-unknown-linux-musl -p core-audit --example audit_tool)
[[ -x "$release/ostyr-agent-enrol" && -x "$release/examples/audit_tool" ]] || { echo "the binaries did not build" >&2; exit 2; }

target="$vm_user@$vm_address"
scp "${ssh_options[@]}" "$release/ostyr-agent-enrol" "$release/examples/audit_tool" "$target:/tmp/"
ssh "${ssh_options[@]}" "$target" "COUNTS='${COUNTS:-8 64}' bash -s" <<'REMOTE'
set -euo pipefail
work="$(mktemp -d)"
container="agent-enrol-lock-$$"
cleanup() { sudo docker rm -f "$container" >/dev/null 2>&1 || true; rm -rf "$work"; }
trap cleanup EXIT
cd "$work"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem -subj /CN=lab-ca -days 2 -addext basicConstraints=critical,CA:TRUE 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout server.key -out server.csr -subj /CN=localhost 2>/dev/null
printf 'subjectAltName=IP:127.0.0.1,DNS:localhost\nbasicConstraints=CA:FALSE\n' >server.ext
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out server.crt -days 2 -extfile server.ext 2>/dev/null
mkdir certs
mv server.key server.crt certs/
chmod 755 certs
sudo chown 999:999 certs/server.key
sudo chmod 600 certs/server.key
sudo chmod 644 certs/server.crt
printf 'labpassword' >password
chmod 600 password
sudo docker run -d --name "$container" -e POSTGRES_USER=ostyr -e POSTGRES_PASSWORD=labpassword -e POSTGRES_DB=ostyr -v "$work/certs:/certs:ro" -p 127.0.0.1:55432:5432 \
    postgres:16 -c ssl=on -c ssl_cert_file=/certs/server.crt -c ssl_key_file=/certs/server.key -c max_connections=200 >/dev/null
for attempt in $(seq 1 60); do
    if sudo docker exec "$container" pg_isready -U ostyr -d ostyr -h 127.0.0.1 >/dev/null 2>&1; then break; fi
    sleep 2
done
cat >pg.yaml <<YAML
host: 127.0.0.1
port: 55432
database: ostyr
user: ostyr
password_file: $work/password
ca_file: $work/ca.pem
YAML
cat >enrol.yaml <<YAML
pg_settings: $work/pg.yaml
ca_file: $work/ca.pem
audit_log: $work/audit.log
YAML
/tmp/ostyr-agent-enrol --settings enrol.yaml issue-code warm >/dev/null
rm -f audit.log
for count in $COUNTS; do
    rm -f audit.log out.* err.* rc.*
    for n in $(seq 1 "$count"); do
        ( timeout 120 /tmp/ostyr-agent-enrol --settings enrol.yaml issue-code "t$n" >"out.$n" 2>"err.$n"; echo $? >"rc.$n" ) &
    done
    wait
    ok=$({ grep -lx 0 rc.* || true; } | wc -l)
    busy=$({ grep -l 'audit log is busy' err.* || true; } | wc -l)
    other=$(( count - ok - busy ))
    printed=$(cat out.* | wc -l)
    records=$(wc -l <audit.log)
    zero=$({ grep -c '"previous_hash":"0*"' audit.log || true; })
    if /tmp/audit_tool verify audit.log >verify.txt 2>&1; then verdict="chain verifies"; else verdict="chain BROKEN: $(cat verify.txt)"; fi
    echo "RESULT n=$count successes=$ok busy=$busy other=$other printed_lines=$printed records=$records genesis_previous=$zero $verdict"
done
REMOTE
