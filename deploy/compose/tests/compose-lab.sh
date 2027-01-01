#!/usr/bin/env bash
# Usage: deploy/compose/tests/compose-lab.sh <task-id>
# Build the agent first: cargo build --release --target x86_64-unknown-linux-musl -p agent-channel --example channel_agent
# Live proof inside a booted ubuntu-docker lab (LAB_PROFILE=ubuntu-docker lab/up.sh <task-id>), never on the host: the image holds Docker, the compose
# plugin and openssl (the daemon is restarted to read the proxy drop-in cloud-init writes after it started); on another profile they are installed from the Ubuntu archive through the lab proxy. Needs target/deploy-compose/image and target/deploy-compose/host from deploy/compose/build.sh.
set -euo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_DIR="$(dirname "$TESTS_DIR")"
REPO_DIR="$(dirname "$(dirname "$COMPOSE_DIR")")"
readonly TESTS_DIR COMPOSE_DIR REPO_DIR
readonly IMAGE_DIR="$REPO_DIR/target/deploy-compose/image"
readonly HOST_BIN_DIR="$REPO_DIR/target/deploy-compose/host"
readonly READY_ATTEMPTS=90
readonly API_PORT=8443
readonly BREAK_GLASS_API_PORT=18443
readonly RELAY_PORT=7443
readonly NATS_PORT=4222
readonly NATS_BOX_IMAGE="natsio/nats-box:0.19.7@sha256:ffce8bd103383f179f8c7f11cf645726acf5d17280706c530c3b342dbe16334c"
readonly AGENT_BINARY="$REPO_DIR/target/x86_64-unknown-linux-musl/release/examples/channel_agent"
readonly VM_AGENT_BINARY=/srv/ostyr-lab/channel_agent
readonly VM_AGENT_DIR=/srv/ostyr-lab/agent-proof
readonly LOG_ATTEMPTS=30
PG_IMAGE="$(sed -n 's/^    image: \(postgres:.*\)$/\1/p' "$COMPOSE_DIR/compose.yaml")"
readonly PG_IMAGE
readonly VM_WORK_DIR=/srv/ostyr-lab
readonly VM_HOST_BIN_DIR=/srv/target/deploy-compose/host
readonly LOCK_PROOF_WAIT_SECONDS=3
readonly LAB_USER_COUNT=7
readonly LAB_ENROLLED_COUNT=6
readonly PUBLIC_HOST=lab.example
readonly RATE_PAUSE_SECONDS=61

task_id="${1:?usage: compose-lab.sh <task-id>}"
lab_state="$REPO_DIR/lab/state/$task_id"
read -r _ vm_user vm_address < <(grep -m 1 -- "^${COMPOSE_LAB_VM:-}" "$lab_state/vms.txt")
failures=0

ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)

remote_bare() {
    ssh -n "${ssh_options[@]}" "$vm_user@$vm_address" "$@"
}

remote() {
    remote_bare "cd $VM_WORK_DIR && $*"
}

remote_stdin() {
    ssh "${ssh_options[@]}" "$vm_user@$vm_address" "cd $VM_WORK_DIR && $*"
}

expect() {
    local description="$1"
    shift
    if "$@"; then
        printf 'ok   %s\n' "$description"
    else
        printf 'FAIL %s\n' "$description"
        failures=$((failures + 1))
    fi
}

absent() {
    ! "$@"
}

compose() {
    remote "cd compose && sudo docker compose --profile passkey $*"
}

wait_ready_through_waf() {
    remote "for attempt in \$(seq 1 $READY_ATTEMPTS); do sudo curl --silent --fail --noproxy '*' --cacert compose/secrets/ca.crt --resolve $PUBLIC_HOST:$API_PORT:127.0.0.1 https://$PUBLIC_HOST:$API_PORT/health && exit 0; sleep 2; done; exit 1"
}

wait_ready() {
    remote "for attempt in \$(seq 1 $READY_ATTEMPTS); do sudo curl --silent --fail --cacert compose/secrets/ca.crt https://localhost:$BREAK_GLASS_API_PORT/health && exit 0; sleep 2; done; exit 1"
}

wait_zitadel_healthy() {
    remote "cd compose && for attempt in \$(seq 1 $READY_ATTEMPTS); do [ \"\$(sudo docker compose --profile passkey ps --format '{{.Health}}' zitadel)\" = healthy ] && exit 0; sleep 2; done; exit 1"
}

copy_into_vm() {
    tar -C "$1" "${@:3}" -cf - . | remote_stdin "sudo tar -C $2 -xf -"
}

remote_bare "sudo mkdir -p $VM_WORK_DIR && sudo chown root:root $VM_WORK_DIR && sudo chmod 0755 $VM_WORK_DIR"
remote "if [ -d compose ]; then cd compose && sudo docker compose --profile '*' down -v; fi"
remote "sudo rm -rf compose image && sudo mkdir -p compose image"
copy_into_vm "$COMPOSE_DIR" compose --exclude=secrets
remote "sudo chown -R root:root compose && sudo chmod -R go-w compose"
copy_into_vm "$IMAGE_DIR" image
remote "command -v docker >/dev/null && command -v openssl >/dev/null && docker compose version >/dev/null 2>&1 && command -v age >/dev/null || sudo DEBIAN_FRONTEND=noninteractive apt-get install -y docker.io docker-compose-v2 openssl age" >/dev/null
remote "sudo systemctl daemon-reload && sudo systemctl restart docker" >/dev/null
remote "cd image && sudo docker build -t ostyr-platform:local ."
remote "cd image && sudo docker build --build-arg http_proxy=\$http_proxy --build-arg https_proxy=\$https_proxy -t ostyr-zitadel-init:local zitadel-init"
remote "cd image && sudo docker build --build-arg http_proxy=\$http_proxy --build-arg https_proxy=\$https_proxy -t ostyr-waf:local waf"
remote "sudo chmod -R go-rwx image/crowdsec"
remote "cd image && sudo docker build --build-arg http_proxy=\$http_proxy --build-arg https_proxy=\$https_proxy -t ostyr-crowdsec:local crowdsec"

expect "init.sh refuses a name starting with a dash before writing" absent remote "cd compose && sudo ./init.sh -x"
expect "init.sh refuses a name with a space before writing" absent remote "cd compose && sudo ./init.sh 'a b'"
expect "init.sh refuses the name ." absent remote "cd compose && sudo ./init.sh ."
expect "init.sh refuses the name x.-" absent remote "cd compose && sudo ./init.sh x.-"
expect "init.sh refuses an accented name under a UTF-8 locale" absent remote "cd compose && sudo env LANG=en_US.UTF-8 LC_ALL=en_US.UTF-8 ./init.sh 'é.example'"
expect "init.sh refuses a fullwidth name under a UTF-8 locale" absent remote "cd compose && sudo env LANG=en_US.UTF-8 LC_ALL=en_US.UTF-8 ./init.sh 'ａ.example'"
expect "init.sh refuses the name ß.x under a UTF-8 locale" absent remote "cd compose && sudo env LANG=en_US.UTF-8 LC_ALL=en_US.UTF-8 ./init.sh 'ß.x'"
expect "init.sh refuses an address with an octet above 255" absent remote "cd compose && sudo ./init.sh 999.1.1.1"
expect "no secrets directory exists after a refusal" absent remote "test -e compose/secrets"
remote "cd compose && sudo ./init.sh lab.example"
remote "cd compose && sudo find secrets -type f -exec sha256sum {} + | sort >/tmp/secrets-before && sudo ./init.sh lab.example >/dev/null \
    && sudo find secrets -type f -exec sha256sum {} + | sort >/tmp/secrets-after"
expect "a second init.sh changes no file" remote "cmp /tmp/secrets-before /tmp/secrets-after"
remote "cd compose && sudo mv secrets/api_tls.crt /tmp/api_tls.crt.keep"
expect "init.sh refuses a partial TLS set naming the file" remote "cd compose && sudo ./init.sh lab.example 2>&1 | grep -q 'missing: api_tls.crt'"
remote "cd compose && sudo mv /tmp/api_tls.crt.keep secrets/api_tls.crt"
long_label="$(printf 'a%.0s' $(seq 1 63))"
long_name="$long_label.$long_label.$long_label.${long_label:0:61}"
remote "sudo rm -rf longname && sudo mkdir longname && sudo cp compose/init.sh longname/ && cd longname && sudo ./init.sh $long_name"
expect "a 253-character name verifies and sits in the SAN" remote "cd longname && sudo openssl verify -CAfile secrets/ca.crt secrets/api_tls.crt && sudo openssl x509 -in secrets/api_tls.crt -noout -ext subjectAltName | grep -q $long_name"
remote "sudo rm -rf killed && sudo mkdir killed && sudo cp compose/init.sh killed/ && cd killed && sudo timeout -s TERM 0.3 ./init.sh kill.example; true"
expect "a killed init.sh leaves no scratch directory" absent remote "sudo find killed/secrets -name '.tls.*' | grep -q ."
remote "cd killed && sudo rm -rf secrets && sudo ./init.sh kill.example && sudo openssl verify -CAfile secrets/ca.crt secrets/api_tls.crt"
for odd_name in 1.2.3 127.1 0x7f.1.1.1 1.2.3.4.5; do
    expect "init.sh refuses the all-numeric name $odd_name" absent remote "cd compose && sudo ./init.sh $odd_name"
done
remote "sudo rm -rf plant && sudo mkdir -m 0700 -p plant/secrets && sudo cp compose/init.sh plant/ && cd plant && sudo ln -s /tmp/leak-store secrets/store.key"
expect "init.sh refuses a dangling symlink at store.key" absent remote "cd plant && sudo ./init.sh plant.example"
expect "no key was written through the symlink" absent remote "test -e /tmp/leak-store"
remote "cd plant && sudo rm -rf secrets && sudo mkdir -m 0700 secrets && sudo ln -s /nowhere secrets/api_tls.crt"
expect "init.sh refuses a dangling symlink at a TLS name" absent remote "cd plant && sudo ./init.sh plant.example"
expect "no TLS file was published next to the planted link" absent remote "cd plant && sudo test -e secrets/ca.crt"
remote "cd plant && sudo rm -rf secrets && sudo ./init.sh plant.example && sudo truncate -s 5 secrets/store.key"
expect "init.sh refuses a short secret naming the file" remote "cd plant && ! sudo ./init.sh plant.example 2>&1 | grep -q 'secrets ready' && sudo ./init.sh plant.example 2>&1 | grep -q 'store.key is not 32 bytes'"
remote "cd plant && sudo rm -rf secrets && sudo mkdir -m 0700 secrets && sudo ln -s /root secrets2 && sudo mv secrets secrets.real && sudo ln -s secrets.real secrets"
expect "init.sh refuses a secrets directory that is a symlink" absent remote "cd plant && sudo ./init.sh plant.example"
remote "cd plant && sudo rm -rf secrets secrets.real secrets2 && sudo mkdir -m 0700 secrets && sudo chown 1000 secrets"
expect "init.sh refuses a secrets directory owned by uid 1000" absent remote "cd plant && sudo ./init.sh plant.example"
expect "a second concurrent init.sh is refused by the lock and the first finishes a full set" remote "sudo env INIT_LOCK_WAIT_SECONDS=$LOCK_PROOF_WAIT_SECONDS compose/tests/lock-proof.sh compose/init.sh"
remote "sudo rm -rf plant && sudo mkdir -m 0700 -p plant/secrets && sudo cp compose/init.sh plant/ && cd plant && sudo ./init.sh plant.example && sudo chmod 0644 secrets/store.key"
expect "init.sh refuses a secret with mode 0644 naming the file" remote "cd plant && sudo ./init.sh plant.example 2>&1 | grep -q 'store.key must have mode 600'"
remote "sudo rm -rf plant && sudo mkdir -m 0700 -p plant/secrets && sudo cp compose/init.sh plant/ && cd plant && sudo ./init.sh plant.example && sudo chmod 0600 secrets/playbooks_pg_password && sudo sh -c 'head -c 33 /dev/zero | base64 -w 0 | head -c 44 >secrets/playbooks_pg_password' && sudo chmod 0400 secrets/playbooks_pg_password"
expect "init.sh refuses a password copy with other bytes naming it" remote "cd plant && ! sudo ./init.sh plant.example 2>&1 | grep -q 'secrets ready' && sudo ./init.sh plant.example 2>&1 | grep -q 'playbooks_pg_password differs from pg_service_password'"
remote "sudo rm -rf plant && sudo mkdir -m 0700 -p plant/secrets && sudo cp compose/init.sh plant/ && sudo chmod 0777 plant"
expect "init.sh refuses a world-writable parent of secrets" absent remote "cd plant && sudo ./init.sh plant.example"
remote "sudo rm -rf plant && sudo mkdir -p plant/inner/compose && sudo cp compose/init.sh plant/inner/compose/ && sudo chown 1000 plant/inner"
expect "init.sh refuses an ancestor owned by uid 1000" absent remote "cd plant/inner/compose && sudo ./init.sh plant.example"
remote "sudo chown root plant/inner && sudo chmod 0775 plant/inner"
expect "init.sh refuses a group-writable ancestor" absent remote "cd plant/inner/compose && sudo ./init.sh plant.example"
remote "sudo rm -rf /tmp/*ostyr-nl && sudo mkdir -p \"/tmp/\$(printf '\\nostyr-nl')/compose\" && sudo chown 1000 \"/tmp/\$(printf '\\nostyr-nl')\" && sudo cp compose/init.sh \"/tmp/\$(printf '\\nostyr-nl')/compose/\""
expect "init.sh refuses a user-owned ancestor with a newline in its name" absent remote "cd \"/tmp/\$(printf '\\nostyr-nl')/compose\" && sudo ./init.sh plant.example"
expect "no secrets directory was created under the newline path" absent remote "sudo test -e \"/tmp/\$(printf '\\nostyr-nl')/compose/secrets\""
remote "sudo rm -rf plant && sudo mkdir -m 0700 -p plant/secrets && sudo cp compose/init.sh plant/ && sudo mkfifo plant/secrets/.lock"
expect "init.sh refuses a FIFO as the lock file without hanging" absent remote "cd plant && sudo timeout 20 ./init.sh plant.example"
remote "sudo rm -rf plant && sudo mkdir -m 0700 -p plant/secrets && sudo cp compose/init.sh plant/ && sudo ln -s /tmp/lock-leak plant/secrets/.lock"
expect "init.sh refuses a symlink as the lock file" absent remote "cd plant && sudo ./init.sh plant.example"
expect "nothing was created through the lock symlink" absent remote "test -e /tmp/lock-leak"
remote "sudo rm -rf plant && sudo mkdir -p plant/secrets && sudo cp compose/init.sh plant/ && sudo chmod 0777 plant/secrets"
expect "init.sh refuses a secrets directory open to others" absent remote "cd plant && sudo ./init.sh plant.example"
remote "sudo rm -rf plant && sudo mkdir -m 0700 -p plant/secrets && sudo cp compose/init.sh plant/ && cd plant && sudo ./init.sh plant.example && sudo cp secrets/clickhouse_users /tmp/users-good"
remote "cd plant && sudo sed 's|^    </users>\$|        <evil><networks><ip>::/0</ip></networks><grants><query>GRANT SELECT ON ostyr.*</query></grants></evil>\n&|' /tmp/users-good | sudo tee secrets/clickhouse_users >/dev/null"
expect "init.sh refuses a users file with a one-line extra user, by name" remote "cd plant && sudo grep -q evil secrets/clickhouse_users && ! sudo ./init.sh plant.example 2>&1 | grep -q 'secrets ready' && sudo ./init.sh plant.example 2>&1 | grep -q 'clickhouse_users is not the file init.sh renders'"
remote "cd plant && sudo sed 's|GRANT INSERT ON ostyr.metric_samples|GRANT INSERT, SELECT ON ostyr.metric_samples|' /tmp/users-good | sudo tee secrets/clickhouse_users >/dev/null"
expect "init.sh refuses the cycle 1 metrics SELECT grant, by name" remote "cd plant && sudo grep -q 'INSERT, SELECT ON ostyr.metric_samples' secrets/clickhouse_users && sudo ./init.sh plant.example 2>&1 | grep -q 'clickhouse_users is not the file init.sh renders'"
remote "cd plant && sudo cp /tmp/users-good secrets/clickhouse_users"
expect "init.sh accepts the file it rendered" remote "cd plant && sudo ./init.sh plant.example 2>&1 | grep -q 'secrets ready'"
expect "the installed certificates verify against the CA" remote "cd compose && sudo openssl verify -CAfile secrets/ca.crt secrets/pg_server.crt secrets/api_tls.crt"
remote "cd compose && sudo find secrets -exec stat -c '%a %u %n' {} +"

remote "sudo install -d -m 0755 /srv/target /srv/target/deploy-compose $VM_HOST_BIN_DIR"
copy_into_vm "$HOST_BIN_DIR" "$VM_HOST_BIN_DIR"
remote "sudo chown -R root:root /srv/target && sudo chmod -R go-w /srv/target"
remote "cd compose && sudo cp build.sh /tmp/build.sh.keep && printf '#!/bin/sh\nexit 0\n' | sudo tee build.sh >/dev/null"
remote "cd compose && sudo sed -i 's/^    min_free_bytes: .*/    min_free_bytes: 4294967296/' config/stack-watch.yaml"
install_output="$(remote "cd compose && sudo ./install.sh $PUBLIC_HOST --small-disk" 2>&1 || true)"
remote "cd compose && sudo cp /tmp/build.sh.keep build.sh"
printf '%s\n' "$install_output" | sed 's|^admin_enrolment_link: .*|admin_enrolment_link: <not shown>|'
expect "install.sh brought the stack up, created the administrator and printed one enrolment link on 9445 (the image build step was a stub: the lab built the images)" \
    test "$(grep -c -x -e 'install: done' <<<"$install_output")/$(grep -c -E "^admin_enrolment_link: https://$PUBLIC_HOST:9445/enrol#default\.[A-Za-z0-9_-]{43}\$" <<<"$install_output")" = "1/1"
expect "install.sh left the stack watch enabled, active and running the installed command, and said that no webhook is set" \
    test "$(remote "systemctl is-enabled ostyr-stack-watch.timer; systemctl is-active ostyr-stack-watch.timer; sudo grep -c '^ExecStart=/usr/local/bin/ostyr-stack-watch $VM_WORK_DIR/compose/' /etc/systemd/system/ostyr-stack-watch.service" | tr '\n' ' ')$(grep -c -x -F 'stack-watch: running, but no webhook is set: nobody is told (see README, Discord alerts)' <<<"$install_output")" = "enabled active 1 1"
expect "install.sh without a terminal says last that there is no backup, and the timer of the feeds is on" \
    test "$(tail -n 1 <<<"$install_output")/$(remote "systemctl is-enabled ostyr-feeds.timer")" = "install: NO BACKUP: run sudo ./backup.sh --install from a terminal/enabled"
remote "sudo systemctl disable --now ostyr-feeds.timer; sudo systemctl stop ostyr-feeds.service" >/dev/null 2>&1
expect "the API answers /health over TLS on the loopback break-glass port" wait_ready
expect "the API answers /health over TLS through the WAF under the public name" wait_ready_through_waf
compose "ps"

remote "cd compose && sudo install -d -m 0700 -o 65532 -g 65532 secrets/admin-work"
trap 'remote "cd compose && sudo rm -rf secrets/admin-work/keys" >/dev/null 2>&1 || true' EXIT
lab_users_output="$(remote "cd compose && sudo docker compose --profile passkey run --rm -T --no-deps -v \$PWD/tests/zitadel-users.sh:/etc/ostyr-zitadel-init/users.sh:ro zitadeladmin /bin/sh /etc/ostyr-zitadel-init/users.sh </dev/null" | tail -n 1)"
expect "the machine key created $LAB_USER_COUNT test humans (one per role, a second analyst for the web sign-in, an inactive one and one that never enrols), each with no password and no TOTP" test "$lab_users_output" = "lab users created: $LAB_USER_COUNT"
remote "python3 -I -c 'import cryptography' 2>/dev/null || sudo DEBIAN_FRONTEND=noninteractive apt-get install -y python3-cryptography" >/dev/null
lab_enrol_output="$(remote "cd compose && sudo bash tests/lab-enrol.sh $PUBLIC_HOST" | tail -n 1)"
expect "ostyr-passkey-enrol issued a link for each test human but lab-nopasskey and the software authenticator redeemed it on 9445" test "$lab_enrol_output" = "enrolled $LAB_ENROLLED_COUNT"
expect "the lab inactive user was deactivated after its enrolment" test "$(remote "cd compose && sudo docker compose --profile passkey run --rm -T --no-deps -v \$PWD/tests/zitadel-users.sh:/etc/ostyr-zitadel-init/users.sh:ro zitadeladmin /bin/sh /etc/ostyr-zitadel-init/users.sh deactivate </dev/null" | tail -n 1)" = "lab user deactivated: lab-inactive"
expect "the test users file is private to root's one-shot owner and holds one line per user" test "$(remote "sudo stat -c '%a %u' compose/secrets/admin-work/lab-users")/$(remote "sudo awk 'END { print NR }' compose/secrets/admin-work/lab-users")" = "600 65532/$LAB_USER_COUNT"
login_lines="$(remote "cd compose && sudo bash tests/login-proof.sh secrets/ca.crt lab-analyst")"
printf '%s\n' "$login_lines"
expect "the analyst signs in through Zitadel and reads /alerts, /cases, /assets and /risk/entities (200)" test "$(tr '\n' ' ' <<<"$login_lines")" = "token 1 route/alerts 200 route/cases 200 route/assets 200 route/risk/entities 200 "

compose "restart"
expect "the API answers again after a restart" wait_ready
expect "Zitadel is healthy again after the restart" wait_zitadel_healthy
login_lines="$(remote "cd compose && sudo bash tests/login-proof.sh secrets/ca.crt lab-analyst")"
expect "the account and the data survive a restart (a new sign-in through Zitadel still reads the four routes)" test "$(tr '\n' ' ' <<<"$login_lines")" = "token 1 route/alerts 200 route/cases 200 route/assets 200 route/risk/entities 200 "

proof_value() {
    printf '%s\n' "$pg_proofs" | sed -n "s/^$1 //p"
}

pg_proofs="$(remote_stdin "cd compose && sudo docker compose --profile passkey exec -T postgres bash -s" <"$TESTS_DIR/pg-proofs.sh")"
printf '%s\n' "$pg_proofs"
expect "the service role is not a superuser" test "$(proof_value superuser)" = f
expect "the service role cannot create roles" test "$(proof_value createrole)" = f
expect "the service role connects over verified TLS" test "$(proof_value tls)" = t
expect "the service role owns the database" test "$(proof_value owner)" = ostyr_service
expect "COPY TO PROGRAM is refused for the service role" test "$(proof_value program)" = 1
expect "COPY TO PROGRAM ran nothing" test "$(proof_value pwned)" = absent
expect "pg_read_file of the TLS key is refused" test "$(proof_value readfile)" = 1
expect "a plain-text connection is refused by pg_hba" test "$(proof_value plain)" = 1
expect "the service role cannot reach another database" test "$(proof_value otherdb)" = 1
expect "the superuser cannot log in over the network" test "$(proof_value superlogin)" = 1

platform_container="$(remote "cd compose && sudo docker compose --profile passkey ps -q platform")"
expect "the platform image runs as user 65532" test "$(remote "sudo docker inspect --format '{{.Config.User}}' $platform_container")" = 65532:65532
expect "the platform root filesystem is read-only" test "$(remote "sudo docker inspect --format '{{.HostConfig.ReadonlyRootfs}}' $platform_container")" = true
expect "the platform drops every capability" test "$(remote "sudo docker inspect --format '{{.HostConfig.CapDrop}}' $platform_container")" = "[ALL]"
expect "the platform has no-new-privileges" test "$(remote "sudo docker inspect --format '{{.HostConfig.SecurityOpt}}' $platform_container")" = "[no-new-privileges:true]"
expect "no secret value is in the platform environment" absent remote "sudo docker inspect --format '{{.Config.Env}}' $platform_container | grep -i -e password -e BEGIN"
expect "only the WAF 8443, 9443, 9445 and 9446, the relay and the loopback break-glass 18443 and 19443 are published on the host" test "$(remote "sudo ss -ltnp | grep docker-proxy | awk '{print \$4}' | sed 's/.*://' | sort -un | xargs")" = "7443 8443 9443 9445 9446 18443 19443"
project_listing="$(remote "find compose -mindepth 1 -maxdepth 1 ! -name secrets ! -name feeds ! -name intel-feeds ! -name packages -printf '%f\\n' | sort | xargs")"
host_listing="$(find "$COMPOSE_DIR" -mindepth 1 -maxdepth 1 ! -name secrets ! -name feeds ! -name intel-feeds ! -name packages -printf '%f\n' | sort | xargs)"
expect "the lab project directory holds only the committed files plus the generated secrets, the two feeds directories and the package store" test "$project_listing" = "$host_listing"
expect "the feeds directory is a real directory owned by root with mode 755 and empty after init" test "$(remote "sudo stat -c '%F %u:%g %a' compose/feeds; sudo find compose/feeds -mindepth 1 | wc -l" | xargs)" = "directory 0:0 755 0"
expect "the package store is a real directory owned by root with mode 755 and empty after init" test "$(remote "sudo stat -c '%F %u:%g %a' compose/packages; sudo find compose/packages -mindepth 1 | wc -l" | xargs)" = "directory 0:0 755 0"
expect "no other compose file or .env is in the lab project directory" test -z "$(remote "find compose -maxdepth 1 \\( -name 'compose*.y*ml' -o -name 'docker-compose*' -o -name '.env*' \\) ! -name compose.yaml")"
parsed_config="$(remote "cd compose && sudo docker compose --profile '*' config --format json | python3 -I tests/config-check.py . tests/expected-projection.json" || true)"
printf '%s\n' "$parsed_config"
expect "the parsed configuration equals the committed projection" absent grep -q '^FAIL' <<<"$parsed_config"
expect "the parsed configuration was checked (one ok line)" test "$(grep -c '^ok' <<<"$parsed_config")" -eq 1
remote_stdin "sudo tee $VM_WORK_DIR/ecs-mapping.yaml >/dev/null" <"$REPO_DIR/crates/sigma-sql/mappings/ecs.yaml"
remote_stdin "sudo tee $VM_WORK_DIR/rbac.rs >/dev/null" <"$REPO_DIR/crates/core-auth/src/rbac.rs"
if [[ "${COMPOSE_LAB_SKIP_MUTANTS:-0}" == 1 ]]; then
    printf 'info mutants skipped (COMPOSE_LAB_SKIP_MUTANTS=1): not a full proof\n'
else
    static_mutation_output="$(remote "cd compose && sudo env STATIC_TEST_MAPPING_SOURCE=$VM_WORK_DIR/ecs-mapping.yaml STATIC_TEST_RBAC_SOURCE=$VM_WORK_DIR/rbac.rs tests/mutation-test.sh static" || true)"
    printf '%s\n' "$static_mutation_output"
    expect "every static mutant, dollar_default included, is refused by its named check in the lab" grep -q '^all mutants refused$' <<<"$static_mutation_output"
    mutation_output="$(remote "cd compose && sudo tests/mutation-test.sh parsed" || true)"
    printf '%s\n' "$mutation_output"
    expect "every mutated copy is refused by the projection diff, dash_newline and web_mount_dot included" grep -q '^all mutants refused$' <<<"$mutation_output"
fi
expect "5432 is closed from the host network" absent remote "nc -z -w 3 $vm_address 5432 || nc -z -w 3 127.0.0.1 5432"
remote "ss -ltn"

web_proofs="$(remote "cd compose && sudo bash tests/web-proof.sh secrets/ca.crt")"
printf '%s\n' "$web_proofs"
expect "the passkey sign-in page is served over TLS" test "$(printf '%s\n' "$web_proofs" | sed -n 's/^login_page //p')" = 1
expect "a passkey assertion signed by a key that is not the user's is refused through the web service (401)" test "$(printf '%s\n' "$web_proofs" | sed -n 's/^wrong_key_status //p')" = 401
expect "the passkey sign-in through the web service succeeds (200) and a password form is a 404" test "$(printf '%s\n' "$web_proofs" | sed -n 's/^login_status //p')/$(printf '%s\n' "$web_proofs" | sed -n 's/^password_post_status //p')" = "200/404"
expect "the alert list renders through the web service (200)" test "$(printf '%s\n' "$web_proofs" | sed -n 's/^alerts_status //p')" = 200
expect "plain HTTP on the web port is not served" test "$(printf '%s\n' "$web_proofs" | sed -n 's/^plain_http_status //p')" != 200
forged_body="$(remote "sudo curl --silent --cacert compose/secrets/ca.crt -H 'Forwarded: for=1.2.3.4' https://localhost:$BREAK_GLASS_API_PORT/health")"
printf 'info health with a forged Forwarded header from the host: %s\n' "$forged_body"
web_container="$(remote "cd compose && sudo docker compose --profile passkey ps -q web")"
expect "the web image runs as user 65532" test "$(remote "sudo docker inspect --format '{{.Config.User}}' $web_container")" = 65532:65532
expect "the web root filesystem is read-only" test "$(remote "sudo docker inspect --format '{{.HostConfig.ReadonlyRootfs}}' $web_container")" = true
expect "the web service drops every capability" test "$(remote "sudo docker inspect --format '{{.HostConfig.CapDrop}}' $web_container")" = "[ALL]"
expect "the web service has no-new-privileges" test "$(remote "sudo docker inspect --format '{{.HostConfig.SecurityOpt}}' $web_container")" = "[no-new-privileges:true]"
expect "no secret value is in the web environment" absent remote "sudo docker inspect --format '{{.Config.Env}}' $web_container | grep -i -e password -e BEGIN"
expect "the web service mounts exactly the three secret files" test "$(remote "sudo docker inspect --format '{{range .Mounts}}{{.Source}} {{end}}' $web_container | tr ' ' '\n' | grep '/secrets' | xargs -r -n1 basename | sort | xargs")" = "api_tls.crt api_tls.key ca.crt"
expect "the web service mounts no database or store secret" absent remote "sudo docker inspect --format '{{range .Mounts}}{{.Destination}} {{end}}' $web_container | grep -e pg_password -e pg_service -e pg_server -e store_key"
expect "the web service sits at the address the platform trusts" test "$(remote "sudo docker inspect --format '{{(index .NetworkSettings.Networks \"ostyr_default\").IPAddress}}' $web_container")" = 172.29.63.10
expect "a client on the compose network without the service password cannot open the database" absent remote "sudo docker run --rm --network ostyr_default -e PGPASSWORD=wrong -e PGSSLMODE=require $PG_IMAGE psql -h postgres -U ostyr_service -d ostyr -c 'select 1'"

query_migrations() {
    local script
    script="PGPASSWORD=\"\$(cat /run/pgtls/service_password)\" psql \"host=postgres dbname=ostyr user=ostyr_service sslmode=verify-full sslrootcert=/run/secrets/pg_ca\" -At -c \"$1\""
    remote_stdin "cd compose && sudo docker compose --profile passkey exec -T postgres bash -s" <<<"$script"
}

readonly WEB_PORT=9443
readonly WAF_CURL_DIR="$VM_WORK_DIR/waf-curl"
printf 'noproxy = "*"\nresolve = "%s:%s:127.0.0.1"\nresolve = "%s:%s:127.0.0.1"\n' "$PUBLIC_HOST" "$API_PORT" "$PUBLIC_HOST" "$WEB_PORT" | remote_stdin "sudo install -d -m 0755 $WAF_CURL_DIR && sudo tee $WAF_CURL_DIR/.curlrc >/dev/null"
waf_login_lines="$(remote "cd compose && sudo env CURL_HOME=$WAF_CURL_DIR PROOF_BASE=https://$PUBLIC_HOST:$API_PORT bash tests/login-proof.sh secrets/ca.crt lab-analyst")"
printf '%s\n' "$waf_login_lines"
expect "through the WAF on 8443 the analyst signs in and reads /alerts, /cases, /assets and /risk/entities (200)" test "$(tr '\n' ' ' <<<"$waf_login_lines")" = "token 1 route/alerts 200 route/cases 200 route/assets 200 route/risk/entities 200 "
waf_web_proofs="$(remote "cd compose && sudo env CURL_HOME=$WAF_CURL_DIR PROOF_BASE=https://$PUBLIC_HOST:$WEB_PORT bash tests/web-proof.sh secrets/ca.crt")"
printf '%s\n' "$waf_web_proofs"
expect "through the WAF on 9443 the passkey page is served, a wrong key is 401, the sign-in is 200, a password form 404, the alert list and the event list 200" \
    test "$(printf '%s\n' "$waf_web_proofs" | sed -n 's/^login_page //p')/$(printf '%s\n' "$waf_web_proofs" | sed -n 's/^wrong_key_status //p')/$(printf '%s\n' "$waf_web_proofs" | sed -n 's/^login_status //p')/$(printf '%s\n' "$waf_web_proofs" | sed -n 's/^password_post_status //p')/$(printf '%s\n' "$waf_web_proofs" | sed -n 's/^alerts_status //p')/$(printf '%s\\n' "$waf_web_proofs" | sed -n 's/^events_status //p')" = "1/401/200/404/200/200"
readonly MODULE_COUNT=16
module_lines="$(remote "cd compose && sudo env CURL_HOME=$WAF_CURL_DIR PROOF_BASE=https://$PUBLIC_HOST:$API_PORT bash tests/module-proof.sh secrets/ca.crt")"
printf '%s\n' "$module_lines"
for role in analyst auditor responder reader; do
    expect "the $role signed in through Zitadel (a session token came back)" test "$(sed -n "s/^login_$role //p" <<<"$module_lines")" = 1
done
expect "the proof printed one line per mounted module" test "$(grep -c -E '^[a-z_]+ [01] [0-9]{3} [0-9]{3} [0-9]{3}$' <<<"$module_lines")" -eq "$MODULE_COUNT"
module_field() {
    awk -v module="$1" -v field="$2" '$1 == module { print $field }' <<<"$module_lines"
}
for module in alerts cases cmdb risk hunts certificates oncall dhcp compliance vulnerabilities remote_shell posture status grc attack_paths playbooks; do
    expect "$module: its path is in the OpenAPI document" test "$(module_field "$module" 2)" = 1
    expect "$module: no token is 401" test "$(module_field "$module" 3)" = 401
    expected_ok=200
    [[ "$module" == status ]] && expected_ok=201
    expect "$module: the owning role is answered $expected_ok" test "$(module_field "$module" 4)" = "$expected_ok"
    if [[ "$module" != hunts ]]; then
        expect "$module: the reader role (events.read only) is 403" test "$(module_field "$module" 5)" = 403
    fi
done
expect "the analyst has no audit.read: the remote shell list is 403" test "$(sed -n 's/^analyst_on_audit_route //p' <<<"$module_lines")" = 403
expect "the analyst has no status.write: opening an incident is 403" test "$(sed -n 's/^analyst_on_status_write //p' <<<"$module_lines")" = 403
migrations="$(query_migrations 'select namespace || chr(32) || count(*) from public.schema_migrations group by namespace order by namespace')"
printf 'migrations applied:\n%s\n' "$migrations"
readonly MIGRATION_NAMESPACES=18
expect "the 17 modules with a store (risk reads alerts; cert_inventory, status_page and sla_report come from the synthetic, status page and sla services) and the passkey enrolment service applied their migrations, each in its own namespace" test "$(grep -c -E '^[a-z_]+ [0-9]+$' <<<"$migrations")" -eq "$MIGRATION_NAMESPACES"
migrations_before="$(query_migrations 'select count(*) from public.schema_migrations')"
compose "restart"
expect "the API answers after a restart on the same pgdata" wait_ready
migrations_after="$(query_migrations 'select count(*) from public.schema_migrations')"
expect "a restart on an existing pgdata applies no migration again" test "$migrations_before" = "$migrations_after"

playbooks_container="$(remote "cd compose && sudo docker compose --profile passkey ps -q playbooks")"
inspect_playbooks() {
    remote "sudo docker inspect --format '$1' $playbooks_container"
}
expect "the playbooks service is running and has not restarted" test "$(inspect_playbooks '{{.State.Running}} {{.RestartCount}}')" = "true 0"
expect "the playbooks service runs as user 65533" test "$(inspect_playbooks '{{.Config.User}}')" = 65533:65533
expect "the playbooks root filesystem is read-only" test "$(inspect_playbooks '{{.HostConfig.ReadonlyRootfs}}')" = true
expect "the playbooks service drops every capability" test "$(inspect_playbooks '{{.HostConfig.CapDrop}}')" = "[ALL]"
expect "the playbooks service has no-new-privileges" test "$(inspect_playbooks '{{.HostConfig.SecurityOpt}}')" = "[no-new-privileges:true]"
expect "no secret value is in the playbooks environment" absent remote "sudo docker inspect --format '{{.Config.Env}}' $playbooks_container | grep -i -e password -e BEGIN"
expect "the playbooks service mounts exactly its password copy and the CA" test "$(remote "sudo docker inspect --format '{{range .Mounts}}{{.Source}} {{end}}' $playbooks_container | tr ' ' '\n' | grep '/secrets' | xargs -r -n1 basename | sort | xargs")" = "ca.crt playbooks_pg_password"
expect "the playbooks service publishes no port" test -z "$(inspect_playbooks '{{range $port, $bindings := .NetworkSettings.Ports}}{{if $bindings}}{{$port}} {{end}}{{end}}')"
expect "the password copy is mode 400 and owned by 65533" test "$(remote "cd compose && sudo stat -c '%a %u:%g' secrets/playbooks_pg_password")" = "400 65533:65533"
expect "the password copy holds the service password" remote "cd compose && sudo cmp secrets/playbooks_pg_password secrets/pg_service_password"
alert_sql="INSERT INTO alerts (tenant, id, rule_id, rule_title, severity, event_time, created, host_name, event_ids, summary, summary_truncated, summary_original_bytes) VALUES ('default', encode(sha256('t843'::bytea), 'hex'), 'tmp-process-seen', 'Lab alert', 'high', '2026-11-24T00:00:00Z', 1, 'ws-0042', '[]'::jsonb, '{\\\"process\\\":{\\\"name\\\":\\\"whoami\\\"}}', false, 29)"
printf 'info alert stored: %s\n' "$(query_migrations "$alert_sql")"
expect "the playbooks service logs a round that read and simulated the alert" remote "cd compose && for attempt in \$(seq 1 $READY_ATTEMPTS); do sudo docker compose --profile passkey logs playbooks 2>&1 | grep -q 'playbooks round: 1 read, 1 simulated, 1 matches' && exit 0; sleep 2; done; exit 1"
remote "cd compose && sudo docker compose --profile passkey logs playbooks 2>&1 | tail -n 20"
expect "the round deleted the alert from the feed" test "$(query_migrations "select count(*) from playbook_outbox")" = 0
expect "the planted alert no longer counts among those of detection" test "$(query_migrations "update alerts set rule_id = 'lab-rule' where rule_title = 'Lab alert' returning rule_id" | head -n 1)" = lab-rule
expect "the playbooks service is still running after the round" test "$(inspect_playbooks '{{.State.Running}} {{.RestartCount}}')" = "true 0"

nats_box() {
    local user="$1" password_file="$2"
    shift 2
    remote "pw=\$(sudo cat compose/secrets/$password_file) && sudo docker run --rm ${NATS_BOX_TTY:-} --network ostyr_default -v $VM_WORK_DIR/compose/secrets/ca.crt:/ca.crt:ro \
        $NATS_BOX_IMAGE nats --server tls://nats:$NATS_PORT --tlsfirst --tlsca /ca.crt --user $user --password \"\$pw\" $*"
}

service_container() {
    remote "cd compose && sudo docker compose --profile passkey ps -q $1"
}

inspect_service() {
    remote "sudo docker inspect --format '$2' $(service_container "$1")"
}

service_secret_files() {
    remote "sudo docker inspect --format '{{range .Mounts}}{{.Source}} {{end}}' $(service_container "$1") | tr ' ' '\n' | grep '/secrets' | xargs -r -n1 basename | sort | xargs"
}

published_ports() {
    inspect_service "$1" '{{range $port, $bindings := .NetworkSettings.Ports}}{{if $bindings}}{{$port}} {{end}}{{end}}'
}

vuln_container="$(service_container vuln)"
tar -C "$REPO_DIR/crates/vuln-match/tests/fixtures" -cf - kev_sample.json epss_sample.csv | remote_stdin "sudo rm -rf vuln-fixtures && sudo mkdir -p vuln-fixtures && sudo tar -C vuln-fixtures -xf -"
vuln_proofs="$(remote "cd compose && sudo bash tests/vuln-proof.sh secrets/ca.crt $vuln_container $NATS_BOX_IMAGE $VM_WORK_DIR/vuln-fixtures")"
printf '%s\n' "$vuln_proofs"
expect "with no feed vuln logs feed not loaded by name, scans nothing, reads missing in its health output and the route lists no finding" test "$(grep -c -x -e 'vuln_feed_not_loaded_logged 1' -e 'vuln_nothing_scanned_logged 1' -e 'vuln_health_output_before_feeds missing' -e 'findings_count_no_feed 0' -e 'findings_status_no_feed 200' <<<"$vuln_proofs")" = 5
expect "vuln runs as 61178, migrated its store and the feeds directory is root 755" test "$(grep -c -x -e 'vuln_user 61178:61178' -e 'vuln_migrated [1-9][0-9]*' -e 'vuln_feeds_dir 755 0:0' <<<"$vuln_proofs")" = 3
expect "after the pin and a SIGHUP vuln reads the archive and stores one finding for default, none for other and none for the Debian:13 device" test "$(grep -c -x -e 'vuln_osv_archive_read 1' -e 'vuln_findings_for_default 1' -e 'vuln_findings_for_other 0' -e 'vuln_findings_for_trixie 0' -e 'vuln_findings_rows_all_tenants default' <<<"$vuln_proofs")" = 5
expect "the Debian:13 device is named as a release_not_in_feed gap in a round incomplete line, never a silent clean scan" test "$(grep -c -x -e 'vuln_round_incomplete_gap_named 1' <<<"$vuln_proofs")" = 1
expect "GET /vulnerabilities/findings returns the one finding of default for the analyst, 200 for the responder, 403 for the reader (no cmdb.read) and 401 without a token" test "$(grep -c -x -e 'findings_route_count 1' -e 'findings_route_asset asset:dev-default' -e 'findings_route_reader_status 403' -e 'findings_status_responder 200' -e 'findings_status_no_token 401' <<<"$vuln_proofs")" = 5
expect "vuln is healthy after the feed round and its feed reload is audited" test "$(grep -c -x -e 'vuln_health_after_feed healthy' -e 'vuln_audit_has_feed_reload [1-9][0-9]*' <<<"$vuln_proofs")" = 2
expect "vuln mounts exactly its settings directory, state volume, the feeds directory read-only, the CA and its two password copies" test "$(grep -c -x -e 'vuln_mounts /etc/ostyr /run/secrets/pg_ca /run/secrets/vuln_clickhouse_password /run/secrets/vuln_pg_password /var/lib/ostyr-vuln /var/lib/ostyr-vuln-feeds' -e 'vuln_feeds_mount_rw false' <<<"$vuln_proofs")" = 2
expect "SIGTERM stops vuln with exit code 0 within its 180 second grace, never killed, and no secret text is in its log" test "$(grep -c -x -E -e 'vuln_exit_code 0' -e 'vuln_stopped_by_signal 1' -e 'vuln_stop_timeout 180' -e 'vuln_stop_seconds ([0-9]|[1-9][0-9]|1[0-7][0-9])' -e 'vuln_log_secret_hits 0' <<<"$vuln_proofs")" = 5
expect "the vuln password copies are 400 for 61178 and equal their sources" remote "cd compose && sudo stat -c '%n %a %u:%g' secrets/vuln_pg_password secrets/vuln_clickhouse_password | xargs \
    | grep -qx 'secrets/vuln_pg_password 400 61178:61178 secrets/vuln_clickhouse_password 400 61178:61178' && sudo cmp secrets/vuln_pg_password secrets/pg_service_password && sudo cmp secrets/vuln_clickhouse_password secrets/clickhouse_events_password"
for check in readonly cap no-new publish; do
    case "$check" in
    readonly) expect "the vuln root filesystem is read-only" test "$(inspect_service vuln '{{.HostConfig.ReadonlyRootfs}}')" = true ;;
    cap) expect "the vuln service drops every capability" test "$(inspect_service vuln '{{.HostConfig.CapDrop}}')" = "[ALL]" ;;
    no-new) expect "the vuln service has no-new-privileges" test "$(inspect_service vuln '{{.HostConfig.SecurityOpt}}')" = "[no-new-privileges:true]" ;;
    publish) expect "vuln publishes no port" test -z "$(published_ports vuln)" ;;
    esac
done
vuln_attacks="$(remote "cd compose && sudo bash tests/vuln-attack-proof.sh ostyr-platform:local $NATS_BOX_IMAGE")"
printf '%s\n' "$vuln_attacks"
expect "the vuln attack control keeps running and no attack printed a secret text" test "$(grep -c -x 'attack_control running' <<<"$vuln_attacks")/$(grep -c -E '^attack_[a-z_]+_secret_hits [1-9]' <<<"$vuln_attacks")" = "1/0"
for service in nats gateway relay; do
    expect "the $service service is running and has not restarted" test "$(inspect_service "$service" '{{.State.Running}} {{.RestartCount}}')" = "true 0"
    expect "the $service root filesystem is read-only" test "$(inspect_service "$service" '{{.HostConfig.ReadonlyRootfs}}')" = true
    expect "the $service service drops every capability" test "$(inspect_service "$service" '{{.HostConfig.CapDrop}}')" = "[ALL]"
    expect "the $service service has no-new-privileges" test "$(inspect_service "$service" '{{.HostConfig.SecurityOpt}}')" = "[no-new-privileges:true]"
    expect "no secret value is in the $service environment" absent remote "sudo docker inspect --format '{{.Config.Env}}' $(service_container "$service") | grep -i -e password -e BEGIN"
done
expect "the gateway runs as user 65534" test "$(inspect_service gateway '{{.Config.User}}')" = 65534:65534
expect "the relay runs as user 65531" test "$(inspect_service relay '{{.Config.User}}')" = 65531:65531
expect "the nats service has no capability in its process (CapEff 0)" test "$(remote "sudo docker exec $(service_container nats) /nats-server --version >/dev/null 2>&1; sudo grep CapEff /proc/\$(sudo docker inspect --format '{{.State.Pid}}' $(service_container nats))/status | awk '{print \$2}'")" = 0000000000000000
expect "nats publishes no port" test -z "$(published_ports nats)"
expect "the gateway publishes no port" test -z "$(published_ports gateway)"
expect "the relay publishes exactly $RELAY_PORT" test "$(published_ports relay)" = "$RELAY_PORT/tcp "
expect "nats mounts exactly its configuration and its TLS pair" test "$(service_secret_files nats)" = "nats.conf nats_server.crt nats_server.key"
expect "the gateway mounts exactly its five secrets" test "$(service_secret_files gateway)" = "agent_ca.crt ca.crt gateway_tls.crt gateway_tls.key nats_gateway_password"
gateway_facts="gateway_mounts $(inspect_service gateway '{{range .Mounts}}{{println .Destination}}{{end}}' | sort | xargs)"
expect "the gateway mounts exactly its settings directory, its state volume, the package store and its five secrets" grep -qx 'gateway_mounts /etc/ostyr /run/secrets/agent_ca /run/secrets/gateway_tls_cert /run/secrets/gateway_tls_key /run/secrets/nats_gateway_password /run/secrets/pg_ca /var/lib/ostyr-gateway /var/lib/ostyr-packages' <<<"$gateway_facts"
expect "the gateway cannot write in the package store" test "$(inspect_service gateway '{{range .Mounts}}{{if eq .Destination "/var/lib/ostyr-packages"}}{{.RW}}{{end}}{{end}}')" = false
expect "the relay mounts no secret" test -z "$(service_secret_files relay)"
expect "the gateway sits at the address the relay forwards to" test "$(inspect_service gateway '{{(index .NetworkSettings.Networks "ostyr_relay_net").IPAddress}}')" = 172.29.64.11
expect "the relay sits at the address the gateway admits" test "$(inspect_service relay '{{(index .NetworkSettings.Networks "ostyr_relay_net").IPAddress}}')" = 172.29.64.12
expect "the relay is on exactly ostyr_relay_edge and ostyr_relay_net" test "$(inspect_service relay '{{range $name, $net := .NetworkSettings.Networks}}{{$name}} {{end}}')" = "ostyr_relay_edge ostyr_relay_net "
expect "ostyr_relay_net is internal and holds only the gateway and the relay" test "$(remote "sudo docker network inspect --format '{{.Internal}} {{range .Containers}}{{.Name}} {{end}}' ostyr_relay_net | tr ' ' '\n' | sort | xargs")" \
    = "ostyr-gateway-1 ostyr-relay-1 true"
expect "ostyr_relay_edge is not internal and holds only the relay and the synthetic prober" test "$(remote "sudo docker network inspect --format '{{.Internal}} {{range .Containers}}{{.Name}} {{end}}' ostyr_relay_edge | xargs -n1 | sort | xargs")" = "false ostyr-relay-1 ostyr-synthetic-1"
expect "the secret files have the expected owners and modes" test "$(remote "cd compose && sudo stat -c '%n %a %u:%g' secrets/gateway_tls.key secrets/nats_gateway_password secrets/nats_admin_password secrets/nats.conf secrets/nats_server.key secrets/agent.key secrets/agent_ca.crt | sed 's#secrets/##' | xargs")" \
    = "gateway_tls.key 600 65534:65534 nats_gateway_password 600 65534:65534 nats_admin_password 600 0:0 nats.conf 600 0:0 nats_server.key 600 0:0 agent.key 600 0:0 agent_ca.crt 644 0:0"
expect "init.sh refuses a nats.conf that is not its own rendering (one line only)" remote "sudo rm -rf natsplant && sudo mkdir natsplant && sudo cp -a compose/init.sh natsplant/ && sudo cp -a compose/secrets natsplant/secrets \
    && sudo sh -c 'echo x >natsplant/secrets/nats.conf' && sudo chmod 0600 natsplant/secrets/nats.conf && cd natsplant && ! sudo ./init.sh lab.example 2>&1 | grep -q 'secrets ready' \
    && sudo ./init.sh lab.example 2>&1 | grep -q 'nats.conf is not the file init.sh renders'"
remote "sudo rm -rf natsplant"
expect "the gateway logs that it serves" remote "cd compose && for attempt in \$(seq 1 $LOG_ATTEMPTS); do sudo docker compose --profile passkey logs gateway 2>&1 | grep -q 'serving' && exit 0; sleep 2; done; exit 1"
expect "the relay logs no start error" absent remote "cd compose && sudo docker compose --profile passkey logs relay 2>&1 | grep -e ERROR -e WARN"

expect "natsinit finished and exited 0 with no manual NATS command" remote "cd compose && sudo docker compose --profile passkey ps -a --format '{{.Service}} {{.State}} {{.ExitCode}}' | grep -qx 'natsinit exited 0'"
expect "natsinit logged that the streams and durables are ready" remote "cd compose && sudo docker compose --profile passkey logs natsinit 2>&1 | grep -q 'natsinit: streams and durables ready'"
expect "the events stream exists in the events account" nats_box admin nats_admin_password stream info events
expect "the dead stream exists" nats_box admin nats_admin_password stream info dead
for durable in siem-ingest metrics-ingest detection; do
    expect "the durable $durable exists on the events stream" nats_box admin nats_admin_password consumer info events "$durable"
done
expect "natsinit is not given the admin password in its container configuration or process list" test "$(remote "cd compose && sudo docker inspect \$(sudo docker compose --profile passkey ps -a -q natsinit) | grep -c -F \$(sudo cat secrets/nats_admin_password)")" = 0
expect "natsinit mounts the password copy owned by 65525, mode 400, equal to the admin password" test "$(remote "cd compose && sudo stat -c '%a %u:%g' secrets/nats_init_password && sudo cmp secrets/nats_init_password secrets/nats_admin_password && echo same" | xargs)" = "400 65525:65525 same"
natsinit_state() {
    nats_box admin nats_admin_password stream info events --json | grep -v -e last_ts -e first_ts -e '"time"' -e '"ts"' | sha256sum
    nats_box admin nats_admin_password stream info dead --json | grep -v -e last_ts -e first_ts -e '"time"' -e '"ts"' | sha256sum
    nats_box admin nats_admin_password consumer info events siem-ingest --json | grep -e '"created"' -e ack_wait
}
natsinit_before="$(natsinit_state)"
natsinit_rerun="$(remote "cd compose && sudo docker compose --profile passkey run --rm natsinit 2>&1; echo exit=\$?")"
printf '%s\n' "$natsinit_rerun"
expect "a rerun of natsinit exits 0 and creates nothing" test "$(grep -c -e 'created' <<<"$natsinit_rerun")" = 0 -a "$(grep -c 'exit=0' <<<"$natsinit_rerun")" = 1
expect "a rerun of natsinit leaves both streams and a durable unchanged" test "$(natsinit_state)" = "$natsinit_before"
container_fingerprint="sudo docker compose --profile passkey ps -a -q | xargs sudo docker inspect --format '{{.Name}} {{.Id}} {{if or (eq .Name \"/ostyr-natsinit-1\") (eq .Name \"/ostyr-chschema-1\") (eq .Name \"/ostyr-zitadelschema-1\") (eq .Name \"/ostyr-zitadelsetup-1\") (eq .Name \"/ostyr-zitadelinit-1\") (eq .Name \"/ostyr-crowdsecinit-1\") (eq .Name \"/ostyr-waflogkeep-1\")}}-{{else}}{{.State.StartedAt}}{{end}}' | sort | sha256sum"
expect "a second docker compose --profile passkey up -d recreates and restarts no container (the one-shots only run again)" test "$(remote "cd compose && $container_fingerprint")" \
    = "$(remote "cd compose && sudo docker compose --profile passkey up -d >/dev/null 2>&1; $container_fingerprint")"
nats_box admin nats_admin_password stream edit events --max-bytes=2000000 --force >/dev/null
natsinit_refused="$(remote "cd compose && sudo docker compose --profile passkey run --rm natsinit 2>&1; echo exit=\$?")"
printf '%s\n' "$natsinit_refused"
expect "a stream with one different field is refused by name with the field named and a non-zero exit" test "$(grep -c -e 'stream events differs from the expected configuration on: max_bytes' <<<"$natsinit_refused")" = 1 -a "$(grep -c 'exit=1' <<<"$natsinit_refused")" = 1
expect "the refused stream was neither edited back nor deleted" test "$(nats_box admin nats_admin_password stream info events --json | sed -n 's/.*"max_bytes": *\([0-9]*\).*/\1/p' | head -n 1)" = 2000000
nats_box admin nats_admin_password stream edit events --max-bytes=1073741824 --force >/dev/null
nats_box admin nats_admin_password consumer edit events siem-ingest --wait 31s --force >/dev/null
natsinit_durable_refused="$(remote "cd compose && sudo docker compose --profile passkey run --rm natsinit 2>&1; echo exit=\$?")"
printf '%s\n' "$natsinit_durable_refused"
expect "a durable with a different ack_wait is refused by name with the field named" test "$(grep -c -e 'durable siem-ingest differs from the expected configuration on: ack_wait' <<<"$natsinit_durable_refused")" = 1 -a "$(grep -c 'exit=1' <<<"$natsinit_durable_refused")" = 1
nats_box admin nats_admin_password consumer edit events siem-ingest --wait 30s --force >/dev/null
expect "natsinit passes again once the fields are restored" remote "cd compose && sudo docker compose --profile passkey run --rm natsinit 2>&1 | grep -q 'natsinit: streams and durables ready'"
expect "the gateway user cannot publish outside events.*" test "$(nats_box gateway nats_gateway_password pub other.subject x 2>&1 | grep -c -i 'permissions violation')" -ge 1
expect "the gateway user cannot call the JetStream API" test "$(nats_box gateway nats_gateway_password pub "'\$JS.API.STREAM.LIST'" x 2>&1 | grep -c -i 'permissions violation')" -ge 1
expect "the gateway user cannot publish on a nested events subject" test "$(nats_box gateway nats_gateway_password pub events.a.b x 2>&1 | grep -c -i 'permissions violation')" -ge 1

remote_bare "sudo mkdir -p $VM_WORK_DIR"
remote_stdin "sudo tee $VM_AGENT_BINARY >/dev/null && sudo chmod 0755 $VM_AGENT_BINARY" <"$AGENT_BINARY"
agent_proofs="$(remote_stdin "cd compose && sudo bash -s -- $VM_AGENT_BINARY secrets $VM_AGENT_DIR" <"$TESTS_DIR/agent-proof.sh")"
printf '%s\n' "$agent_proofs"
agent_value() {
    printf '%s\n' "$agent_proofs" | sed -n "s/^$1 //p"
}
expect "the proof agent sent its batch through the relay port (exit 0)" test "$(agent_value agent_exit)" = 0
expect "the agent run acknowledged its two spooled batches (a log line and a host metrics line)" grep -q 'acknowledged 2 batches' <<<"$(agent_value agent_out)"
expect "the spool is empty after the acknowledgement" test "$(agent_value spool_left)" = 0
expect "a client without a certificate reached the gateway through the relay (server certificate received)" test "$(agent_value no_certificate_out)" -ge 1
stream_view="$(NATS_BOX_TTY=-t nats_box admin nats_admin_password stream view events --raw 2>&1 || true)"
printf '%s\n' "$stream_view"
expect "nats stream view shows the batch on events.default" grep -q 't853 batch through the relay' <<<"$stream_view"
stream_messages="$(nats_box admin nats_admin_password stream info events --json | sed -n 's/.*"messages": *\([0-9]*\).*/\1/p' | head -n 1)"
expect "the events stream holds exactly the two events of the batch (a log line and a host metrics line)" test "$stream_messages" = 2
expect "the gateway logged both refused clients (none, other CA) as failed handshakes" remote "cd compose && for attempt in \$(seq 1 $LOG_ATTEMPTS); do [ \$(sudo docker compose --profile passkey logs gateway 2>&1 | grep -c 'TLS handshake failed') -ge 2 ] && exit 0; sleep 2; done; exit 1"
expect "the gateway counted exactly two published batches (one line a minute, summed)" remote "cd compose && for attempt in \$(seq 1 $((LOG_ATTEMPTS * 2))); do [ \$(sudo docker compose --profile passkey logs gateway 2>&1 | sed -n 's/.*batches published since the last line batches=//p' | awk '{ total += \$1 } END { print total + 0 }') -eq 2 ] && exit 0; sleep 2; done; exit 1"
remote "cd compose && sudo docker compose --profile passkey logs gateway 2>&1 | tail -n 20"
expect "no event reached the stream from the clients that were refused" test "$(nats_box admin nats_admin_password stream info events --json | sed -n 's/.*"messages": *\([0-9]*\).*/\1/p' | head -n 1)" = 2
expect "a container on ostyr_default cannot open a TCP connection to the gateway relay port (nc -z fails)" absent remote "sudo docker run --rm --network ostyr_default $NATS_BOX_IMAGE nc -z -w 5 172.29.64.11 7443"
curl_status="$(remote "sudo docker run --rm --network ostyr_default $NATS_BOX_IMAGE curl -sk --max-time 8 -o /dev/null https://172.29.64.11:7443/; echo \$?")"
expect "that container's curl ends with 7 (refused) or 28 (timeout), never 35 (reached and dropped later)" test "$curl_status" = 7 -o "$curl_status" = 28
isolation_proofs="$(remote_stdin "cd compose && sudo bash -s -- $NATS_BOX_IMAGE" <"$TESTS_DIR/relay-isolation-proof.sh")"
printf '%s\n' "$isolation_proofs"
expect "from inside the relay ClickHouse, PostgreSQL and NATS are unreachable on their container addresses" test "$(grep -c -E '^connect (clickhouse|postgres|nats) .* unreachable$' <<<"$isolation_proofs")" = 3
expect "from inside the relay the platform and the default-network gateway address are unreachable" test "$(grep -c -E '^connect (platform|gateway_default_ip) .* unreachable$' <<<"$isolation_proofs")" = 3
expect "from inside the relay the database and NATS ports are unreachable on every bridge gateway and host address" test "$(grep -c -E '^connect (bridge_gateway|host_address) [0-9.]+:(5432|4222) reachable$' <<<"$isolation_proofs")" = 0
expect "from inside the relay there is no global IPv6 address and nothing answers on the IPv6 loopback (relay_disable_ipv6 is printed, not asserted: Docker leaves it 0)" test "$(grep -c -E '^(relay_ipv6_addresses 0|connect ipv6_loopback \[::1\]:8443 unreachable)$' <<<"$isolation_proofs")" = 2
expect "from inside the relay port 22 is probed on every bridge gateway and host address" test "$(grep -c -E '^connect (bridge_gateway|host_address) [0-9.]+:22 (reachable|unreachable)$' <<<"$isolation_proofs")" -ge 4
expect "from inside the relay the gateway relay listener is reachable" grep -q '^connect gateway_relay_listener .* reachable$' <<<"$isolation_proofs"
expect "the gateway forwards no packets (ip_forward 0)" grep -qx 'gateway_ip_forward 0' <<<"$isolation_proofs"
expect "the gateway answered after the slow drip against its relay listener and NATS is healthy" nats_box admin nats_admin_password stream info events
expect "NATS is closed from the host network" absent remote "nc -z -w 3 $vm_address $NATS_PORT || nc -z -w 3 127.0.0.1 $NATS_PORT"
expect "the gateway ports are closed from the host network" absent remote "nc -z -w 3 127.0.0.1 7444 || nc -z -w 3 $vm_address 7444"
for service in siem metrics metricalerts; do
    expect "the $service service is running" test "$(inspect_service "$service" '{{.State.Running}}')" = true
    expect "the $service root filesystem is read-only" test "$(inspect_service "$service" '{{.HostConfig.ReadonlyRootfs}}')" = true
    expect "the $service service drops every capability" test "$(inspect_service "$service" '{{.HostConfig.CapDrop}}')" = "[ALL]"
    expect "the $service service has no-new-privileges" test "$(inspect_service "$service" '{{.HostConfig.SecurityOpt}}')" = "[no-new-privileges:true]"
    expect "the $service service publishes no port" test -z "$(published_ports "$service")"
    expect "no secret value is in the $service environment" absent remote "sudo docker inspect --format '{{.Config.Env}}' $(service_container "$service") | grep -i -e password -e BEGIN"
done
expect "siem, metrics and metricalerts run as 65529, 65528 and 65527" test "$(inspect_service siem '{{.Config.User}}') $(inspect_service metrics '{{.Config.User}}') $(inspect_service metricalerts '{{.Config.User}}')" \
    = "65529:65529 65528:65528 65527:65527"
expect "siem mounts exactly its three secrets" test "$(service_secret_files siem)" = "ca.crt clickhouse_ingest_password nats_siem_password"
expect "metrics mounts exactly its four secrets" test "$(service_secret_files metrics)" = "ca.crt clickhouse_metrics_password metrics_pg_password nats_metrics_password"
expect "metricalerts mounts exactly its three secrets" test "$(service_secret_files metricalerts)" = "ca.crt metricalerts_clickhouse_password metricalerts_pg_password"
expect "the ingest secret files have the expected owners and modes" test "$(remote "cd compose && sudo stat -c '%n %a %u:%g' secrets/clickhouse_ingest_password secrets/nats_siem_password secrets/clickhouse_metrics_password \
    secrets/nats_metrics_password secrets/metricalerts_pg_password secrets/metricalerts_clickhouse_password | sed 's#secrets/##' | xargs")" \
    = "clickhouse_ingest_password 600 65529:65529 nats_siem_password 600 65529:65529 clickhouse_metrics_password 600 65528:65528 nats_metrics_password 600 65528:65528 metricalerts_pg_password 400 65527:65527 metricalerts_clickhouse_password 400 65527:65527"
expect "the metrics database password copy is 400 for 65528 and equals pg_service_password" remote "cd compose && sudo stat -c '%a %u:%g' secrets/metrics_pg_password | grep -qx '400 65528:65528' && sudo cmp secrets/metrics_pg_password secrets/pg_service_password"
expect "the metricalerts copies equal their sources" remote "cd compose && sudo cmp secrets/metricalerts_pg_password secrets/pg_service_password && sudo cmp secrets/metricalerts_clickhouse_password secrets/clickhouse_reader_password"
certs_container="$(service_container certs)"
certs_proofs="$(remote "cd compose && sudo bash tests/certs-proof.sh secrets/ca.crt $certs_container")"
printf '%s\n' "$certs_proofs"
for certificate_file in api_tls.crt gateway_tls.crt nats_server.crt clickhouse_server.crt pg_server.crt zitadel_server.crt ca.crt agent_ca.crt; do
    expect "$certificate_file is in the certificate inventory with its expiry, read back through GET /certificates" grep -qx "cert $certificate_file 1 1" <<<"$certs_proofs"
done
expect "the inventory holds exactly the eight platform certificates" grep -qx 'listed_items 8' <<<"$certs_proofs"
expect "the certs container mounts exactly eight certificate files and no key, nats.conf or users file" test "$(grep -c -x -e 'mounts 8' -e 'key_mounts 0' <<<"$certs_proofs")" = 2
expect "the certs container mounts only its own password copy" grep -qx 'password_mounts 1' <<<"$certs_proofs"
expect "certs runs as its own uid 65524" test "$(inspect_service certs '{{.Config.User}}')" = 65524:65524
expect "the certs password copy is 400 for 65524 and equals pg_service_password" remote "cd compose && sudo stat -c '%a %u:%g' secrets/certs_pg_password | grep -qx '400 65524:65524' && sudo cmp secrets/certs_pg_password secrets/pg_service_password"
expect "the certs root filesystem is read-only" test "$(inspect_service certs '{{.HostConfig.ReadonlyRootfs}}')" = true
expect "the certs service drops every capability" test "$(inspect_service certs '{{.HostConfig.CapDrop}}')" = "[ALL]"
expect "the certs service has no-new-privileges" test "$(inspect_service certs '{{.HostConfig.SecurityOpt}}')" = "[no-new-privileges:true]"
expect "certs publishes no port" test -z "$(published_ports certs)"
grc_container="$(service_container grc)"
attack_container="$(service_container attackpaths)"
grc_attack_proofs="$(remote "cd compose && sudo bash tests/grc-attack-proof.sh secrets/ca.crt $grc_container $attack_container")"
printf '%s\n' "$grc_attack_proofs"
expect "grc completed a round (grc round done in its log)" grep -qx 'grc_round_logged 1' <<<"$grc_attack_proofs"
expect "GET /grc/reports answers 200 with one nis2 report for the platform tenant and the report body reads back" test "$(grep -c -x -e 'grc_status 200' -e 'grc_items 1' -e 'grc_framework nis2' -e 'grc_body_status 200' <<<"$grc_attack_proofs")" = 4
expect "attackpaths completed a round that failed by name (no snapshot): tenant default, class tenant_failed" test "$(grep -c -x -E -e 'attack_round_logged 1' -e 'attack_failed_tenant_class [1-9][0-9]*' <<<"$grc_attack_proofs")" = 2
expect "GET /attack-paths/reports answers 200 with an empty list" test "$(grep -c -x -e 'attack_status 200' -e 'attack_items 0' <<<"$grc_attack_proofs")" = 2
expect "each new service restarted at most three times (the start race with another module's migration, then the PostgreSQL restarts of this proof)" test "$(grep -c -x -e 'grc_restarts [0-3]' -e 'attack_restarts [0-3]' <<<"$grc_attack_proofs")" = 2
expect "grc mounts exactly its settings directory, its state volume, the CA and its password copy" grep -qx 'grc_mounts /etc/ostyr /run/secrets/grc_pg_password /run/secrets/pg_ca /var/lib/ostyr-grc' <<<"$grc_attack_proofs"
expect "attackpaths mounts exactly its settings directory, its state volume, the CA and its password copy" \
    grep -qx 'attack_mounts /etc/ostyr /run/secrets/attack_paths_pg_password /run/secrets/pg_ca /var/lib/ostyr-attack-paths' <<<"$grc_attack_proofs"
expect "SIGTERM (docker stop) stops both new services with exit code 0, never killed" test "$(grep -c -x -e 'grc_exit_code 0' -e 'attack_exit_code 0' -e 'grc_stopped_by_signal 1' -e 'attack_stopped_by_signal 1' <<<"$grc_attack_proofs")" = 4
expect "the stop grace periods are the shipped 755 and 60 seconds" test "$(grep -c -x -e 'grc_stop_timeout 755' -e 'attack_stop_timeout 60' <<<"$grc_attack_proofs")" = 2
expect "grc and attackpaths run as their own uids 65523 and 65522" test "$(inspect_service grc '{{.Config.User}}') $(inspect_service attackpaths '{{.Config.User}}')" = "65523:65523 65522:65522"
expect "the grc and attackpaths password copies are 400 for their uid and equal pg_service_password" remote "cd compose && sudo stat -c '%n %a %u:%g' secrets/grc_pg_password secrets/attack_paths_pg_password | xargs \
    | grep -qx 'secrets/grc_pg_password 400 65523:65523 secrets/attack_paths_pg_password 400 65522:65522' && sudo cmp secrets/grc_pg_password secrets/pg_service_password && sudo cmp secrets/attack_paths_pg_password secrets/pg_service_password"
for service in grc attackpaths; do
    expect "the $service root filesystem is read-only" test "$(inspect_service "$service" '{{.HostConfig.ReadonlyRootfs}}')" = true
    expect "the $service service drops every capability" test "$(inspect_service "$service" '{{.HostConfig.CapDrop}}')" = "[ALL]"
    expect "the $service service has no-new-privileges" test "$(inspect_service "$service" '{{.HostConfig.SecurityOpt}}')" = "[no-new-privileges:true]"
    expect "$service publishes no port" test -z "$(published_ports "$service")"
    expect "$service is running after the stop and start" test "$(inspect_service "$service" '{{.State.Running}}')" = true
done
hunt_container="$(service_container hunt)"
oncall_container="$(service_container oncall)"
hunt_proofs="$(remote "cd compose && sudo bash tests/hunt-oncall-proof.sh secrets/ca.crt $hunt_container $oncall_container $NATS_BOX_IMAGE")"
printf '%s\n' "$hunt_proofs"
expect "hunt logged a tick with no store failure" grep -qx 'hunt_tick_logged 1' <<<"$hunt_proofs"
expect "no hunt tick line reports a store failure" grep -qx 'hunt_tick_failed_lines 0' <<<"$hunt_proofs"
expect "the seeded rows are visible to reader for both tenants, to events for the platform tenant only" test "$(grep -c -x -e 'rows_default_as_reader 7' -e 'rows_other_as_reader 7' -e 'rows_default_as_events 7' -e 'rows_other_as_events 0' <<<"$hunt_proofs")" = 4
expect "hunt_pack_runs holds the two shipped packs for the platform tenant, before and after the reset" test "$(grep -c -x -e 'hunt_pack_runs_first 2' -e 'hunt_pack_runs 2' <<<"$hunt_proofs")" = 2
expect "the hunt stored an alert hunt.rare-parent-child and no finding of another tenant" test "$(grep -c -x -e 'hunt_alert_rows [1-9][0-9]*' -e 'hunt_other_tenant_findings 0' <<<"$hunt_proofs")" = 2
expect "GET /hunts/findings answers 200 as lab-analyst and lists rare-parent-child" test "$(grep -c -x -e 'findings_status 200' -e 'findings_rare_parent_child [1-9][0-9]*' <<<"$hunt_proofs")" = 2
expect "oncall round line shows the lease held and an opened alert" grep -qx 'oncall_opened_logged 1' <<<"$hunt_proofs"
expect "GET /oncall/alerts is 200 as lab-analyst, lists the on-call alert whose fingerprint is the hunt alert id, and 403 as lab-reader" test "$(grep -c -x -e 'oncall_status 200' -e 'oncall_recorded_hunt_alert [1-9][0-9]*' -e 'oncall_lists_hunt_alert [1-9][0-9]*' -e 'oncall_reader_status 403' <<<"$hunt_proofs")" = 4
expect "each of hunt and oncall restarted at most three times" test "$(grep -c -x -e 'hunt_restarts [0-3]' -e 'oncall_restarts [0-3]' <<<"$hunt_proofs")" = 2
expect "hunt mounts exactly its settings directory, state volume, the CA and its two password copies" grep -qx 'hunt_mounts /etc/ostyr /run/secrets/hunt_clickhouse_password /run/secrets/hunt_pg_password /run/secrets/pg_ca /var/lib/ostyr-hunt' <<<"$hunt_proofs"
expect "oncall mounts exactly its settings directory, state volume, the CA, its password copy and the webhook secret" grep -qx 'oncall_mounts /etc/ostyr /run/secrets/oncall-channels/discord /run/secrets/oncall_pg_password /run/secrets/pg_ca /var/lib/ostyr-oncall' <<<"$hunt_proofs"
expect "SIGTERM stops hunt and oncall with exit code 0, never killed, hunt within 95 seconds and oncall within 10" test "$(grep -c -x -e 'hunt_exit_code 0' -e 'oncall_exit_code 0' -e 'hunt_stopped_by_signal 1' -e 'oncall_stopped_by_signal 1' -e 'hunt_stop_seconds [0-9]' -e 'hunt_stop_seconds [1-8][0-9]' -e 'hunt_stop_seconds 9[0-5]' -e 'oncall_stop_seconds [0-9]' -e 'oncall_stop_seconds 10' <<<"$hunt_proofs")" = 6
expect "the stop grace periods are the shipped 95 and 40 seconds" test "$(grep -c -x -e 'hunt_stop_timeout 95' -e 'oncall_stop_timeout 40' <<<"$hunt_proofs")" = 2
expect "a restarted oncall holds the lease again within the wait" grep -qx 'oncall_leased_true_after_restart 1' <<<"$hunt_proofs"
expect "hunt and oncall run as their own uids 65521 and 65520" test "$(inspect_service hunt '{{.Config.User}}') $(inspect_service oncall '{{.Config.User}}')" = "65521:65521 65520:65520"
expect "the hunt and oncall copies are 400 for their uid and equal their sources" remote "cd compose && sudo stat -c '%n %a %u:%g' secrets/hunt_pg_password secrets/hunt_clickhouse_password secrets/oncall_pg_password | xargs \
    | grep -qx 'secrets/hunt_pg_password 400 65521:65521 secrets/hunt_clickhouse_password 400 65521:65521 secrets/oncall_pg_password 400 65520:65520' && sudo cmp secrets/hunt_pg_password secrets/pg_service_password \
    && sudo cmp secrets/hunt_clickhouse_password secrets/clickhouse_events_password && sudo cmp secrets/oncall_pg_password secrets/pg_service_password"
for service in hunt oncall; do
    expect "the $service root filesystem is read-only" test "$(inspect_service "$service" '{{.HostConfig.ReadonlyRootfs}}')" = true
    expect "the $service service drops every capability" test "$(inspect_service "$service" '{{.HostConfig.CapDrop}}')" = "[ALL]"
    expect "the $service service has no-new-privileges" test "$(inspect_service "$service" '{{.HostConfig.SecurityOpt}}')" = "[no-new-privileges:true]"
    expect "$service publishes no port" test -z "$(published_ports "$service")"
    expect "$service is running after the stop and start" test "$(inspect_service "$service" '{{.State.Running}}')" = true
done
events_before_attacks="$(nats_box admin nats_admin_password stream info events --json | sed -n 's/.*"messages": *\([0-9]*\).*/\1/p' | head -n 1)"
dead_before_attacks="$(nats_box admin nats_admin_password stream info dead --json | sed -n 's/.*"messages": *\([0-9]*\).*/\1/p' | head -n 1)"
expect "siem_ingest cannot publish an event" test "$(nats_box siem_ingest nats_siem_password pub events.default x 2>&1 | grep -c -i 'permissions violation')" -ge 1
expect "siem_ingest cannot purge the stream" test "$(nats_box siem_ingest nats_siem_password pub "'\$JS.API.STREAM.PURGE.events'" x 2>&1 | grep -c -i 'permissions violation')" -ge 1
expect "siem_ingest cannot create a consumer" test "$(nats_box siem_ingest nats_siem_password pub "'\$JS.API.CONSUMER.CREATE.events'" x 2>&1 | grep -c -i 'permissions violation')" -ge 1
expect "siem_ingest cannot read the metrics durable" test "$(nats_box siem_ingest nats_siem_password pub "'JS.EVENTS.API.CONSUMER.INFO.events.metrics-ingest'" x 2>&1 | grep -c -i 'permissions violation')" -ge 1
expect "siem_ingest cannot ack the metrics durable" test "$(nats_box siem_ingest nats_siem_password pub "'\$JS.ACK.events.metrics-ingest.1.1.1.1.1'" x 2>&1 | grep -c -i 'permissions violation')" -ge 1
expect "metrics_ingest cannot publish an event" test "$(nats_box metrics_ingest nats_metrics_password pub events.default x 2>&1 | grep -c -i 'permissions violation')" -ge 1
expect "metrics_ingest cannot read the siem durable" test "$(nats_box metrics_ingest nats_metrics_password pub "'JS.EVENTS.API.CONSUMER.INFO.events.siem-ingest'" x 2>&1 | grep -c -i 'permissions violation')" -ge 1
expect "metrics_ingest cannot subscribe to another inbox" test "$(nats_box metrics_ingest nats_metrics_password sub "'_INBOX_siem_ingest.>'" --count 1 --timeout 3s 2>&1 | grep -c -i 'permissions violation')" -ge 1
nats_box siem_ingest nats_siem_password pub "'JS.EVENTS.API.CONSUMER.INFO.events.siem-ingest'" '' --reply events.victim >/dev/null 2>&1
nats_box siem_ingest nats_siem_password pub "'JS.EVENTS.API.CONSUMER.MSG.NEXT.events.siem-ingest'" '' --reply events.victim >/dev/null 2>&1
expect "a reply subject named as events.victim stores nothing on the stream" test "$(nats_box admin nats_admin_password stream info events --json | sed -n 's/.*"messages": *\([0-9]*\).*/\1/p' | head -n 1)" = "$events_before_attacks"
expect "no consumer was created by the refused subjects" test "$(nats_box admin nats_admin_password consumer ls events --names 2>&1 | grep -c -e siem-ingest -e metrics-ingest)" -eq 2
for api_subject in 'STREAM.DELETE.events' 'STREAM.DELETE.dead' 'STREAM.INFO.events' 'STREAM.INFO.dead' 'CONSUMER.DELETE.events.siem-ingest' 'CONSUMER.DELETE.events.metrics-ingest' \
    'CONSUMER.DELETE.dead.siem-ingest' 'CONSUMER.INFO.dead.siem-ingest'; do
    for prefix in '$JS.API' 'JS.EVENTS.API'; do
        expect "siem_ingest cannot publish $prefix.$api_subject" test "$(nats_box siem_ingest nats_siem_password pub "'$prefix.$api_subject'" x 2>&1 | grep -c -i 'permissions violation')" -ge 1
        expect "metrics_ingest cannot publish $prefix.$api_subject" test "$(nats_box metrics_ingest nats_metrics_password pub "'$prefix.$api_subject'" x 2>&1 | grep -c -i 'permissions violation')" -ge 1
    done
done
expect "after the delete and info attempts both streams are still listed" test "$(nats_box admin nats_admin_password stream ls --names 2>&1 | grep -c -x -e events -e dead)" -eq 2
expect "after the delete attempts both durables are still listed on events" test "$(nats_box admin nats_admin_password consumer ls events --names 2>&1 | grep -c -x -e siem-ingest -e metrics-ingest)" -eq 2
expect "after the delete attempts the events stream still holds its messages" test "$(nats_box admin nats_admin_password stream info events --json | sed -n 's/.*"messages": *\([0-9]*\).*/\1/p' | head -n 1)" = "$events_before_attacks"
expect "after the delete attempts the dead stream still holds its messages" test "$(nats_box admin nats_admin_password stream info dead --json | sed -n 's/.*"messages": *\([0-9]*\).*/\1/p' | head -n 1)" = "$dead_before_attacks"
ingest_proofs="$(remote_stdin "cd compose && sudo bash -s -- $NATS_BOX_IMAGE" <"$TESTS_DIR/ingest-proof.sh")"
printf '%s\n' "$ingest_proofs"
ingest_value() {
    printf '%s\n' "$ingest_proofs" | sed -n "s/^$1 //p"
}
expect "siem stored the agent's log event in ClickHouse (read back as the reader)" test "$(ingest_value events_rows)" = 1
expect "siem skipped the host metrics event (no row with that dataset in events)" test "$(ingest_value host_event_rows_in_events)" = 0
expect "metrics stored the host metric sample for the proof tenant" test "$(ingest_value metric_rows)" = 1
expect "the stored sample value is the agent's 0.97" test "$(ingest_value metric_value)" = 0.97
expect "the sample belongs to the tenant of the agent certificate only" test "$(ingest_value metric_tenants)" = "['default']"
expect "the relay's window samples reached metric_samples through the spool (at least one window of 15 rows, read back as the reader)" test "$(ingest_value relay_rows_at_least_one_window)" = yes
expect "the relay rows are exactly the 15 series, tenant default only, relay name edge" test "$(ingest_value relay_series) $(ingest_value relay_tenants) $(ingest_value relay_names)" = "15 ['default'] ['edge']"
expect "the threshold rule raised exactly one alert row for the proof tenant" test "$(ingest_value alert_rows)" = 1
spool_attacks="$(remote_stdin "cd compose && sudo bash -s -- $NATS_BOX_IMAGE" <"$TESTS_DIR/spool-attack-proof.sh")"
printf '%s\n' "$spool_attacks"
attack_value() {
    printf '%s\n' "$spool_attacks" | sed -n "s/^$1 //p"
}
expect "a symlink to the metrics secret at the spool name is refused as open_failed" grep -q 'open_failed' <<<"$(attack_value attack_symlink_to_metrics_secret)"
expect "the metrics secret text is in no metrics log line" test "$(attack_value attack_symlink_secret_in_logs)" = 0
expect "a FIFO at the spool name is refused as not_regular" grep -q 'not_regular' <<<"$(attack_value attack_fifo)"
expect "a symlink to /dev/zero is refused as open_failed" grep -q 'open_failed' <<<"$(attack_value attack_dev_zero_symlink)"
expect "a directory at the spool name is refused as not_regular" grep -q 'not_regular' <<<"$(attack_value attack_directory)"
expect "a sparse 1 GiB file is read in bounded chunks and counted line_too_long" grep -q 'line_too_long' <<<"$(attack_value attack_sparse_one_gib)"
expect "the spool tmpfs holds at most 1 MiB however large the relay writes" test "$(attack_value attack_tmpfs_df_total_kb)" = 1024
expect "a row of an unknown relay is refused as bad_relay" grep -q 'bad_relay' <<<"$(attack_value attack_unknown_relay)"
expect "a replay of an old window is refused as not_later" grep -q 'not_later' <<<"$(attack_value attack_replay_of_old_rows)"
expect "a row dated far in the future is refused as too_new" grep -q 'too_new' <<<"$(attack_value attack_one_honest_row_far_future)"
expect "a duplicated key is refused as bad_json" grep -q 'bad_json' <<<"$(attack_value attack_duplicate_keys)"
expect "rows one millisecond apart are refused as unaligned" grep -q 'unaligned' <<<"$(attack_value attack_one_millisecond_apart)"
expect "no hostile row reached metric_samples" test "$(attack_value attack_marker_rows_after_hostile_rows)" = 0
expect "a row dated far in the future is refused as too_new and stored nowhere" test "$(attack_value attack_marker_rows_after_far_future)" = 0
expect "a replay of an old window stores nothing" test "$(attack_value attack_marker_rows_after_replay)" = 0
expect "after a truncation to zero a valid row written next is stored exactly once (the reader recovered)" test "$(attack_value attack_marker_rows_after_truncation_then_valid_row)" = 1
expect "with the spool tmpfs full the relay logged samples_failed within one window" test "$(attack_value attack_tmpfs_full_relay_logs)" -ge 1
expect "after the tmpfs was freed a stored samples_skipped row carries the lost window count (at least 1)" test "$(attack_value attack_tmpfs_full_skipped_rows)" -ge 1
expect "the metrics service is still running and was never restarted after the attacks" test "$(attack_value attack_metrics_still_running)" = "true 0"
spool_restart="$(remote_stdin "cd compose && sudo bash -s -- $NATS_BOX_IMAGE" <"$TESTS_DIR/spool-restart-proof.sh")"
printf '%s\n' "$spool_restart"
restart_value() {
    printf '%s\n' "$spool_restart" | sed -n "s/^$1 //p"
}
expect "metrics was stopped for 21 minutes (spanning a relay rotation) and at least 12 windows inside the 15-minute bound were expected" test "$(restart_value restart_windows_expected)" -ge 12
expect "after the restart every minute of the outage inside the 15-minute bound is in metric_samples, expected from the clock (0 missing)" test "$(restart_value restart_windows_missing)" = 0
expect "after the restart the duplicated (series, window) groups of the last 16 windows are at most 16 x 15 (the 15-minute bound is inclusive)" test "$(restart_value restart_duplicates)" -le 240
for volume in siemstate metricsstate alertsstate; do
    expect "$volume: the reload after SIGHUP is audited under the non-customer tenant all" test "$(ingest_value "${volume}_audit_all")" -ge 1
    expect "$volume: no audit line carries a customer tenant" test "$(ingest_value "${volume}_audit_other")" = 0
done
compose logs siem metrics metricalerts 2>&1 | tail -n 40
expect "the detection service is running" test "$(inspect_service detection '{{.State.Running}}')" = true
expect "the detection root filesystem is read-only" test "$(inspect_service detection '{{.HostConfig.ReadonlyRootfs}}')" = true
expect "the detection service drops every capability" test "$(inspect_service detection '{{.HostConfig.CapDrop}}')" = "[ALL]"
expect "the detection service has no-new-privileges" test "$(inspect_service detection '{{.HostConfig.SecurityOpt}}')" = "[no-new-privileges:true]"
expect "the detection service publishes no port" test -z "$(published_ports detection)"
expect "no secret value is in the detection environment" absent remote "sudo docker inspect --format '{{.Config.Env}}' $(service_container detection) | grep -i -e password -e BEGIN"
expect "detection runs as 65526" test "$(inspect_service detection '{{.Config.User}}')" = 65526:65526
expect "detection mounts exactly its three secrets" test "$(service_secret_files detection)" = "ca.crt detection_pg_password nats_detection_password"
expect "the detection secret files have the expected owners and modes" test "$(remote "cd compose && sudo stat -c '%n %a %u:%g' secrets/detection_pg_password secrets/nats_detection_password | sed 's#secrets/##' | xargs")" \
    = "detection_pg_password 400 65526:65526 nats_detection_password 600 65526:65526"
expect "the detection password copy equals pg_service_password" remote "cd compose && sudo cmp secrets/detection_pg_password secrets/pg_service_password"
detection_proofs="$(remote_stdin "cd compose && sudo bash -s -- $NATS_BOX_IMAGE" <"$TESTS_DIR/detection-proof.sh")"
printf '%s\n' "$detection_proofs"
detection_value() {
    printf '%s\n' "$detection_proofs" | sed -n "s/^$1 //p"
}
expect "detection stored one tmp-process-seen alert for tenant default" test "$(detection_value alert_rows)" = 1
expect "the alert is high severity on lab-host" grep -q 'tmp-process-seen high lab-host$' <<<"$(detection_value alert_line)"
expect "the alert has its outbox row" test "$(detection_value outbox_rows)" = 1
expect "a restart keeps one alert row" test "$(detection_value rows_after_restart)" = 1
expect "the checkpoint file for default exists in the state volume" grep -q 'default.json' <<<"$(detection_value checkpoint_files)"
expect "the reload audit lines carry the tenant all only" test "$(detection_value audit_all)" -ge 1 -a "$(detection_value audit_other)" = 0
expect "an invalid rules file is refused and audited denied" test "$(detection_value audit_denied)" -ge 1
expect "a changed setting is applied and audited" test "$(detection_value audit_applied)" -ge 1
expect "an event on events.other alerts for tenant other only" test "$(detection_value other_alert_rows)/$(detection_value default_alert_rows_after_other)/$(detection_value other_alert_host)" = 1/1/lab-other
expect "a non-ECS message is dead-lettered" test "$(detection_value dead_not_ecs_added)" -ge 1
expect "a two MiB message is refused by NATS max_payload before any consumer" grep -q 'maximum payload exceeded' <<<"$(detection_value two_mib_publish)"
expect "a one MiB message is published and dead-lettered by the detection consumer" test "$(detection_value dead_one_mib_added)" -ge 1
for attack in publish_event purge consumer_create siem_durable_info metrics_durable_next siem_ack other_inbox; do
    expect "detection attack $attack: permissions violation" test "$(detection_value "atk_$attack")" -ge 1
done
expect "detection cannot publish any of the twelve stream and consumer API subjects" test "$(detection_value atk_api_subjects_refused)" = 12
expect "the refused subjects and a reply named events.victim changed nothing on the streams" test "$(detection_value events_unchanged)$(detection_value dead_unchanged)" = 11
expect "both streams and the three durables are still listed" test "$(detection_value streams_listed)/$(detection_value durables_listed)" = 2/3
expect "no password and no message text is in the detection log" test "$(detection_value log_password_hits)/$(detection_value log_payload_hits)" = 0/0
detection_restarts="$(inspect_service detection '{{.State.Running}} {{.RestartCount}}')"
sleep 60
expect "detection is running and its restart count is unchanged after 60 s" test "$(inspect_service detection '{{.State.Running}} {{.RestartCount}}')" = "$detection_restarts"
compose "stop detection"
expect "detection exits 0 on stop" test "$(remote "sudo docker inspect --format '{{.State.ExitCode}}' ostyr-detection-1")" = 0
compose "start detection"
for service_name in postgres platform web playbooks nats gateway relay clickhouse chschema siem metrics metricalerts detection natsinit; do
    expect "init.sh refuses the service name $service_name as the public host name" remote "cd compose && sudo ./init.sh $service_name 2>&1 | grep -q 'is a compose service name'"
done
expect "the events stream has the byte limit" test "$(nats_box admin nats_admin_password stream info events --json | sed -n 's/.*"max_bytes": *\([0-9]*\).*/\1/p' | head -n 1)" = 1073741824
expect "the gateway certificate names only DNS:gateway" test "$(remote "cd compose && sudo openssl x509 -in secrets/gateway_tls.crt -noout -ext subjectAltName | grep -c 'DNS:'")" = 1
expect "the gateway key fails curl for the public name (an s_server with the gateway key)" remote "cd compose && (sudo timeout 20 openssl s_server -accept 9555 -www -cert secrets/gateway_tls.crt -key secrets/gateway_tls.key >/dev/null 2>&1 &) ; sleep 2; \
    sudo curl -sS --noproxy '*' --max-time 8 --cacert secrets/ca.crt --resolve lab.example:9555:127.0.0.1 -o /dev/null https://lab.example:9555/ 2>&1 | tee /dev/stderr | grep -q 'no alternative certificate subject name'"
expect "the gateway key is accepted for the name gateway" remote "cd compose && (sudo timeout 20 openssl s_server -accept 9556 -www -cert secrets/gateway_tls.crt -key secrets/gateway_tls.key >/dev/null 2>&1 &) ; sleep 2; \
    sudo curl -sS --noproxy '*' --max-time 8 --cacert secrets/ca.crt --resolve gateway:9556:127.0.0.1 -o /dev/null https://gateway:9556/"
expect "the API key fails the name gateway" remote "cd compose && (sudo timeout 20 openssl s_server -accept 9557 -www -cert secrets/api_tls.crt -key secrets/api_tls.key >/dev/null 2>&1 &) ; sleep 2; \
    sudo curl -sS --noproxy '*' --max-time 8 --cacert secrets/ca.crt --resolve gateway:9557:127.0.0.1 -o /dev/null https://gateway:9557/ 2>&1 | tee /dev/stderr | grep -q 'no alternative certificate subject name'"
expect "no s_server proof process is left listening on 9555 to 9557" absent remote "sudo pkill -x openssl; sleep 1; sudo ss -ltn | grep -E ':(9555|9556|9557) '"
expect "the live nats.conf equals the committed golden file once the passwords are replaced by markers" remote "cd compose && sudo cat secrets/nats.conf | sudo env ADMIN_PASSWORD=\$(sudo cat secrets/nats_admin_password) GATEWAY_PASSWORD=\$(sudo cat secrets/nats_gateway_password) SIEM_PASSWORD=\$(sudo cat secrets/nats_siem_password) METRICS_PASSWORD=\$(sudo cat secrets/nats_metrics_password) DETECTION_PASSWORD=\$(sudo cat secrets/nats_detection_password) PLATFORM_PASSWORD=\$(sudo cat secrets/nats_platform_password) tests/mark-nats-passwords.sh | diff - tests/expected-nats.conf"
expect "init.sh refuses a nats.conf with an added line, by name, and changes nothing" remote "sudo rm -rf $VM_WORK_DIR/init-copy && sudo mkdir -p $VM_WORK_DIR/init-copy && sudo cp -a compose/. $VM_WORK_DIR/init-copy/ && cd $VM_WORK_DIR/init-copy && printf 'authorization { token: x }\\n' | sudo tee -a secrets/nats.conf >/dev/null && before=\$(sudo sha256sum secrets/nats.conf) && sudo ./init.sh lab.example 2>&1 | tee /dev/stderr | grep -q 'nats.conf is not the file init.sh renders' && test \"\$before\" = \"\$(sudo sha256sum secrets/nats.conf)\"; status=\$?; sudo rm -rf $VM_WORK_DIR/init-copy; exit \$status"
expect "init.sh warns by name about a gateway certificate with an extra name or a newline name, and changes no file" remote "sudo rm -rf $VM_WORK_DIR/init-copy && sudo mkdir -p $VM_WORK_DIR/init-copy && sudo cp -a compose/. $VM_WORK_DIR/init-copy/ && sudo compose/tests/gateway-san-proof.sh $VM_WORK_DIR/init-copy | tee /dev/stderr | grep -c '^ok' | grep -qx 2; status=\$?; sudo rm -rf $VM_WORK_DIR/init-copy; exit \$status"
expect "chschema finished and exited 0" remote "cd compose && for attempt in \$(seq 1 $LOG_ATTEMPTS); do sudo docker compose --profile passkey ps -a --format '{{.Service}} {{.State}} {{.ExitCode}}' | grep -qx 'chschema exited 0' && exit 0; sleep 2; done; exit 1"
expect "chschema logged its statement count" remote "cd compose && sudo docker compose --profile passkey logs chschema 2>&1 | grep -q 'schema applied: 11 statements'"
expect "chschema runs again with no error (idempotent)" remote "cd compose && sudo docker compose --profile passkey run --rm chschema 2>&1 | grep -q 'schema applied: 11 statements'"
expect "clickhouse is healthy" remote "cd compose && sudo docker compose --profile passkey ps clickhouse --format '{{.Health}}' | grep -qx healthy"
expect "clickhouse publishes no port" absent remote "cd compose && sudo docker compose --profile passkey port clickhouse 8443 | grep -q ."
expect "clickhouse key and users file belong to uid 101 and are mode 600" test "$(remote "cd compose && sudo stat -c '%u %a' secrets/clickhouse_server.key secrets/clickhouse_users | sort -u")" = "101 600"
expect "the ClickHouse certificate names only DNS:clickhouse" test "$(remote "cd compose && sudo openssl x509 -in secrets/clickhouse_server.crt -noout -ext subjectAltName | grep -c 'DNS:clickhouse$'")" = 1
expect "the ClickHouse certificate verifies against the compose CA" remote "cd compose && sudo openssl verify -CAfile secrets/ca.crt secrets/clickhouse_server.crt"
clickhouse_proofs="$(remote_stdin "cd compose && sudo bash -s -- $NATS_BOX_IMAGE" <"$TESTS_DIR/clickhouse-proof.sh")"
printf '%s\n' "$clickhouse_proofs"
clickhouse_value() {
    printf '%s\n' "$clickhouse_proofs" | sed -n "s/^$1 //p"
}
expect "the schema holds 9 objects (6 tables, 3 views) beside the indicator table and dictionary of intel" test "$(clickhouse_value objects)" = 9
expect "the reader reads events (0 rows)" test "$(clickhouse_value reader_select)" = 0
expect "the reader INSERT is refused (497: no grant, and readonly=2 besides)" test "$(clickhouse_value reader_insert_code)" = 497
expect "the reader cannot lift readonly=2 (164)" test "$(clickhouse_value reader_lift_readonly_code)" = 164
expect "ClickHouse refuses an experimental setting for every user (allow_feature_tier, 164)" test "$(clickhouse_value experimental_setting_code)" = 164
expect "the refused INSERT wrote nothing" test "$(clickhouse_value reader_count_after_refused)" = 0
expect "the ingest writer inserts into events" test "$(clickhouse_value ingest_insert)" = 0
expect "the reader sees the ingested row" test "$(clickhouse_value reader_count_after_insert)" = 1
expect "the ingest writer cannot read events (497)" test "$(clickhouse_value ingest_select_code)" = 497
expect "the metrics writer inserts a sample and the rollup view fills" test "$(clickhouse_value metrics_insert)" = 0 -a "$(clickhouse_value rollup_rows)" = 1
expect "the metrics writer cannot read samples and cannot write a rollup (497 and 497)" test "$(clickhouse_value metrics_select_code)/$(clickhouse_value metrics_rollup_insert_code)" = "497/497"
expect "the refused rollup INSERT left the rollup at one row" test "$(clickhouse_value rollup_rows_after_forgery)" = 1
expect "no ClickHouse web page answers (404 for /play, /dashboard, /js)" test "$(clickhouse_value page_play)/$(clickhouse_value page_dashboard)/$(clickhouse_value page_js)" = "404/404/404"
expect "a GET query on / gets 404, only POST is served" test "$(clickhouse_value get_root_select)" = 404
expect "the metrics writer cannot write events (497)" test "$(clickhouse_value metrics_events_code)" = 497
expect "the ingest writer cannot write metrics (497)" test "$(clickhouse_value ingest_metrics_code)" = 497
expect "neither the reader nor the ingest writer can DROP" test "$(clickhouse_value reader_ddl_code)/$(clickhouse_value ingest_ddl_code)" = "497/497"
expect "the reader profile changes only readonly" test "$(clickhouse_value reader_changed_settings)" = "readonly,database,"
expect "the reader runs under readonly=2" test "$(clickhouse_value reader_readonly)" = 2
expect "a wrong password is refused (516)" test "$(clickhouse_value wrong_password_code)" = 516
expect "no default user answers (194 password required, with no and an empty password)" test "$(clickhouse_value default_user_code)/$(clickhouse_value default_empty_password_code)" = "194/194"
expect "the ping answers over verified TLS for the name clickhouse" test "$(clickhouse_value name_check)" = "Ok."
expect "another name fails the certificate check" test "$(clickhouse_value wrong_name)" = 1
expect "plain HTTP 8123 is refused inside the network (curl exit 7)" test "$(clickhouse_value plain_http_8123)" = 7
expect "the native, TLS native, MySQL and PostgreSQL ports are refused (curl exit 7)" test "$(clickhouse_value native_9000)$(clickhouse_value native_tls_9440)$(clickhouse_value mysql_9004)$(clickhouse_value postgres_9005)" = 7777
expect "plain HTTP on the TLS port gets no answer (curl exit not 0)" test "$(clickhouse_value plain_on_tls_port)" != 0
intel_clickhouse_proofs="$(remote_stdin "cd compose && sudo bash -s -- $NATS_BOX_IMAGE" <"$TESTS_DIR/intel-clickhouse-proof.sh")"
printf '%s\n' "$intel_clickhouse_proofs"
intel_clickhouse_values() {
    local name
    for name in "$@"; do
        printf '%s\n' "$intel_clickhouse_proofs" | sed -n "s/^$name //p"
    done | xargs
}
expect "ClickHouse listens on port 9440 on 127.0.0.1 only" test "$(intel_clickhouse_values dictionary_listeners)" = "0100007F:24E0"
expect "intelread sees no event of another tenant, writes nothing, cannot lift readonly and reads no metric" test "$(intel_clickhouse_values intelread_events intelread_insert_code intelread_lift_readonly_code intelread_metrics_code)" = "0 497 164 497"
expect "intelload signs in and can neither read, write nor drop events, nor make another table" \
    test "$(intel_clickhouse_values intelload_login intelload_events_select_code intelload_events_insert_code intelload_events_drop_code intelload_other_table_code)" = "intelload 497 497 497 497"
expect "ostyr_dict is refused from another container whatever way it is named (516)" test "$(intel_clickhouse_values dict_outside_code dict_outside_header_code dict_outside_parameter_code)" = "516 516 516"
expect "ostyr_dict is refused from another container that claims the loopback address, with and without a password (516)" test "$(intel_clickhouse_values dict_forwarded_code dict_forwarded_password_code)" = "516 516"
expect "inside the ClickHouse container ostyr_dict signs in, reads no event and cannot lift readonly" test "$(intel_clickhouse_values dict_inside dict_inside_events_code dict_inside_lift_readonly_code)" = "ostyr_dict 497 164"
remote "sudo ss -ltnp"
zitadel_proofs="$(remote "cd compose && sudo bash tests/zitadel-proof.sh $vm_address")"
printf '%s\n' "$zitadel_proofs"
zitadel_value() {
    printf '%s\n' "$zitadel_proofs" | sed -n "s/^$1 //p"
}
expect "zitadel is healthy and zitadelinit exited 0" test "$(zitadel_value zitadel_health)/$(zitadel_value zitadelinit_exit)" = "healthy/0"
expect "the second zitadelinit run exits 0 and finishes by the same line" test "$(zitadel_value rerun_exit)/$(zitadel_value rerun_last_line)" = "0/zitadel provisioning finished:"
expect "docker compose --profile passkey port zitadel prints no host port and no zitadel container publishes one" test "$(zitadel_value zitadel_port_output)/$(zitadel_value zitadel_published)" = "[:0]/[0]"
expect "the probe works from the members (platform by name, zitadelinit by address)" test "$(zitadel_value control_platform_by_name)/$(zitadel_value control_zitadelinit_by_ip)" = "0/0"
for service in web gateway relay siem metrics metricalerts detection playbooks natsinit chschema nats clickhouse; do
    expect "$service cannot resolve or reach zitadel (6 and 28)" test "$(zitadel_value reach_name_$service)/$(zitadel_value reach_ip_$service)" = "6/28"
done
expect "postgres reaches zitadel only through zitadel_pg (name 0, the zitadel_net address 28)" test "$(zitadel_value reach_name_postgres)/$(zitadel_value reach_ip_postgres)" = "0/28"
expect "the host LAN address and localhost have no zitadel port" test "$(zitadel_value reach_lan_address)$(zitadel_value reach_localhost)" != "00" -a "$(zitadel_value reach_localhost)" = 7
expect "the instance key, the login token, the masterkey and the client secret are 0600 owned by 65532" test "$(zitadel_value mode_instance_key)/$(zitadel_value mode_login_token)/$(zitadel_value mode_masterkey)/$(zitadel_value mode_client_secret)" = "600 65532 1/600 65532/600 65532/600 65532"
expect "no running container mounts the instance key directory" test "$(zitadel_value running_containers_mounting_key_directory)" = 0
expect "no secret, JWT or bearer is in any argv (strace), docker inspect, log or image layer" test "$(zitadel_value secret_in_argv)$(zitadel_value jwt_or_bearer_in_argv)$(zitadel_value secret_in_inspect)$(zitadel_value secret_in_logs)$(zitadel_value secret_in_image_layers)" = 00000
expect "the strace saw the curl calls (the argv check can see them)" test "$(zitadel_value strace_has_curl)" -gt 0
expect "after provisioning the humans are the administrator, the decoy and the seven test users, the decoy being in the tenant organisation, with one passkey and no password and no TOTP" test "$(zitadel_value readback_humans)/$(zitadel_value readback_decoy_methods)" = "admin,lab-analyst,lab-auditor,lab-inactive,lab-nopasskey,lab-reader,lab-responder,lab-web,ostyr-decoy/AUTHENTICATION_METHOD_TYPE_PASSKEY" -a "$(zitadel_value readback_decoy_org)" = "$(zitadel_value readback_tenant_org)"
expect "the two organisations are the admin one and the tenant one, the five roles exist" test "$(zitadel_value readback_organisations)/$(zitadel_value readback_roles)" = "ostyr-default,ostyr-instance-admin/administrator,analyst,auditor,reader,responder"
expect "the instance login policy (the instance-admin organisation only) still forces MFA with OTP only, no register, no external IdP, unknown names ignored, no email or phone login" test "$(zitadel_value readback_login_policy)" = "true false false true true true SECOND_FACTOR_TYPE_OTP"
expect "the tenant organisation has its own login policy: custom, no password, no register, no external IdP, no forced MFA, passkeys allowed, unknown names ignored, no second or multi factor" test "$(zitadel_value readback_org_login_policy)" = "false false false false false PASSWORDLESS_TYPE_ALLOWED true 0 0"
expect "the v2 login settings of the tenant organisation read back as an organisation policy with passkeys allowed and no password" test "$(zitadel_value readback_org_login_settings)" = "RESOURCE_OWNER_TYPE_ORG PASSKEYS_TYPE_ALLOWED false"
expect "oidc.yaml names the amr mfa and zitadel-platform.yaml the relying party of the public name on the web port, the one passkey-rp read" remote "cd compose && sudo grep -qx 'mfa_amr: \[mfa\]' secrets/zitadel-settings/oidc.yaml && sudo grep -qx 'rp_id: $PUBLIC_HOST' secrets/zitadel-settings/zitadel-platform.yaml && sudo grep -qx 'rp_origin: https://$PUBLIC_HOST:9443' secrets/zitadel-settings/zitadel-platform.yaml"
expect "lockout is 0/0, the complexity is 8 with upper, lower, number and symbol, login V2 is required at core-api" test "$(zitadel_value readback_lockout)/$(zitadel_value readback_complexity)/$(zitadel_value readback_feature_login_v2)" = "0/0/8 true true true true/true https://platform:8443/login"
expect "the settings files hold the live client id, project id, tenant organisation id and the role claim" test "$(zitadel_value settings_client_id_matches)$(zitadel_value settings_audience_matches)$(zitadel_value settings_org_matches)$(zitadel_value settings_project_matches)$(zitadel_value settings_org_scope_matches)$(zitadel_value settings_role_map)" = "yesyesyesyes15"
expect "the login client can list only itself, and cannot read the decoy, set a password, register a TOTP, create a user, add a member or read the admin organisation" test "$(zitadel_value login_client_list_users_v2)/$(zitadel_value login_client_list_users_management)/$(zitadel_value login_client_get_decoy)/$(zitadel_value login_client_set_password)/$(zitadel_value login_client_register_totp)/$(zitadel_value login_client_create_user)/$(zitadel_value login_client_add_instance_member)/$(zitadel_value login_client_get_admin_org)/$(zitadel_value login_client_list_orgs)" = "200 users login-client/403/403/403/403/403/403/403/403"
zitadel_attacks="$(remote "cd compose && sudo bash tests/zitadel-attacks.sh")"
printf '%s\n' "$zitadel_attacks"
expect "nineteen refused provisioning files (a renamed project, application and decoy, two role words, no final newline, bad tenant, second tenant, other organisation, admin organisation, two decoy collisions among them) are each refused by name, with the organisations, users and live settings files unchanged" test "$(grep -c '^attack_[a-z_]*_message 1$' <<<"$zitadel_attacks" | tr -d '\n')/$(grep -c '^attack_[a-z_]*_state_unchanged yes$' <<<"$zitadel_attacks")/$(grep -c '^attack_[a-z_]*_files_unchanged yes$' <<<"$zitadel_attacks")" = "22/19/21"
expect "a failure after the application leaves the live files byte-identical (no secret, no temporary file), and the next run regenerates the secret" test "$(sed -n 's/^attack_mid_run_files_unchanged //p;s/^attack_mid_run_secret_present //p;s/^attack_mid_run_recovery_exit //p;s/^attack_mid_run_secret_regenerated //p' <<<"$zitadel_attacks" | tr '\n' ' ')" = "yes no 0 yes "
expect "the same failure with the secret file present and paired leaves the live files byte-identical and the secret kept, and the next run exits 0 keeping it" test "$(sed -n 's/^attack_mid_run_present_files_unchanged //p;s/^attack_mid_run_present_secret_kept //p;s/^attack_mid_run_present_recovery_exit //p' <<<"$zitadel_attacks" | tr '\n' ' ')" = "yes 0 yes "
expect "a secret file paired with another client id is regenerated, the pairing is recorded again, and the next run keeps it" test "$(sed -n 's/^attack_pairing_exit //p;s/^attack_pairing_secret_regenerated //p;s/^attack_pairing_recorded_client_restored //p;s/^attack_pairing_rerun_secret_kept //p' <<<"$zitadel_attacks" | tr '\n' ' ')" = "0 yes yes yes "
expect "the same failure with the secret written straight to the live file (mutant) is caught by that proof" test "$(sed -n 's/^attack_mid_run_mutant_secret_present //p' <<<"$zitadel_attacks")" = yes -a "$(sed -n 's/^attack_mid_run_mutant_files_unchanged //p' <<<"$zitadel_attacks")" = no
expect "the strace check sees a planted 207-character needle in an argv (it can fail)" test "$(zitadel_value strace_planted_long_needle_seen)" -ge 1
expect "a decoy recreated under strace has no password prefix and no HMAC key in any argv and no authentication method" test "$(zitadel_value decoy_create_argv_leaks)/$(zitadel_value decoy_recreated)" = "0/yes"
expect "the login client creates and deletes a session" test "$(zitadel_value login_client_session_create)/$(zitadel_value login_client_session_delete)" = "201/200"
expect "25 failed password checks cost the same at the start and at the end (the tarpit is off), and the user is not locked" test "$(zitadel_value tarpit_last_avg_ms)" -lt "$(( $(zitadel_value tarpit_first_avg_ms) * 3 / 2 + 200 ))" -a "$(zitadel_value after_failures_user_check)" = 201

enrol_proofs="$(remote "cd compose && sudo bash tests/zitadel-enrol-proof.sh")"
printf '%s\n' "$enrol_proofs"
enrol_value() {
    printf '%s\n' "$enrol_proofs" | sed -n "s/^$1 //p"
}
expect "the enrolment token is 0600 owned by 65532, is in no settings directory, left no staged file and is mounted by no running container" test "$(enrol_value enrol_token_mode)/$(enrol_value enrol_token_in_the_settings_directory)/$(enrol_value enrol_token_staged_file_left)/$(enrol_value enrol_token_mounted_by_running_containers)" = "600 65532/0/0/0"
expect "a rerun of zitadelinit keeps the user, the token id and the token file, and removes nothing" test "$(enrol_value enrol_rerun_exit)/$(enrol_value enrol_rerun_idempotent)/$(enrol_value enrol_rerun_last_line)/$(enrol_value enrol_rerun_removed_nothing)" = "0/yes/zitadel provisioning finished:/0"
expect "the enrolment token is in no argv (strace sees curl and a planted needle), docker inspect, container log or image layer" test "$(enrol_value enrol_needles)/$(enrol_value enrol_strace_sees_planted_needle)/$(enrol_value enrol_token_in_argv)$(enrol_value enrol_token_in_inspect)$(enrol_value enrol_token_in_logs)$(enrol_value enrol_token_in_image_layers)" = "2/1/0000" -a "$(enrol_value enrol_strace_sees_curl)" -gt 0
expect "with the enrolment token a tenant human is read (200, tenant organisation), a user of the instance-admin organisation and the login client are 404 AUTHZ-cdgFk, creating a human is 403 AUTH-5mWD2" test "$(enrol_value measure_enrol_get_tenant_human)/$(enrol_value measure_enrol_get_instance_admin_user)/$(enrol_value measure_enrol_get_login_client)/$(enrol_value measure_enrol_create_human)" = "200 1/404 AUTHZ-cdgFk/404 AUTHZ-cdgFk/403 AUTH-5mWD2"
expect "permissionCheckV2 is on after zitadelinit and the enrolment token gets no totalResult from a session search by user id, by ids, by user agent or with no filter" test "$(enrol_value measure_permission_check_v2)/$(enrol_value measure_oracle_enrol_user_id)/$(enrol_value measure_oracle_enrol_ids)/$(enrol_value measure_oracle_enrol_agent)/$(enrol_value measure_oracle_enrol_all)" = "true/200 absent/200 absent/200 absent/200 absent"
expect "the login client token, which holds instance-wide session.read by design, still sees totalResult on a search by user id and with no filter (named residual)" test "$(enrol_value measure_oracle_login_user_id)/$(enrol_value measure_oracle_login_all)" = "200 present/200 present"
expect "the login client token still cannot register a passkey (403 AUTH-AWfge)" test "$(enrol_value measure_login_client_register_passkey)" = "403 AUTH-AWfge"
expect "the enrolment token registers a passkey (200) but cannot delete a passkey, delete a TOTP, set a password, issue a registration link, delete a human (403)" test "$(enrol_value measure_enrol_register_passkey)/$(enrol_value measure_enrol_delete_passkey)/$(enrol_value measure_enrol_delete_totp)/$(enrol_value measure_enrol_set_password)/$(enrol_value measure_enrol_registration_link)/$(enrol_value measure_enrol_delete_human)" = "200 /403 AUTH-AWfge/403 AUTH-AWfge/403 AUTH-AWfge/403 AUTH-5mWD2/403 AUTH-AWfge"
expect "the enrolment token can add a PAT and a key to its own user (v2), not a secret, and nothing through the management API; none of it on the login client" test "$(enrol_value measure_enrol_add_pat_to_enrol_client)/$(enrol_value measure_enrol_add_key_to_enrol_client)/$(enrol_value measure_enrol_add_secret_to_enrol_client)/$(enrol_value measure_enrol_management_add_pat_to_enrol_client)/$(enrol_value measure_enrol_add_pat_to_login_client)/$(enrol_value measure_enrol_add_key_to_login_client)" = "200 /200 /405 /403 AUTH-5mWD2/404 AUTHZ-cdgFk/404 AUTHZ-cdgFk"
expect "the next run deletes the extra token and key that the enrolment token minted and writes a new token" test "$(enrol_value measure_cleanup_exit)/$(enrol_value measure_cleanup_removed_line)" = "0/1"
expect "ORG_OWNER granted by hand, ORG_OWNER only, a renamed user, a second ORG_OSTYR_ENROL holder and a human of the same name are each refused by name with every settings file and the token unchanged and no token in the log" test "$(for attack in grant_owner owner_only renamed second_holder human_name; do printf '%s%s%s%s ' "$(enrol_value "attack_${attack}_exit")" "$(enrol_value "attack_${attack}_message")" "$(enrol_value "attack_${attack}_files_unchanged")" "$(enrol_value "attack_${attack}_token_leak")"; done)" = "11yes0 11yes0 11yes0 11yes0 11yes0 "
expect "after restoring the state a rerun exits 0 and changes nothing" test "$(enrol_value attack_restored_rerun_exit)/$(enrol_value attack_restored_idempotent)" = "0/yes"
expect "an extra token, an extra key and a deleted token file each give a new token with the others removed, and a deleted user is recreated with a readable tenant human" test "$(enrol_value attack_extra_pat_exit)$(enrol_value attack_extra_pat_rotated)$(enrol_value attack_extra_pat_removed_line)/$(enrol_value attack_extra_key_exit)$(enrol_value attack_extra_key_removed_line)/$(enrol_value attack_token_file_removed_exit)$(enrol_value attack_token_file_removed_rotated)/$(enrol_value attack_user_deleted_exit)$(enrol_value attack_user_deleted_recreated)/$(enrol_value after_recreate_enrol_get_tenant_human)" = "0yes1/01/0yes/0yes/200 1"

expect "a zitadelinit run repairs the enrolment user the earlier proofs polluted (extra key and token removed) and exits 0" remote "cd compose && sudo docker compose --profile passkey run --rm -T zitadelinit </dev/null 2>&1 | grep -q '^zitadel provisioning finished'"
passkey_proofs="$(remote "cd compose && sudo bash tests/passkey-proof.sh lab.example")"
printf '%s\n' "$passkey_proofs"
passkey_value() {
    printf '%s\n' "$passkey_proofs" | sed -n "s/^$1 //p"
}
expect "passkeyenrol runs, its link names the public origin on 9445, and a page, its script and a wrong code answer 200, 200, 400" test "$(passkey_value service_state)/$(passkey_value link_shape)/$(passkey_value page_status)/$(passkey_value script_status)/$(passkey_value bad_code_start_status)" = "running/https://lab.example:9445/enrol#default.<code>/200/200/400"
expect "an enrolment with the link succeeds (start 200, finish 200), the spent code is refused (400) and a forged Forwarded header changes nothing (200)" test "$(passkey_value start_status)/$(passkey_value finish_status)/$(passkey_value reuse_start_status)/$(passkey_value forged_forwarded_page_status)" = "200/200/400/200"
expect "the credential enrolled on port 9445 signs a Zitadel login with the web origin on 9443, an unregistered key does not" test "$(passkey_value login_from_web_origin)/$(passkey_value login_with_unregistered_key | sed 's/_[0-9]*$//')" = "accepted/refused"
expect "the service is read-only, drops every capability, runs as 65532, publishes nothing and sits on passkey_pg, zitadel_net and the internal waf_passkey only" test "$(passkey_value service_cap_drop)/$(passkey_value service_ports)/$(passkey_value service_networks)" = "[ALL] true 65532:65532 [no-new-privileges:true]/8443/tcp= 9443/tcp= /ostyr_passkey_pg ostyr_waf_passkey ostyr_zitadel_net "
expect "after a zitadelinit repair that rotated the token the service opens starts again with no restart" test "$(passkey_value starts_open_without_restart)" = yes
readonly ENROL_SOURCE_CODE=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
remote "sudo cat compose/secrets/ca.crt" >"$REPO_DIR/target/$task_id-passkey-ca.crt"
client_status="$(curl --noproxy '*' --silent --output /dev/null --write-out '%{http_code}' --cacert "$REPO_DIR/target/$task_id-passkey-ca.crt" --resolve "lab.example:9445:$vm_address" \
    -H 'Content-Type: application/json' -H 'Forwarded: for=203.0.113.9' -H 'X-Forwarded-For: 203.0.113.9' --data '{"tenant":"default","code":"'"$ENROL_SOURCE_CODE"'"}' https://lab.example:9445/enrol/start || true)"
audit_source="$(remote "sudo docker run --rm -v ostyr_passkeystate:/s:ro ostyr-zitadel-init:local tail -n 1 /s/audit.log </dev/null | grep -o '\"parameters\":{[^}]*}'" || true)"
printf 'info the source the service saw for a request from the lab host with forged Forwarded headers: %s\n' "$audit_source"
expect "a request from another machine with forged Forwarded and X-Forwarded-For headers is counted under that machine's own address, never the forged one, the WAF edge gateway or the WAF address as the source (the WAF is only the named forwarder)" test "$client_status" = 400 -a -n "$audit_source" -a "$(grep -c -e '"forwarded_by":"172.29.73.10"' <<<"$audit_source")" = 1 -a "$(sed 's/.*"source":"\([^"]*\)".*/\1/' <<<"$audit_source" | grep -c -x -e 203.0.113.9 -e 172.29.70.1 -e 172.29.73.10)" = 0
expect "only passkeyenrol mounts the token directory, and the token is in no docker inspect, container log or image layer" test "$(passkey_value token_mounted_by)/$(passkey_value token_in_inspect)$(passkey_value token_in_logs)$(passkey_value token_in_image_layers)" = "/ostyr-passkeyenrol-1 /000"
remote_stdin_link() {
    printf '%s\n' "$1" | remote_stdin "cd compose && sudo bash tests/passkey-login-proof.sh secrets/ca.crt $2"
}

decoy_register_output="$(remote "cd compose && sudo ./install.sh $PUBLIC_HOST --new-admin-link" 2>&1 || true)"
admin_link="$(sed -n 's/^admin_enrolment_link: //p' <<<"$decoy_register_output")"
tamper_output="$(remote "cd compose && sudo docker compose --profile passkey run --rm -T --no-deps -v \$PWD/tests/zitadel-decoy.sh:/etc/ostyr-zitadel-init/decoy.sh:ro zitadeladmin /bin/sh /etc/ostyr-zitadel-init/decoy.sh tamper </dev/null" | tail -n 1)"
tamper_run="$(remote "cd compose && sudo docker compose --profile passkey run --rm -T zitadelinit </dev/null 2>&1; echo exit=\$?")"
printf '%s\n' "$tamper_run" | tail -n 3
expect "a second factor added by hand to the tenant organisation login policy is refused by name before any write" test "$tamper_output" = "org second factor added" -a "$(grep -c 'the live tenant organisation login policy lists a second or multi factor: refused before any write' <<<"$tamper_run")" = 1 -a "$(tail -n 1 <<<"$tamper_run")" = "exit=1"
expect "the hand-made second factor is removed again, zitadelinit passes and finds the tenant organisation policy unchanged" test "$(remote "cd compose && sudo docker compose --profile passkey run --rm -T --no-deps -v \$PWD/tests/zitadel-decoy.sh:/etc/ostyr-zitadel-init/decoy.sh:ro zitadeladmin /bin/sh /etc/ostyr-zitadel-init/decoy.sh restore </dev/null" | tail -n 1)" = "org second factor removed" -a "$(remote "cd compose && sudo docker compose --profile passkey run --rm -T zitadelinit </dev/null 2>&1" | grep -c -e '^org login policy unchanged$' -e '^zitadel provisioning finished')" = 2
expect "install.sh rerun registered a passkey for the decoy recreated by the earlier proofs and printed one new link" test "$(grep -c -x -e 'install: step decoy' <<<"$decoy_register_output")/$(grep -c '^admin_enrolment_link: https://' <<<"$decoy_register_output")" = "1/1"
login_proofs="$(remote_stdin_link "$admin_link" "")"
printf '%s\n' "$login_proofs"
login_value() {
    printf '%s\n' "$login_proofs" | sed -n "s/^$1 //p"
}
expect "the administrator enrolled by the install.sh link on 9445 signs in through the web service on 9443 and lists /alerts with the session cookie" test "$(login_value admin_enrol)/$(login_value admin_web_login)/$(login_value admin_alerts_status)" = "enrolled/200/200"
expect "a Zitadel session password check is refused for the administrator and for a lab user (400 COMMAND-Dft32), core-api POST /auth/login is 401 with a password_disabled audit line, and web POST /login is 404" test "$(login_value zitadel_password_admin)/$(login_value zitadel_password_user)/$(login_value api_password_login)/$(login_value web_password_post)" = "400 COMMAND-Dft32/400 COMMAND-Dft32/401/404" -a "$(login_value api_password_audited)" -ge 1
for unknown_kind in nobody-here lab-inactive lab-nopasskey; do
    expect "$unknown_kind gets a start reply with the administrator's key set and lengths and a finish byte-identical to a wrong-key administrator finish" test "$(login_value "start_shape_$unknown_kind")/$(login_value "finish_$unknown_kind")" = "same/identical"
done
expect "the platform log holds no decoy warning after those logins (the decoy has its passkey)" test "$(login_value decoy_warnings)" = 0
remote_bare "sleep $RATE_PAUSE_SECONDS"
expect "the negative control deleted the decoy passkey with the instance key" test "$(remote "cd compose && sudo docker compose --profile passkey run --rm -T --no-deps -v \$PWD/tests/zitadel-decoy.sh:/etc/ostyr-zitadel-init/decoy.sh:ro zitadeladmin /bin/sh /etc/ostyr-zitadel-init/decoy.sh delete </dev/null" | tail -n 1)" = "decoy passkeys deleted: 1"
expect "one unknown-user login with no decoy passkey makes the warning count 1 (the check can fail)" test "$(remote "cd compose && sudo bash tests/passkey-login-proof.sh secrets/ca.crt unknown </dev/null" | sed -n 's/^decoy_warnings //p')" = 1
remote "cd compose && sudo ./install.sh $PUBLIC_HOST" >/dev/null 2>&1 || true
remote_bare "sleep $RATE_PAUSE_SECONDS"
expect "after install.sh rerun registered the decoy passkey the next unknown-user login leaves the warning count at 1" test "$(remote "cd compose && sudo bash tests/passkey-login-proof.sh secrets/ca.crt unknown </dev/null" | sed -n 's/^decoy_warnings //p')" = 1
heartbeat_proofs="$(remote "cd compose && sudo bash tests/heartbeat-proof.sh /tmp/heartbeat-proof")"
printf '%s\n' "$heartbeat_proofs"
for pair in playbooks:65533 certs:65524 grc:65523 attackpaths:65522 hunt:65521 oncall:65520 metricalerts:65527; do
    service="${pair%%:*}"
    uid="${pair##*:}"
    expect "$service is healthy from a cold install and its probe answers ok" test "$(grep -c -x -e "healthy_$service 1" -e "probe_$service ok" <<<"$heartbeat_proofs")" = 2
    expect "$service heartbeat directory is a tmpfs nosuid nodev noexec of 64k, mode 700, owned by $uid" \
        grep -qE "^tmpfs_$service .*nosuid,nodev,noexec.* tmpfs .*size=64k,mode=700,uid=$uid,gid=$uid(,[a-z0-9]+)* uid=$uid\$" <<<"$heartbeat_proofs"
    expect "$service heartbeat file is a regular file owned by $uid" grep -qx "file_$service regular empty file 600 $uid:$uid" <<<"$heartbeat_proofs"
    expect "a frozen $service turns unhealthy with the output stale and the container still exists" \
        test "$(grep -c -x -e "frozen_unhealthy_$service 1" -e "frozen_output_$service stale" -e "frozen_running_$service true" <<<"$heartbeat_proofs")" = 3
    expect "a thawed $service is healthy again" grep -qx "thawed_healthy_$service 1" <<<"$heartbeat_proofs"
    for kind in fifo symlink; do
        expect "a $kind planted at the $service heartbeat path is logged once, the service stays up and the probe says not a regular file" \
            test "$(grep -c -x -e "${kind}_failing_logged_$service 1" -e "${kind}_stayed_running_$service 1" -e "${kind}_probe_$service not a regular file" <<<"$heartbeat_proofs")" = 3
        expect "$service recovers after the $kind is removed" test "$(grep -c -x -e "${kind}_recovered_$service 1" -e "${kind}_ok_again_$service 1" <<<"$heartbeat_proofs")" = 2
    done
    expect "a restarted $service reads missing and is never healthy before its first touch, then healthy once the migrations table lock is released" \
        test "$(grep -c -x -e "restart_missing_$service 1" -e "restart_health_$service starting" -e "restart_healthy_$service 1" <<<"$heartbeat_proofs")" = 3
done
expect "the migrations table was locked while the services restarted" grep -qx "migrations_table_locked 1" <<<"$heartbeat_proofs"
expect "a symlink at the heartbeat path leaves its target untouched for every service" test "$(grep -c -x 'symlink_target_untouched_[a-z]* 1' <<<"$heartbeat_proofs")" = 7
expect "a heartbeat path aimed at the settings, pg or audit file is refused naming heartbeat_file and changes nothing" \
    test "$(grep -c -x 'refuse_[a-z]*_[a-z]* exit_nonzero=1 names_heartbeat=[1-9][0-9]* target_unchanged=1' <<<"$heartbeat_proofs")" = 6
bus_proofs="$(remote "cd compose && sudo bash tests/bus-heartbeat-proof.sh")"
printf '%s\n' "$bus_proofs"
for triple in siem:65529 metrics:65528 detection:65526 gateway:65534 relay:65531; do
    service="${triple%%:*}"
    uid="${triple##*:}"
    expect "$service is healthy from a cold install and its probe answers ok" test "$(grep -c -x -e "healthy_$service 1" -e "probe_$service ok" <<<"$bus_proofs")" = 2
    expect "$service heartbeat directory is a tmpfs nosuid nodev noexec of 64k, mode 700, owned by $uid" \
        grep -qE "^tmpfs_$service .*nosuid,nodev,noexec.* tmpfs .*size=64k,mode=700,uid=$uid,gid=$uid(,[a-z0-9]+)* uid=$uid\$" <<<"$bus_proofs"
    expect "a frozen $service turns unhealthy with the output stale and the container still exists, then healthy again" \
        test "$(grep -c -x -e "frozen_unhealthy_$service 1" -e "frozen_output_$service stale" -e "frozen_running_$service true" -e "thawed_healthy_$service 1" <<<"$bus_proofs")" = 4
    expect "a restarted $service is starting, not healthy, before its first touch, then healthy" \
        test "$(grep -c -x -e "restart_health_$service starting" -e "restart_healthy_$service 1" <<<"$bus_proofs")" = 2
done
expect "no handshake other than the relay-tcp probe's bare connection ended at the gateway, none was refused at the relay, and the probe's own count stays within one per interval" \
    test "$(grep -c -x -e 'gateway_refused_handshakes 0' -e 'relay_refused_connections 0' -e 'gateway_probe_endings_within_bound 1' <<<"$bus_proofs")" = 3
expect "the relay refusal count fires on 30 connections from one source (the zero above is a real zero)" grep -qx 'relay_counter_fires 1' <<<"$bus_proofs"
sla_container="$(service_container sla)"
sla_proofs="$(remote "cd compose && sudo bash tests/sla-proof.sh secrets/ca.crt $sla_container $NATS_BOX_IMAGE")"
printf '%s\n' "$sla_proofs"
expect "sla migrated, completed its first round without a failure and is healthy" test "$(grep -c -x -e 'sla_round_logged 1' -e 'sla_health_after_first_round healthy' -e 'sla_failed_rounds 0' <<<"$sla_proofs")" = 3
expect "the first report is stored and GET /sla/reports lists it for lab-analyst and lab-reader, 403 for the responder, 401 without a token" test "$(grep -c -x -e 'sla_first_report_stored 1' -e 'list_status 200' -e 'get_status 200' -e 'csv_status 200' -e 'reader_list_status 200' -e 'responder_list_status 403' -e 'no_token_list_status 401' <<<"$sla_proofs")" = 7
expect "with no samples the report holds both services as unknown, never up" grep -qx 'get_unknown_services 2' <<<"$sla_proofs"
expect "a row of tenant other is visible to reader and invisible to slametrics on all four metric tables, and the views still fill the rollups" test "$(grep -c -x -e 'reader_other_metric_[a-z0-9_]* [1-9][0-9]*' -e 'slametrics_other_metric_[a-z0-9_]* 0' -e 'default_rows_equal_metric_[a-z0-9_]* 1' <<<"$sla_proofs")" = 12
expect "slametrics cannot read events, write, lift readonly or widen the row policy with additional_table_filters" test "$(grep -c -x -e 'slametrics_events_code 497' -e 'slametrics_insert_code 497' -e 'slametrics_lift_readonly_code 164' <<<"$sla_proofs")" = 3
expect "metricalerts still reads metric_samples as reader and raises its alert for tenant default only" test "$(grep -c -x -e 'metricalerts_alert_rows [1-9][0-9]*' -e 'metricalerts_other_tenant_alerts 0' <<<"$sla_proofs")" = 2
expect "a seeded month is read through the hour rollup: platform-health below 100 percent with 3600 down seconds, relay-tcp unknown" test "$(grep -c -x -e 'second_report_availability name:platform-health,availability_percent:99.8611 name:relay-tcp,availability_percent:null' -e 'second_report_down_seconds 3600' <<<"$sla_proofs")" = 2
expect "sla mounts exactly its settings directory, state volume, the CA and its two password copies" grep -qx 'sla_mounts /etc/ostyr /run/secrets/pg_ca /run/secrets/sla_clickhouse_password /run/secrets/sla_pg_password /var/lib/ostyr-sla' <<<"$sla_proofs"
expect "SIGTERM stops sla with exit code 0 within its 70 second grace, never killed" test "$(grep -c -x -E -e 'sla_exit_code 0' -e 'sla_stopped_by_signal 1' -e 'sla_stop_timeout 70' -e 'sla_stop_seconds ([0-9]|[1-6][0-9])' <<<"$sla_proofs")" = 4
expect "sla runs as 61179 and no secret text is in its log" test "$(grep -c -x -e 'sla_user 61179:61179' -e 'sla_log_secret_hits 0' <<<"$sla_proofs")" = 2
expect "the sla password copies are 400 for 61179 and equal their sources" remote "cd compose && sudo stat -c '%n %a %u:%g' secrets/sla_pg_password secrets/sla_clickhouse_password | xargs \
    | grep -qx 'secrets/sla_pg_password 400 61179:61179 secrets/sla_clickhouse_password 400 61179:61179' && sudo cmp secrets/sla_pg_password secrets/pg_service_password && sudo cmp secrets/sla_clickhouse_password secrets/clickhouse_slametrics_password"
for check in readonly cap no-new publish; do
    case "$check" in
    readonly) expect "the sla root filesystem is read-only" test "$(inspect_service sla '{{.HostConfig.ReadonlyRootfs}}')" = true ;;
    cap) expect "the sla service drops every capability" test "$(inspect_service sla '{{.HostConfig.CapDrop}}')" = "[ALL]" ;;
    no-new) expect "the sla service has no-new-privileges" test "$(inspect_service sla '{{.HostConfig.SecurityOpt}}')" = "[no-new-privileges:true]" ;;
    publish) expect "sla publishes no port" test -z "$(published_ports sla)" ;;
    esac
done
intel_proofs="$(remote "cd compose && sudo INTEL_PROOF_WATCH=${INTEL_PROOF_WATCH:-1} bash tests/intel-proof.sh secrets/ca.crt $NATS_BOX_IMAGE $VM_WORK_DIR/intel-work")"
printf '%s\n' "$intel_proofs"
intel_lines() {
    grep -c -x -E "$@" <<<"$intel_proofs"
}
expect "the intel proof ran to its end" test "$(intel_lines 'proof_end 1')" = 1
expect "with no feed file intel runs, names each of the two feeds and has no heartbeat" test "$(intel_lines -e 'cold_running true' -e 'cold_missing_(threatfox|feodo) 1' -e 'cold_probe missing')" = 4
expect "intel runs as 61170 with 1 GiB, a 1500 second grace and a 1800 second start period, and its feeds mount is read-only" \
    test "$(intel_lines -e 'limits 61170:61170 1073741824 1500 30m0s' -e 'feeds_mount_rw false' -e 'feeds_dir 755 0:0')" = 3
expect "intel mounts exactly its settings, its state, the feeds, the CA and its three passwords" test "$(intel_lines \
    'intel_mounts /etc/ostyr /run/secrets/clickhouse_intelload_password /run/secrets/clickhouse_intelread_password /run/secrets/intel_pg_password /run/secrets/pg_ca /var/lib/ostyr-intel /var/lib/ostyr-intel-feeds')" = 1
expect "an owner without a key: both feeds listed are unhealthy, feodo alone is healthy" \
    test "$(intel_lines -e 'keyless_fetch_exit 0' -e 'keyless_files feodo.csv feodo.pin' -e 'keyless_health_with_both unhealthy' -e 'feodo_alone_health healthy' -e 'feodo_alone_reload_audited [1-9][0-9]*')" = 5
expect "from its first healthy on, intel is not started again for two minutes, and the measure sees a killed one" \
    test "$(intel_lines -e 'steady_first_health healthy' -e 'restarts_after_first_healthy 0' -e 'health_after_steady healthy' -e 'restarts_control 1')" = 4
expect "with test keys the script fetches the archive and both OTX pages, and the cold service loads ThreatFox and Feodo and no OTX row" \
    test "$(intel_lines -e 'keyed_fetch_exit 0' -e 'keyed_rows 194265' -e 'keyed_pin equal' -e 'full_round_done 1' -e 'full_health healthy' -e 'keyed_files feodo.csv feodo.pin otx.json otx.pin threatfox.csv threatfox.pin' -e 'full_stored feodo=3 threatfox=[1-9][0-9]*' -e 'full_otx 0' -e 'full_oom false 0')" = 9
expect "a stop during a round and an idle one exit 0, never killed" test "$(intel_lines -e 'stop_busy_round_was_running 1' -e 'stop_busy_round_ended 1' -e 'stop_(busy|idle)_state 0 false')" = 4
expect "a changed line of a feed file is in the next round" test "$(intel_lines -e 'local_rows 10.0.0.0/8 198.51.100.201 198.51.100.210' -e 'refreshed_rows 10.0.0.0/8 198.51.100.201 198.51.100.210 198.51.100.211')" = 2
expect "a past event to a listed address raises one alert, none for an unlisted or private address or another tenant" \
    test "$(intel_lines -e 'alerts_before 0' -e 'events_stored default=3 other=1 ?' -e 'alert_rows default intel.retro_match.ip medium listed-host' -e 'alerts_status 200' -e 'alerts_api intel.retro_match.ip 198.51.100.201 local ::ffff:198.51.100.201 green')" = 5
expect "two more rounds and a restart write no second alert" test "$(intel_lines -e 'alerts_after_two_rounds 1' -e 'resumed 1' -e 'alerts_after_restart 1')" = 3
expect "a stopped PostgreSQL and a stopped ClickHouse make intel unhealthy, and it recovers" \
    test "$(intel_lines -e '(postgres|clickhouse)_stopped_health unhealthy' -e '(postgres|clickhouse)_back_health healthy' -e 'after_both_health healthy')" = 5
expect "with a feed missing, a stopped ClickHouse changes the class from feed_failed to stored_unreadable" \
    test "$(intel_lines -e 'missing_feed_class 1' -e 'missing_feed_then_clickhouse_class 1')" = 2
expect "a hostile feed file is named, feodo loads beside it and the container is not killed" \
    test "$(intel_lines -e 'hostile_(too_broad|one_gib|x_lines|fifo|symlink) feodo_read=[1-9][0-9]* state=true/false/0 .+' -e 'hostile_[a-z_]+_secret_hits 0' -e 'too_broad_not_stored 0' -e 'x_lines_bytes 268435456')" = 12
expect "256 MiB of two-byte lines are refused whole and by name" test "$(intel_lines 'hostile_x_lines feodo_read=[1-9][0-9]* .* reason=.*too_many_lines.*')" = 1
expect "a feeds file that names another tenant or the loader as the reader is refused and audited" \
    test "$(intel_lines -e 'refused_(both_tenants|reader_tenant|reader_is_loader) audited=1 running=true' -e 'reload_after_refusals 0' -e 'health_after_refusals healthy')" = 5
expect "no secret text is in a log, an inspect, the configuration, the journal, the audit, ps, the fetch, a feed or the image, and the scan finds a planted one" \
    test "$(intel_lines -e 'positive_control 2' -e 'sampled_rounds_saw_keyed_curl 1' -e 'secret_(logs|inspect|config|journal|audit|ps|fetch_log|feeds) 0' -e 'secret_image 0 control 1 members [0-9]+')" = 11
if [[ "${INTEL_PROOF_WATCH:-1}" == 1 ]]; then
    expect "the stack watch names intel only once it is stopped" test "$(intel_lines -e 'watch_posts_before [0-9]+ intel=0' -e 'watch_told .+')" = 2
fi
for check in readonly cap no-new publish; do
    case "$check" in
    readonly) expect "the intel root filesystem is read-only" test "$(inspect_service intel '{{.HostConfig.ReadonlyRootfs}}')" = true ;;
    cap) expect "the intel service drops every capability" test "$(inspect_service intel '{{.HostConfig.CapDrop}}')" = "[ALL]" ;;
    no-new) expect "the intel service has no-new-privileges" test "$(inspect_service intel '{{.HostConfig.SecurityOpt}}')" = "[no-new-privileges:true]" ;;
    publish) expect "intel publishes no port" test -z "$(published_ports intel)" ;;
    esac
done
expect "the intel password files are 400 for 61170 and its PostgreSQL copy equals its source" remote "cd compose && sudo stat -c '%n %a %u:%g' secrets/intel_pg_password secrets/clickhouse_intelload_password secrets/clickhouse_intelread_password | xargs \
    | grep -qx 'secrets/intel_pg_password 400 61170:61170 secrets/clickhouse_intelload_password 400 61170:61170 secrets/clickhouse_intelread_password 400 61170:61170' && sudo cmp secrets/intel_pg_password secrets/pg_service_password"
reload_proofs="$(remote "cd compose && sudo bash tests/reload-proof.sh $NATS_BOX_IMAGE")"
printf '%s\n' "$reload_proofs"
reload_lines() {
    grep -c -x -E "$@" <<<"$reload_proofs"
}
expect "the reload proof ran to its end" test "$(reload_lines -e 'start running running' -e '(reload|control)_docker active reference running' -e 'reload_proof_end 1')" = 4
expect "reload.sh applies an edit with one audit record, without a new start of the service" \
    test "$(reload_lines -e 'edited_lines 2' -e 'audits_without_a_signal 0' -e 'reload_exit 0' -e 'reload_audits 1' -e 'reload_same_run yes')" = 5
expect "a service reloaded by reload.sh comes back after a crash and after a restart of Docker" test "$(reload_lines -e 'reload_then_(crash|docker_restart) running')" = 2
expect "control: a service that got the signal through Docker stays down both times" \
    test "$(reload_lines -e 'control_then_(crash|docker_restart) exited' -e 'control_started running')" = 3
expect "a restart of the service repairs that, and reload.sh refuses a stopped service and postgres" \
    test "$(reload_lines -e 'repaired_then_crash running' -e 'reload_of_(a_stopped_service|postgres)_exit 1')" = 3
if [[ "$failures" -ne 0 ]]; then
    printf '%s check(s) failed\n' "$failures" >&2
    exit 1
fi
printf 'all checks passed\n'
