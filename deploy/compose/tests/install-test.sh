#!/usr/bin/env bash
# Usage: deploy/compose/tests/install-test.sh            (as root in a lab VM only: runs install.sh in a scratch directory under target/ against stub docker, curl, init.sh, take-images.sh, build.sh, stack-watch.sh, backup.sh and feeds-timer.sh)
#        deploy/compose/tests/install-test.sh mutants    (each mutated copy of install.sh must fail the check named for it; INSTALL_TEST_ONLY=<regex on the mutant name> runs some)
# INSTALL_TEST_CHECK=<text of a check> runs that check alone. The hand-over of the key inside install.sh runs the real backup.sh at a real terminal: age and python3-pexpect are needed.
# Checks the host grammar, the step order and names, the admin bootstrap (secret never on the terminal, never in an argument), the rerun and a failure in each step.
set -euo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_DIR="$(dirname "$TESTS_DIR")"
readonly TESTS_DIR COMPOSE_DIR
readonly MODE="${1:-checks}"
readonly SCRIPT_UNDER_TEST="${INSTALL_TEST_SCRIPT:-$COMPOSE_DIR/install.sh}"
readonly GOOD_HOST=pc01.example
readonly ADMIN_ID=402660428703875586
readonly LONG_HOST_LENGTH=300
failures=0

systemd-detect-virt --quiet --vm || { echo "this test runs mutated scripts as root: in a lab VM only" >&2; exit 1; }

expect() {
    local description="$1"
    shift
    [[ "$description" == *"${INSTALL_TEST_CHECK:-}"* ]] || return 0
    if "$@"; then
        printf 'ok   %s\n' "$description"
    else
        printf 'FAIL %s\n' "$description"
        failures=$((failures + 1))
    fi
}

setup() {
    mkdir -p "$COMPOSE_DIR/../../target"
    work="$(mktemp -d "$COMPOSE_DIR/../../target/install.XXXXXX")"
    chmod 0755 "$work"
    work="$(cd "$work" && pwd -P)"
    mkdir "$work/compose" "$work/compose/config"
    printf 'tenant: default\norganisation: ostyr-default\n' >"$work/compose/config/zitadel.yaml"
    cat >"$work/docker-stub" <<'STUB'
#!/bin/bash
here="$(dirname "$0")"
env >"$here/docker.env"
echo "docker $* COMPOSE_FILE=${COMPOSE_FILE:-unset}" >>"$here/calls.log"
fail="$(cat "$here/fail" 2>/dev/null || true)"
if [ "$1" = info ]; then [ "$fail" != dockerdead ] || exit 1; echo "$here/docker-root"; exit 0; fi
subcommand="$2"
[ "$2" != --profile ] || subcommand="$4"
case "$subcommand" in
    version) exit 0 ;;
    up)
        [ "$fail" != up ] || exit 1
        ;;
    ps)
        polls=$(($(cat "$here/polls" 2>/dev/null || echo 0) + 1))
        echo "$polls" >"$here/polls"
        if [ "$fail" = readylate ] && [ "$polls" -lt 400 ]; then
            echo "platform created 0 "
            exit 0
        fi
        for service in postgres platform web waf wafapply waflogkeep wafownlogkeep crowdsec playbooks nats gateway relay clickhouse siem metrics metricalerts detection certs grc attackpaths hunt oncall synthetic statuspage sla vuln intel; do
            state=running
            [ "$fail:$service" != wait:siem ] || state=restarting
            health=""
            [ "$service" != postgres ] || health=healthy
            [ "$service" != crowdsec ] || health=healthy
            [ "$service" != waflogkeep ] || health=healthy
            [ "$service" != wafownlogkeep ] || health=healthy
            [ "$fail:$service" != wafownlogkeepunhealthy:wafownlogkeep ] || health=unhealthy
            [ "$fail:$service" != waflogkeepunhealthy:waflogkeep ] || health=unhealthy
            [ "$fail:$service" != crowdsecunhealthy:crowdsec ] || health=unhealthy
            [ "$service" != vuln ] || health=unhealthy
            [ "$service" != intel ] || health=unhealthy
            [ "$fail:$service" != slaunhealthy:sla ] || health=unhealthy
            [ "$fail:$service" != vulnstopped:vuln ] || state=exited
            [ "$fail:$service" != intelstopped:intel ] || state=exited
            echo "$service $state 0 $health"
        done
        echo "natsinit exited 0 "
        echo "chschema exited 0 "
        if [ "$fail" = crowdsecinitfail ]; then echo "crowdsecinit exited 1 "; else echo "crowdsecinit exited 0 "; fi
        case "$*" in
            *"--profile passkey"*)
                pstate=running
                [ "$fail" != passkeywait ] || pstate=restarting
                [ "$fail" != passkeystopped ] || pstate=exited
                echo "passkeyenrol $pstate 0 "
                ;;
        esac
        ;;
    run)
        work_dir="$here/compose/secrets/admin-work"
        [ "$fail" != bootstrap ] || exit 1
        [ "$fail" != exists ] || { echo "error: the user admin already exists in the tenant organisation but the credentials were not kept"; exit 1; }
        stat -c %a:%u "$work_dir" >"$here/workdir.stat" 2>/dev/null || true
        passphrase="Aa1!$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
        mkdir -p "$work_dir"
        [ "$fail" != pending ] || { printf 'state: pending\nuser: admin\n' >"$work_dir/credentials"; exit 1; }
        [ "$fail" != badid ] || { printf 'state: finished\nuser: admin\nuser_id: 12a\n' >"$work_dir/credentials"; exit 0; }
        [ "$fail" != latefail ] || { printf 'state: finished\nuser: admin\nuser_id: 402660428703875586\n' >"$work_dir/credentials"; exit 1; }
        [ "$fail" != extraline ] || { printf 'state: finished\nuser: admin\nuser_id: 402660428703875586\npassphrase: x\n' >"$work_dir/credentials"; exit 0; }
        [ "$fail" != shortfile ] || { printf 'state: finished\nuser: admin\n' >"$work_dir/credentials"; exit 0; }
        [ "$fail" != writecred ] || mkdir "$here/compose/secrets/.admin-user.new"
        printf 'state: finished\nuser: admin\nuser_id: 402660428703875586\n' >"$work_dir/credentials"
        echo "admin: created admin in the tenant organisation, with the administrator grant and no password"
        [ "$fail" != nodone ] || mkdir "$here/compose/secrets/install-done"
        [ "$fail" != fulldisk ] || ln -s /dev/full "$here/compose/secrets/install-done"
        ;;
    exec)
        fail_mode="$fail"
        case "$*" in
            *" issue "*)
                case "$fail_mode" in issuefail | revokefail) echo "enrol: the service is unreachable"; exit 1 ;; esac
                code="$(head -c 32 /dev/urandom | base64 -w 0 | tr '+/' '-_' | tr -d '=' | head -c 43)"
                link="https://pc01.example:9445/enrol#default.$code"
                [ "$fail_mode" != badlink ] || link="https://evil.example:9445/enrol#default.$code"
                [ "$fail_mode" != twolines ] || link="$link"$'\n'"extra"
                printf '%s\n' "$link"
                printf '%s\n' "$code" >>"$here/codes.log"
                ;;
            *" decoy "*)
                echo "decoy $*" >>"$here/decoy.log"
                case "$fail_mode" in
                    decoyfail) exit 1 ;;
                    decoyhang) exec sleep 30 ;;
                    decoystdin) exec cat >/dev/null ;;
                    decoyterm) trap '' TERM; for _ in $(seq 70); do sleep 1; done; exit 1 ;;
                    decoyout) echo "decoy_registered" ;;
                esac
                ;;
            *" revoke "*)
                echo "revoke $*" >>"$here/revoke.log"
                [ "$fail_mode" != revokefail ] || exit 1
                ;;
        esac
        ;;
esac
STUB
    cat >"$work/curl-stub" <<'STUB'
#!/bin/bash
here="$(dirname "$0")"
{
    printf 'arg:%s\n' "$@"
    env
} >"$here/curl.log"
printf 'call:%s\n' "$*" >>"$here/curl-calls.log"
[ "$(cat "$here/fail" 2>/dev/null || true)" != wafdown ] || exit 22
STUB
    cat >"$work/nft-stub" <<'STUB'
#!/bin/bash
here="$(dirname "$0")"
echo "nft $*" >>"$here/nft-calls.log"
echo "nft $*" >>"$here/order.log"
fail="$(cat "$here/fail" 2>/dev/null || true)"
case "$1" in
    -c)
        [ "$fail" != nftcheck ] || exit 1
        cp "$3" "$here/nft-checked.nft"
        [ "$fail" != racecopy ] || mkdir "$here/etc-ostyr/waf-conncap.nft"
        [ "$fail" != racedropin ] || mkdir "$here/dropin-dir/ostyr-waf-conncap.conf"
        ;;
    -f)
        [ "$fail" != nftload ] || exit 1
        cp "$2" "$here/nft-loaded.nft"
        ;;
    list)
        case "$fail" in
            nftreadback) sed 's/ct count over 8/ct count over 80/' "$here/nft-loaded.nft" ;;
            nftreadhook) sed 's/hook forward/hook input/' "$here/nft-loaded.nft" ;;
            *) cat "$here/nft-loaded.nft" ;;
        esac
        ;;
esac
STUB
    cat >"$work/systemctl-stub" <<'STUB'
#!/bin/bash
here="$(dirname "$0")"
[ "$*" != "is-enabled ostyr-backup.timer" ] || { cat "$here/timer-enabled" 2>/dev/null || { echo disabled; exit 1; }; exit 0; }
echo "systemctl $*" >>"$here/order.log"
fail="$(cat "$here/fail" 2>/dev/null || true)"
case "$1" in
    cat) [ "$fail" != nodocker ] || exit 1 ;;
    daemon-reload) [ "$fail" != reload ] || exit 1 ;;
    show)
        [ "$fail" != showfails ] || exit 1
        [ "$fail" != showempty ] || exit 0
        grep '^ExecStartPre=' "$here/dropin-dir/ostyr-waf-conncap.conf" | while IFS= read -r line; do
            command="${line#ExecStartPre=}"
            ignore=no
            case "$command" in -*) ignore=yes; command="${command#-}" ;; esac
            [ "$fail" != showignored ] || ignore=yes
            entry="ExecStartPre={ path=${command%% *} ; argv[]=$command ; ignore_errors=$ignore ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }"
            echo "$entry"
            [ "$fail" != showtwice ] || echo "$entry"
        done
        ;;
esac
STUB
    cp "$COMPOSE_DIR/config/waf-conncap.nft" "$work/compose/config/waf-conncap.nft"
    mkdir "$work/docker-root" "$work/lib"
    cat >"$work/df-stub" <<'STUB'
#!/bin/bash
here="$(dirname "$0")"
echo "df $*" >>"$here/df.log"
[ "$1 $2 $3" = "--output=avail -B1 --" ] || exit 2
[ "$(cat "$here/fail" 2>/dev/null || true)" != dffails ] || exit 1
case "$4" in "$here/docker-root") name=docker ;; "$here/lib" | "$here/lib/ostyr-backup") name=backup ;; *) exit 3 ;; esac
printf '%13s\n%13s\n' Avail "$(cat "$here/free-$name" 2>/dev/null || echo 42949672960)"
STUB
    chmod 0755 "$work/df-stub"
    mkdir "$work/run-systemd"
    cat >"$work/compose/init.sh" <<'STUB'
#!/bin/bash
here="$(dirname "$0")/.."
env >"$here/init.env"
echo "init.sh $* COMPOSE_FILE=${COMPOSE_FILE:-unset}" >>"$here/calls.log"
[ "$(cat "$here/fail" 2>/dev/null || true)" != init ] || exit 1
mkdir -p "$(dirname "$0")/secrets"
chmod 0700 "$(dirname "$0")/secrets"
touch "$(dirname "$0")/secrets/ca.crt"
mkdir -p "$(dirname "$0")/secrets/passkey-rp"
case "$(cat "$here/passkey" 2>/dev/null || true)" in
    none) ;;
    link) ln -s /etc/hostname "$(dirname "$0")/secrets/passkey-rp/passkey-rp.yaml" ;;
    *) printf 'rp_id: pc01.example\n' >"$(dirname "$0")/secrets/passkey-rp/passkey-rp.yaml" ;;
esac
STUB
    cat >"$work/compose/build.sh" <<'STUB'
#!/bin/bash
here="$(dirname "$0")/.."
echo "build.sh COMPOSE_FILE=${COMPOSE_FILE:-unset}" >>"$here/calls.log"
[ "$(cat "$here/fail" 2>/dev/null || true)" != build ] || exit 1
STUB
    cat >"$work/compose/take-images.sh" <<'STUB'
#!/bin/bash
here="$(dirname "$0")/.."
echo "take-images.sh${*:+ $*} COMPOSE_FILE=${COMPOSE_FILE:-unset}" >>"$here/images-calls.log"
[ "${1:-}" = --check ] || echo "take-images.sh COMPOSE_FILE=${COMPOSE_FILE:-unset}" >>"$here/calls.log"
case "$(cat "$here/fail" 2>/dev/null || true):${1:-run}" in
    imagesrefused:--check) echo "take-images: error: the way out" >&2; exit 1 ;;
    images:run) exit 1 ;;
esac
STUB
    cat >"$work/compose/stack-watch.sh" <<'STUB'
#!/bin/bash
here="$(dirname "$0")/.."
echo "stack-watch.sh${*:+ $*} COMPOSE_FILE=${COMPOSE_FILE:-unset}" >>"$here/watch-calls.log"
[ "${1:-}" = --check ] || echo "stack-watch.sh COMPOSE_FILE=${COMPOSE_FILE:-unset}" >>"$here/calls.log"
case "$(cat "$here/fail" 2>/dev/null || true):${1:-run}" in
    watchrefused:--check | stackwatch:run) exit 1 ;;
esac
STUB
    cat >"$work/compose/backup.sh" <<'STUB'
#!/bin/bash
here="$(dirname "$0")/.."
echo "backup.sh $* COMPOSE_FILE=${COMPOSE_FILE:-unset}" >>"$here/calls.log"
fail="$(cat "$here/fail" 2>/dev/null || true)"
case "$1" in
    --key)
        case "$fail" in backupkey) exit 1 ;; keystatus*) exit "${fail#keystatus}" ;; esac
        [ -e "$here/recipient" ] || echo age1stub >"$here/recipient"
        ;;
    --install)
        [ -e "$(dirname "$0")/secrets/install-done" ] || { echo "backup: the installation is not finished"; exit 1; }
        [ "$fail" != backupfails ] || exit 1
        echo stamp >"$here/backup-stamp"
        echo enabled >"$here/timer-enabled"
        ;;
esac
STUB
    cat >"$work/compose/feeds-timer.sh" <<'STUB'
#!/bin/bash
here="$(dirname "$0")/.."
echo "feeds-timer.sh$* COMPOSE_FILE=${COMPOSE_FILE:-unset}" >>"$here/calls.log"
[ "$(cat "$here/fail" 2>/dev/null || true)" != feedsfail ] || exit 1
STUB
    chmod 0755 "$work/compose/backup.sh" "$work/compose/feeds-timer.sh"
    chmod 0755 "$work/docker-stub" "$work/curl-stub" "$work/nft-stub" "$work/systemctl-stub" "$work/compose/init.sh" "$work/compose/build.sh" "$work/compose/take-images.sh" "$work/compose/stack-watch.sh"
    sed -e "s|^readonly DOCKER=/usr/bin/docker\$|readonly DOCKER=$work/docker-stub|" -e "s|^readonly CURL=/usr/bin/curl\$|readonly CURL=$work/curl-stub|" -e "s|^readonly NFT=/usr/sbin/nft\$|readonly NFT=$work/nft-stub|" \
        -e "s|^readonly CONNCAP_DIR=/etc/ostyr\$|readonly CONNCAP_DIR=$work/etc-ostyr|" -e "s|^readonly CONNCAP_INSTALLED=/etc/ostyr/waf-conncap.nft\$|readonly CONNCAP_INSTALLED=$work/etc-ostyr/waf-conncap.nft|" \
        -e "s|^readonly SYSTEMCTL=/usr/bin/systemctl\$|readonly SYSTEMCTL=$work/systemctl-stub|" -e "s|^readonly SYSTEMD_RUN_DIR=/run/systemd/system\$|readonly SYSTEMD_RUN_DIR=$work/run-systemd|" \
        -e "s|^readonly DF=/usr/bin/df\$|readonly DF=$work/df-stub|" -e "s|^readonly BACKUP_DISK_PATH=/var/lib/ostyr-backup\$|readonly BACKUP_DISK_PATH=$work/lib/ostyr-backup|" \
        -e "s|^readonly RECIPIENT_FILE=/etc/ostyr-backup/recipient\$|readonly RECIPIENT_FILE=$work/recipient|" \
        -e "s|^readonly BACKUP_STAMP_FILE=/var/lib/ostyr-backup/last-success\$|readonly BACKUP_STAMP_FILE=$work/backup-stamp|" \
        -e "s|^readonly AGE=/usr/bin/age\$|readonly AGE=$work/age|" -e "s|^readonly AGE_KEYGEN=/usr/bin/age-keygen\$|readonly AGE_KEYGEN=$work/age-keygen|" \
        -e "s|^readonly RESTORE_MARKER=/var/lib/ostyr-restore/started\$|readonly RESTORE_MARKER=$work/restore-marker|" -e "s|^readonly DROPIN_DIR=/etc/systemd/system/docker.service.d\$|readonly DROPIN_DIR=$work/dropin-dir|" \
        -e "s|^readonly DROPIN_FILE=/etc/systemd/system/docker.service.d/ostyr-waf-conncap.conf\$|readonly DROPIN_FILE=$work/dropin-dir/ostyr-waf-conncap.conf|" \
        -e 's|^readonly READY_ATTEMPTS=450$|readonly READY_ATTEMPTS=3|' -e 's|^readonly READY_PAUSE_SECONDS=2$|readonly READY_PAUSE_SECONDS=0|' \
        -e 's|^readonly STABLE_PAUSE_SECONDS=5$|readonly STABLE_PAUSE_SECONDS=0|' -e 's|^readonly DECOY_TIMEOUT_SECONDS=120$|readonly DECOY_TIMEOUT_SECONDS=60|' "$SCRIPT_UNDER_TEST" >"$work/compose/install.sh"
    chmod 0755 "$work/compose/install.sh"
    install -m 0755 /bin/true "$work/age"
    install -m 0755 /bin/true "$work/age-keygen"
    install="$work/compose/install.sh"
    secrets="$work/compose/secrets"
}

# A loaded machine answers late: only the two cases that prove the time limit itself get a short one.
short_decoy_timeout() {
    sed -i 's|^readonly DECOY_TIMEOUT_SECONDS=60$|readonly DECOY_TIMEOUT_SECONDS=2|' "$install"
}

readonly GUARD_SECONDS=60
readonly GUARD_KILL_SECONDS=5

run_install() {
    COMPOSE_FILE=/hostile/compose.yaml http_proxy=http://127.0.0.1:9 https_proxy=http://127.0.0.1:9 CURL_HOME=/hostile "$install" "$@" 2>&1
}

nothing_ran() {
    [[ ! -e "$work/calls.log" && ! -e "$secrets" ]]
}

refuses_hostile_hosts() {
    local ok=0 host long_host log
    long_host="$(head -c "$LONG_HOST_LENGTH" /dev/zero | tr '\0' a)"
    for host in -x --show-credentials 'a;b' $'a\nb' "$long_host" .a a. a- -a 'a b' 'a$(id)' ''; do
        log="$(run_install "$host")" && ok=1
        grep -qF 'the public host must be' <<<"$log" || ok=1
        nothing_ran || ok=1
    done
    log="$(run_install "$GOOD_HOST" a b c)" && ok=1
    grep -qF 'usage: install.sh' <<<"$log" || ok=1
    log="$(run_install "$GOOD_HOST" --other)" && ok=1
    grep -qF 'usage: install.sh' <<<"$log" || ok=1
    while read -r flags; do
        # shellcheck disable=SC2086
        log="$(run_install "$GOOD_HOST" $flags)" && ok=1
        grep -qF 'usage: install.sh <public-host> [--ready | --new-admin-link | [--from-source] [--small-disk]]' <<<"$log" || { printf 'accepted: %s\n' "$flags" >&2; ok=1; }
    done <<'CASES'
--from-source --from-source
--small-disk --small-disk
--from-source --new-admin-link
--new-admin-link --from-source
--new-admin-link --small-disk
--small-disk --new-admin-link
--from-source --small-disk --from-source
--ready --ready
--ready --new-admin-link
--new-admin-link --ready
--small-disk --ready
--ready --from-source
--from-source x
--from-sourc
CASES
    nothing_ran || ok=1
    [[ "$ok" -eq 0 ]]
}

refuses_non_root() {
    local log
    log="$(setpriv --reuid 65534 --regid 65534 --clear-groups "$install" "$GOOD_HOST" 2>&1)" && return 1
    grep -qF 'install: run as root' <<<"$log"
}

happy_path() {
    local ok=0 log steps link code
    log="$(run_install "$GOOD_HOST")" || ok=1
    steps="$(grep '^install: step' <<<"$log" | tr '\n' ' ')"
    [[ "$steps" == "install: step backup-key install: step init install: step images install: step up install: step wait-healthy install: step stack-watch install: step decoy install: step bootstrap-admin install: step backup install: step feeds install: step admin-link " ]] || ok=1
    grep -qx "web: https://$GOOD_HOST:9443/login" <<<"$log" || ok=1
    grep -qx "ca_file_to_trust: $secrets/ca.crt" <<<"$log" || ok=1
    grep -qx "admin_user_file: $secrets/admin-user (root 0600: the user id, no secret)" <<<"$log" || ok=1
    [[ "$(grep -c '^admin_enrolment_link: ' <<<"$log")" -eq 1 ]] || ok=1
    link="$(sed -n 's/^admin_enrolment_link: //p' <<<"$log")"
    [[ "$link" =~ ^https://pc01\.example:9445/enrol#default\.[A-Za-z0-9_-]{43}$ ]] || ok=1
    code="${link##*.}"
    [[ -n "$code" && "$code" != "$link" ]] || ok=1
    grep -qF 'single use, expires in 60 minutes' <<<"$log" || ok=1
    ! grep -rqF -- "$code" "$work/compose" "$work/calls.log" "$work/docker.env" "$work/curl.log" "$work/init.env" || ok=1
    [[ "$(grep -cF -- "$code" <<<"$log")" -eq 1 ]] || ok=1
    grep -qxF "docker compose --profile passkey exec -T passkeyenrol /usr/local/bin/ostyr-passkey-enrol issue /etc/ostyr/passkey-enrol-module.yaml /run/ostyr-passkey/passkey-enrol.yaml default $ADMIN_ID --ttl-minutes 60 COMPOSE_FILE=unset" "$work/calls.log" || ok=1
    ! grep -E -e ' exec .*(--user|--env| -e )' "$work/calls.log" || ok=1
    [[ "$(grep -c ' decoy ' "$work/calls.log")" -eq 1 ]] || ok=1
    grep -qxF "docker compose --profile passkey exec -T passkeyenrol /usr/local/bin/ostyr-passkey-enrol decoy /etc/ostyr/passkey-enrol-module.yaml /run/ostyr-passkey/passkey-enrol.yaml default COMPOSE_FILE=unset" "$work/calls.log" || ok=1
    [[ "$(grep -n ' decoy ' "$work/calls.log" | cut -d: -f1)" -lt "$(grep -n 'admin.sh create' "$work/calls.log" | cut -d: -f1)" ]] || ok=1
    ! grep -qiE 'passphrase|totp|secret ' <<<"$log" || ok=1
    grep -qF -- 'run --rm -T --no-deps zitadeladmin /bin/sh /etc/ostyr-zitadel-init/admin.sh create' "$work/calls.log" || ok=1
    ! grep -qF 'ostyr-auth' "$work/calls.log" || ok=1
    grep -qF "init.sh $GOOD_HOST" "$work/calls.log" || ok=1
    [[ "$(cat "$work/images-calls.log")" == $'take-images.sh --check COMPOSE_FILE=unset\ntake-images.sh COMPOSE_FILE=unset' ]] || ok=1
    [[ "$(cat "$work/watch-calls.log")" == $'stack-watch.sh --check COMPOSE_FILE=unset\nstack-watch.sh COMPOSE_FILE=unset' ]] || ok=1
    [[ "$(grep -n '^stack-watch.sh' "$work/calls.log" | cut -d: -f1)" -gt "$(grep -n ' up -d ' "$work/calls.log" | cut -d: -f1)" ]] || ok=1
    grep -qxF 'install: the first run of the feeds is in progress: journalctl -fu ostyr-feeds.service follows it' <<<"$log" || ok=1
    grep -qxF 'intel: remove from config/intel-feeds.yaml each feed without a key, or it is reported every day' <<<"$log" || ok=1
    ! grep -qF 'NO BACKUP' <<<"$log" || ok=1
    [[ "$(grep -oE '^(backup.sh --[a-z]+|feeds-timer.sh|init.sh|build.sh|take-images.sh)|admin.sh create|passkey-enrol issue' "$work/calls.log" | tr '\n' ';')" == \
        'backup.sh --key;init.sh;take-images.sh;admin.sh create;backup.sh --install;feeds-timer.sh;passkey-enrol issue;' ]] || ok=1
    ! grep -v 'COMPOSE_FILE=unset$' "$work/calls.log" || ok=1
    ! grep -qE '^(OSTYR_INSTALL_CLEAN|LC_ALL)=' "$work/curl.log" "$work/init.env" "$work/docker.env" || ok=1
    [[ "$(stat -c %u:%a:%h "$secrets/admin-user")" == 0:600:1 ]] || ok=1
    [[ "$(cat "$secrets/admin-user")" == $'user: admin\nuser_id: '"$ADMIN_ID" ]] || ok=1
    [[ ! -e "$secrets/admin-credentials" ]] || ok=1
    [[ ! -e "$secrets/admin-work" && ! -e "$secrets/.admin-user.new" ]] || ok=1
    [[ "$(cat "$work/workdir.stat")" == 700:65532 ]] || ok=1
    [[ "$(stat -c %u:%a:%h "$secrets/install-done")" == 0:600:1 ]] || ok=1
    [[ "$(head -n 1 "$secrets/install-done")" == "host: $GOOD_HOST" ]] || ok=1
    [[ "$ok" -eq 0 ]]
}

rerun_changes_nothing() {
    local ok=0 before log
    run_install "$GOOD_HOST" >/dev/null || return 1
    before="$(cksum "$secrets/admin-user" "$secrets/install-done" "$secrets/ca.crt")"
    : >"$work/calls.log"
    : >"$work/watch-calls.log"
    log="$(run_install "$GOOD_HOST")" || ok=1
    [[ ! -s "$work/watch-calls.log" ]] || ok=1
    grep -qF "install: already installed for $GOOD_HOST, decoy passkey present or registered" <<<"$log" || ok=1
    [[ "$(grep -c '^install: step' <<<"$log")" -eq 1 ]] && grep -qx 'install: step decoy' <<<"$log" || ok=1
    [[ "$(grep -c ' exec ' "$work/calls.log")" -eq 1 && "$(grep -c ' decoy ' "$work/calls.log")" -eq 1 ]] || ok=1
    ! grep -qE ' (up|run|build)|init.sh|build.sh|take-images' <<<"$(grep -v ' exec \| ps \| version' "$work/calls.log")" || ok=1
    grep -qx "web: https://$GOOD_HOST:9443/login" <<<"$log" || ok=1
    grep -qF "install.sh $GOOD_HOST --new-admin-link" <<<"$log" || ok=1
    ! grep -qF 'admin_enrolment_link' <<<"$log" || ok=1
    [[ "$(cksum "$secrets/admin-user" "$secrets/install-done" "$secrets/ca.crt")" == "$before" ]] || ok=1
    : >"$work/calls.log"
    log="$(run_install other.example)" && ok=1
    grep -qF 'installed for another public host (host: pc01.example)' <<<"$log" || ok=1
    ! grep -qF 'admin_enrolment_link' <<<"$log" || ok=1
    [[ ! -s "$work/calls.log" ]] || ok=1
    [[ "$(cksum "$secrets/admin-user" "$secrets/install-done" "$secrets/ca.crt")" == "$before" ]] || ok=1
    [[ "$ok" -eq 0 ]]
}

# A half-restored stack would start without the repair of its order numbers.
refuses_an_unfinished_restore() {
    local ok=0 log kind
    for kind in file link; do
        rm -f -- "$work/restore-marker"
        if [[ "$kind" == file ]]; then echo x >"$work/restore-marker"; else ln -s /none "$work/restore-marker"; fi
        log="$(run_install "$GOOD_HOST")" && ok=1
        grep -qF 'run restore.sh --start or restore.sh --discard-failed-restore, nothing was changed' <<<"$log" || ok=1
        log="$(run_install "$GOOD_HOST" --new-admin-link)" && ok=1
        nothing_ran || ok=1
    done
    rm -f -- "$work/restore-marker"
    [[ "$ok" -eq 0 ]]
}

# refused_for_space <path>: nothing written, and both languages give what is free, what the guide asks and the flag.
refused_for_space() {
    grep -qF "install: too little free space on the disk of $1: 24 GiB, the guide asks for a disk of 60 GB with at least 40 GB free: nothing was changed" <<<"$log" \
        && grep -qF 'To install all the same, add --small-disk at the end of the command.' <<<"$log" \
        && grep -qF "Place libre insuffisante : 24 Gio sur le disque de $1, le guide demande un disque de 60 Go dont 40 Go libres. Rien n'a été modifié." <<<"$log" \
        && grep -qF 'Pour installer quand même, ajoutez --small-disk à la fin de la commande.' <<<"$log" \
        && [[ ! -e "$secrets" && ! -e "$work/etc-ostyr" && ! -e "$work/dropin-dir" && ! -e "$work/recipient" && ! -e "$work/nft-calls.log" ]] && ! grep -qE 'init.sh|build.sh|take-images|backup.sh| up ' "$work/calls.log"
}

stops_on_a_small_disk() {
    local ok=0 log name path
    for name in docker backup; do
        path="$work/docker-root"
        [[ "$name" == docker ]] || path="$work/lib/ostyr-backup"
        echo 26843545599 >"$work/free-$name"
        log="$(run_install "$GOOD_HOST")" && ok=1
        refused_for_space "$path" || ok=1
        [[ "$name" == docker ]] || { mkdir "$path"; log="$(run_install "$GOOD_HOST")" && ok=1; refused_for_space "$path" || ok=1; grep -qxF "df --output=avail -B1 -- $path" "$work/df.log" || ok=1; }
        rm -f "$work/free-$name"
    done
    for name in dockerdead dffails; do
        echo "$name" >"$work/fail"
        log="$(run_install "$GOOD_HOST")" && ok=1
        grep -qE 'Docker does not say where it keeps its data|the free space of .* cannot be read' <<<"$log" && [[ ! -e "$secrets" ]] || ok=1
    done
    rm -f "$work/fail"
    [[ "$ok" -eq 0 ]]
}

installs_at_the_bound() {
    echo 26843545600 >"$work/free-docker"
    echo 26843545600 >"$work/free-backup"
    run_install "$GOOD_HOST" >/dev/null && [[ -e "$secrets/install-done" ]]
}

small_disk_flag_goes_on() {
    echo 1 >"$work/free-docker"
    run_install "$GOOD_HOST" --small-disk >/dev/null && [[ -e "$secrets/install-done" && ! -e "$work/df.log" ]]
}

# The first run fills the disk: an update, a new link and the second run after a failed step are never stopped for it.
later_runs_ignore_the_disk() {
    local ok=0 log
    echo images >"$work/fail"
    run_install "$GOOD_HOST" >/dev/null && ok=1
    rm -f "$work/fail"
    echo 1 >"$work/free-docker"
    log="$(run_install "$GOOD_HOST")" || ok=1
    grep -qx 'install: done' <<<"$log" || ok=1
    run_install "$GOOD_HOST" >/dev/null || ok=1
    run_install "$GOOD_HOST" --small-disk >/dev/null || ok=1
    log="$(run_install "$GOOD_HOST" --new-admin-link)" || ok=1
    grep -q '^admin_enrolment_link: ' <<<"$log" || ok=1
    [[ "$ok" -eq 0 ]]
}

refuses_the_old_credentials_flag() {
    local ok=0 log
    log="$(run_install "$GOOD_HOST" --show-credentials)" && ok=1
    grep -qF -- '--show-credentials is gone' <<<"$log" || ok=1
    nothing_ran || ok=1
    [[ "$ok" -eq 0 ]]
}

refuses_an_ipv4_host() {
    local ok=0 log host
    for host in 192.0.2.10 0.0.0.0 999.1.1.1 007.1.1.1 1.2.3.4; do
        log="$(run_install "$host")" && ok=1
        grep -qF 'the public host is an IPv4 address' <<<"$log" || ok=1
        grep -qF 'nothing was changed' <<<"$log" || ok=1
        nothing_ran || ok=1
    done
    mkdir -p "$secrets"
    chmod 0700 "$secrets"
    printf 'host: 192.0.2.10\ndate: x\n' >"$secrets/install-done"
    chmod 0600 "$secrets/install-done"
    log="$(run_install 192.0.2.10)" && ok=1
    grep -qF 'the public host is an IPv4 address' <<<"$log" || ok=1
    log="$(run_install 192.0.2.10 --new-admin-link)" && ok=1
    grep -qF 'the public host is an IPv4 address' <<<"$log" || ok=1
    [[ ! -e "$work/calls.log" && "$(cat "$secrets/install-done")" == $'host: 192.0.2.10\ndate: x' ]] || ok=1
    [[ "$ok" -eq 0 ]]
}

init_and_ipv4_patterns_agree() {
    [[ "$(grep -m1 '^readonly ADDRESS_PATTERN=' "$SCRIPT_UNDER_TEST")" == "$(grep -m1 '^readonly ADDRESS_PATTERN=' "$COMPOSE_DIR/init.sh")" ]]
}

crowdsec_is_waited_for() {
    local ok=0 log name
    for name in crowdsecunhealthy crowdsecinitfail waflogkeepunhealthy wafownlogkeepunhealthy; do
        rm -rf "$work/compose/secrets" "$work/calls.log" "$work/curl-calls.log" "$work/fail"
        printf '%s' "$name" >"$work/fail"
        log="$(run_install "$GOOD_HOST")" && ok=1
        grep -qxF 'install: step wait-healthy failed' <<<"$log" || ok=1
        [[ ! -e "$secrets/install-done" ]] || ok=1
    done
    rm -rf "$work/compose/secrets" "$work/calls.log" "$work/curl-calls.log" "$work/fail"
    [[ "$ok" -eq 0 ]]
}

vuln_and_intel_are_waited_for_running_only() {
    local ok=0 log name
    rm -rf "$work/compose/secrets" "$work/calls.log" "$work/curl-calls.log" "$work/fail"
    log="$(run_install "$GOOD_HOST")" || ok=1
    grep -qxF 'install: step wait-healthy failed' <<<"$log" && ok=1
    [[ -e "$secrets/install-done" ]] || ok=1
    rm -rf "$work/compose/secrets" "$work/calls.log" "$work/curl-calls.log" "$work/fail"
    for name in vulnstopped intelstopped slaunhealthy; do
        printf '%s' "$name" >"$work/fail"
        log="$(run_install "$GOOD_HOST")" && ok=1
        grep -qxF 'install: step wait-healthy failed' <<<"$log" || ok=1
        [[ ! -e "$secrets/install-done" ]] || ok=1
        rm -rf "$work/compose/secrets" "$work/calls.log" "$work/curl-calls.log" "$work/fail"
    done
    [[ "$ok" -eq 0 ]]
}

failed_step_is_named() {
    local ok=0 step name log later
    local -a way
    for entry in backupkey:backup-key init:init images:images build:build up:up wait:wait-healthy stackwatch:stack-watch decoyfail:decoy bootstrap:bootstrap-admin; do
        step="${entry%%:*}"
        name="${entry#*:}"
        rm -rf "$work/compose/secrets" "$work/calls.log" "$work/fail"
        printf '%s' "$step" >"$work/fail"
        way=()
        [[ "$step" != build ]] || way=(--from-source)
        log="$(run_install "$GOOD_HOST" "${way[@]}")" && ok=1
        grep -qxF "install: step $name failed" <<<"$log" || ok=1
        later="$(grep -A9 "^install: step $name\$" <<<"$log" | grep -c '^install: step [a-z-]*$' || true)"
        [[ "$later" -eq 1 ]] || ok=1
        [[ ! -e "$secrets/install-done" && ! -e "$secrets/admin-user" ]] || ok=1
        rm -f "$work/fail"
        if [[ "$step" != init && "$step" != backupkey ]]; then
            log="$(run_install "$GOOD_HOST")" || ok=1
            [[ -e "$secrets/install-done" ]] || ok=1
        fi
    done
    [[ "$ok" -eq 0 ]]
}

# words_of <step>: what the owner must read after the pinned line, in this order.
words_of() {
    local logs='sudo docker compose --profile passkey logs --tail 50 <service>'
    case "$1" in
    init) printf '%s\n' 'Often: a file or a right named above.' 'Souvent : un fichier ou un droit nommé plus haut.' ;;
    images)
        printf '%s\n' 'Often: no network, a full disk (df -h), or a registry that does not answer. Without it, the images can be built: add --from-source.' \
            'Souvent : pas de réseau, un disque plein (df -h), ou un registre qui ne répond pas. Sans lui, les images peuvent être construites : ajoutez --from-source.'
        ;;
    build) printf '%s\n' 'Often: no network, or a full disk (df -h).' 'Souvent : pas de réseau, ou un disque plein (df -h).' ;;
    up)
        printf '%s\n' "Often: a port already in use, a full disk, or the service named above; its log, in deploy/compose: $logs" \
            "Souvent : un port déjà pris, un disque plein, ou le service nommé plus haut ; son journal, dans deploy/compose : $logs"
        ;;
    wait-healthy) printf '%s\n' "Often: a service named above; its log, in deploy/compose: $logs" "Souvent : un service nommé plus haut ; son journal, dans deploy/compose : $logs" ;;
    *) printf '%s\n' 'Often: the lines above name the cause.' 'Souvent : les lignes au-dessus donnent la cause.' ;;
    esac
    if [[ "$1" == bootstrap-admin ]]; then
        printf '%s\n' 'Do not run the command again: read "Administrator recovery" in deploy/compose/README.md.' 'Ne relancez pas la commande : lisez « Administrator recovery » dans deploy/compose/README.md.'
    else
        printf '%s\n' 'Fix it, then run the same command again: what is already done is kept.' 'Corrigez, puis relancez la même commande : ce qui est fait est gardé.'
    fi
}

readonly CONNCAP_LINE="install: conncap failed: the per-source connection cap in front of the WAF is not loaded and bound to Docker's start (nothing else was changed)"

# Each step fails in the real install.sh, then the advice it printed is followed.
a_failed_step_tells_the_next_action() {
    local ok=0 entry mode name log pinned
    local -a way
    for entry in nftload:conncap backupkey:backup-key init:init images:images build:build up:up wait:wait-healthy stackwatch:stack-watch decoyfail:decoy pending:bootstrap-admin; do
        mode="${entry%%:*}"
        name="${entry#*:}"
        rm -rf "$secrets" "$work/calls.log" "$work/recipient" "$work/backup-stamp" "$work/timer-enabled"
        printf '%s' "$mode" >"$work/fail"
        way=()
        [[ "$mode" != build ]] || way=(--from-source)
        log="$(run_install "$GOOD_HOST" "${way[@]}")" && { printf 'exit 0 after %s\n' "$name" >&2; ok=1; }
        pinned="install: step $name failed"
        [[ "$name" != conncap ]] || pinned="$CONNCAP_LINE"
        [[ "$(tail -n 5 <<<"$log")" == "$pinned"$'\n'"$(words_of "$name")" ]] || { printf 'other words after %s:\n%s\n' "$name" "$(tail -n 5 <<<"$log")" >&2; ok=1; }
        ! grep -qxF 'install: done' <<<"$log" || ok=1
        rm -f "$work/fail"
        if [[ "$name" == bootstrap-admin ]]; then
            log="$(run_install "$GOOD_HOST")" && ok=1
            [[ "$(tail -n 2 <<<"$log")" == 'The installation stopped just before the end. Your administrator account may already exist. Follow "Administrator recovery", state 2, in deploy/compose/README.md.'$'\n'"L'installation s'est arrêtée juste avant la fin. Votre compte administrateur existe peut-être déjà. Suivez « Administrator recovery », cas 2, dans deploy/compose/README.md." ]] || ok=1
        else
            log="$(run_install "$GOOD_HOST" "${way[@]}")" || { printf 'the advice after %s does not work\n' "$name" >&2; ok=1; }
            [[ "$(grep -cxF 'install: done' <<<"$log")" -eq 1 && -e "$secrets/install-done" ]] || ok=1
        fi
    done
    [[ "$ok" -eq 0 ]]
}

# Refused with the number of its state, in both languages: the account is there, or it may be.
stopped_around_the_administrator_names_the_state() {
    local ok=0 log
    mkdir -p "$secrets"
    chmod 0700 "$secrets"
    printf 'user: admin\nuser_id: 1\n' >"$secrets/admin-user"
    log="$(run_install "$GOOD_HOST")" && ok=1
    grep -qF 'Your administrator account already exists: delete nothing. Follow "Administrator recovery", state 1,' <<<"$log" && grep -qF 'Votre compte administrateur existe déjà : ne supprimez rien. Suivez « Administrator recovery », cas 1,' <<<"$log" || ok=1
    rm -rf "$secrets"
    mkdir -p "$secrets/install-done.d"
    printf 'nodone' >"$work/fail"
    log="$(run_install "$GOOD_HOST")" && ok=1
    grep -qF 'could not be written: the administrator exists' <<<"$log" && grep -qF 'state 1, in deploy/compose/README.md.' <<<"$log" || ok=1
    ! grep -qE 'admin_enrolment_link|install: done' <<<"$log" && [[ -e "$secrets/admin-user" ]] || ok=1
    [[ "$ok" -eq 0 ]]
}

# The file cannot be written (/dev/full stands for a full disk): what is left of it would make the next run say "already installed".
an_unwritten_done_file_is_removed() {
    local ok=0 log
    printf 'fulldisk' >"$work/fail"
    log="$(run_install "$GOOD_HOST")" && ok=1
    grep -qF 'could not be written: the administrator exists' <<<"$log" && ! grep -qF 'could not be removed' <<<"$log" || ok=1
    [[ -e "$secrets/admin-user" && ! -e "$secrets/install-done" && ! -L "$secrets/install-done" ]] || ok=1
    rm -f "$work/fail"
    log="$(run_install "$GOOD_HOST")" && ok=1
    grep -qF 'state 1, in deploy/compose/README.md.' <<<"$log" && ! grep -qF 'already installed' <<<"$log" || ok=1
    [[ "$ok" -eq 0 ]]
}

# With the number of tries of the script itself, and no pause between them.
a_slow_first_start_is_waited_for() {
    local ok=0 log attempts pause
    attempts="$(sed -n 's/^readonly READY_ATTEMPTS=//p' "$SCRIPT_UNDER_TEST")"
    pause="$(sed -n 's/^readonly READY_PAUSE_SECONDS=//p' "$SCRIPT_UNDER_TEST")"
    [[ "$((attempts * pause))" -eq 900 ]] || { printf 'the wait is not the 15 minutes that are printed\n' >&2; ok=1; }
    sed -i "s|^readonly READY_ATTEMPTS=3\$|readonly READY_ATTEMPTS=$attempts|" "$install"
    printf 'readylate' >"$work/fail"
    log="$(run_install "$GOOD_HOST")" || ok=1
    [[ "$(cat "$work/polls")" -ge 400 && "$(grep -cxF 'install: done' <<<"$log")" -eq 1 ]] || ok=1
    [[ "$(grep -n -A1 '^install: the services are started, then checked: this can take 15 minutes$' <<<"$log" | tail -n 1)" == *'Les services démarrent, puis sont vérifiés : cela peut prendre 15 minutes' ]] || ok=1
    [[ "$(grep -n 'this can take 15 minutes' <<<"$log" | cut -d: -f1)" -lt "$(grep -n '^install: step up$' <<<"$log" | cut -d: -f1)" ]] || ok=1
    [[ "$ok" -eq 0 ]]
}

# The link comes with what to do first and where to open it, once in each language.
the_link_is_explained() {
    local ok=0 log text
    log="$(run_install "$GOOD_HOST")" || ok=1
    for text in "This link creates your passkey. It works once, for 60 minutes. First add the certificate $secrets/ca.crt to your browser, or it will show a warning." 'Open it on the phone or the computer you will sign in with.' \
        "Ce lien crée votre clé d'accès. Il sert une fois, pendant 60 minutes. Ajoutez d'abord le certificat $secrets/ca.crt à votre navigateur, sinon il affichera un avertissement." "Ouvrez-le sur le téléphone ou l'ordinateur avec lequel vous vous connecterez." \
        'Le premier téléchargement des flux est en cours : journalctl -fu ostyr-feeds.service le suit' "Retirez de config/intel-feeds.yaml chaque flux pour lequel vous n'avez pas de clé, sinon il vous sera signalé chaque jour"; do
        [[ "$(grep -cxF -- "$text" <<<"$log")" -eq 1 ]] || { printf 'not said once: %s\n' "$text" >&2; ok=1; }
    done
    [[ "$ok" -eq 0 ]]
}

probe_and_programs_are_clean() {
    local ok=0 calls
    run_install "$GOOD_HOST" >/dev/null || ok=1
    [[ "$(head -n 1 "$work/curl.log")" == arg:-q ]] || ok=1
    grep -qxF 'arg:--noproxy' "$work/curl.log" || ok=1
    grep -qxF 'arg:*' "$work/curl.log" || ok=1
    [[ "$(grep -c '^call:-q --noproxy \* ' "$work/curl-calls.log")" -eq "$(wc -l <"$work/curl-calls.log")" ]] || ok=1
    grep -qxF 'arg:--cacert' "$work/curl.log" || ok=1
    ! grep -E '^(http_proxy|https_proxy|CURL_HOME|COMPOSE_FILE)=' "$work/curl.log" || ok=1
    grep -qx 'HOME=.*' "$work/curl.log" || ok=1
    calls="$(grep -E '"\$(DOCKER|CURL|BASH_BIN)"' "$SCRIPT_UNDER_TEST" | grep -v -e '^readonly' -e '\[ -x' || true)"
    [[ "$(wc -l <<<"$calls")" -ge 4 ]] || ok=1
    ! grep -v 'clean "' <<<"$calls" || ok=1
    [[ "$ok" -eq 0 ]]
}

admin_user_comes_from_the_checked_read() {
    local body
    body="$(sed -n '/^finalize_admin_user() {$/,/^}$/p' "$SCRIPT_UNDER_TEST")"
    grep -qF "printf 'user: %s\nuser_id: %s\n' \"\$ADMIN_USER\" \"\$user_id\" >\"\$STAGED_ADMIN_USER\"" <<<"$body" && [[ "$(grep -c 'cat "\$ADMIN_WORK_FILE"' <<<"$body")" -eq 1 ]] \
        && ! grep -q 'grep.*ADMIN_WORK_FILE' <<<"$body" && grep -qxF '    user_id="${content##*user_id: }"' <<<"$body"
}

hostile_environment() {
    /usr/bin/env POSIXLY_CORRECT=1 FUNCNEST=1 BASH_ENV=/hostile/env CURL_HOME=/hostile SHELLOPTS=xtrace PS4=hostile HTTPS_PROXY=http://127.0.0.1:9 \
        TMPDIR=/hostile DOCKER_HOST=tcp://127.0.0.1:9 SSL_CERT_FILE=/hostile COMPOSE_FILE=/hostile/compose.yaml "$@"
}

reexec_clears_the_environment() {
    local ok=0 log name
    log="$(hostile_environment "$install" "$GOOD_HOST" 2>&1)" || ok=1
    grep -qxF 'install: done' <<<"$log" || ok=1
    for name in POSIXLY_CORRECT FUNCNEST BASH_ENV CURL_HOME SHELLOPTS PS4 HTTPS_PROXY TMPDIR DOCKER_HOST SSL_CERT_FILE COMPOSE_FILE; do
        ! grep -q "^$name=" "$work/curl.log" "$work/init.env" "$work/docker.env" || ok=1
    done
    grep -qx 'HOME=/root' "$work/init.env" || ok=1
    ! grep -q '^+' <<<"$log" || ok=1
    [[ "$ok" -eq 0 ]]
}

marker_with_a_hostile_variable_is_refused() {
    local ok=0 log
    log="$(/usr/bin/env -i PATH=/usr/bin:/bin OSTYR_INSTALL_CLEAN=1 POSIXLY_CORRECT=1 /bin/bash -p "$install" "$GOOD_HOST" 2>&1)" && ok=1
    grep -qF 'the environment holds POSIXLY_CORRECT' <<<"$log" || ok=1
    nothing_ran || ok=1
    [[ "$ok" -eq 0 ]]
}

fails_when_the_admin_user_cannot_be_written() {
    local ok=0 log
    printf 'writecred' >"$work/fail"
    log="$(run_install "$GOOD_HOST")" && ok=1
    grep -qxF 'install: step bootstrap-admin failed' <<<"$log" || ok=1
    [[ ! -e "$secrets/install-done" ]] || ok=1
    [[ "$ok" -eq 0 ]]
}

refuses_a_bad_container_result() {
    local ok=0 log mode
    for mode in exists badid shortfile extraline latefail; do
        rm -rf "$work/compose/secrets" "$work/calls.log" "$work/fail"
        printf '%s' "$mode" >"$work/fail"
        log="$(run_install "$GOOD_HOST")" && ok=1
        grep -qxF 'install: step bootstrap-admin failed' <<<"$log" || ok=1
        [[ ! -e "$secrets/install-done" && ! -e "$secrets/admin-user" ]] || ok=1
        ! grep -qF 'admin_enrolment_link' <<<"$log" || ok=1
        [[ $mode != exists ]] || grep -qF 'error: the user admin already exists in the tenant organisation but the credentials were not kept' <<<"$log" || ok=1
        [[ $mode == exists || $mode == latefail ]] || grep -qF 'does not hold a finished administrator: see the README (recovery)' <<<"$log" || ok=1
    done
    [[ "$ok" -eq 0 ]]
}

refuses_a_stale_admin_file() {
    local ok=0 log
    mkdir -p "$secrets"
    chmod 0700 "$secrets"
    printf 'user: admin\nuser_id: 1\n' >"$secrets/admin-user"
    log="$(run_install "$GOOD_HOST")" && ok=1
    grep -qF 'exists but the install did not finish' <<<"$log" || ok=1
    grep -qF 'the account exists' <<<"$log" || ok=1
    [[ "$(cat "$secrets/admin-user")" == $'user: admin\nuser_id: 1' && ! -e "$secrets/install-done" && ! -e "$work/calls.log" ]] || ok=1
    rm -f "$secrets/admin-user"
    printf 'old\n' >"$secrets/admin-credentials"
    log="$(run_install "$GOOD_HOST")" && ok=1
    grep -qF 'is a file of an older installer' <<<"$log" || ok=1
    [[ "$(cat "$secrets/admin-credentials")" == old && ! -e "$work/calls.log" ]] || ok=1
    [[ "$ok" -eq 0 ]]
}

refuses_an_unfinished_admin_before_any_step() {
    local ok=0 log
    printf 'pending' >"$work/fail"
    log="$(run_install "$GOOD_HOST")" && ok=1
    grep -qxF 'install: step bootstrap-admin failed' <<<"$log" || ok=1
    [[ "$(head -n 1 "$secrets/admin-work/credentials")" == 'state: pending' && ! -e "$secrets/admin-user" ]] || ok=1
    rm -f "$work/fail" "$work/calls.log"
    log="$(run_install "$GOOD_HOST")" && ok=1
    grep -qF 'shows an administrator creation that did not finish' <<<"$log" || ok=1
    grep -qF 'see the README (recovery)' <<<"$log" || ok=1
    [[ ! -e "$work/calls.log" && ! -e "$secrets/install-done" && "$(head -n 1 "$secrets/admin-work/credentials")" == 'state: pending' ]] || ok=1
    rm -rf "$secrets/admin-work" "$work/calls.log"
    mkdir "$secrets/admin-work"
    printf 'state: finished\nuser: admin\n' >"$work/outside"
    ln -s "$work/outside" "$secrets/admin-work/credentials"
    log="$(run_install "$GOOD_HOST")" && ok=1
    grep -qF 'shows an administrator creation that did not finish' <<<"$log" || ok=1
    [[ ! -e "$work/calls.log" && ! -e "$secrets/install-done" ]] || ok=1
    [[ "$ok" -eq 0 ]]
}

finishes_a_finished_work_file_without_the_container() {
    local ok=0 log
    mkdir -p "$secrets/admin-work"
    chmod 0700 "$secrets/admin-work"
    printf 'state: finished\nuser: admin\nuser_id: %s\n' "$ADMIN_ID" >"$secrets/admin-work/credentials"
    chmod 0600 "$secrets/admin-work/credentials"
    log="$(run_install "$GOOD_HOST")" || ok=1
    ! grep -qF 'zitadeladmin' "$work/calls.log" || ok=1
    [[ "$(cat "$secrets/admin-user")" == $'user: admin\nuser_id: '"$ADMIN_ID" ]] || ok=1
    [[ ! -e "$secrets/admin-work" && -e "$secrets/install-done" ]] || ok=1
    [[ "$ok" -eq 0 ]]
}

passkey_profile_is_always_on() {
    local ok=0 log
    log="$(run_install "$GOOD_HOST")" || ok=1
    ! grep -qF 'passkey enrolment service is off' <<<"$log" || ok=1
    grep -qF 'docker compose --profile passkey up -d' "$work/calls.log" || ok=1
    grep -qF 'docker compose --profile passkey ps -a' "$work/calls.log" || ok=1
    [[ "$(grep '^docker compose ' "$work/calls.log" | grep -vc '^docker compose version')" -eq "$(grep -c '^docker compose --profile passkey ' "$work/calls.log")" ]] || ok=1
    grep -qxF "call:-q --noproxy * --silent --fail --max-time 5 --cacert $secrets/ca.crt --resolve $GOOD_HOST:9445:127.0.0.1 https://$GOOD_HOST:9445/enrol" "$work/curl-calls.log" || ok=1
    rm -rf "$work/compose/secrets" "$work/calls.log" "$work/curl-calls.log"
    printf 'passkeywait' >"$work/fail"
    log="$(run_install "$GOOD_HOST")" && ok=1
    grep -qxF 'install: step wait-healthy failed' <<<"$log" || ok=1
    rm -rf "$work/compose/secrets" "$work/calls.log" "$work/curl-calls.log" "$work/fail"
    [[ "$ok" -eq 0 ]]
}

refuses_a_missing_relying_party_file() {
    local ok=0 log mode
    for mode in none link; do
        rm -rf "$work/compose/secrets" "$work/calls.log" "$work/curl-calls.log"
        printf '%s' "$mode" >"$work/passkey"
        log="$(run_install "$GOOD_HOST")" && ok=1
        grep -qxF 'install: step init failed' <<<"$log" || ok=1
        grep -qF 'init.sh wrote no passkey relying party file' <<<"$log" || ok=1
        ! grep -qF 'passkey enrolment service is off' <<<"$log" || ok=1
        [[ ! -e "$secrets/install-done" ]] || ok=1
        ! grep -qE 'build.sh|take-images' "$work/calls.log" || ok=1
    done
    rm -f "$work/passkey"
    [[ "$ok" -eq 0 ]]
}

refuses_a_work_file_that_is_not_private() {
    local ok=0 log
    mkdir -p "$secrets/admin-work"
    printf 'state: finished\nuser: admin\nuser_id: %s\n' "$ADMIN_ID" >"$secrets/admin-work/credentials"
    chmod 0644 "$secrets/admin-work/credentials"
    log="$(run_install "$GOOD_HOST")" && ok=1
    grep -qF 'is not a regular file of mode 600 with one link' <<<"$log" || ok=1
    [[ ! -e "$secrets/admin-user" && ! -e "$secrets/install-done" ]] || ok=1
    [[ "$ok" -eq 0 ]]
}

a_failed_link_revokes_and_names_the_recovery() {
    local ok=0 log mode
    for mode in issuefail badlink twolines revokefail; do
        rm -rf "$work/compose/secrets" "$work/calls.log" "$work/fail" "$work/codes.log" "$work/revoke.log"
        printf '%s' "$mode" >"$work/fail"
        log="$(run_install "$GOOD_HOST")" && ok=1
        grep -qxF "install: step admin-link failed: run install.sh $GOOD_HOST --new-admin-link" <<<"$log" || ok=1
        ! grep -qF 'admin_enrolment_link' <<<"$log" || ok=1
        ! grep -qF 'evil.example' <<<"$log" || ok=1
        ! grep -qxF 'extra' <<<"$log" || ok=1
        [[ "$mode" == issuefail || "$mode" == revokefail || "$(grep -c -F -f "$work/codes.log" <<<"$log")" -eq 0 ]] || ok=1
        [[ "$(grep -c ' revoke ' "$work/calls.log")" -eq 1 ]] || ok=1
        grep -qF "revoke /etc/ostyr/passkey-enrol-module.yaml /run/ostyr-passkey/passkey-enrol.yaml default $ADMIN_ID" "$work/revoke.log" || ok=1
        [[ "$mode" != revokefail ]] || grep -qF 'the revoke failed too' <<<"$log" || ok=1
        [[ "$mode" != revokefail ]] || { grep -qF 'An administrator link may still be valid. It expires by itself after 60 minutes.' <<<"$log" && grep -qF "Un lien d'accès administrateur est peut-être encore valable. Il expire seul au bout de 60 minutes." <<<"$log"; } || ok=1
        grep -qxF "Le lien n'a pas été créé, tout le reste est installé : lancez install.sh $GOOD_HOST --new-admin-link" <<<"$log" || ok=1
        [[ -e "$secrets/install-done" && -e "$secrets/admin-user" ]] || ok=1
        rm -f "$work/fail"
        log="$(run_install "$GOOD_HOST")" || ok=1
        grep -qF "install: already installed for $GOOD_HOST" <<<"$log" || ok=1
        grep -qF -- '--new-admin-link' <<<"$log" || ok=1
    done
    [[ "$ok" -eq 0 ]]
}

new_admin_link_issues_a_fresh_link() {
    local ok=0 log link before
    run_install "$GOOD_HOST" >/dev/null || return 1
    : >"$work/calls.log"
    before="$(cksum "$secrets/admin-user" "$secrets/install-done" "$secrets/ca.crt")"
    log="$(run_install "$GOOD_HOST" --new-admin-link)" || ok=1
    [[ "$(grep -c '^admin_enrolment_link: ' <<<"$log")" -eq 1 ]] || ok=1
    link="$(sed -n 's/^admin_enrolment_link: //p' <<<"$log")"
    [[ "$link" =~ ^https://pc01\.example:9445/enrol#default\.[A-Za-z0-9_-]{43}$ ]] || ok=1
    [[ "$(grep -c ' exec ' "$work/calls.log")" -eq 2 && "$(grep -c ' decoy ' "$work/calls.log")" -eq 1 ]] || ok=1
    [[ "$(grep -n ' decoy ' "$work/calls.log" | cut -d: -f1)" -lt "$(grep -n ' issue ' "$work/calls.log" | cut -d: -f1)" ]] || ok=1
    ! grep -qE ' (up|run|build|--profile passkey init)' <<<"$(grep -v ' exec \| ps ' "$work/calls.log")" || ok=1
    ! grep -qE 'init.sh|build.sh|take-images' "$work/calls.log" || ok=1
    ! grep -rqF -- "${link##*.}" "$work/compose" "$work/calls.log" || ok=1
    [[ "$(cksum "$secrets/admin-user" "$secrets/install-done" "$secrets/ca.crt")" == "$before" ]] || ok=1
    [[ "$ok" -eq 0 ]]
}

# --ready: one reading, exit 0 or the first name that is not ready alone on standard output, and nothing but that reading.
ready_reads_once_and_names_the_service() {
    local ok=0 log before case_name name
    log="$(run_install "$GOOD_HOST" --ready)" && ok=1
    grep -qF 'needs an installed stack' <<<"$log" || ok=1
    nothing_ran || ok=1
    run_install "$GOOD_HOST" >/dev/null || return 1
    before="$(find "$work/compose" "$work/etc-ostyr" "$work/dropin-dir" -printf '%p %m %s %C@\n' | sort)"
    while read -r case_name name; do
        echo "$case_name" >"$work/fail"
        rm -f "$work/calls.log" "$work/nft-calls.log" "$work/order.log" "$work/polls"
        if log="$("$install" "$GOOD_HOST" --ready 2>"$work/ready.err")"; then
            [[ "$name" == - && -z "$log" ]] || { printf 'ready: %s\n' "$case_name" >&2; ok=1; }
        else
            [[ "$log" == "$name" && ! -s "$work/ready.err" ]] || { printf 'named for %s: %s\n' "$case_name" "$log" >&2; ok=1; }
        fi
        [[ "$(grep -v '^docker compose version ' "$work/calls.log" | wc -l)" -eq 1 && "$(grep -c ' ps -a ' "$work/calls.log")" -eq 1 && ! -e "$work/nft-calls.log" && ! -e "$work/order.log" ]] || { printf 'more than one reading: %s\n' "$case_name" >&2; ok=1; }
    done <<'CASES'
none -
wait siem
crowdsecunhealthy crowdsec
vulnstopped vuln
crowdsecinitfail crowdsecinit
passkeywait passkeyenrol
wafdown waf
CASES
    [[ "$(find "$work/compose" "$work/etc-ostyr" "$work/dropin-dir" -printf '%p %m %s %C@\n' | sort)" == "$before" ]] || ok=1
    log="$(run_install other.example --ready)" && ok=1
    [[ "$ok" -eq 0 ]]
}

new_admin_link_refusals() {
    local ok=0 log variant
    log="$(run_install "$GOOD_HOST" --new-admin-link)" && ok=1
    grep -qF 'needs an installed stack' <<<"$log" || ok=1
    nothing_ran || ok=1
    run_install "$GOOD_HOST" >/dev/null || return 1
    : >"$work/calls.log"
    log="$(run_install other.example --new-admin-link)" && ok=1
    grep -qF 'installed for another public host' <<<"$log" || ok=1
    [[ ! -s "$work/calls.log" ]] || ok=1
    mv "$secrets/admin-user" "$secrets/admin-user.keep"
    printf 'user: admin\npassphrase: x\n' >"$secrets/admin-credentials"
    log="$(run_install "$GOOD_HOST" --new-admin-link)" && ok=1
    grep -qF 'is absent: an older install, see the README (administrator recovery)' <<<"$log" || ok=1
    [[ ! -s "$work/calls.log" ]] || ok=1
    rm -f "$secrets/admin-credentials"
    for variant in $'user: admin\nuser_id: 12a\n' $'user: admin\nuser_id: 1\nextra: 1\n' $'user: admin\nuser_id: 1\n\n' $'user: root\nuser_id: 1\n' 'user: admin' \
        $'user: admin\nuser_id: 123456789012345678901234567890123\n' $'user: admin\nuser_id: 1\nuser_id: 2\n'; do
        printf '%s' "$variant" >"$secrets/admin-user"
        chmod 0600 "$secrets/admin-user"
        log="$(run_install "$GOOD_HOST" --new-admin-link)" && ok=1
        grep -qF 'does not hold exactly the user name and the user id' <<<"$log" || ok=1
        grep -qF "install.sh $GOOD_HOST --new-admin-link" <<<"$log" || ok=1
        ! grep -q ' issue ' "$work/calls.log" || ok=1
    done
    printf 'user: admin\nuser_id: 1\n' >"$secrets/admin-user"
    chmod 0644 "$secrets/admin-user"
    log="$(run_install "$GOOD_HOST" --new-admin-link)" && ok=1
    grep -qF 'is not a regular file owned by root, mode 600, with one link' <<<"$log" || ok=1
    rm -f "$secrets/admin-user"
    ln -s "$secrets/admin-user.keep" "$secrets/admin-user"
    log="$(run_install "$GOOD_HOST" --new-admin-link)" && ok=1
    grep -qF 'is absent: an older install' <<<"$log" || ok=1
    rm -f "$secrets/admin-user"
    mv "$secrets/admin-user.keep" "$secrets/admin-user"
: >"$work/calls.log"
    printf 'passkeystopped' >"$work/fail"
    log="$(run_install "$GOOD_HOST" --new-admin-link)" && ok=1
    grep -qF 'the service passkeyenrol is not running' <<<"$log" || ok=1
    ! grep -qF 'admin_enrolment_link' <<<"$log" || ok=1
    ! grep -q ' exec ' "$work/calls.log" || ok=1
    rm -f "$work/fail"
    [[ "$ok" -eq 0 ]]
}

decoy_failure_stops_before_any_link() {
    local ok=0 log mode
    for mode in decoyfail decoyhang; do
        [[ "$mode" != decoyhang ]] || short_decoy_timeout
        rm -rf "$work/compose/secrets" "$work/calls.log" "$work/fail" "$work/codes.log" "$work/decoy.log"
        printf '%s' "$mode" >"$work/fail"
        log="$(run_install "$GOOD_HOST")" && ok=1
        grep -qxF 'install: step decoy failed' <<<"$log" || ok=1
        ! grep -qF 'admin_enrolment_link' <<<"$log" || ok=1
        ! grep -qE 'step (bootstrap-admin|admin-link)' <<<"$log" || ok=1
        [[ ! -e "$secrets/install-done" && ! -e "$secrets/admin-user" ]] || ok=1
        [[ "$(grep -c ' decoy ' "$work/calls.log")" -eq 1 && ! -e "$work/codes.log" ]] || ok=1
        rm -f "$work/fail"
        run_install "$GOOD_HOST" >/dev/null || ok=1
        printf '%s' "$mode" >"$work/fail"
        : >"$work/calls.log"
        log="$(run_install "$GOOD_HOST")" && ok=1
        grep -qxF 'install: step decoy failed' <<<"$log" || ok=1
        ! grep -qF 'already installed' <<<"$log" || ok=1
        log="$(run_install "$GOOD_HOST" --new-admin-link)" && ok=1
        grep -qxF 'install: step decoy failed' <<<"$log" || ok=1
        ! grep -qF 'admin_enrolment_link' <<<"$log" || ok=1
        ! grep -q ' issue ' "$work/calls.log" || ok=1
        rm -f "$work/fail"
    done
    printf 'decoyout' >"$work/fail"
    log="$(run_install "$GOOD_HOST")" || ok=1
    [[ "$(grep -c 'decoy_registered' <<<"$log")" -eq 0 ]] || ok=1
    rm -f "$work/fail"
    [[ "$ok" -eq 0 ]]
}

conncap_files_are_installed() {
    local ok=0 etc="$work/etc-ostyr" drop="$work/dropin-dir"
    cmp -s "$COMPOSE_DIR/config/waf-conncap.nft" "$etc/waf-conncap.nft" || ok=1
    [[ "$(stat -c %u:%g:%a:%h "$etc/waf-conncap.nft")" == 0:0:644:1 ]] || ok=1
    [[ "$(stat -c %u:%g:%a "$etc")" == 0:0:755 && "$(stat -c %u:%g:%a "$drop")" == 0:0:755 ]] || ok=1
    [[ "$(cat "$drop/ostyr-waf-conncap.conf")" == $'[Service]\nExecStartPre=/usr/sbin/nft -f /etc/ostyr/waf-conncap.nft' ]] || ok=1
    [[ "$(stat -c %u:%g:%a:%h "$drop/ostyr-waf-conncap.conf")" == 0:0:644:1 ]] || ok=1
    [[ "$(ls -A "$etc")" == waf-conncap.nft && "$(ls -A "$drop")" == ostyr-waf-conncap.conf ]] || ok=1
    cmp -s "$etc/waf-conncap.nft" "$work/nft-loaded.nft" || ok=1
    cmp -s "$COMPOSE_DIR/config/waf-conncap.nft" "$work/nft-checked.nft" || ok=1
    [[ "$ok" -eq 0 ]]
}

conncap_is_loaded_first() {
    local ok=0 log expected calls
    log="$(run_install "$GOOD_HOST")" || ok=1
    expected="systemctl cat docker.service
nft -c -f STAGED
nft -f $work/etc-ostyr/waf-conncap.nft
nft list table inet ostyr_waf_conncap
systemctl daemon-reload
systemctl show -p ExecStartPre docker.service"
    calls="$(sed "s|^nft -c -f $work/etc-ostyr/\.ostyr-stage\.[A-Za-z0-9]*\$|nft -c -f STAGED|" "$work/order.log")"
    [[ "$calls" == "$expected" ]] || ok=1
    conncap_files_are_installed || ok=1
    [[ "$(grep -n '^install: conncap loaded' <<<"$log" | head -n 1 | cut -d: -f1)" -lt "$(grep -n '^install: step init' <<<"$log" | head -n 1 | cut -d: -f1)" ]] || ok=1
    rm -f "$work/order.log"
    log="$(run_install "$GOOD_HOST")" || ok=1
    calls="$(sed "s|^nft -c -f $work/etc-ostyr/\.ostyr-stage\.[A-Za-z0-9]*\$|nft -c -f STAGED|" "$work/order.log")"
    [[ "$calls" == "$expected" ]] || ok=1
    conncap_files_are_installed || ok=1
    grep -qxF "install: already installed for $GOOD_HOST, decoy passkey present or registered" <<<"$log" || ok=1
    [[ "$ok" -eq 0 ]]
}

no_step_ran() {
    [[ ! -e "$secrets" ]] && ! grep -qE '^(backup.sh|init.sh|build.sh|take-images.sh|docker compose.* up)' "$work/calls.log"
}

refused_watch_changes_nothing() {
    local ok=0 log
    printf 'watchrefused' >"$work/fail"
    log="$(run_install "$GOOD_HOST")" && ok=1
    grep -qxF 'install: this clone cannot be watched: nothing was changed' <<<"$log" || ok=1
    ! grep -q '^install: step' <<<"$log" || ok=1
    [[ "$(cat "$work/watch-calls.log")" == 'stack-watch.sh --check COMPOSE_FILE=unset' ]] || ok=1
    no_step_ran && ! grep -qE 'init.sh|build.sh| up ' "$work/calls.log" || ok=1
    [[ ! -e "$work/nft-calls.log" && ! -e "$work/order.log" && ! -e "$work/etc-ostyr" && ! -e "$work/dropin-dir" ]] || ok=1
    rm -f "$work/fail"
    run_install "$GOOD_HOST" >/dev/null || ok=1
    printf 'watchrefused' >"$work/fail"
    run_install "$GOOD_HOST" >/dev/null || ok=1
    rm -f "$work/fail"
    [[ "$ok" -eq 0 ]]
}

# A clone that no image fits: nothing is changed, and nothing is built unless he asks.
refused_images_change_nothing() {
    local ok=0 log
    printf 'imagesrefused' >"$work/fail"
    log="$(run_install "$GOOD_HOST")" && ok=1
    [[ "$log" == $'take-images: error: the way out\ninstall: the images of a release do not fit this clone, and nothing is built without --from-source: nothing was changed' ]] || ok=1
    [[ "$(cat "$work/images-calls.log")" == 'take-images.sh --check COMPOSE_FILE=unset' ]] && no_step_ran || ok=1
    [[ ! -e "$secrets" && ! -e "$work/nft-calls.log" && ! -e "$work/order.log" && ! -e "$work/etc-ostyr" && ! -e "$work/dropin-dir" ]] || ok=1
    [[ "$ok" -eq 0 ]]
}

# The clone of an installed stack may stand anywhere: his way back in, and the end of a restore, never look at the images.
installed_stack_ignores_the_images() {
    local ok=0 log
    run_install "$GOOD_HOST" >/dev/null || return 1
    rm -f "$work/images-calls.log"
    printf 'imagesrefused' >"$work/fail"
    log="$(run_install "$GOOD_HOST")" || ok=1
    grep -qF 'install: already installed for' <<<"$log" || ok=1
    log="$(run_install "$GOOD_HOST" --new-admin-link)" || ok=1
    [[ "$(grep -c '^admin_enrolment_link: ' <<<"$log")" -eq 1 && ! -e "$work/images-calls.log" ]] || ok=1
    : >"$work/calls.log"
    log="$(run_install "$GOOD_HOST" --from-source)" && ok=1
    grep -qxF 'install: --from-source is for a first installation: on an installed stack run ./build.sh, then docker compose --profile passkey up -d: nothing was changed' <<<"$log" && [[ ! -s "$work/calls.log" ]] || ok=1
    [[ "$ok" -eq 0 ]]
}

from_source_builds() {
    local ok=0 log
    local -a flags
    printf 'imagesrefused' >"$work/fail"
    echo 1 >"$work/free-docker"
    for flags in "--from-source --small-disk" "--small-disk --from-source"; do
        rm -rf "$secrets" "$work/calls.log" "$work/df.log" "$work/recipient"
        # shellcheck disable=SC2128,SC2086
        log="$(run_install "$GOOD_HOST" $flags)" || ok=1
        grep -qx 'install: step build' <<<"$log" && ! grep -qx 'install: step images' <<<"$log" && [[ -e "$secrets/install-done" && ! -e "$work/images-calls.log" && ! -e "$work/df.log" ]] || ok=1
        [[ "$(grep -oE '^(init.sh|build.sh)|compose --profile passkey up' "$work/calls.log" | tr '\n' ';')" == 'init.sh;build.sh;compose --profile passkey up;' ]] || ok=1
    done
    rm -rf "$secrets"
    log="$(run_install "$GOOD_HOST" --from-source)" && ok=1
    grep -qF 'too little free space' <<<"$log" || ok=1
    [[ "$ok" -eq 0 ]]
}

conncap_failure_changes_nothing() {
    local ok=0 mode log
    for mode in nftcheck nftload nftreadback nftreadhook reload showfails showempty showtwice showignored; do
        rm -rf "$work/compose/secrets" "$work/calls.log" "$work/nft-calls.log" "$work/nft-loaded.nft" "$work/etc-ostyr" "$work/dropin-dir" "$work/order.log"
        printf '%s' "$mode" >"$work/fail"
        log="$(run_install "$GOOD_HOST")" && ok=1
        grep -qF 'install: conncap failed' <<<"$log" || ok=1
        no_step_ran || ok=1
        ! grep -qF 'admin_enrolment_link:' <<<"$log" || ok=1
        [[ "$mode" != nftcheck ]] || [[ ! -e "$work/etc-ostyr/waf-conncap.nft" && ! -e "$work/dropin-dir/ostyr-waf-conncap.conf" && -z "$(ls -A "$work/etc-ostyr")" ]] || ok=1
    done
    rm -f "$work/fail"
    rm -rf "$work/etc-ostyr" "$work/dropin-dir"
    rm -f "$work/compose/config/waf-conncap.nft"
    log="$(run_install "$GOOD_HOST")" && ok=1
    grep -qF 'install: conncap failed' <<<"$log" || ok=1
    no_step_ran || ok=1
    ln -s "$COMPOSE_DIR/config/waf-conncap.nft" "$work/compose/config/waf-conncap.nft"
    log="$(run_install "$GOOD_HOST")" && ok=1
    grep -qF 'install: conncap failed' <<<"$log" || ok=1
    no_step_ran || ok=1
    rm -f "$work/compose/config/waf-conncap.nft"
    cp "$COMPOSE_DIR/config/waf-conncap.nft" "$work/compose/config/waf-conncap.nft"
    [[ "$ok" -eq 0 ]]
}

conncap_tree_snapshot() {
    find "$work/etc-ostyr" "$work/dropin-dir" -printf '%p %y %m %u %s %T@ %l\n' 2>&1 | sort
}

break_conncap_host() {
    local etc="$work/etc-ostyr" drop="$work/dropin-dir" file=waf-conncap.nft conf=ostyr-waf-conncap.conf
    rm -rf "$etc" "$drop" "$work/fail" "$work/hard" "$work/run-systemd" "$work/order.log" "$work/nft-calls.log"
    mkdir -m 0755 "$etc" "$drop" "$work/run-systemd"
    case "$1" in
    nosystemd) rmdir "$work/run-systemd" ;;
    nodocker) printf nodocker >"$work/fail" ;;
    etclink) rmdir "$etc" && ln -s "$work" "$etc" ;;
    etcfile) rmdir "$etc" && : >"$etc" ;;
    etcgroup) chmod 0775 "$etc" ;;
    etcother) chmod 0757 "$etc" ;;
    etcowner) chown 65534:65534 "$etc" ;;
    droplink) rmdir "$drop" && ln -s "$work" "$drop" ;;
    dropgroup) chmod 0775 "$drop" ;;
    dropother) chmod 0757 "$drop" ;;
    dropowner) chown 65534:65534 "$drop" ;;
    copylink) ln -s /etc/hostname "$etc/$file" ;;
    copyfifo) mkfifo "$etc/$file" ;;
    copydir) mkdir "$etc/$file" ;;
    copygroup) printf old >"$etc/$file" && chmod 0664 "$etc/$file" ;;
    copyother) printf old >"$etc/$file" && chmod 0646 "$etc/$file" ;;
    copyowner) printf old >"$etc/$file" && chown 65534:65534 "$etc/$file" ;;
    copyhard) printf old >"$etc/$file" && ln "$etc/$file" "$work/hard" ;;
    dropinlink) ln -s /etc/hostname "$drop/$conf" ;;
    dropinfifo) mkfifo "$drop/$conf" ;;
    dropindir) mkdir "$drop/$conf" ;;
    dropingroup) printf old >"$drop/$conf" && chmod 0664 "$drop/$conf" ;;
    dropinother) printf old >"$drop/$conf" && chmod 0646 "$drop/$conf" ;;
    dropinowner) printf old >"$drop/$conf" && chown 65534:65534 "$drop/$conf" ;;
    dropinhard) printf old >"$drop/$conf" && ln "$drop/$conf" "$work/hard" ;;
    esac
}

conncap_refuses_by_name() {
    local ok=0 entry case_name fragment log before
    local -a cases=(
        'nosystemd@@does not run systemd'
        'nodocker@@is not known to systemd'
        'etclink@@not a real directory' 'etcfile@@not a real directory' 'etcgroup@@no group or other write' 'etcother@@no group or other write'
        'etcowner@@must be owned by root'
        'droplink@@not a real directory' 'dropgroup@@no group or other write' 'dropother@@no group or other write' 'dropowner@@must be owned by root'
        'copylink@@not a regular file' 'copyfifo@@not a regular file' 'copydir@@not a regular file' 'copygroup@@no group or other write'
        'copyother@@no group or other write' 'copyowner@@must be a file owned by root' 'copyhard@@one link'
        'dropinlink@@not a regular file' 'dropinfifo@@not a regular file' 'dropindir@@not a regular file' 'dropingroup@@no group or other write'
        'dropinother@@no group or other write' 'dropinowner@@must be a file owned by root' 'dropinhard@@one link'
    )
    for entry in "${cases[@]}"; do
        case_name="${entry%%@@*}"
        fragment="${entry#*@@}"
        break_conncap_host "$case_name"
        before="$(conncap_tree_snapshot)"
        log="$(run_install "$GOOD_HOST")" && ok=1
        grep -qF "$fragment" <<<"$log" || { printf 'no "%s" for %s\n' "$fragment" "$case_name" >&2; ok=1; }
        grep -qF 'install: conncap failed' <<<"$log" || ok=1
        [[ "$(conncap_tree_snapshot)" == "$before" ]] || { printf 'the tree changed for %s\n' "$case_name" >&2; ok=1; }
        [[ ! -e "$work/nft-calls.log" ]] || ok=1
        no_step_ran || ok=1
    done
    rm -rf "$work/etc-ostyr" "$work/dropin-dir" "$work/fail" "$work/hard"
    mkdir -p "$work/run-systemd"
    [[ "$ok" -eq 0 ]]
}

conncap_destination_race_is_refused() {
    local ok=0 mode log target
    for mode in racecopy racedropin; do
        rm -rf "$work/etc-ostyr" "$work/dropin-dir" "$work/order.log"
        mkdir -m 0755 "$work/etc-ostyr" "$work/dropin-dir"
        printf '%s' "$mode" >"$work/fail"
        log="$(run_install "$GOOD_HOST")" && ok=1
        grep -qF 'install: conncap failed' <<<"$log" || ok=1
        no_step_ran || ok=1
        target="$work/etc-ostyr/waf-conncap.nft"
        [[ "$mode" != racedropin ]] || target="$work/dropin-dir/ostyr-waf-conncap.conf"
        [[ -d "$target" && -z "$(ls -A "$target")" ]] || ok=1
        [[ -z "$(find "$work/etc-ostyr" "$work/dropin-dir" -name '.ostyr-stage.*')" ]] || ok=1
    done
    rm -rf "$work/etc-ostyr" "$work/dropin-dir" "$work/fail"
    [[ "$ok" -eq 0 ]]
}

conncap_rerun_replaces_in_place() {
    local ok=0 before
    run_install "$GOOD_HOST" >/dev/null || return 1
    before="$(stat -c %i "$work/etc-ostyr/waf-conncap.nft")"
    printf '\n' >>"$work/compose/config/waf-conncap.nft"
    run_install "$GOOD_HOST" >/dev/null || ok=1
    cmp -s "$work/compose/config/waf-conncap.nft" "$work/etc-ostyr/waf-conncap.nft" || ok=1
    cmp -s "$work/compose/config/waf-conncap.nft" "$work/nft-loaded.nft" || ok=1
    [[ "$(ls -A "$work/etc-ostyr")" == waf-conncap.nft && "$(ls -A "$work/dropin-dir")" == ostyr-waf-conncap.conf ]] || ok=1
    [[ "$(grep -c '^ExecStartPre=' "$work/dropin-dir/ostyr-waf-conncap.conf")" -eq 1 ]] || ok=1
    [[ "$(stat -c %i "$work/etc-ostyr/waf-conncap.nft")" != "$before" ]] || ok=1
    [[ "$ok" -eq 0 ]]
}

decoy_step_ends_under_a_terminal() {
    local ok=0 log mode
    for mode in decoystdin decoyterm; do
        [[ "$mode" != decoyterm ]] || short_decoy_timeout
        rm -rf "$work/compose/secrets" "$work/calls.log" "$work/fail" "$work/codes.log" "$work/decoy.log"
        printf '%s' "$mode" >"$work/fail"
        log="$(timeout -k "$GUARD_KILL_SECONDS" "$GUARD_SECONDS" script -qec "$install $GOOD_HOST" /dev/null < <(exec sleep "$GUARD_SECONDS") 2>&1 | tr -d "\r")"
        [[ "$mode" = decoyterm ]] && { grep -qxF 'install: step decoy failed' <<<"$log" || ok=1; }
        [[ "$mode" = decoystdin ]] && { grep -qxF 'install: done' <<<"$log" || ok=1; }
        rm -f "$work/fail"
    done
    [[ "$ok" -eq 0 ]]
}

new_admin_link_tenant_file() {
    local ok=0 log variant
    run_install "$GOOD_HOST" >/dev/null || return 1
    : >"$work/calls.log"
    for variant in $'organisation: x\n' $'tenant: default\ntenant: other\n' $'tenant: -x\n' $'tenant: a b\n' $'tenant: default \n' $'tenant: a.b\n' \
        "tenant: $(head -c 65 /dev/zero | tr '\0' a)"; do
        printf '%s' "$variant" >"$work/compose/config/zitadel.yaml"
        log="$(run_install "$GOOD_HOST" --new-admin-link)" && ok=1
        grep -qxF 'install: step decoy failed' <<<"$log" || ok=1
        grep -qE 'has no tenant line|must hold exactly one tenant line' <<<"$log" || ok=1
        ! grep -qF 'admin_enrolment_link:' <<<"$log" || ok=1
        ! grep -q ' exec ' "$work/calls.log" || ok=1
    done
    [[ "$ok" -eq 0 ]]
}

readonly NO_BACKUP='install: NO BACKUP: run sudo ./backup.sh --install from a terminal'

last_line_is_no_backup() {
    [[ "$(tail -n 1 <<<"$log")" == "$NO_BACKUP" ]] || { printf 'the last line is not NO BACKUP (%s): %s\n' "$1" "$(tail -n 1 <<<"$log")" >&2; return 1; }
}

only_status_3_goes_on_without_a_key() {
    local ok=0 log status
    for status in 1 2 4 130 143; do
        rm -rf "$secrets" "$work/calls.log" "$work/recipient"
        printf 'keystatus%s' "$status" >"$work/fail"
        log="$(run_install "$GOOD_HOST")" && ok=1
        grep -qxF 'install: step backup-key failed' <<<"$log" && ! grep -qE '^(init|build|take)' "$work/calls.log" && [[ ! -e "$secrets" ]] || { printf 'status %s went on\n' "$status" >&2; ok=1; }
    done
    rm -rf "$secrets" "$work/calls.log"
    printf 'keystatus3' >"$work/fail"
    log="$(run_install "$GOOD_HOST")" || ok=1
    grep -q '^admin_enrolment_link: ' <<<"$log" && [[ -e "$secrets/install-done" ]] || ok=1
    ! grep -q 'backup.sh --install' "$work/calls.log" || { printf 'the owner is asked again\n' >&2; ok=1; }
    grep -q '^feeds-timer.sh ' "$work/calls.log" || ok=1
    last_line_is_no_backup 'no key' || ok=1
    [[ "$ok" -eq 0 ]]
}

late_failures_do_not_cost_the_link() {
    local ok=0 log mode
    for mode in backupfails feedsfail; do
        rm -rf "$secrets" "$work/calls.log" "$work/recipient" "$work/backup-stamp" "$work/timer-enabled"
        printf '%s' "$mode" >"$work/fail"
        log="$(run_install "$GOOD_HOST")" || ok=1
        [[ "$(grep -c '^admin_enrolment_link: ' <<<"$log")" -eq 1 && "$(grep -cxF 'install: done' <<<"$log")" -eq 1 ]] && grep -q '^feeds-timer.sh ' "$work/calls.log" || ok=1
        if [[ "$mode" == backupfails ]]; then
            grep -qF 'install: step backup failed, the install goes on' <<<"$log" && last_line_is_no_backup "$mode" || ok=1
        else
            grep -qxF 'install: step feeds failed: run sudo ./feeds-timer.sh, or vuln is reported' <<<"$log" && ! grep -qE 'NO BACKUP|is in progress' <<<"$log" || ok=1
        fi
    done
    [[ "$ok" -eq 0 ]]
}

no_backup_is_the_last_line() {
    local ok=0 log case_name
    run_install "$GOOD_HOST" >/dev/null || return 1
    log="$(run_install "$GOOD_HOST")" && ! grep -qF 'NO BACKUP' <<<"$log" || ok=1
    for case_name in recipient linked stamp timer; do
        echo age1stub >"$work/recipient"
        echo stamp >"$work/backup-stamp"
        echo enabled >"$work/timer-enabled"
        case "$case_name" in
        recipient) rm "$work/recipient" ;;
        linked) mv "$work/recipient" "$work/elsewhere" && ln -s "$work/elsewhere" "$work/recipient" ;;
        stamp) rm "$work/backup-stamp" ;;
        timer) echo disabled >"$work/timer-enabled" ;;
        esac
        log="$(run_install "$GOOD_HOST")" && last_line_is_no_backup "$case_name" || ok=1
        log="$(run_install "$GOOD_HOST" --new-admin-link)" && last_line_is_no_backup "$case_name, new link" || ok=1
        printf decoyfail >"$work/fail"
        log="$(run_install "$GOOD_HOST")" && ok=1
        last_line_is_no_backup "$case_name, a failed rerun" || ok=1
        rm "$work/fail"
        rm -f "$work/recipient"
    done
    [[ "$ok" -eq 0 ]]
}

missing_age_is_refused() {
    local ok=0 log name
    for name in age age-keygen; do
        mv "$work/$name" "$work/away"
        log="$(run_install "$GOOD_HOST")" && ok=1
        grep -qF 'install: age must be installed, it encrypts the backups (apt install age): nothing was changed' <<<"$log" || ok=1
        [[ ! -e "$secrets" && ! -e "$work/order.log" && ! -e "$work/nft-calls.log" && ! -e "$work/etc-ostyr" && ! -e "$work/watch-calls.log" ]] || ok=1
        mv "$work/away" "$work/$name"
    done
    run_install "$GOOD_HOST" >/dev/null && rm "$work/age" && run_install "$GOOD_HOST" >/dev/null || ok=1
    [[ "$ok" -eq 0 ]]
}

# The real backup.sh shows a key at the terminal of install.sh.
real_key_step() {
    sed -e "s|^readonly RECIPIENT_FILE=.*|readonly RECIPIENT_FILE=$work/etc-backup/recipient|" -e "s|^readonly STATE_DIR=.*|readonly STATE_DIR=$work/lib-backup|" -e "s|^readonly RUN_DIR=.*|readonly RUN_DIR=$work/run-backup|" \
        "$COMPOSE_DIR/backup.sh" >"$work/compose/backup.sh"
    [[ "$(grep -c "$work" "$work/compose/backup.sh")" -eq 3 ]]
}

lost_hand_over_stops_the_install() {
    local ok=0 way i
    local -a steps
    real_key_step || return 1
    printf '\003' >"$work/ctrl-c"
    printf '\n' >"$work/enter"
    # Every process of the hand-over but install.sh itself.
    printf '#!/bin/bash\nfor f in /proc/[0-9]*/cmdline; do if tr "\\0" " " 2>/dev/null <"$f" | grep -q "%s/compose/backup.sh --key"; then f="${f%%/cmdline}"; kill -TERM "${f#/proc/}"; fi; done\n' "$work" >"$work/term-child"
    chmod 0755 "$work/term-child"
    for way in ctrl-c term close; do
        rm -rf "$work/out" "$work/calls.log" "$secrets"
        mkdir "$work/out"
        steps=("wait:Press Enter when you are ready" "send:$work/enter" "wait:it is not shown")
        case "$way" in
        ctrl-c) steps+=("send:$work/ctrl-c") ;;
        term) steps+=("run:$work/term-child") ;;
        close) steps+=(close) ;;
        esac
        timeout "$GUARD_SECONDS" python3 -I "$TESTS_DIR/at-terminal.py" "$work/out" "${steps[@]}" -- "$install" "$GOOD_HOST" || { printf 'the terminal failed: %s\n' "$way" >&2; ok=1; }
        if [[ "$way" == close ]]; then
            for ((i = 0; i < 1000; i++)); do
                [[ -e "/proc/$(<"$work/out/pid")" ]] || break
                sleep 0.01
            done
            [[ ! -e "/proc/$(<"$work/out/pid")" ]] || { printf 'install.sh lives on without its terminal\n' >&2; ok=1; }
        else
            [[ "$(cat "$work/out/status")" -ne 0 ]] || ok=1
        fi
        [[ ! -e "$secrets" && ! -e "$work/etc-backup/recipient" ]] && ! grep -qE '^(init|build|take)' "$work/calls.log" || { printf 'the install went on after: %s\n' "$way" >&2; ok=1; }
    done
    [[ "$ok" -eq 0 ]]
}

run_checks() {
    setup
    expect "a hostile public host (dash, flag, semicolon, newline, 300 characters, dot or dash at an end, space, substitution, empty) is refused before any step" refuses_hostile_hosts
    expect "a non-root caller is refused" refuses_non_root
    expect "a restore that is not finished, its marker a file or a link, is refused before any step" refuses_an_unfinished_restore
    expect "--show-credentials is refused by name before any step" refuses_the_old_credentials_flag
    expect "an IPv4 install host is refused before any step, installed stack included, and the pattern is init.sh's" refuses_an_ipv4_host
    expect "the IPv4 pattern of install.sh is byte-equal to the one of init.sh" init_and_ipv4_patterns_agree
    rm -rf "$work"
    setup
    expect "too little free space on either disk, or one that cannot be read, stops a first install before any write, in both languages" stops_on_a_small_disk
    rm -rf "$work"
    setup
    expect "exactly 25 GiB free is enough" installs_at_the_bound
    rm -rf "$work"
    setup
    expect "--small-disk installs on a small disk" small_disk_flag_goes_on
    rm -rf "$work"
    setup
    expect "a second run after a failure, an update and a new link never look at the disk" later_runs_ignore_the_disk
    rm -rf "$work"
    setup
    expect "only the status 3 of the hand-over lets the install go on without a key, and the owner is not asked again" only_status_3_goes_on_without_a_key
    rm -rf "$work"
    setup
    expect "a failed first backup or a failed feeds timer is named and the link is printed" late_failures_do_not_cost_the_link
    rm -rf "$work"
    setup
    expect "NO BACKUP is the last line without a recipient, a stamp or an enabled timer, on a rerun, a new link and a failed rerun too" no_backup_is_the_last_line
    rm -rf "$work"
    setup
    expect "a missing age is refused before any change, on a first install only" missing_age_is_refused
    rm -rf "$work"
    setup
    expect "Ctrl-C, TERM and a closed terminal in the real hand-over stop the real install before init" lost_hand_over_stops_the_install
    rm -rf "$work"
    setup
    expect "the happy path runs its steps in order, prints one enrolment link once, keeps it out of every file and argument, and cleans the environment" happy_path
    rm -rf "$work"
    setup
    expect "a rerun on an installed stack changes nothing, says so, and another host is refused" rerun_changes_nothing
    rm -rf "$work"
    setup
    expect "--ready reads the platform once, names the first service that is not ready and changes nothing" ready_reads_once_and_names_the_service
    rm -rf "$work"
    setup
    expect "--new-admin-link issues one fresh link, runs nothing else and leaves every file unchanged" new_admin_link_issues_a_fresh_link
    rm -rf "$work"
    setup
    expect "--new-admin-link is refused by name before any compose call without install-done, for another host, without a valid admin-user, and with passkeyenrol stopped" new_admin_link_refusals
    rm -rf "$work"
    setup
    expect "a failed or hung decoy step is named, issues no link, and fails the install, the rerun and --new-admin-link, and its stdout is never shown" decoy_failure_stops_before_any_link
    rm -rf "$work"
    setup
    expect "the decoy step ends under a terminal: stdin is closed and a stopped or TERM-proof client is killed" decoy_step_ends_under_a_terminal
    rm -rf "$work"
    setup
    expect "--new-admin-link reads the tenant from exactly one valid line of zitadel.yaml and refuses every other shape" new_admin_link_tenant_file
    rm -rf "$work"
    setup
    expect "a failed or malformed link revokes every code, prints nothing, names the recovery and leaves the stack installed" a_failed_link_revokes_and_names_the_recovery
    rm -rf "$work"
    setup
    expect "a failed step is named, stops the run and leaves no marker, and a rerun finishes" failed_step_is_named
    rm -rf "$work"
    setup
    expect "each failed step prints its cause and the next action in both languages, in their order, and the advice works" a_failed_step_tells_the_next_action
    rm -rf "$work"
    setup
    expect "an install that stopped around the administrator names its state in both languages" stopped_around_the_administrator_names_the_state
    rm -rf "$work"
    setup
    expect "an install-done that cannot be written is removed, and the next run sends to the recovery" an_unwritten_done_file_is_removed
    rm -rf "$work"
    setup
    expect "a stack that is ready at the 400th try is accepted, within the 15 minutes that are printed before up" a_slow_first_start_is_waited_for
    rm -rf "$work"
    setup
    expect "the link comes with what to do first and where to open it, in both languages" the_link_is_explained
    rm -rf "$work"
    setup
    expect "an admin-user file without install-done and an old admin-credentials file are refused and kept" refuses_a_stale_admin_file
    rm -rf "$work"
    setup
    expect "the curl probe and every docker, curl and bash call run through clean, ignoring the caller's proxy and curl variables" probe_and_programs_are_clean
    rm -rf "$work"
    setup
    expect "the clean restart keeps POSIXLY_CORRECT, FUNCNEST, BASH_ENV, CURL_HOME, SHELLOPTS and the rest of a hostile environment from the script and every child" reexec_clears_the_environment
    rm -rf "$work"
    setup
    expect "a pre-set restart marker with a hostile variable is refused before any step" marker_with_a_hostile_variable_is_refused
    rm -rf "$work"
    setup
    expect "an error or a malformed result from the one-shot fails the bootstrap step, writes no credentials file and no install-done, and names the case" refuses_a_bad_container_result
    rm -rf "$work"
    setup
    expect "an unfinished administrator (pending work file, or a symlink in its place) is refused by name before any step, and nothing changes" refuses_an_unfinished_admin_before_any_step
    rm -rf "$work"
    setup
    expect "a finished work file left by a killed run is moved into place without running the container again" finishes_a_finished_work_file_without_the_container
    rm -rf "$work"
    setup
    expect "a work file that is not mode 600 with one link is refused and nothing is written" refuses_a_work_file_that_is_not_private
    rm -rf "$work"
    setup
    expect "the passkey profile, the passkeyenrol wait and the 9445 probe are always on" passkey_profile_is_always_on
    expect "an unhealthy crowdsec or waflogkeep and a failed crowdsecinit fail the wait-healthy step" crowdsec_is_waited_for
    expect "vuln and intel are waited for as running only: unhealthy without feeds installs, an exited vuln or intel fails the wait-healthy step" vuln_and_intel_are_waited_for_running_only
    rm -rf "$work"
    setup
    expect "the per-source cap table is checked, installed as a copy, loaded from it and read back before any step, then bound to Docker's start, on a rerun too" conncap_is_loaded_first
    rm -rf "$work"
    setup
    expect "a clone that stack-watch.sh --check refuses stops the first install before the cap table, init.sh, build.sh and up, and never an installed stack" refused_watch_changes_nothing
    rm -rf "$work"
    setup
    expect "a clone that take-images.sh --check refuses stops the first install before anything is changed" refused_images_change_nothing
    rm -rf "$work"
    setup
    expect "an installed stack never looks at the images: a rerun and --new-admin-link pass, --from-source is refused" installed_stack_ignores_the_images
    rm -rf "$work"
    setup
    expect "--from-source builds and never asks for the images, with or without --small-disk" from_source_builds
    rm -rf "$work"
    setup
    expect "a failed check, load or read back of the cap table or of the Docker drop-in, a missing or linked file changes nothing else" conncap_failure_changes_nothing
    rm -rf "$work"
    setup
    expect "a host without systemd or docker.service, a linked, FIFO, directory, group-writable, hard-linked or foreign directory or destination is refused by name before any write" conncap_refuses_by_name
    rm -rf "$work"
    setup
    expect "a destination that becomes a directory between the check and the move is never written into" conncap_destination_race_is_refused
    rm -rf "$work"
    setup
    expect "a rerun with a changed cap file replaces the copy and the table in place and never stacks a second file" conncap_rerun_replaces_in_place
    rm -rf "$work"
    setup
    expect "a missing or linked relying party file fails step init by name" refuses_a_missing_relying_party_file
    rm -rf "$work"
    setup
    expect "a failed admin-user write fails the bootstrap step and leaves no install-done" fails_when_the_admin_user_cannot_be_written
    expect "the admin-user file is written from the text that was checked, never from a second read of the work file" admin_user_comes_from_the_checked_read
    rm -rf "$work"
}

run_mutants() {
    local entry name check old new mutated count=0
    local -a mutants=(
        'space_unchecked@@too little free space@@ || check_free_space@@ || true'
        'space_backup_disk_unread@@too little free space@@for path in "$docker_root" "$BACKUP_DISK_PATH"; do@@for path in "$docker_root"; do'
        'space_docker_disk_unread@@too little free space@@for path in "$docker_root" "$BACKUP_DISK_PATH"; do@@for path in "$BACKUP_DISK_PATH"; do'
        'space_after_a_write@@too little free space@@[ -e "$SECRETS_DIR/ca.crt" ] || check_free_space
[ "$installed" -eq 0 ] || trap tell_no_backup EXIT
run_conncap@@[ -e "$SECRETS_DIR/ca.crt" ] || late=1
[ "$installed" -eq 0 ] || trap tell_no_backup EXIT
run_conncap
[ "${late:-0}" -eq 0 ] || check_free_space'
        'space_french_dropped@@too little free space@@Place libre insuffisante@@Not enough space'
        'space_bound_x1000@@exactly 25 GiB@@readonly MIN_INSTALL_FREE_BYTES=26843545600@@readonly MIN_INSTALL_FREE_BYTES=26843545600000'
        'space_bound_refused@@exactly 25 GiB@@[ "$free" -lt "$MIN_INSTALL_FREE_BYTES" ]@@[ "$free" -le "$MIN_INSTALL_FREE_BYTES" ]'
        'space_flag_ignored@@--small-disk installs@@    "$SMALL_DISK_FLAG:00"?) small_disk=1 ;;@@    "$SMALL_DISK_FLAG:00"?) ;;'
        'space_on_an_update@@never look at the disk@@[ "$installed" -eq 1 ] || [ "$small_disk" -eq 1 ] || [ -e "$SECRETS_DIR/ca.crt" ] || check_free_space@@[ "$small_disk" -eq 1 ] || check_free_space'
        'space_on_a_second_run@@never look at the disk@@ || [ -e "$SECRETS_DIR/ca.crt" ] || check_free_space@@ || check_free_space'
        'host_leading_dash@@a hostile public host@@readonly HOST_RE='"'"'^[A-Za-z0-9]@@readonly HOST_RE='"'"'^[-A-Za-z0-9]'
        'host_semicolon@@a hostile public host@@[A-Za-z0-9.-]{0,251}@@[A-Za-z0-9.;-]{0,251}'
        'host_unbounded@@a hostile public host@@{0,251}@@{0,2510}'
        'no_root@@a non-root caller is refused@@[ "$(id -u)" -eq 0 ] || fail "run as root"@@true'
        'unfinished_restore_ignored@@a restore that is not finished@@if [ -e "$RESTORE_MARKER" ] || [ -L "$RESTORE_MARKER" ]; then@@if false; then'
        'linked_restore_marker_ignored@@a restore that is not finished@@if [ -e "$RESTORE_MARKER" ] || [ -L "$RESTORE_MARKER" ]; then@@if [ -e "$RESTORE_MARKER" ]; then'
        'ipv4_check_removed@@an IPv4 install host is refused@@if [[ $PUBLIC_HOST =~ $ADDRESS_PATTERN ]]; then@@if false; then'
        'ipv4_refused_only_when_fresh@@an IPv4 install host is refused@@if [[ $PUBLIC_HOST =~ $ADDRESS_PATTERN ]]; then@@if [[ $PUBLIC_HOST =~ $ADDRESS_PATTERN && ! -e "$DONE_FILE" ]]; then'
        'ipv4_pattern_drifted@@the IPv4 pattern of install.sh is byte-equal@@(\.[0123456789]+){3}$'"'"'@@(\.[0123456789]+){3,4}$'"'"
        'show_flag_accepted@@--show-credentials is refused by name@@"$SHOW_FLAG":*) fail "$SHOW_FLAG is gone@@"$SHOW_FLAG":*) new_link=0 ;; "$SHOW_FLAG"x) fail "$SHOW_FLAG is gone'
        'unwritten_done_file_kept@@an install-done that cannot be written is removed@@    rm -f "$DONE_FILE" || echo "install: $DONE_FILE could not be removed" >&2@@    true'
        'done_check_removed@@a rerun on an installed stack@@if [ -e "$DONE_FILE" ] || [ -L "$DONE_FILE" ]; then@@if false; then'
        'other_host_allowed@@a rerun on an installed stack@@= "host: $PUBLIC_HOST" ]@@!= "" ]'
        'step_name_lost@@a failed step is named@@fail_step "$name" "step $name failed"@@fail_step "$name" "failed"'
        'wait_skipped@@a failed step is named@@step wait-healthy wait_ready@@step wait-healthy true'
        'bootstrap_skipped@@a failed step is named@@step bootstrap-admin bootstrap_admin@@step bootstrap-admin true'
        'init_skipped@@the happy path@@step init run_init@@step init true'
        'container_run_loses_no_deps@@the happy path@@ --no-deps "$ADMIN_SERVICE"@@ "$ADMIN_SERVICE"'
        'exec_env_added@@the happy path@@compose exec -T "$PASSKEY_SERVICE" "$ENROL_BIN" issue@@compose exec -T -e X=1 "$PASSKEY_SERVICE" "$ENROL_BIN" issue'
        'exec_user_added@@the happy path@@compose exec -T "$PASSKEY_SERVICE" "$ENROL_BIN" issue@@compose exec -T --user root "$PASSKEY_SERVICE" "$ENROL_BIN" issue'
        'link_ttl_dropped@@the happy path@@        --ttl-minutes "$LINK_TTL_MINUTES")" || {@@        )" || {'
        'link_ttl_changed@@the happy path@@readonly LINK_TTL_MINUTES=60@@readonly LINK_TTL_MINUTES=600'
        'link_printed_twice@@the happy path@@printf '"'"'admin_enrolment_link: %s\n'"'"' "$link" || return 1@@printf '"'"'admin_enrolment_link: %s\n'"'"' "$link" && printf '"'"'admin_enrolment_link: %s\n'"'"' "$link" || return 1'
        'work_dir_public@@the happy path@@install -d -m 0700 -o@@install -d -m 0755 -o'
        'admin_user_mode@@the happy path@@chmod 0600 "$STAGED_ADMIN_USER"@@chmod 0644 "$STAGED_ADMIN_USER"'
        'done_mode@@the happy path@@chmod 0600 "$DONE_FILE"@@chmod 0644 "$DONE_FILE"'
        'done_not_written_before_link@@the happy path@@"$(date -u +%Y-%m-%dT%H:%M:%SZ)" >"$DONE_FILE"@@"$(date -u +%Y-%m-%dT%H:%M:%SZ)" >/dev/null'
        'admin_user_extra_line@@the happy path@@printf '"'"'user: %s\nuser_id: %s\n'"'"' "$ADMIN_USER" "$user_id"@@printf '"'"'state: x\nuser: %s\nuser_id: %s\n'"'"' "$ADMIN_USER" "$user_id"'
        'environment_kept@@the happy path@@"$ENV_BIN" -i PATH=/usr/bin:/bin HOME="$ROOT_HOME" "$@"@@"$@"'
        'probe_outside_clean@@the curl probe and every@@clean "$CURL" -q --noproxy@@"$CURL" -q --noproxy'
        'probe_proxy_allowed@@the curl probe and every@@-q --noproxy '"'*'"' --silent@@--silent'
        'admin_user_write_unchecked@@a failed admin-user write@@&& mv -f "$STAGED_ADMIN_USER" "$ADMIN_USER_FILE" || return 1@@&& mv -f "$STAGED_ADMIN_USER" "$ADMIN_USER_FILE" || true'
        'reexec_removed@@the clean restart keeps@@exec /usr/bin/env -i@@true /usr/bin/env -i'
        'environment_audit_removed@@a pre-set restart marker@@[[ $ALLOWED_ENVIRONMENT == *" $exported_name "* ]] ||@@true ||'
        'finished_check_removed@@an error or a malformed result@@if [[ ! $content =~ $WORK_FINISHED_RE ]]; then@@if false; then'
        'work_id_regex_loose@@an error or a malformed result@@user_id: [0-9]{1,32}$'"'"'@@user_id: .+$'"'"
        'exit_ignored@@an error or a malformed result@@"$ADMIN_SCRIPT" create || return 1@@"$ADMIN_SCRIPT" create || true'
        'work_mode_unchecked@@a work file that is not mode 600@@ || [ "$(stat -c %a:%h "$ADMIN_WORK_FILE")" != 600:1 ]@@'
        'work_symlink_followed@@an unfinished administrator@@if [ -L "$ADMIN_WORK_FILE" ] || [ ! -f "$ADMIN_WORK_FILE" ] || [ "$(head -n 1 "$ADMIN_WORK_FILE")" != "state: finished" ]; then@@if [ ! -f "$ADMIN_WORK_FILE" ] || [ "$(head -n 1 "$ADMIN_WORK_FILE")" != "state: finished" ]; then'
        'pending_allowed@@an unfinished administrator@@!= "state: finished" ]; then@@!= "state: pending" ]; then'
        'unfinished_check_removed@@an unfinished administrator@@    if [ -e "$ADMIN_WORK_FILE" ] || [ -L "$ADMIN_WORK_FILE" ]; then@@    if false; then'
        'finished_reruns_container@@a finished work file left by a killed run@@if [ ! -f "$ADMIN_WORK_FILE" ]; then@@if true; then'
        'admin_user_reread@@the admin-user file is written from the text that was checked@@user_id="${content##*user_id: }"@@user_id="$(sed -n '"'"'s/^user_id: //p'"'"' "$ADMIN_WORK_FILE")"'
        'staged_copy_kept@@the happy path@@mv -f "$STAGED_ADMIN_USER" "$ADMIN_USER_FILE" || return 1@@cp "$STAGED_ADMIN_USER" "$ADMIN_USER_FILE" || return 1'
        'passkey_profile_dropped@@the passkey profile, the passkeyenrol wait@@profile_arguments=(--profile "$PASSKEY_PROFILE")@@profile_arguments=()'
        'crowdsec_wait_dropped@@an unhealthy crowdsec or waflogkeep and a failed crowdsecinit@@RUNNING_SERVICES=(postgres platform web waf wafapply waflogkeep wafownlogkeep crowdsec @@RUNNING_SERVICES=(postgres platform web waf wafapply waflogkeep wafownlogkeep '
        'vuln_running_wait_dropped@@vuln and intel are waited for as running only@@for service in "${RUNNING_WITHOUT_HEALTH_SERVICES[@]}"; do@@for service in; do'
        'vuln_health_exception_widened@@vuln and intel are waited for as running only@@synthetic statuspage sla)
readonly RUNNING_WITHOUT_HEALTH_SERVICES=(vuln intel)@@synthetic statuspage)
readonly RUNNING_WITHOUT_HEALTH_SERVICES=(vuln intel sla)'
        'intel_waited_healthy@@vuln and intel are waited for as running only@@synthetic statuspage sla)
readonly RUNNING_WITHOUT_HEALTH_SERVICES=(vuln intel)@@synthetic statuspage sla intel)
readonly RUNNING_WITHOUT_HEALTH_SERVICES=(vuln)'
        'intel_not_waited@@vuln and intel are waited for as running only@@readonly RUNNING_WITHOUT_HEALTH_SERVICES=(vuln intel)@@readonly RUNNING_WITHOUT_HEALTH_SERVICES=(vuln)'
        'intel_feeds_line_dropped@@the happy path@@echo "intel: remove from config/intel-feeds.yaml each feed without a key, or it is reported every day"@@:'
        'crowdsecinit_wait_dropped@@an unhealthy crowdsec or waflogkeep and a failed crowdsecinit@@COMPLETED_SERVICES=(natsinit chschema crowdsecinit)@@COMPLETED_SERVICES=(natsinit chschema)'
        'waflogkeep_wait_dropped@@an unhealthy crowdsec or waflogkeep and a failed crowdsecinit@@RUNNING_SERVICES=(postgres platform web waf wafapply waflogkeep wafownlogkeep crowdsec @@RUNNING_SERVICES=(postgres platform web waf wafapply wafownlogkeep crowdsec '
        'wafownlogkeep_wait_dropped@@an unhealthy crowdsec or waflogkeep and a failed crowdsecinit@@RUNNING_SERVICES=(postgres platform web waf wafapply waflogkeep wafownlogkeep crowdsec @@RUNNING_SERVICES=(postgres platform web waf wafapply waflogkeep crowdsec '
        'passkey_wait_dropped@@the passkey profile, the passkeyenrol wait@@extra_services=("$PASSKEY_SERVICE")@@extra_services=()'
        'passkey_probe_dropped@@the passkey profile, the passkeyenrol wait@@clean "$CURL" -q --noproxy '"'*'"' --silent --fail --max-time 5 --cacert "$SECRETS_DIR/ca.crt" --resolve "$PUBLIC_HOST:$PASSKEY_PORT:127.0.0.1" "https://$PUBLIC_HOST:$PASSKEY_PORT/enrol" >/dev/null@@true'
        'rp_file_check_removed@@a missing or linked relying party file@@if [ ! -f "$PASSKEY_RP_FILE" ] || [ -L "$PASSKEY_RP_FILE" ]; then@@if false; then'
        'rp_link_followed@@a missing or linked relying party file@@if [ ! -f "$PASSKEY_RP_FILE" ] || [ -L "$PASSKEY_RP_FILE" ]; then@@if [ ! -e "$PASSKEY_RP_FILE" ]; then'
        'stale_admin_user_overwritten@@an admin-user file without install-done@@if [ -e "$ADMIN_USER_FILE" ] || [ -L "$ADMIN_USER_FILE" ]; then@@if false; then'
        'ready_without_done@@--ready reads the platform once@@[ "$ready_only" -eq 0 ] || [ "$installed" -eq 1 ] || fail@@true || fail'
        'ready_with_another_flag@@a hostile public host@@[ "$ready_only" -eq 0 ] || [ $# -eq 2 ] || fail "$USAGE"@@'
        'ready_always@@--ready reads the platform once@@if [ "$ready_only" -eq 1 ]; then
    all_ready ||@@if [ "$ready_only" -eq 1 ]; then
    true ||'
        'ready_name_dropped@@--ready reads the platform once@@        echo "$unready"
@@'
        'ready_reads_twice@@--ready reads the platform once@@if [ "$ready_only" -eq 1 ]; then
    all_ready ||@@if [ "$ready_only" -eq 1 ]; then
    { all_ready && all_ready; } ||'
        'ready_waf_unnamed@@--ready reads the platform once@@    unready=waf
@@'
        'ready_goes_on@@--ready reads the platform once@@        exit 1
    }
    exit 0@@        exit 1
    }'
        'new_link_without_done@@--new-admin-link is refused by name@@[ "$installed" -eq 1 ] || fail "$NEW_LINK_FLAG needs@@true || fail "$NEW_LINK_FLAG needs'
        'admin_user_absent_allowed@@--new-admin-link is refused by name@@[ -f "$ADMIN_USER_FILE" ] && [ ! -L "$ADMIN_USER_FILE" ] || fail "$ADMIN_USER_FILE is absent@@true || fail "$ADMIN_USER_FILE is absent'
        'admin_user_regex_loose@@--new-admin-link is refused by name@@user_id: [0-9]{1,32}\n$'"'"'@@user_id: .*$'"'"
        'admin_user_mode_unchecked@@--new-admin-link is refused by name@@ || [ "$(stat -c %u:%a:%h "$ADMIN_USER_FILE")" != 0:600:1 ]@@'
        'passkey_not_running_allowed@@--new-admin-link is refused by name@@passkey_service_is_running || fail@@true || fail'
        'tenant_regex_loose@@--new-admin-link reads the tenant@@tenant: [A-Za-z0-9][A-Za-z0-9_-]{0,63}$'"'"'@@tenant: .*$'"'"
        'link_regex_unanchored@@a failed or malformed link revokes@@[A-Za-z0-9_-]{43}$'"'"'@@[A-Za-z0-9_-]{43}'"'"
        'link_host_unchecked@@a failed or malformed link revokes@@|| ${link%%#*} != "https://${PUBLIC_HOST,,}:$PASSKEY_PORT/enrol" ]]@@]]'
        'revoke_not_run@@a failed or malformed link revokes@@"$ENROL_BIN" revoke "$ENROL_MODULE_FILE"@@"$ENROL_BIN" status "$ENROL_MODULE_FILE"'
        'revoke_failure_hidden@@a failed or malformed link revokes@@            echo "install: the revoke failed too: a code may be live, see the README (administrator recovery)"@@            true'
        'link_failure_unnamed@@a failed or malformed link revokes@@        echo "install: step admin-link failed: run install.sh $PUBLIC_HOST $NEW_LINK_FLAG" >&2@@        echo "install: step admin-link failed" >&2'
        'cause_of_another_step@@each failed step prints its cause@@    often "$name" >&2@@    often build >&2'
        'bootstrap_told_to_run_again@@each failed step prints its cause@@    if [ "$1" = bootstrap-admin ]; then@@    if false; then'
        'recovery_told_to_every_step@@each failed step prints its cause@@    if [ "$1" = bootstrap-admin ]; then@@    if true; then'
        'words_before_the_pinned_line@@each failed step prints its cause@@    echo "install: $line" >&2
    often "$name" >&2@@    often "$name" >&2
    echo "install: $line" >&2'
        'failed_step_exits_0@@each failed step prints its cause@@    next_action "$name" >&2
    exit 1@@    next_action "$name" >&2
    exit 0'
        'french_words_dropped@@each failed step prints its cause@@        echo "Souvent : un fichier ou un droit nommé plus haut."@@        true'
        'state_of_the_other_case@@an install that stopped around@@write $DONE_FILE by hand, then see the README (recovery, state 1)" >&2
        fail_unfinished 1@@write $DONE_FILE by hand, then see the README (recovery, state 1)" >&2
        fail_unfinished 2'
        'unwritten_marker_ignored@@an install that stopped around@@write_done_file || {@@write_done_file || true || {'
        'ready_attempts_150@@a stack that is ready at the 400th try@@readonly READY_ATTEMPTS=450@@readonly READY_ATTEMPTS=150'
        'minutes_after_up@@a stack that is ready at the 400th try@@echo "Les services démarrent, puis sont vérifiés : cela peut prendre 15 minutes"
step up compose up -d@@step up compose up -d
echo "Les services démarrent, puis sont vérifiés : cela peut prendre 15 minutes"'
        'link_words_dropped@@the link comes with what to do first@@    echo "Open it on the phone or the computer you will sign in with."@@    true'
        'done_said_twice@@a failed first backup@@run_admin_link
echo "install: done"@@run_admin_link
echo "install: done"
echo "install: done"'
        'conncap_skipped@@the per-source cap table is checked@@run_conncap

if [ "$installed" -eq 1 ]; then@@true

if [ "$installed" -eq 1 ]; then'
        'conncap_not_loaded@@the per-source cap table is checked@@"$NFT" -f "$CONNCAP_INSTALLED" && read_back_table || return 1@@read_back_table || return 1'
        'conncap_load_from_repo_file@@the per-source cap table is checked@@"$NFT" -f "$CONNCAP_INSTALLED" && read_back_table@@"$NFT" -f "$CONNCAP_FILE" && read_back_table'
        'conncap_check_on_repo_file@@the per-source cap table is checked@@"$NFT" -c -f "$staged_conncap" || {@@"$NFT" -c -f "$CONNCAP_FILE" || {'
        'conncap_unchecked@@a failed check, load or read back of the cap table@@"$NFT" -c -f "$staged_conncap" || {@@true || {'
        'conncap_daemon_reload_dropped@@the per-source cap table is checked@@clean "$SYSTEMCTL" daemon-reload && read_back_dropin || return 1@@read_back_dropin || return 1'
        'conncap_readback_removed@@a failed check, load or read back of the cap table@@clean "$SYSTEMCTL" daemon-reload && read_back_dropin || return 1@@clean "$SYSTEMCTL" daemon-reload || return 1'
        'conncap_readback_count_loose@@a failed check, load or read back of the cap table@@[ "$occurrences" -ne 1 ] ||@@[ "$occurrences" -lt 1 ] ||'
        'conncap_readback_ignore_unchecked@@a failed check, load or read back of the cap table@@ || [[ $line != *"$DROPIN_FAILURE_TEXT"* ]]@@'
        'conncap_dropin_dash_prefix@@the per-source cap table is checked@@ExecStartPre=/usr/sbin/nft -f@@ExecStartPre=-/usr/sbin/nft -f'
        'conncap_dropin_path_changed@@the per-source cap table is checked@@ExecStartPre=/usr/sbin/nft -f@@ExecStartPre=/usr/bin/nft -f'
        'conncap_dropin_wants@@the per-source cap table is checked@@[Service]
ExecStartPre=/usr/sbin/nft@@[Unit]
Wants=nft.service
[Service]
ExecStartPre=/usr/sbin/nft'
        'conncap_copy_mode_0666@@the per-source cap table is checked@@install -o root -g root -m 0644 "$CONNCAP_FILE" "$staged_path" && chmod 0644 "$staged_path"@@install -o root -g root -m 0666 "$CONNCAP_FILE" "$staged_path" && chmod 0666 "$staged_path"'
        'conncap_dropin_mode_0666@@the per-source cap table is checked@@chown root:root "$staged_path" && chmod 0644 "$staged_path"@@chown root:root "$staged_path" && chmod 0666 "$staged_path"'
        'conncap_dir_mode_0777@@the per-source cap table is checked@@install -d -o root -g root -m 0755 "$path" && chmod 0755 "$path"@@install -d -o root -g root -m 0777 "$path" && chmod 0777 "$path"'
        'conncap_copy_mv_without_T@@is never written into@@mv -T "$staged_conncap" "$CONNCAP_INSTALLED"@@mv "$staged_conncap" "$CONNCAP_INSTALLED"'
        'conncap_dropin_mv_without_T@@is never written into@@mv -T "$staged_dropin" "$DROPIN_FILE"@@mv "$staged_dropin" "$DROPIN_FILE"'
        'conncap_copy_not_moved_atomically@@the per-source cap table is checked@@mv -T "$staged_conncap" "$CONNCAP_INSTALLED"@@cp "$staged_conncap" "$CONNCAP_INSTALLED"'
        'conncap_no_systemd_allowed@@is refused by name before any write@@if [ ! -d "$SYSTEMD_RUN_DIR" ] || [ -L "$SYSTEMD_RUN_DIR" ]; then@@if false; then'
        'conncap_docker_unit_unchecked@@is refused by name before any write@@clean "$SYSTEMCTL" cat "$DOCKER_UNIT" >/dev/null ||@@true ||'
        'conncap_dir_check_removed@@is refused by name before any write@@refuse_unsafe_directory "$CONNCAP_DIR" && refuse_unsafe_directory "$DROPIN_DIR" \@@true \'
        'conncap_dropin_dir_check_removed@@is refused by name before any write@@&& refuse_unsafe_directory "$DROPIN_DIR"@@'
        'conncap_destination_check_removed@@is refused by name before any write@@&& refuse_unsafe_destination "$CONNCAP_INSTALLED"@@'
        'conncap_dropin_destination_check_removed@@is refused by name before any write@@&& refuse_unsafe_destination "$DROPIN_FILE"@@'
        'conncap_other_write_unchecked@@is refused by name before any write@@GROUP_OTHER_WRITE=$((8#022))@@GROUP_OTHER_WRITE=$((8#020))'
        'conncap_group_write_unchecked@@is refused by name before any write@@GROUP_OTHER_WRITE=$((8#022))@@GROUP_OTHER_WRITE=$((8#002))'
        'conncap_directory_owner_unchecked@@is refused by name before any write@@if [ "${owner_mode%%:*}" != 0 ] ||@@if false ||'
        'conncap_file_owner_unchecked@@is refused by name before any write@@if [ "$file_owner" != 0 ] ||@@if false ||'
        'conncap_file_links_unchecked@@is refused by name before any write@@ || [ "$file_links" != 1 ]@@'
        'conncap_directory_link_followed@@is refused by name before any write@@if [ -L "$path" ] || [ ! -d "$path" ]; then@@if [ ! -d "$path" ]; then'
        'conncap_destination_link_followed@@is refused by name before any write@@if [ -L "$path" ] || [ ! -f "$path" ]; then@@if [ ! -f "$path" ]; then'
        'conncap_failure_ignored@@a failed check, load or read back of the cap table@@load_conncap || fail_step conncap "conncap failed@@load_conncap || echo "conncap failed'
        'conncap_readback_cap_unchecked@@a failed check, load or read back of the cap table@@[[ $listing == *"$CONNCAP_CAP_TEXT"* && $listing == *"hook forward"* ]]@@[[ $listing == *"hook forward"* ]]'
        'conncap_readback_hook_unchecked@@a failed check, load or read back of the cap table@@[[ $listing == *"$CONNCAP_CAP_TEXT"* && $listing == *"hook forward"* ]]@@[[ $listing == *"$CONNCAP_CAP_TEXT"* ]]'
        'conncap_link_followed@@a failed check, load or read back of the cap table@@[ -f "$CONNCAP_FILE" ] && [ ! -L "$CONNCAP_FILE" ]@@[ -f "$CONNCAP_FILE" ]'
        'conncap_only_on_first_run@@the per-source cap table is checked@@run_conncap

if [ "$installed" -eq 1 ]; then@@if [ "$installed" -eq 0 ]; then run_conncap; fi

if [ "$installed" -eq 1 ]; then'
        'decoy_step_skipped@@the happy path@@step stack-watch run_stack_watch
step decoy run_decoy@@step stack-watch run_stack_watch
step decoy true'
        'watch_step_removed@@the happy path@@step stack-watch run_stack_watch
@@'
        'watch_step_skipped@@a failed step is named@@step stack-watch run_stack_watch@@step stack-watch true'
        'watch_before_wait@@the happy path@@step wait-healthy wait_ready
step stack-watch run_stack_watch@@step stack-watch run_stack_watch
step wait-healthy wait_ready'
        'watch_after_admin@@a failed step is named@@step stack-watch run_stack_watch
step decoy run_decoy
step bootstrap-admin bootstrap_admin@@step decoy run_decoy
step bootstrap-admin bootstrap_admin
step stack-watch run_stack_watch'
        'watch_on_a_rerun@@a rerun on an installed stack@@    step decoy run_decoy
    if [ "$new_link" -eq 1 ]; then@@    step stack-watch run_stack_watch
    step decoy run_decoy
    if [ "$new_link" -eq 1 ]; then'
        'watch_check_removed@@a clone that stack-watch.sh --check refuses@@[ "$installed" -eq 1 ] || clean "$BASH_BIN" -p "$COMPOSE_DIR/stack-watch.sh" --check || fail@@true || fail'
        'watch_check_on_an_installed_stack@@a clone that stack-watch.sh --check refuses@@[ "$installed" -eq 1 ] || clean "$BASH_BIN" -p "$COMPOSE_DIR/stack-watch.sh" --check@@clean "$BASH_BIN" -p "$COMPOSE_DIR/stack-watch.sh" --check'
        'watch_check_after_build@@a clone that stack-watch.sh --check refuses@@[ "$installed" -eq 1 ] || clean "$BASH_BIN" -p "$COMPOSE_DIR/stack-watch.sh" --check || fail "this clone cannot be watched: nothing was changed"@@step() {
    echo "install: step $1"
    "${@:2}" || fail "step $1 failed"
    [ "$1" != images ] || clean "$BASH_BIN" -p "$COMPOSE_DIR/stack-watch.sh" --check || fail "this clone cannot be watched: nothing was changed"
}'
        'watch_check_after_conncap@@a clone that stack-watch.sh --check refuses@@[ "$installed" -eq 1 ] || clean "$BASH_BIN" -p "$COMPOSE_DIR/stack-watch.sh" --check || fail "this clone cannot be watched: nothing was changed"
[ "$installed" -eq 1 ] || [ "$from_source" -eq 1 ] || clean "$BASH_BIN" -p "$COMPOSE_DIR/take-images.sh" --check || fail "the images of a release do not fit this clone, and nothing is built without $SOURCE_FLAG: nothing was changed"
[ "$installed" -eq 1 ] || [ "$small_disk" -eq 1 ] || [ -e "$SECRETS_DIR/ca.crt" ] || check_free_space
[ "$installed" -eq 0 ] || trap tell_no_backup EXIT
run_conncap@@[ "$installed" -eq 1 ] || [ "$small_disk" -eq 1 ] || [ -e "$SECRETS_DIR/ca.crt" ] || check_free_space
[ "$installed" -eq 0 ] || trap tell_no_backup EXIT
run_conncap
[ "$installed" -eq 1 ] || clean "$BASH_BIN" -p "$COMPOSE_DIR/stack-watch.sh" --check || fail "this clone cannot be watched: nothing was changed"'
        'images_check_removed@@a clone that take-images.sh --check refuses@@"$COMPOSE_DIR/take-images.sh" --check ||@@"$COMPOSE_DIR/take-images.sh" --check || true ||'
        'images_check_silent_build@@a clone that take-images.sh --check refuses@@"$COMPOSE_DIR/take-images.sh" --check || fail@@"$COMPOSE_DIR/take-images.sh" --check || from_source=1 || fail'
        'images_check_after_conncap@@a clone that take-images.sh --check refuses@@[ "$installed" -eq 1 ] || [ "$from_source" -eq 1 ] || clean "$BASH_BIN" -p "$COMPOSE_DIR/take-images.sh" --check || fail "the images of a release do not fit this clone, and nothing is built without $SOURCE_FLAG: nothing was changed"
[ "$installed" -eq 1 ] || [ "$small_disk" -eq 1 ] || [ -e "$SECRETS_DIR/ca.crt" ] || check_free_space
[ "$installed" -eq 0 ] || trap tell_no_backup EXIT
run_conncap@@[ "$installed" -eq 1 ] || [ "$small_disk" -eq 1 ] || [ -e "$SECRETS_DIR/ca.crt" ] || check_free_space
[ "$installed" -eq 0 ] || trap tell_no_backup EXIT
run_conncap
[ "$installed" -eq 1 ] || [ "$from_source" -eq 1 ] || clean "$BASH_BIN" -p "$COMPOSE_DIR/take-images.sh" --check || fail "the images of a release do not fit this clone, and nothing is built without $SOURCE_FLAG: nothing was changed"'
        'images_check_on_an_installed_stack@@an installed stack never looks at the images@@[ "$installed" -eq 1 ] || [ "$from_source" -eq 1 ] || clean@@[ "$from_source" -eq 1 ] || clean'
        'images_check_with_from_source@@--from-source builds@@[ "$installed" -eq 1 ] || [ "$from_source" -eq 1 ] || clean@@[ "$installed" -eq 1 ] || clean'
        'from_source_on_an_installed_stack@@an installed stack never looks at the images@@    [ "$from_source" -eq 0 ] || fail@@    true || fail'
        'from_source_ignored@@--from-source builds@@    "$SOURCE_FLAG:0"?0) from_source=1 ;;@@    "$SOURCE_FLAG:0"?0) ;;'
        'from_source_twice@@a hostile public host@@    "$SOURCE_FLAG:0"?0)@@    "$SOURCE_FLAG:0"??)'
        'small_disk_twice@@a hostile public host@@    "$SMALL_DISK_FLAG:00"?)@@    "$SMALL_DISK_FLAG:0"??)'
        'new_link_with_another_flag@@a hostile public host@@    "$NEW_LINK_FLAG:000")@@    "$NEW_LINK_FLAG:0"??)'
        'ways_swapped@@the happy path@@if [ "$from_source" -eq 1 ]; then@@if [ "$from_source" -eq 0 ]; then'
        'images_step_skipped@@a failed step is named@@step images run_images@@step images true'
        'build_step_skipped@@--from-source builds@@step build run_build@@step build true'
        'images_words_dropped@@each failed step prints its cause@@    images)
        echo "Often@@    imagesx)
        echo "Often'
        'images_french_dropped@@each failed step prints its cause@@        echo "Souvent : pas de réseau, un disque plein (df -h), ou un registre@@        echo "Sometimes: un registre'
        'key_after_init@@the happy path@@step backup-key run_backup_key
step init run_init@@step init run_init
step backup-key run_backup_key'
        'backup_before_the_marker@@the happy path@@printf '"'"'host: %s\ndate: %s\n'"'"'@@run_backup
printf '"'"'host: %s\ndate: %s\n'"'"
        'feeds_before_the_backup@@the happy path@@run_backup
run_feeds
run_admin_link@@run_feeds
run_backup
run_admin_link'
        'backup_after_the_link@@the happy path@@run_backup
run_feeds
run_admin_link@@run_feeds
run_admin_link
run_backup'
        'key_status_ignored@@only the status 3@@[ "$status" -eq 0 ] || [ "$status" -eq "$NO_KEY_STATUS" ]@@true'
        'key_status_any@@only the status 3@@[ "$status" -eq "$NO_KEY_STATUS" ]@@[ "$status" -ge 1 ]'
        'key_status_3_fatal@@only the status 3@@[ "$status" -eq 0 ] || [ "$status" -eq "$NO_KEY_STATUS" ]@@[ "$status" -eq 0 ]'
        'backup_skip_dropped@@only the status 3@@    [ -e "$RECIPIENT_FILE" ] || return 0
@@'
        'backup_fatal@@a failed first backup@@--install || {
        echo "install: step backup failed@@--install || {
        fail "step backup failed'
        'feeds_fatal@@a failed first backup@@        feeds_line="install: step feeds failed@@        fail "install: step feeds failed'
        'no_backup_trap_after_the_link@@a failed first backup@@trap tell_no_backup EXIT
run_backup@@run_backup'
        'no_backup_unread_recipient@@NO BACKUP is the last line@@[ -f "$RECIPIENT_FILE" ] && [ ! -L "$RECIPIENT_FILE" ] && @@'
        'no_backup_linked_recipient@@NO BACKUP is the last line@@[ ! -L "$RECIPIENT_FILE" ] && @@'
        'no_backup_unread_stamp@@NO BACKUP is the last line@@ && [ -f "$BACKUP_STAMP_FILE" ] || return 1@@ || return 1'
        'no_backup_unread_timer@@NO BACKUP is the last line@@    [ "$enabled" = enabled ]@@    true'
        'no_backup_rerun_dropped@@NO BACKUP is the last line@@[ "$installed" -eq 0 ] || trap tell_no_backup EXIT@@true'
        'no_backup_always@@NO BACKUP is the last line@@    has_backup || {@@    false || {'
        'age_unchecked@@a missing age@@[ -x "$AGE" ] && [ -x "$AGE_KEYGEN" ];@@true;'
        'age_keygen_unchecked@@a missing age@@[ -x "$AGE" ] && [ -x "$AGE_KEYGEN" ];@@[ -x "$AGE" ];'
        'age_asked_on_a_rerun@@a missing age@@[ "$installed" -eq 1 ] || { [ -x "$AGE" ]@@false || { [ -x "$AGE" ]'
        'hand_over_status_ignored@@Ctrl-C, TERM and a closed terminal@@[ "$status" -eq 0 ] || [ "$status" -eq "$NO_KEY_STATUS" ]@@true'
        'decoy_after_admin@@the happy path@@step stack-watch run_stack_watch
step decoy run_decoy
step bootstrap-admin bootstrap_admin@@step stack-watch run_stack_watch
step bootstrap-admin bootstrap_admin
step decoy run_decoy'
        'decoy_rerun_skipped@@a rerun on an installed stack@@    step decoy run_decoy
    if [ "$new_link" -eq 1 ]; then@@    if [ "$new_link" -eq 1 ]; then'
        'decoy_exit_ignored@@a failed or hung decoy step@@"$TENANT" >/dev/null </dev/null)@@"$TENANT" >/dev/null </dev/null) || true'
        'decoy_stdout_shown@@a failed or hung decoy step@@"$TENANT" >/dev/null </dev/null)@@"$TENANT" </dev/null)'
        'decoy_stdin_open@@the decoy step ends under a terminal@@"$TENANT" >/dev/null </dev/null)@@"$TENANT" >/dev/null)'
        'decoy_kill_after_removed@@the decoy step ends under a terminal@@ --kill-after="$DECOY_KILL_SECONDS"@@'
        'decoy_timeout_removed@@a failed or hung decoy step@@clean "$TIMEOUT_BIN" --kill-after="$DECOY_KILL_SECONDS" "$DECOY_TIMEOUT_SECONDS" "$DOCKER"@@clean "$DOCKER"'
    )
    for entry in "${mutants[@]}"; do
        name="${entry%%@@*}"
        entry="${entry#*@@}"
        check="${entry%%@@*}"
        entry="${entry#*@@}"
        old="${entry%%@@*}"
        new="${entry#*@@}"
        [[ -z "${INSTALL_TEST_ONLY:-}" || "$name" =~ $INSTALL_TEST_ONLY ]] || continue
        mkdir -p "$COMPOSE_DIR/../../target"
        mutated="$(mktemp "$COMPOSE_DIR/../../target/install-mutant.XXXXXX")"
        if ! python3 -I "$TESTS_DIR/replace-once.py" "$SCRIPT_UNDER_TEST" "$mutated" "$old" "$new"; then
            printf 'FAIL mutant %s: the text to mutate is not in the script\n' "$name"
            failures=$((failures + 1))
            rm -f "$mutated"
            continue
        fi
        if INSTALL_TEST_CHECK="$check" INSTALL_TEST_SCRIPT="$mutated" "$TESTS_DIR/install-test.sh" >"$mutated.log" 2>&1; then
            printf 'FAIL mutant %s survived\n' "$name"
            failures=$((failures + 1))
        elif ! grep '^FAIL' "$mutated.log" | grep -qF -- "$check"; then
            printf 'FAIL mutant %s was not refused by its own check (%s): %s\n' "$name" "$check" "$(grep -m1 '^FAIL' "$mutated.log" | cut -c1-90)"
            failures=$((failures + 1))
        else
            printf 'ok   mutant %s refused by: %s\n' "$name" "$check"
        fi
        rm -f "$mutated" "$mutated.log"
        count=$((count + 1))
    done
    printf '%s mutants run\n' "$count"
}

if [[ "$MODE" == mutants ]]; then
    run_mutants
else
    run_checks
fi
if [[ "$failures" -ne 0 ]]; then
    printf '%s check(s) failed\n' "$failures" >&2
    exit 1
fi
printf 'all checks passed\n'
