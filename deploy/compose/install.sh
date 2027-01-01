#!/bin/bash -p
# Usage: sudo deploy/compose/install.sh <public-host> [--ready | --new-admin-link | [--from-source] [--small-disk]]      (root, on a fresh Ubuntu 24.04 host with Docker)
# One first run: the key of the backups is given to the owner (backup.sh --key: without a terminal the install goes on and ends with NO BACKUP), init.sh, take-images.sh (or build.sh with --from-source),
# docker compose up -d, wait until every service is running (healthy where it has a check) or completed, install the watch of the platform services (stack-watch.sh, whose refusals are checked before anything is changed, as are those of take-images.sh), create the first
# administrator in Zitadel through the instance machine key (a one-shot container, no password and no TOTP) and print one single-use passkey enrolment link
# (issued by ostyr-passkey-enrol) with the web URL and the CA file to trust. The link reaches the terminal only, never a file. Before the link, the first backup is made and the timers of the
# backup and of the feeds are installed (backup.sh --install, feeds-timer.sh): a failure there is named and the link is printed all the same.
# Every run first installs config/waf-conncap.nft as /etc/ostyr/waf-conncap.nft, binds it to Docker's start (a docker.service drop-in whose ExecStartPre loads it, so a failed load
# stops Docker) and loads the nftables table inet ostyr_waf_conncap (a per-source connection cap in front of the WAF) from that copy; a rerun replaces both files and the table.
# A rerun on an installed stack runs the decoy passkey step (present or registered) and changes nothing else; --new-admin-link issues a fresh link. --ready changes nothing: exit 0 when the platform is ready now, else 1 and the name of the first service that is not. The public host must be a DNS name (a passkey needs a domain).
set -euo pipefail
PATH=/usr/bin:/bin
source_path="${BASH_SOURCE[0]}"
SELF="$(cd "${source_path%/*}/" && pwd -P)/${source_path##*/}"
readonly SELF
if [ "${OSTYR_INSTALL_CLEAN:-}" != 1 ]; then
    exec /usr/bin/env -i PATH=/usr/bin:/bin HOME=/root LC_ALL=C OSTYR_INSTALL_CLEAN=1 /bin/bash -p "$SELF" "$@"
fi
export LC_ALL=C
umask 077
ulimit -c 0

COMPOSE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
readonly COMPOSE_DIR
readonly SECRETS_DIR="$COMPOSE_DIR/secrets"
readonly ADMIN_USER_FILE="$SECRETS_DIR/admin-user"
readonly OLD_CREDENTIALS_FILE="$SECRETS_DIR/admin-credentials"
readonly ZITADEL_CONFIG="$COMPOSE_DIR/config/zitadel.yaml"
readonly DONE_FILE="$SECRETS_DIR/install-done"
readonly RECIPIENT_FILE=/etc/ostyr-backup/recipient
readonly BACKUP_STAMP_FILE=/var/lib/ostyr-backup/last-success
readonly BACKUP_TIMER=ostyr-backup.timer
readonly NO_KEY_STATUS=3
readonly AGE=/usr/bin/age
readonly AGE_KEYGEN=/usr/bin/age-keygen
readonly RESTORE_MARKER=/var/lib/ostyr-restore/started
readonly BASH_BIN=/bin/bash
readonly DOCKER=/usr/bin/docker
readonly CURL=/usr/bin/curl
readonly NFT=/usr/sbin/nft
readonly CONNCAP_FILE="$COMPOSE_DIR/config/waf-conncap.nft"
readonly CONNCAP_TABLE=ostyr_waf_conncap
readonly CONNCAP_CAP_TEXT="ct count over 8 }"
readonly CONNCAP_DIR=/etc/ostyr
readonly CONNCAP_INSTALLED=/etc/ostyr/waf-conncap.nft
readonly SYSTEMCTL=/usr/bin/systemctl
readonly SYSTEMD_RUN_DIR=/run/systemd/system
readonly DOCKER_UNIT=docker.service
readonly DROPIN_DIR=/etc/systemd/system/docker.service.d
readonly DROPIN_FILE=/etc/systemd/system/docker.service.d/ostyr-waf-conncap.conf
readonly DROPIN_EXEC_TEXT="argv[]=/usr/sbin/nft -f /etc/ostyr/waf-conncap.nft ;"
readonly DROPIN_FAILURE_TEXT="ignore_errors=no"
readonly STAGE_TEMPLATE=.ostyr-stage.XXXXXX
readonly GROUP_OTHER_WRITE=$((8#022))
readonly ENV_BIN=/usr/bin/env
readonly TIMEOUT_BIN=/usr/bin/timeout
readonly DECOY_TIMEOUT_SECONDS=120
readonly DECOY_KILL_SECONDS=10
readonly TIMER_QUESTION_SECONDS=30
readonly HOST_RE='^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$'
readonly ADDRESS_PATTERN='^[0123456789]+(\.[0123456789]+){3}$'
readonly WEB_PORT=9443
readonly API_PORT=8443
readonly PASSKEY_PORT=9445
readonly PASSKEY_PROFILE=passkey
readonly PASSKEY_SERVICE=passkeyenrol
readonly PASSKEY_RP_FILE="$SECRETS_DIR/passkey-rp/passkey-rp.yaml"
readonly ADMIN_USER=admin
readonly ADMIN_SERVICE=zitadeladmin
readonly ADMIN_SCRIPT=/etc/ostyr-zitadel-init/admin.sh
readonly ADMIN_WORK_DIR="$SECRETS_DIR/admin-work"
readonly ADMIN_WORK_FILE="$ADMIN_WORK_DIR/credentials"
readonly ADMIN_WORK_UID=65532
readonly STAGED_ADMIN_USER="$SECRETS_DIR/.admin-user.new"
readonly ENROL_BIN=/usr/local/bin/ostyr-passkey-enrol
readonly ENROL_MODULE_FILE=/etc/ostyr/passkey-enrol-module.yaml
readonly ENROL_SETTINGS_FILE=/run/ostyr-passkey/passkey-enrol.yaml
readonly LINK_TTL_MINUTES=60
readonly LINK_RE='^https://[a-z0-9.-]+:9445/enrol#[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$'
readonly TENANT_RE='^tenant: [A-Za-z0-9][A-Za-z0-9_-]{0,63}$'
readonly ADMIN_USER_RE=$'^user: admin\nuser_id: [0-9]{1,32}\n$'
readonly NEW_LINK_FLAG=--new-admin-link
readonly SMALL_DISK_FLAG=--small-disk
readonly SOURCE_FLAG=--from-source
readonly READY_FLAG=--ready
readonly DF=/usr/bin/df
readonly BACKUP_DISK_PATH=/var/lib/ostyr-backup
readonly MIN_INSTALL_FREE_BYTES=26843545600
readonly BYTES_PER_GIB=1073741824
readonly BYTES_RE='^[0-9]{1,18}$'
readonly LOGS_COMMAND="sudo docker compose --profile passkey logs --tail 50 <service>"
readonly READY_ATTEMPTS=450
readonly READY_PAUSE_SECONDS=2
readonly STABLE_PAUSE_SECONDS=5
readonly COMPLETED_SERVICES=(natsinit chschema crowdsecinit)
readonly RUNNING_SERVICES=(postgres platform web waf wafapply waflogkeep wafownlogkeep crowdsec playbooks nats gateway relay clickhouse siem metrics metricalerts detection certs grc attackpaths hunt oncall synthetic statuspage sla)
readonly RUNNING_WITHOUT_HEALTH_SERVICES=(vuln intel)
readonly SHOW_FLAG=--show-credentials
readonly WORK_FINISHED_RE=$'^state: finished\nuser: admin\nuser_id: [0-9]{1,32}$'

fail() {
    echo "install: $1" >&2
    exit 1
}

readonly ALLOWED_ENVIRONMENT=" PATH HOME LC_ALL OSTYR_INSTALL_CLEAN PWD OLDPWD SHLVL _ "
for exported_name in $(compgen -e); do
    [[ $ALLOWED_ENVIRONMENT == *" $exported_name "* ]] || fail "the environment holds $exported_name after the clean restart: refusing to go on"
done

readonly USAGE="usage: install.sh <public-host> [$READY_FLAG | $NEW_LINK_FLAG | [$SOURCE_FLAG] [$SMALL_DISK_FLAG]]"
[ $# -ge 1 ] && [ $# -le 3 ] || fail "$USAGE"
readonly PUBLIC_HOST="$1"
new_link=0
small_disk=0
from_source=0
ready_only=0
for flag in "${@:2}"; do
    case "$flag:$new_link$small_disk$from_source" in
    "$NEW_LINK_FLAG:000") new_link=1 ;;
    "$SMALL_DISK_FLAG:00"?) small_disk=1 ;;
    "$SOURCE_FLAG:0"?0) from_source=1 ;;
    "$READY_FLAG:000") ready_only=1 ;;
    "$SHOW_FLAG":*) fail "$SHOW_FLAG is gone: the first administrator has no password and no TOTP secret, the enrolment link replaces them (see the README)" ;;
    *) fail "$USAGE" ;;
    esac
done
readonly new_link small_disk from_source ready_only
[ "$ready_only" -eq 0 ] || [ $# -eq 2 ] || fail "$USAGE"
[ "$(id -u)" -eq 0 ] || fail "run as root"
if [ -e "$RESTORE_MARKER" ] || [ -L "$RESTORE_MARKER" ]; then
    fail "a restore was begun here and is not finished: run restore.sh --start or restore.sh --discard-failed-restore, nothing was changed"
fi
if [[ ! $PUBLIC_HOST =~ $HOST_RE ]]; then
    fail "the public host must be a DNS name of letters, digits, '.' and '-', not starting or ending with '-' (253 characters at most)"
fi
if [[ $PUBLIC_HOST =~ $ADDRESS_PATTERN ]]; then
    fail "the public host is an IPv4 address: passkey login needs a DNS name for the server (an /etc/hosts line is enough for a lab): nothing was changed"
fi

clean() {
    "$ENV_BIN" -i PATH=/usr/bin:/bin HOME="$ROOT_HOME" "$@"
}

profile_arguments=(--profile "$PASSKEY_PROFILE")
extra_services=("$PASSKEY_SERVICE")

compose() {
    (cd "$COMPOSE_DIR" && clean "$DOCKER" compose "${profile_arguments[@]}" "$@")
}

# often: what usually makes this step fail, one line for each language. Every name given to step has its words here (static-test.sh compares them).
often() {
    case "$1" in
    init)
        echo "Often: a file or a right named above."
        echo "Souvent : un fichier ou un droit nommé plus haut."
        ;;
    images)
        echo "Often: no network, a full disk (df -h), or a registry that does not answer. Without it, the images can be built: add $SOURCE_FLAG."
        echo "Souvent : pas de réseau, un disque plein (df -h), ou un registre qui ne répond pas. Sans lui, les images peuvent être construites : ajoutez $SOURCE_FLAG."
        ;;
    build)
        echo "Often: no network, or a full disk (df -h)."
        echo "Souvent : pas de réseau, ou un disque plein (df -h)."
        ;;
    up)
        echo "Often: a port already in use, a full disk, or the service named above; its log, in deploy/compose: $LOGS_COMMAND"
        echo "Souvent : un port déjà pris, un disque plein, ou le service nommé plus haut ; son journal, dans deploy/compose : $LOGS_COMMAND"
        ;;
    wait-healthy)
        echo "Often: a service named above; its log, in deploy/compose: $LOGS_COMMAND"
        echo "Souvent : un service nommé plus haut ; son journal, dans deploy/compose : $LOGS_COMMAND"
        ;;
    conncap | backup-key | stack-watch | decoy | bootstrap-admin)
        echo "Often: the lines above name the cause."
        echo "Souvent : les lignes au-dessus donnent la cause."
        ;;
    esac
}

# next_action: what to do after a failed step. Once the administrator may exist, a second run is refused: the README has the way out.
next_action() {
    if [ "$1" = bootstrap-admin ]; then
        tell_recovery
    else
        echo "Fix it, then run the same command again: what is already done is kept."
        echo "Corrigez, puis relancez la même commande : ce qui est fait est gardé."
    fi
}

tell_recovery() {
    echo "Do not run the command again: read \"Administrator recovery\" in deploy/compose/README.md."
    echo "Ne relancez pas la commande : lisez « Administrator recovery » dans deploy/compose/README.md."
}

# fail_step: the failure of a step in its fixed words, then the cause and the next action in both languages.
fail_step() {
    local name="$1" line="$2"
    echo "install: $line" >&2
    often "$name" >&2
    next_action "$name" >&2
    exit 1
}

step() {
    local name="$1"
    shift
    echo "install: step $name"
    "$@" || fail_step "$name" "step $name failed"
}

show_summary() {
    echo "web: https://$PUBLIC_HOST:$WEB_PORT/login"
    echo "ca_file_to_trust: $SECRETS_DIR/ca.crt"
    echo "admin_user: $ADMIN_USER"
    echo "admin_user_file: $ADMIN_USER_FILE (root 0600: the user id, no secret)"
}

installed=0
if [ -e "$DONE_FILE" ] || [ -L "$DONE_FILE" ]; then
    if [ -L "$DONE_FILE" ] || [ ! -f "$DONE_FILE" ] || [ "$(stat -c %u:%a:%h "$DONE_FILE")" != 0:600:1 ]; then
        fail "$DONE_FILE must be a regular file owned by root, mode 600, with one link"
    fi
    [ "$(head -n 1 "$DONE_FILE")" = "host: $PUBLIC_HOST" ] || fail "this stack was installed for another public host ($(head -n 1 "$DONE_FILE")): nothing was changed"
    installed=1
    [ "$from_source" -eq 0 ] || fail "$SOURCE_FLAG is for a first installation: on an installed stack run ./build.sh, then docker compose --profile $PASSKEY_PROFILE up -d: nothing was changed"
fi
[ "$ready_only" -eq 0 ] || [ "$installed" -eq 1 ] || fail "$READY_FLAG needs an installed stack: $DONE_FILE is absent, nothing was changed"
if [ "$new_link" -eq 1 ]; then
    [ "$installed" -eq 1 ] || fail "$NEW_LINK_FLAG needs an installed stack: $DONE_FILE is absent, nothing was changed"
    [ -f "$ADMIN_USER_FILE" ] && [ ! -L "$ADMIN_USER_FILE" ] || fail "$ADMIN_USER_FILE is absent: an older install, see the README (administrator recovery): nothing was changed"
fi

read_admin_user_id() {
    local content
    if [ -L "$ADMIN_USER_FILE" ] || [ ! -f "$ADMIN_USER_FILE" ] || [ "$(stat -c %u:%a:%h "$ADMIN_USER_FILE")" != 0:600:1 ]; then
        echo "install: $ADMIN_USER_FILE is not a regular file owned by root, mode 600, with one link" >&2
        return 1
    fi
    content="$(cat "$ADMIN_USER_FILE"; printf x)"
    content="${content%x}"
    if [[ ! $content =~ $ADMIN_USER_RE ]]; then
        echo "install: $ADMIN_USER_FILE does not hold exactly the user name and the user id" >&2
        return 1
    fi
    ADMIN_USER_ID="${content##*user_id: }"
    ADMIN_USER_ID="${ADMIN_USER_ID%$'\n'}"
}

read_tenant() {
    local lines
    lines="$(grep '^tenant:' "$ZITADEL_CONFIG")" || {
        echo "install: $ZITADEL_CONFIG has no tenant line" >&2
        return 1
    }
    if [[ ! $lines =~ $TENANT_RE ]]; then
        echo "install: $ZITADEL_CONFIG must hold exactly one tenant line of the form 'tenant: <name>'" >&2
        return 1
    fi
    TENANT="${lines#tenant: }"
}

revoke_admin_link() {
    echo "install: the link was not printed: revoking every code of the administrator" >&2
    compose exec -T "$PASSKEY_SERVICE" "$ENROL_BIN" revoke "$ENROL_MODULE_FILE" "$ENROL_SETTINGS_FILE" "$TENANT" "$ADMIN_USER_ID" >/dev/null \
        || {
            echo "install: the revoke failed too: a code may be live, see the README (administrator recovery)"
            echo "An administrator link may still be valid. It expires by itself after $LINK_TTL_MINUTES minutes. Show this screen to nobody, then run again with $NEW_LINK_FLAG."
            echo "Un lien d'accès administrateur est peut-être encore valable. Il expire seul au bout de $LINK_TTL_MINUTES minutes. Ne montrez cet écran à personne, puis relancez avec $NEW_LINK_FLAG."
        } >&2
}

issue_admin_link() {
    local link
    read_admin_user_id || return 1
    read_tenant || return 1
    link="$(compose exec -T "$PASSKEY_SERVICE" "$ENROL_BIN" issue "$ENROL_MODULE_FILE" "$ENROL_SETTINGS_FILE" "$TENANT" "$ADMIN_USER_ID" \
        --ttl-minutes "$LINK_TTL_MINUTES")" || {
        echo "install: the enrolment command failed" >&2
        revoke_admin_link
        return 1
    }
    if [[ ! $link =~ $LINK_RE || ${link%%#*} != "https://${PUBLIC_HOST,,}:$PASSKEY_PORT/enrol" ]]; then
        echo "install: the enrolment command printed something that is not a link (not shown)" >&2
        revoke_admin_link
        return 1
    fi
    printf 'admin_enrolment_link: %s\n' "$link" || return 1
    echo "admin_enrolment_link_note: single use, expires in $LINK_TTL_MINUTES minutes, open it in a browser that trusts $SECRETS_DIR/ca.crt"
    echo "This link creates your passkey. It works once, for $LINK_TTL_MINUTES minutes. First add the certificate $SECRETS_DIR/ca.crt to your browser, or it will show a warning."
    echo "Open it on the phone or the computer you will sign in with."
    echo "Ce lien crée votre clé d'accès. Il sert une fois, pendant $LINK_TTL_MINUTES minutes. Ajoutez d'abord le certificat $SECRETS_DIR/ca.crt à votre navigateur, sinon il affichera un avertissement."
    echo "Ouvrez-le sur le téléphone ou l'ordinateur avec lequel vous vous connecterez."
}

passkey_service_is_running() {
    local states name state code health
    states="$(compose ps -a --format '{{.Service}} {{.State}} {{.ExitCode}} {{.Health}}')" || return 1
    read -r name state code health <<<"$(grep -m 1 "^$PASSKEY_SERVICE " <<<"$states" || echo "$PASSKEY_SERVICE missing")"
    [ "$state" = running ]
}

run_decoy() {
    read_tenant || return 1
    (cd "$COMPOSE_DIR" && clean "$TIMEOUT_BIN" --kill-after="$DECOY_KILL_SECONDS" "$DECOY_TIMEOUT_SECONDS" "$DOCKER" compose "${profile_arguments[@]}" exec -T "$PASSKEY_SERVICE" \
        "$ENROL_BIN" decoy "$ENROL_MODULE_FILE" "$ENROL_SETTINGS_FILE" "$TENANT" >/dev/null </dev/null)
}

# fail_unfinished: the words of an install that stopped around the administrator, with the number of its state in the README.
fail_unfinished() {
    local state="$1" account="may already exist." account_fr="existe peut-être déjà."
    if [ "$state" -eq 1 ]; then
        account="already exists: delete nothing."
        account_fr="existe déjà : ne supprimez rien."
    fi
    {
        echo "The installation stopped just before the end. Your administrator account $account Follow \"Administrator recovery\", state $state, in deploy/compose/README.md."
        echo "L'installation s'est arrêtée juste avant la fin. Votre compte administrateur $account_fr Suivez « Administrator recovery », cas $state, dans deploy/compose/README.md."
    } >&2
    exit 1
}

check_admin_files() {
    if [ -e "$ADMIN_USER_FILE" ] || [ -L "$ADMIN_USER_FILE" ]; then
        echo "install: $ADMIN_USER_FILE exists but the install did not finish: the account exists: keep the file, write $DONE_FILE by hand, then see the README (recovery, state 1)" >&2
        fail_unfinished 1
    fi
    if [ -e "$OLD_CREDENTIALS_FILE" ] || [ -L "$OLD_CREDENTIALS_FILE" ]; then
        echo "install: $OLD_CREDENTIALS_FILE is a file of an older installer: the account may exist: see the README (recovery) before removing anything" >&2
        fail_unfinished 2
    fi
    if [ -e "$ADMIN_WORK_FILE" ] || [ -L "$ADMIN_WORK_FILE" ]; then
        if [ -L "$ADMIN_WORK_FILE" ] || [ ! -f "$ADMIN_WORK_FILE" ] || [ "$(head -n 1 "$ADMIN_WORK_FILE")" != "state: finished" ]; then
            echo "install: $ADMIN_WORK_FILE shows an administrator creation that did not finish: the account may exist in Zitadel: see the README (recovery) before removing anything" >&2
            fail_unfinished 2
        fi
    fi
}

if [ "$installed" -eq 0 ]; then
    check_admin_files
fi

[ -x "$DOCKER" ] && [ -x "$CURL" ] || fail "docker and curl must be installed (apt install docker.io docker-compose-v2 curl)"

[ "$installed" -eq 1 ] || { [ -x "$AGE" ] && [ -x "$AGE_KEYGEN" ]; } || fail "age must be installed, it encrypts the backups (apt install age): nothing was changed"

ROOT_HOME="$(getent passwd 0 | cut -d: -f6)"
readonly ROOT_HOME
[ -n "$ROOT_HOME" ] && [ -d "$ROOT_HOME" ] || fail "root has no home directory"
clean "$DOCKER" compose version >/dev/null 2>&1 || fail "the docker compose plugin is missing (apt install docker-compose-v2)"

refuse_unsafe_directory() {
    local path="$1" owner_mode
    if [ ! -e "$path" ] && [ ! -L "$path" ]; then
        return 0
    fi
    if [ -L "$path" ] || [ ! -d "$path" ]; then
        echo "install: $path exists and is not a real directory" >&2
        return 1
    fi
    owner_mode="$(stat -c %u:%a "$path")" || return 1
    if [ "${owner_mode%%:*}" != 0 ] || (( (8#${owner_mode#*:} & GROUP_OTHER_WRITE) != 0 )); then
        echo "install: $path must be owned by root with no group or other write (it is $owner_mode)" >&2
        return 1
    fi
}

refuse_unsafe_destination() {
    local path="$1" owner_mode file_owner file_mode file_links
    if [ ! -e "$path" ] && [ ! -L "$path" ]; then
        return 0
    fi
    if [ -L "$path" ] || [ ! -f "$path" ]; then
        echo "install: $path exists and is not a regular file" >&2
        return 1
    fi
    owner_mode="$(stat -c %u:%a:%h "$path")" || return 1
    IFS=: read -r file_owner file_mode file_links <<<"$owner_mode"
    if [ "$file_owner" != 0 ] || [ "$file_links" != 1 ] || (( (8#$file_mode & GROUP_OTHER_WRITE) != 0 )); then
        echo "install: $path must be a file owned by root with one link and no group or other write (it is $owner_mode)" >&2
        return 1
    fi
}

check_conncap_host() {
    if [ ! -d "$SYSTEMD_RUN_DIR" ] || [ -L "$SYSTEMD_RUN_DIR" ]; then
        echo "install: $SYSTEMD_RUN_DIR is not a directory: this host does not run systemd, the cap could not be kept across a reboot" >&2
        return 1
    fi
    clean "$SYSTEMCTL" cat "$DOCKER_UNIT" >/dev/null || {
        echo "install: $DOCKER_UNIT is not known to systemd: the cap could not be bound to Docker's start" >&2
        return 1
    }
    refuse_unsafe_directory "$CONNCAP_DIR" && refuse_unsafe_directory "$DROPIN_DIR" \
        && refuse_unsafe_destination "$CONNCAP_INSTALLED" && refuse_unsafe_destination "$DROPIN_FILE"
}

make_root_directory() {
    local path="$1"
    if [ -d "$path" ]; then
        return 0
    fi
    install -d -o root -g root -m 0755 "$path" && chmod 0755 "$path"
}

stage_conncap_file() {
    staged_path="$(mktemp "$CONNCAP_DIR/$STAGE_TEMPLATE")" || return 1
    install -o root -g root -m 0644 "$CONNCAP_FILE" "$staged_path" && chmod 0644 "$staged_path"
}

stage_dropin_file() {
    staged_path="$(mktemp "$DROPIN_DIR/$STAGE_TEMPLATE")" || return 1
    cat >"$staged_path" <<'DROPIN' && chown root:root "$staged_path" && chmod 0644 "$staged_path"
[Service]
ExecStartPre=/usr/sbin/nft -f /etc/ostyr/waf-conncap.nft
DROPIN
}

read_back_dropin() {
    local shown line without occurrences
    shown="$(clean "$SYSTEMCTL" show -p ExecStartPre "$DOCKER_UNIT")" || return 1
    without="${shown//"$DROPIN_EXEC_TEXT"/}"
    occurrences=$(((${#shown} - ${#without}) / ${#DROPIN_EXEC_TEXT}))
    line="$(grep -F -- "$DROPIN_EXEC_TEXT" <<<"$shown" | head -n 1)" || true
    if [ "$occurrences" -ne 1 ] || [[ $line != *"$DROPIN_FAILURE_TEXT"* ]]; then
        echo "install: $DOCKER_UNIT does not run the conncap load exactly once before it starts (another drop-in may reset ExecStartPre)" >&2
        return 1
    fi
}

read_back_table() {
    local listing
    listing="$("$NFT" list table inet "$CONNCAP_TABLE")" || return 1
    [[ $listing == *"$CONNCAP_CAP_TEXT"* && $listing == *"hook forward"* ]] || {
        echo "install: the table $CONNCAP_TABLE read back without its cap or its forward hook" >&2
        return 1
    }
}

install_conncap_files() {
    local staged_conncap staged_dropin
    make_root_directory "$CONNCAP_DIR" && make_root_directory "$DROPIN_DIR" || return 1
    stage_conncap_file || return 1
    staged_conncap="$staged_path"
    "$NFT" -c -f "$staged_conncap" || {
        rm -f "$staged_conncap"
        return 1
    }
    stage_dropin_file || {
        rm -f "$staged_conncap" "$staged_path"
        return 1
    }
    staged_dropin="$staged_path"
    mv -T "$staged_conncap" "$CONNCAP_INSTALLED" && mv -T "$staged_dropin" "$DROPIN_FILE" || {
        rm -f "$staged_conncap" "$staged_dropin"
        return 1
    }
}

load_conncap() {
    [ -f "$CONNCAP_FILE" ] && [ ! -L "$CONNCAP_FILE" ] || {
        echo "install: $CONNCAP_FILE is not a regular file" >&2
        return 1
    }
    check_conncap_host && install_conncap_files || return 1
    "$NFT" -f "$CONNCAP_INSTALLED" && read_back_table || return 1
    clean "$SYSTEMCTL" daemon-reload && read_back_dropin || return 1
    echo "install: conncap loaded (table inet $CONNCAP_TABLE, 8 connections per source to the WAF ports; $DROPIN_FILE reloads it before every Docker start)"
}

run_conncap() {
    load_conncap || fail_step conncap "conncap failed: the per-source connection cap in front of the WAF is not loaded and bound to Docker's start (nothing else was changed)"
}

run_admin_link() {
    echo "install: step admin-link"
    issue_admin_link || {
        echo "install: step admin-link failed: run install.sh $PUBLIC_HOST $NEW_LINK_FLAG" >&2
        echo "Le lien n'a pas été créé, tout le reste est installé : lancez install.sh $PUBLIC_HOST $NEW_LINK_FLAG" >&2
        exit 1
    }
}

has_backup() {
    local enabled
    [ -f "$RECIPIENT_FILE" ] && [ ! -L "$RECIPIENT_FILE" ] && [ -f "$BACKUP_STAMP_FILE" ] || return 1
    enabled="$(clean "$TIMEOUT_BIN" "$TIMER_QUESTION_SECONDS" "$SYSTEMCTL" is-enabled "$BACKUP_TIMER" 2>/dev/null)" || return 1
    [ "$enabled" = enabled ]
}

# tell_no_backup: at every end of this script on an installed stack, as its last line.
tell_no_backup() {
    has_backup || {
        echo "AUCUNE SAUVEGARDE : lancez sudo ./backup.sh --install dans un terminal, depuis deploy/compose"
        echo "install: NO BACKUP: run sudo ./backup.sh --install from a terminal"
    }
}

# free_space <path>: the free bytes of the disk of a path; one that is not made yet will be on the disk of its parent.
free_space() {
    local path="$1" free
    [ -e "$path" ] || path="${path%/*}"
    free="$("$DF" --output=avail -B1 -- "$path")" && free="$(tail -n 1 <<<"$free" | tr -d ' ')" && [[ $free =~ $BYTES_RE ]] || return 1
    echo "$free"
}

# check_free_space: only before the first write. A second run after a failed one finds a disk that the first one filled, and what is done is kept.
check_free_space() {
    local docker_root path free
    docker_root="$(clean "$DOCKER" info --format '{{.DockerRootDir}}')" && [[ $docker_root == /* ]] || fail "Docker does not say where it keeps its data (sudo docker info): nothing was changed"
    for path in "$docker_root" "$BACKUP_DISK_PATH"; do
        free="$(free_space "$path")" || fail "the free space of $path cannot be read: nothing was changed"
        [ "$free" -lt "$MIN_INSTALL_FREE_BYTES" ] || continue
        {
            echo "install: too little free space on the disk of $path: $((free / BYTES_PER_GIB)) GiB, the guide asks for a disk of 60 GB with at least 40 GB free: nothing was changed"
            echo "Ostyr would soon fill this disk. Give the server a larger one. To install all the same, add $SMALL_DISK_FLAG at the end of the command."
            echo "Place libre insuffisante : $((free / BYTES_PER_GIB)) Gio sur le disque de $path, le guide demande un disque de 60 Go dont 40 Go libres. Rien n'a été modifié."
            echo "Ostyr remplirait vite ce disque. Donnez au serveur un disque plus grand. Pour installer quand même, ajoutez $SMALL_DISK_FLAG à la fin de la commande."
        } >&2
        exit 1
    done
}

service_line() {
    local service="$1" states="$2"
    grep -m 1 "^$service " <<<"$states" || echo "$service missing"
}

# all_ready: one reading; unready is the first name that is not ready.
all_ready() {
    local states service name state code health
    unready=docker
    states="$(compose ps -a --format '{{.Service}} {{.State}} {{.ExitCode}} {{.Health}}')" || return 1
    for service in "${RUNNING_SERVICES[@]}" "${extra_services[@]}"; do
        unready="$service"
        read -r name state code health <<<"$(service_line "$service" "$states")"
        [ "$state" = running ] || return 1
        [ -z "${health:-}" ] || [ "${health:-}" = healthy ] || return 1
    done
    for service in "${RUNNING_WITHOUT_HEALTH_SERVICES[@]}"; do
        unready="$service"
        read -r name state code health <<<"$(service_line "$service" "$states")"
        [ "$state" = running ] || return 1
    done
    for service in "${COMPLETED_SERVICES[@]}"; do
        unready="$service"
        read -r name state code health <<<"$(service_line "$service" "$states")"
        [ "$state" = exited ] && [ "$code" = 0 ] || return 1
    done
    unready=waf
    clean "$CURL" -q --noproxy '*' --silent --fail --max-time 5 --cacert "$SECRETS_DIR/ca.crt" --resolve "$PUBLIC_HOST:$API_PORT:127.0.0.1" "https://$PUBLIC_HOST:$API_PORT/health" >/dev/null || return 1
    clean "$CURL" -q --noproxy '*' --silent --fail --max-time 5 --cacert "$SECRETS_DIR/ca.crt" --resolve "$PUBLIC_HOST:$PASSKEY_PORT:127.0.0.1" "https://$PUBLIC_HOST:$PASSKEY_PORT/enrol" >/dev/null
}

if [ "$ready_only" -eq 1 ]; then
    all_ready || {
        echo "$unready"
        exit 1
    }
    exit 0
fi
[ -x "$NFT" ] || fail "nft is missing (apt install nftables)"
[ "$installed" -eq 1 ] || clean "$BASH_BIN" -p "$COMPOSE_DIR/stack-watch.sh" --check || fail "this clone cannot be watched: nothing was changed"
[ "$installed" -eq 1 ] || [ "$from_source" -eq 1 ] || clean "$BASH_BIN" -p "$COMPOSE_DIR/take-images.sh" --check || fail "the images of a release do not fit this clone, and nothing is built without $SOURCE_FLAG: nothing was changed"
[ "$installed" -eq 1 ] || [ "$small_disk" -eq 1 ] || [ -e "$SECRETS_DIR/ca.crt" ] || check_free_space
[ "$installed" -eq 0 ] || trap tell_no_backup EXIT
run_conncap

if [ "$installed" -eq 1 ]; then
    passkey_service_is_running || fail "the service $PASSKEY_SERVICE is not running: start it (docker compose --profile $PASSKEY_PROFILE up -d), nothing was printed"
    step decoy run_decoy
    if [ "$new_link" -eq 1 ]; then
        run_admin_link
    else
        echo "install: already installed for $PUBLIC_HOST, decoy passkey present or registered"
        show_summary
        echo "install: run install.sh $PUBLIC_HOST $NEW_LINK_FLAG for a new single-use enrolment link"
    fi
    exit 0
fi

check_passkey_rp_file() {
    if [ ! -f "$PASSKEY_RP_FILE" ] || [ -L "$PASSKEY_RP_FILE" ]; then
        echo "install: init.sh wrote no passkey relying party file $PASSKEY_RP_FILE" >&2
        return 1
    fi
}

# run_backup_key: only NO_KEY_STATUS lets the install go on without a key. After Ctrl-C the child ends with 1, and nothing else tells this script.
run_backup_key() {
    local status=0
    clean "$BASH_BIN" -p "$COMPOSE_DIR/backup.sh" --key || status=$?
    [ "$status" -eq 0 ] || [ "$status" -eq "$NO_KEY_STATUS" ]
}

# run_backup: the owner who gave up the key is not asked again.
run_backup() {
    [ -e "$RECIPIENT_FILE" ] || return 0
    echo "install: step backup"
    clean "$BASH_BIN" -p "$COMPOSE_DIR/backup.sh" --install || {
        echo "install: step backup failed, the install goes on: see the lines above"
        echo "La sauvegarde a échoué, l'installation continue : lisez les lignes au-dessus"
    }
}

run_feeds() {
    echo "install: step feeds"
    if clean "$BASH_BIN" -p "$COMPOSE_DIR/feeds-timer.sh"; then
        feeds_line="install: the first run of the feeds is in progress: journalctl -fu ostyr-feeds.service follows it"
        feeds_line_fr="Le premier téléchargement des flux est en cours : journalctl -fu ostyr-feeds.service le suit"
    else
        feeds_line="install: step feeds failed: run sudo ./feeds-timer.sh, or vuln is reported"
        feeds_line_fr="Les flux n'ont pas été installés : lancez sudo ./feeds-timer.sh dans deploy/compose, sinon Ostyr vous signalera « vuln »"
    fi
}

run_init() {
    clean "$BASH_BIN" -p "$COMPOSE_DIR/init.sh" "$PUBLIC_HOST" && check_passkey_rp_file
}

run_build() {
    clean "$BASH_BIN" -p "$COMPOSE_DIR/build.sh" >/dev/null
}

run_images() {
    clean "$BASH_BIN" -p "$COMPOSE_DIR/take-images.sh"
}

run_stack_watch() {
    clean "$BASH_BIN" -p "$COMPOSE_DIR/stack-watch.sh"
}

wait_ready() {
    local _attempt stable=0
    for _attempt in $(seq 1 "$READY_ATTEMPTS"); do
        if all_ready; then
            if [ "$stable" -eq 1 ]; then
                return 0
            fi
            stable=1
            sleep "$STABLE_PAUSE_SECONDS"
        else
            stable=0
            sleep "$READY_PAUSE_SECONDS"
        fi
    done
    compose ps -a >&2 || true
    echo "install: still not ready: $unready" >&2
    return 1
}

finalize_admin_user() {
    local content user_id
    if [ -L "$ADMIN_WORK_FILE" ] || [ ! -f "$ADMIN_WORK_FILE" ] || [ "$(stat -c %a:%h "$ADMIN_WORK_FILE")" != 600:1 ]; then
        echo "install: $ADMIN_WORK_FILE is not a regular file of mode 600 with one link" >&2
        return 1
    fi
    content="$(cat "$ADMIN_WORK_FILE")"
    if [[ ! $content =~ $WORK_FINISHED_RE ]]; then
        echo "install: $ADMIN_WORK_FILE does not hold a finished administrator: see the README (recovery)" >&2
        return 1
    fi
    user_id="${content##*user_id: }"
    rm -f "$STAGED_ADMIN_USER" && printf 'user: %s\nuser_id: %s\n' "$ADMIN_USER" "$user_id" >"$STAGED_ADMIN_USER" && chmod 0600 "$STAGED_ADMIN_USER" \
        && mv -f "$STAGED_ADMIN_USER" "$ADMIN_USER_FILE" || return 1
    rm -rf "$ADMIN_WORK_DIR"
}

bootstrap_admin() {
    if [ ! -f "$ADMIN_WORK_FILE" ]; then
        rm -rf "$ADMIN_WORK_DIR"
        install -d -m 0700 -o "$ADMIN_WORK_UID" -g "$ADMIN_WORK_UID" "$ADMIN_WORK_DIR" || return 1
        compose run --rm -T --no-deps "$ADMIN_SERVICE" /bin/sh "$ADMIN_SCRIPT" create || return 1
    fi
    finalize_admin_user
}

write_done_file() {
    printf 'host: %s\ndate: %s\n' "$PUBLIC_HOST" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >"$DONE_FILE" && chmod 0600 "$DONE_FILE"
}

feeds_line=""
feeds_line_fr=""
step backup-key run_backup_key
step init run_init
if [ "$from_source" -eq 1 ]; then
    step build run_build
else
    step images run_images
fi
echo "install: the services are started, then checked: this can take 15 minutes"
echo "Les services démarrent, puis sont vérifiés : cela peut prendre 15 minutes"
step up compose up -d
step wait-healthy wait_ready
step stack-watch run_stack_watch
step decoy run_decoy
step bootstrap-admin bootstrap_admin
write_done_file || {
    rm -f "$DONE_FILE" || echo "install: $DONE_FILE could not be removed" >&2
    echo "install: $DONE_FILE could not be written: the administrator exists" >&2
    fail_unfinished 1
}
trap tell_no_backup EXIT
run_backup
run_feeds
run_admin_link
echo "install: done"
echo "$feeds_line"
echo "$feeds_line_fr"
echo "intel: remove from config/intel-feeds.yaml each feed without a key, or it is reported every day"
echo "Retirez de config/intel-feeds.yaml chaque flux pour lequel vous n'avez pas de clé, sinon il vous sera signalé chaque jour"
show_summary
