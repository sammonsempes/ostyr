#!/bin/bash -p
# Usage: deploy/site/tests/static-test.sh [mutants]      (by hand, as root; it is not part of the gate)
# Checks of the site collector installer by behaviour: install.sh runs in a scratch root (SITE_INSTALL_ROOT) with a stub systemctl and useradd and a stage of
# dummy binaries, and the installed units, settings and accounts are read back; the rendered units are compared byte for byte with tests/expected/.
# `mutants` runs the same checks against mutated copies of deploy/site, each of which must fail (a mutant without a named check skips the slow checks update_*). SITE_DIR points the checks at another copy.
set -euo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(dirname "$(dirname "$(dirname "$TESTS_DIR")")")"
SITE_DIR="${SITE_DIR:-$(dirname "$TESTS_DIR")}"
readonly TESTS_DIR REPO_DIR SITE_DIR
readonly INSTALL="$SITE_DIR/install.sh"
readonly EXPECTED_DIR="$SITE_DIR/tests/expected"
readonly COLLECTOR_UNIT=etc/systemd/system/ostyr-site-collector@.service
readonly HEALTH_UNIT=etc/systemd/system/ostyr-site-collector-health@.service
readonly HEALTH_TIMER=etc/systemd/system/ostyr-site-collector-health@.timer
readonly KEA_UNIT=etc/systemd/system/ostyr-site-kea.service
readonly CANARY_UNIT=etc/systemd/system/ostyr-site-canary.service
readonly OC_UNIT=etc/systemd/system/ostyr-site-opencanary.service
readonly OC_EXAMPLE="$SITE_DIR/opencanary.example.conf"
readonly OC_ALT="$TESTS_DIR/opencanary-alt.conf"
readonly OC_DIGEST=sha256:3908c4eaebf12d71db222d105f3e11d1aea5fab9ee635de94960ddb7c73551e4
readonly UNIT_PATHS=(/etc/systemd/system.control /run/systemd/system.control /run/systemd/transient /run/systemd/generator.early /etc/systemd/system
    /etc/systemd/system.attached /run/systemd/system /run/systemd/system.attached /run/systemd/generator /usr/local/lib/systemd/system /usr/lib/systemd/system
    /run/systemd/generator.late)
readonly MUTANT_DEFAULT_CHECKS='^([^u]|un)'
readonly LOADED_UNITS=(ostyr-site-collector@syslog.service ostyr-site-collector-health@syslog.service ostyr-site-collector-health@syslog.timer)
failures=0

[ "$(id -u)" -eq 0 ] || { echo "static-test.sh needs root" >&2; exit 1; }
mkdir -p "$REPO_DIR/target"
HARNESS="$(mktemp -d "$REPO_DIR/target/site-static.XXXXXX")"
readonly HARNESS
trap 'rm -rf "$HARNESS"' EXIT
roots=0

expect() {
    local description="$1"
    shift
    if [[ ! "$description" =~ ${CHECKS_ONLY:-.} ]]; then
        :
    elif "$@"; then
        printf 'ok   %s\n' "$description"
    else
        printf 'FAIL %s\n' "$description"
        failures=$((failures + 1))
    fi
}

make_stage() {
    mkdir -p "$HARNESS/stage/usr/local/bin"
    printf '#!/bin/sh\nexit 0\n' >"$HARNESS/stage/usr/local/bin/ostyr-site-collector"
    printf '#!/bin/sh\nexit 0\n' >"$HARNESS/stage/usr/local/bin/ostyr-healthcheck"
    printf '#!/bin/sh\nexit 0\n' >"$HARNESS/stage/usr/local/bin/ostyr-site-kea"
    printf '#!/bin/sh\nexit 0\n' >"$HARNESS/stage/usr/local/bin/ostyr-site-canary"
    chmod 0755 "$HARNESS/stage/usr/local/bin/"*
    (cd "$HARNESS/stage" && sha256sum usr/local/bin/* >SHA256SUMS)
    chmod 0644 "$HARNESS/stage/SHA256SUMS"
    chmod 0755 "$HARNESS/stage" "$HARNESS/stage/usr" "$HARNESS/stage/usr/local" "$HARNESS/stage/usr/local/bin"
    chmod 0711 "$HARNESS"
}

new_root() {
    local tenant="${1:-default}"
    roots=$((roots + 1))
    ROOT="$HARNESS/root$roots"
    mkdir -p "$ROOT/etc/ostyr" "$ROOT/var/lib/ostyr-agent" "$ROOT/usr/bin" "$ROOT/usr/sbin" "$ROOT/stub"
    printf 'server: "10.0.0.1:7443"\ntenant: "%s"\nagent_id: "pc01"\n' "$tenant" >"$ROOT/etc/ostyr/agent.yaml"
    printf 'root:x:0:0:root:/root:/bin/bash\n' >"$ROOT/etc/passwd"
    printf 'root:x:0:\n' >"$ROOT/etc/group"
    cat >"$ROOT/usr/bin/systemctl" <<STUB
#!/bin/sh
echo "\$@" >>"$ROOT/systemctl.log"
"$ROOT/usr/bin/unit-state" "\$@"
handled=\$?
[ "\$handled" -eq 9 ] || exit "\$handled"
if [ "\$1" = daemon-reload ] && [ -f "$ROOT/stub/rewrite-unit" ]; then
    printf '[Service]\nUser=root\n' >"$ROOT/etc/systemd/system/ostyr-site-collector@.service"
fi
if [ "\$1" = daemon-reload ] && [ -f "$ROOT/stub/rewrite-opencanary-unit" ]; then
    printf '[Service]\nUser=root\n' >"$ROOT/etc/systemd/system/ostyr-site-opencanary.service"
fi
if [ "\$1" = daemon-reload ] && [ -f "$ROOT/stub/rewrite-canary-unit" ]; then
    printf '[Service]\nUser=root\n' >"$ROOT/etc/systemd/system/ostyr-site-canary.service"
fi
if [ "\$1" = show ]; then
    property="\$3"
    unit="\$5"
    instance="\${unit#*@}"
    instance="\${instance%.*}"
    if [ -f "$ROOT/stub/\$unit.\$property" ]; then
        cat "$ROOT/stub/\$unit.\$property"
    else
        case "\$property" in
            LoadState) echo loaded ;;
            FragmentPath) echo "/etc/systemd/system/\$(echo "\$unit" | sed 's/@[^.]*\\./@./')" ;;
            NeedDaemonReload) echo no ;;
            User | Group) case "\$unit" in ostyr-site-kea.service | ostyr-site-canary.service) echo "\${unit%.service}" ;; *) echo "ostyr-site-\$instance" ;; esac ;;
            CapabilityBoundingSet | AmbientCapabilities) case "\$unit" in *health* | ostyr-site-kea.service | ostyr-site-canary.service) echo ;; *) echo cap_net_bind_service ;; esac ;;
            ReadOnlyPaths) case "\$unit" in ostyr-site-canary.service) echo "/run /dev/shm /var/lib/ostyr-site/opencanary/log" ;; *) echo "/run /dev/shm" ;; esac ;;
            Restart) echo on-failure ;;
            PrivateNetwork) echo yes ;;
            RestrictAddressFamilies) echo AF_UNIX ;;
            IPAddressDeny) echo "::/0 0.0.0.0/0" ;;
            *) echo ;;
        esac
    fi
fi
STUB
    cat >"$ROOT/usr/sbin/useradd" <<STUB
#!/bin/sh
echo "\$@" >>"$ROOT/useradd.log"
for last; do :; done
number=\$(( 990 + \$(wc -l <"$ROOT/etc/passwd") ))
echo "\$last:x:\$number:\$number::/nonexistent:/usr/sbin/nologin" >>"$ROOT/etc/passwd"
echo "\$last:x:\$number:" >>"$ROOT/etc/group"
STUB
    chmod 0755 "$ROOT/usr/bin/systemctl" "$ROOT/usr/sbin/useradd"
    make_unit_state_stub
    make_opencanary_stubs
}

# The state of the units behind the stub systemctl: <unit>.active, <unit>.pid (one more at each start of a process) and <unit>.running, the digest of the files the
# process was started from. Exit 9: not a verb of this stub. stub/cut (<before|after> <signal> <number of the call>) ends the installer at that call, done or not;
# stub/<unit>.dies: never up; stub/<unit>.flaps: active at each reading with another process; stub/<unit>.refuses: the start or restart fails.
# stub/<unit>.no-start: only the start fails; stub/<unit>.slow: up from the second reading on; stub/<unit>.reads: the reading, as it is; stub/<unit>.unreadable: no reading.
make_unit_state_stub() {
    mkdir -p "$ROOT/units"
    cat >"$ROOT/usr/bin/unit-state" <<'STUB'
#!/bin/bash
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
UNITS="$ROOT/units"
SYSTEM="$ROOT/etc/systemd/system"

files_of() {
    local instance="${1#*@}"
    instance="${instance%.*}"
    case "$1" in
        ostyr-site-collector@*) echo "$ROOT/usr/local/bin/ostyr-site-collector" "$ROOT/etc/ostyr-site/$instance.yaml" "$SYSTEM/ostyr-site-collector@.service" \
            "$SYSTEM/ostyr-site-collector-health@.service" "$SYSTEM/ostyr-site-collector-health@.timer" ;;
        *.timer) echo "$SYSTEM/ostyr-site-collector-health@.timer" ;;
        ostyr-site-opencanary.service) echo "$ROOT/etc/ostyr-site/opencanary.conf" "$SYSTEM/$1" ;;
        *) instance="${1#ostyr-site-}"; instance="${instance%.service}"; echo "$ROOT/usr/local/bin/ostyr-site-$instance" "$ROOT/etc/ostyr-site/$instance.yaml" "$SYSTEM/$1" ;;
    esac
}

spawn() {
    echo $(($(cat "$UNITS/$1.pid" 2>/dev/null || echo 100) + 1)) >"$UNITS/$1.pid"
    cat $(files_of "$1") | sha256sum >"$UNITS/$1.running"
    : >"$UNITS/$1.active"
}

cut_here() {
    local when signal number
    if [ -f "$ROOT/stub/cut" ]; then
        read -r when signal number <"$ROOT/stub/cut"
        if [ "$when" = "$1" ] && [ "$number" -eq "$(wc -l <"$ROOT/systemctl.log")" ]; then
            rm "$ROOT/stub/cut"
            kill -s "$signal" "$(cat "$ROOT/installer.pid")"
            [ "$1" = after ] || exit 1
        fi
    fi
}

act() {
    local unit
    for unit in "$@"; do
        [ ! -f "$ROOT/stub/$unit.refuses" ] || return 1
        case "$verb" in
            start) [ ! -f "$ROOT/stub/$unit.no-start" ] || return 1; [ -f "$UNITS/$unit.active" ] || spawn "$unit" ;;
            restart) spawn "$unit" ;;
            try-restart) [ ! -f "$UNITS/$unit.active" ] || spawn "$unit" ;;
            stop) rm -f "$UNITS/$unit.active" ;;
        esac
    done
}

reading() {
    local state=inactive pid=0 restarts=0
    [ ! -f "$ROOT/stub/$1.unreadable" ] || return 1
    if [ -f "$ROOT/stub/$1.reads" ]; then
        cat "$ROOT/stub/$1.reads"
        return 0
    fi
    if [ -f "$UNITS/$1.active" ]; then
        state=active
        [ ! -f "$ROOT/stub/$1.flaps" ] || spawn "$1"
        [ ! -f "$ROOT/stub/$1.dies" ] || state=activating
        pid="$(cat "$UNITS/$1.pid")"
        [ ! -f "$ROOT/stub/$1.dies" ] || pid=0
        [ ! -f "$ROOT/stub/$1.slow" ] || { rm "$ROOT/stub/$1.slow"; state=activating; pid=0; }
    fi
    printf 'MainPID=%s\nNRestarts=%s\nActiveState=%s\n' "$pid" "$restarts" "$state"
}

verb="$1"
status=9
[ "$verb" = snapshot ] || cut_here before
case "$*" in
    start\ * | restart\ * | try-restart\ * | stop\ *) shift; act "$@"; status=$? ;;
    "is-active --quiet "*) [ -f "$UNITS/$3.active" ]; status=$? ;;
    "show -p MainPID,ActiveState,NRestarts "*) reading "$4"; status=$? ;;
    "show -p ActiveState --value "*) set -o pipefail; reading "$5" | sed -n 's/^ActiveState=//p'; status=$? ;;
    "snapshot "*) cat $(files_of "$2") | sha256sum; status=0 ;;
esac
[ "$verb" = snapshot ] || cut_here after
exit "$status"
STUB
    cat >"$ROOT/usr/bin/sleep" <<'STUB'
#!/bin/sh
echo "$@" >>"$(dirname "$0")/../../sleep.log"
STUB
    chmod 0755 "$ROOT/usr/bin/unit-state" "$ROOT/usr/bin/sleep"
}

make_opencanary_stubs() {
    mkdir -p "$ROOT/skins/nasLogin" "$ROOT/usr/sbin"
    cat >"$ROOT/usr/bin/docker" <<'STUB'
#!/bin/bash
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
echo "$*" >>"$ROOT/docker.log"
case "$1" in
    info)
        if [ -f "$ROOT/stub/docker-info" ]; then cat "$ROOT/stub/docker-info"; else printf 'name=apparmor\nname=seccomp,profile=builtin\n'; fi
        ;;
    pull)
        [ ! -f "$ROOT/stub/pull-fails" ] || exit 1
        touch "$ROOT/stub/pulled"
        ;;
    image)
        if [ "$2" = inspect ] && [ "$3" = --format ]; then
            if [ -f "$ROOT/stub/repodigests" ]; then cat "$ROOT/stub/repodigests"; else echo "thinkst/opencanary@@DIGEST@"; fi
        else
            [ -f "$ROOT/stub/pulled" ] || [ -f "$ROOT/stub/image-present" ] || exit 1
        fi
        ;;
    run)
        script=""
        previous=""
        for argument in "$@"; do
            [ "$previous" != -c ] || script="$argument"
            previous="$argument"
        done
        [ -n "$script" ] || exit 0
        printf '%s\n' "$script" | sed "s#^SKIN_ROOT = .*#SKIN_ROOT = \"$ROOT/skins\"#" >"$ROOT/validator.py"
        exec python3 -I "$ROOT/validator.py"
        ;;
esac
STUB
    sed -i "s#@DIGEST@#$OC_DIGEST#" "$ROOT/usr/bin/docker"
    cat >"$ROOT/usr/bin/ss" <<'STUB'
#!/bin/bash
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
[ ! -f "$ROOT/stub/ss" ] || cat "$ROOT/stub/ss"
exit 0
STUB
    cat >"$ROOT/usr/bin/ip" <<'STUB'
#!/bin/bash
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
case "$*" in
    "-4 -o addr show") [ ! -f "$ROOT/stub/addr-extra" ] || cat "$ROOT/stub/addr-extra"; printf '2: eth0    inet 10.0.0.5/24 brd 10.0.0.255 scope global eth0\\       valid_lft forever preferred_lft forever\n' ;;
    "-4 -o route show") [ ! -f "$ROOT/stub/route" ] || cat "$ROOT/stub/route" ;;
esac
exit 0
STUB
    cat >"$ROOT/usr/sbin/iptables" <<'STUB'
#!/bin/bash
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
echo "$*" >>"$ROOT/iptables.log"
[ ! -f "$ROOT/stub/no-chain" ] || exit 1
exit 0
STUB
    chmod 0755 "$ROOT/usr/bin/docker" "$ROOT/usr/bin/ss" "$ROOT/usr/bin/ip" "$ROOT/usr/sbin/iptables"
}

add_account() {
    local name="$1" uid="$2" shell="${3:-/usr/sbin/nologin}" gid="${4:-$2}"
    printf '%s:x:%s:%s::/nonexistent:%s\n' "$name" "$uid" "$gid" "$shell" >>"$ROOT/etc/passwd"
    printf '%s:x:%s:\n' "$name" "$gid" >>"$ROOT/etc/group"
}

run_install() {
    (
        echo "$BASHPID" >"$ROOT/installer.pid"
        SITE_INSTALL_ROOT="$ROOT" exec /bin/bash -p "${INSTALL_WITH:-$INSTALL}" "${STAGE_WITH:-$HARNESS/stage}" "$@" >"$HARNESS/last.out" 2>&1
    )
}

actions() {
    grep -E '^(start|restart|try-restart|stop) ' "$ROOT/systemctl.log"
}

installs() {
    new_root
    run_install --kind syslog --listen 10.0.0.5:514 --source 10.0.0.9
}

refused_naming() {
    local needle="$1"
    shift
    ! "$@" && grep -Fq -- "$needle" "$HARNESS/last.out"
}

unit_has() {
    grep -Fxq -- "$1" "$ROOT/$COLLECTOR_UNIT"
}

unit_count() {
    [ "$(grep -Fxc -- "$1" "$ROOT/$COLLECTOR_UNIT")" -eq "$2" ]
}

unit_is_hardened() {
    local line
    installs || return 1
    while IFS= read -r line; do
        unit_has "$line" || { echo "missing: $line"; return 1; }
    done <<'LINES'
User=ostyr-site-%i
Group=ostyr-site-%i
SupplementaryGroups=
After=network-online.target ostyr-agent-linux.service
StartLimitIntervalSec=0
Restart=on-failure
RestartSec=2
TimeoutStopSec=30
StateDirectory=ostyr-site/%i/spool ostyr-site/%i/state ostyr-site/%i/outbox
StateDirectoryMode=0700
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ReadOnlyPaths=/run /dev/shm
InaccessiblePaths=/etc/ostyr /var/lib/ostyr-agent
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
PrivateIPC=yes
RemoveIPC=yes
ProtectProc=invisible
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictAddressFamilies=AF_INET AF_INET6
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~io_uring_setup io_uring_enter io_uring_register kill tkill tgkill rt_sigqueueinfo rt_tgsigqueueinfo pidfd_send_signal
SystemCallErrorNumber=EPERM
MemoryMax=512M
TasksMax=64
LimitNOFILE=1024
ExecStart=/usr/local/bin/ostyr-site-collector /etc/ostyr-site/%i.yaml
LINES
    ! grep -q 'ProcSubset' "$ROOT/$COLLECTOR_UNIT" && ! grep -q 'AF_UNIX' "$ROOT/$COLLECTOR_UNIT" && ! grep -q '%I' "$ROOT/$COLLECTOR_UNIT" &&
        ! grep -q '^User=root' "$ROOT/$COLLECTOR_UNIT"
}

units_match_golden_files() {
    installs || return 1
    cmp -s "$ROOT/$COLLECTOR_UNIT" "$EXPECTED_DIR/ostyr-site-collector@.service" && cmp -s "$ROOT/$HEALTH_UNIT" "$EXPECTED_DIR/ostyr-site-collector-health@.service" &&
        cmp -s "$ROOT/$HEALTH_TIMER" "$EXPECTED_DIR/ostyr-site-collector-health@.timer"
}

capability_bound_is_pinned() {
    installs || return 1
    unit_count 'CapabilityBoundingSet=CAP_NET_BIND_SERVICE' 1 && unit_count 'AmbientCapabilities=CAP_NET_BIND_SERVICE' 1 &&
        [ "$(grep -c '^CapabilityBoundingSet=\|^AmbientCapabilities=' "$ROOT/$COLLECTOR_UNIT")" -eq 2 ]
}

rw_paths_are_exact() {
    installs || return 1
    [ "$(grep -c '^ReadWritePaths=\|^BindPaths=\|^ReadWriteDirectories=\|^BindReadOnlyPaths=' "$ROOT/$COLLECTOR_UNIT")" -eq 0 ] &&
        unit_count 'StateDirectory=ostyr-site/%i/spool ostyr-site/%i/state ostyr-site/%i/outbox' 1 && unit_count 'ReadOnlyPaths=/run /dev/shm' 1 &&
        [ "$(grep -c '^StateDirectory=' "$ROOT/$COLLECTOR_UNIT")" -eq 1 ] &&
        [ "$(grep -c '^RuntimeDirectory=\|^CacheDirectory=\|^LogsDirectory=\|^ConfigurationDirectory=\|^DynamicUser=\|^TemporaryFileSystem=' "$ROOT/$COLLECTOR_UNIT")" -eq 0 ] &&
        [ -z "$(find "$ROOT/etc/tmpfiles.d" "$ROOT/usr/lib/tmpfiles.d" "$ROOT/run/tmpfiles.d" -type f 2>/dev/null)" ]
}

instance_directory_is_root_owned_and_leaves_are_checked() {
    local leaf uid
    local message="/var/lib/ostyr-site/syslog is not a real directory owned by root:root with mode 0755"
    installs || return 1
    [ "$(stat -c '%u:%g %a' "$ROOT/var/lib/ostyr-site/syslog")" = "0:0 755" ] || { echo created; return 1; }
    new_root
    mkdir -p "$ROOT/var/lib/ostyr-site"
    mkdir -m 0700 "$ROOT/var/lib/ostyr-site/syslog"
    refused_naming "$message" run_install --kind syslog --listen 10.0.0.5:514 || { echo mode; return 1; }
    new_root
    mkdir -p "$ROOT/var/lib/ostyr-site/syslog"
    chmod 0755 "$ROOT/var/lib/ostyr-site/syslog"
    chown 65534 "$ROOT/var/lib/ostyr-site/syslog"
    refused_naming "$message" run_install --kind syslog --listen 10.0.0.5:514 || { echo owner; return 1; }
    new_root
    mkdir -p "$ROOT/var/lib/real" "$ROOT/var/lib/ostyr-site"
    ln -s ../real "$ROOT/var/lib/ostyr-site/syslog"
    refused_naming "$message" run_install --kind syslog --listen 10.0.0.5:514 || { echo link; return 1; }
    for leaf in spool state outbox; do
        new_root
        mkdir -p "$ROOT/var/lib/ostyr-site/syslog/$leaf"
        chmod 0755 "$ROOT/var/lib/ostyr-site/syslog"
        refused_naming "/var/lib/ostyr-site/syslog/$leaf is not a real directory owned by ostyr-site-syslog" run_install --kind syslog --listen 10.0.0.5:514 ||
            { echo "$leaf root-owned"; return 1; }
        new_root
        mkdir -p "$ROOT/var/lib/real" "$ROOT/var/lib/ostyr-site/syslog"
        chmod 0755 "$ROOT/var/lib/ostyr-site/syslog"
        ln -s ../../real "$ROOT/var/lib/ostyr-site/syslog/$leaf"
        refused_naming "/var/lib/ostyr-site/syslog/$leaf is not a real directory owned by ostyr-site-syslog" run_install --kind syslog --listen 10.0.0.5:514 ||
            { echo "$leaf link"; return 1; }
    done
    new_root
    run_install --kind syslog --listen 10.0.0.5:514 || return 1
    uid="$(awk -F: '$1 == "ostyr-site-syslog" { print $3 }' "$ROOT/etc/passwd")"
    for leaf in spool state outbox; do
        mkdir -p "$ROOT/var/lib/ostyr-site/syslog/$leaf"
        chown "$uid:$uid" "$ROOT/var/lib/ostyr-site/syslog/$leaf"
    done
    run_install --kind syslog --listen 10.0.0.5:514 || { echo "good leaves refused"; return 1; }
    chown "$uid:0" "$ROOT/var/lib/ostyr-site/syslog/spool"
    refused_naming "/var/lib/ostyr-site/syslog/spool is not a real directory owned by ostyr-site-syslog" run_install --kind syslog --listen 10.0.0.5:514 ||
        { echo "leaf other gid"; return 1; }
    chown "$uid:$uid" "$ROOT/var/lib/ostyr-site/syslog/spool"
    chown "0:$uid" "$ROOT/var/lib/ostyr-site/syslog"
    refused_naming "$message" run_install --kind syslog --listen 10.0.0.5:514 || { echo "kind other gid"; return 1; }
}

socket_bind_lines_are_absent() {
    installs || return 1
    ! grep -q 'SocketBind' "$ROOT/$COLLECTOR_UNIT"
}

settings_are_private() {
    local gid
    installs || return 1
    gid="$(awk -F: '$1 == "ostyr-site-syslog" { print $3 }' "$ROOT/etc/passwd")"
    [ "$(stat -c '%u:%g %a' "$ROOT/etc/ostyr-site")" = "0:0 755" ] && [ "$(stat -c '%u:%g %a' "$ROOT/etc/ostyr-site/syslog.yaml")" = "0:$gid 640" ] &&
        [ "$(stat -c '%u %a' "$ROOT/var/lib/ostyr-site")" = "0 755" ] &&
        grep -Fxq 'tenant: "default"' "$ROOT/etc/ostyr-site/syslog.yaml" && grep -Fxq 'listen: "10.0.0.5:514"' "$ROOT/etc/ostyr-site/syslog.yaml" &&
        grep -Fxq 'drop_unknown: true' "$ROOT/etc/ostyr-site/syslog.yaml" && grep -Fxq '  - "10.0.0.9"' "$ROOT/etc/ostyr-site/syslog.yaml" &&
        grep -Fxq 'heartbeat_file: /var/lib/ostyr-site/syslog/state/heartbeat' "$ROOT/etc/ostyr-site/syslog.yaml" &&
        grep -Fxq 'spool_dir: /var/lib/ostyr-site/syslog/spool' "$ROOT/etc/ostyr-site/syslog.yaml" &&
        grep -Fxq 'agent_spool_file: /var/lib/ostyr-site/syslog/outbox/events' "$ROOT/etc/ostyr-site/syslog.yaml"
}

account_is_created_with_the_exact_arguments() {
    installs || return 1
    [ "$(cat "$ROOT/useradd.log")" = '--system --user-group --no-create-home --shell /usr/sbin/nologin ostyr-site-syslog' ]
}

instance_names_are_escaped_by_the_table() {
    new_root
    run_install --kind snmp_trap --listen 10.0.0.5:162 && [ -f "$ROOT/etc/ostyr-site/snmp-trap.yaml" ] && grep -Fxq 'kind: snmp_trap' "$ROOT/etc/ostyr-site/snmp-trap.yaml" &&
        grep -Fxq 'agent_spool_file: /var/lib/ostyr-site/snmp-trap/outbox/events' "$ROOT/etc/ostyr-site/snmp-trap.yaml" &&
        grep -Fq 'ostyr-site-snmp-trap' "$ROOT/etc/passwd" && grep -Fq 'enable ostyr-site-collector@snmp-trap.service ostyr-site-collector-health@snmp-trap.timer' "$ROOT/systemctl.log" &&
        ! grep -q '%I' "$ROOT/$COLLECTOR_UNIT" "$ROOT/$HEALTH_UNIT" "$ROOT/$HEALTH_TIMER"
}

install_is_idempotent() {
    local before after
    installs || return 1
    before="$(cd "$ROOT" && find etc usr/local var -type f -printf '%p %i %T@ %m\n' | sort | sha256sum)"
    SITE_INSTALL_ROOT="$ROOT" /bin/bash -p "$INSTALL" "$HARNESS/stage" --kind syslog --listen 10.0.0.5:514 --source 10.0.0.9 >"$HARNESS/last.out" 2>&1 || return 1
    after="$(cd "$ROOT" && find etc usr/local var -type f -printf '%p %i %T@ %m\n' | sort | sha256sum)"
    [ "$before" = "$after" ] && [ "$(wc -l <"$ROOT/useradd.log")" -eq 1 ]
}

rerun_with_other_arguments_refused() {
    installs || return 1
    refused_naming "other settings than these arguments" run_install --kind syslog --listen 10.0.0.6:514 --source 10.0.0.9
}

other_unit_dir_refused() {
    local directory unit
    for directory in "${UNIT_PATHS[@]}"; do
        for unit in ostyr-site-collector@syslog.service ostyr-site-collector-health@netflow.timer ostyr-site-collector@snmp-trap.service.d; do
            new_root
            mkdir -p "$ROOT$directory"
            mkdir -p "$ROOT$directory/$unit"
            refused_naming "$unit already exists in $directory" run_install --kind syslog --listen 10.0.0.5:514 || { echo "not refused: $directory $unit"; return 1; }
        done
    done
}

other_unit_dir_template_refused() {
    local directory unit
    for directory in "${UNIT_PATHS[@]}"; do
        for unit in ostyr-site-collector@.service ostyr-site-collector-health@.service ostyr-site-collector-health@.timer; do
            new_root
            mkdir -p "$ROOT$directory"
            : >"$ROOT$directory/$unit"
            if [ "$directory" = /etc/systemd/system ]; then
                run_install --kind syslog --listen 10.0.0.5:514 || { echo "own template refused: $unit"; return 1; }
            else
                refused_naming "$unit already exists in $directory" run_install --kind syslog --listen 10.0.0.5:514 || { echo "not refused: $directory $unit"; return 1; }
            fi
        done
    done
}

template_drop_in_directory_refused() {
    new_root
    mkdir -p "$ROOT/etc/systemd/system/ostyr-site-collector@.service.d"
    refused_naming "ostyr-site-collector@.service.d already exists in /etc/systemd/system" run_install --kind syslog --listen 10.0.0.5:514
}

template_symlink_refused() {
    new_root
    mkdir -p "$ROOT/etc/systemd/system"
    ln -s /dev/null "$ROOT/etc/systemd/system/ostyr-site-collector@.service"
    refused_naming "is not a regular file" run_install --kind syslog --listen 10.0.0.5:514
}

loaded_unit_refusals() {
    local unit
    for unit in "${LOADED_UNITS[@]}"; do
        new_root
        printf '/etc/systemd/system/%s.d/evil.conf\n' "$unit" >"$ROOT/stub/$unit.DropInPaths"
        refused_naming "$unit has drop-in files" run_install --kind syslog --listen 10.0.0.5:514 || { echo "drop-in accepted: $unit"; return 1; }
        new_root
        printf '/run/systemd/system/%s\n' "$unit" >"$ROOT/stub/$unit.FragmentPath"
        refused_naming "$unit was loaded from /run/systemd/system/$unit" run_install --kind syslog --listen 10.0.0.5:514 || { echo "fragment accepted: $unit"; return 1; }
        new_root
        printf '/usr/lib/systemd/generator/x\n' >"$ROOT/stub/$unit.SourcePath"
        refused_naming "$unit has a SourcePath" run_install --kind syslog --listen 10.0.0.5:514 || { echo "source path accepted: $unit"; return 1; }
        new_root
        printf 'yes\n' >"$ROOT/stub/$unit.NeedDaemonReload"
        refused_naming "$unit changed on disk after the reload" run_install --kind syslog --listen 10.0.0.5:514 || { echo "stale accepted: $unit"; return 1; }
        new_root
        printf 'masked\n' >"$ROOT/stub/$unit.LoadState"
        refused_naming "$unit is not loaded" run_install --kind syslog --listen 10.0.0.5:514 || { echo "masked accepted: $unit"; return 1; }
    done
}

loaded_file_must_be_the_rendered_one() {
    new_root
    : >"$ROOT/stub/rewrite-unit"
    refused_naming "is not the rendered unit" run_install --kind syslog --listen 10.0.0.5:514
}

loaded_properties_are_read_back() {
    local property value
    for property in 'User=root' 'Group=root' 'SupplementaryGroups=wheel' 'CapabilityBoundingSet=cap_net_bind_service cap_net_admin' \
        'AmbientCapabilities=cap_net_bind_service cap_kill' 'ReadOnlyPaths=/run'; do
        new_root
        printf '%s\n' "${property#*=}" >"$ROOT/stub/ostyr-site-collector@syslog.service.${property%%=*}"
        refused_naming "${property%%=*} of ostyr-site-collector@syslog.service" run_install --kind syslog --listen 10.0.0.5:514 || { echo "accepted: $property"; return 1; }
    done
    new_root
    value='cap_sys_admin'
    printf '%s\n' "$value" >"$ROOT/stub/ostyr-site-collector-health@syslog.service.CapabilityBoundingSet"
    refused_naming "CapabilityBoundingSet of ostyr-site-collector-health@syslog.service" run_install --kind syslog --listen 10.0.0.5:514
}

health_max_age_pinned() {
    installs || return 1
    grep -Fxq 'ExecStart=/usr/local/bin/ostyr-healthcheck file-age /var/lib/ostyr-site/%i/state/heartbeat 180' "$ROOT/$HEALTH_UNIT" &&
        grep -Fxq 'User=ostyr-site-%i' "$ROOT/$HEALTH_UNIT" && grep -Fxq 'TimeoutStartSec=30' "$ROOT/$HEALTH_UNIT" &&
        grep -Fxq 'CapabilityBoundingSet=' "$ROOT/$HEALTH_UNIT" && grep -Fxq 'PrivateNetwork=yes' "$ROOT/$HEALTH_UNIT" &&
        grep -Fxq 'ProtectSystem=strict' "$ROOT/$HEALTH_UNIT" && grep -Fxq 'NoNewPrivileges=yes' "$ROOT/$HEALTH_UNIT" &&
        grep -Fxq 'ProtectHome=yes' "$ROOT/$HEALTH_UNIT" && grep -Fxq 'PrivateTmp=yes' "$ROOT/$HEALTH_UNIT" &&
        grep -Fxq 'Type=oneshot' "$ROOT/$HEALTH_UNIT" && ! grep -q '^Restart' "$ROOT/$HEALTH_UNIT" &&
        grep -Fxq 'OnActiveSec=180' "$ROOT/$HEALTH_TIMER" && grep -Fxq 'OnUnitActiveSec=60' "$ROOT/$HEALTH_TIMER" &&
        grep -Fq 'heartbeat_file: /var/lib/ostyr-site/syslog/state/heartbeat' "$ROOT/etc/ostyr-site/syslog.yaml"
}

listen_any_refused_without_flag() {
    new_root
    refused_naming "--any" run_install --kind syslog --listen 0.0.0.0:514 && run_install --kind syslog --listen 0.0.0.0:514 --any &&
        grep -Fq WARNING "$HARNESS/last.out"
}

broadcast_and_multicast_refused() {
    new_root
    refused_naming "--listen is the broadcast address" run_install --kind syslog --listen 255.255.255.255:514 &&
        refused_naming "--listen is a multicast address" run_install --kind syslog --listen 224.0.0.1:514 &&
        refused_naming "--listen is a multicast address" run_install --kind syslog --listen 239.255.255.250:514 && run_install --kind syslog --listen 223.255.255.255:514 &&
        new_root && run_install --kind syslog --listen 240.0.0.1:514
}

privileged_ports_refused() {
    new_root
    refused_naming "not the standard port of the kind syslog" run_install --kind syslog --listen 10.0.0.5:53 &&
        refused_naming "not the standard port of the kind netflow" run_install --kind netflow --listen 10.0.0.5:514 &&
        refused_naming "not the standard port of the kind snmp_trap" run_install --kind snmp_trap --listen 10.0.0.5:514 &&
        refused_naming "not the standard port of the kind syslog" run_install --kind syslog --listen 10.0.0.5:162 &&
        run_install --kind netflow --listen 10.0.0.5:2055 && run_install --kind syslog --listen 10.0.0.5:5514
}

tenant_dot_refused() {
    new_root 'a.b'
    ! run_install --kind syslog --listen 10.0.0.5:514 && new_root '-x' && ! run_install --kind syslog --listen 10.0.0.5:514
}

reserved_tenant_refused() {
    local tenant
    for tenant in all platform ALL Platform; do
        new_root "$tenant"
        refused_naming "the tenant of /etc/ostyr/agent.yaml is reserved" run_install --kind syslog --listen 10.0.0.5:514 || { echo "accepted: $tenant"; return 1; }
    done
}

tenant_other_agent_refused() {
    new_root
    printf 'tenant: "default"\ntenant: "other"\n' >"$ROOT/etc/ostyr/agent.yaml"
    ! run_install --kind syslog --listen 10.0.0.5:514
}

bad_arguments_refused() {
    new_root
    ! run_install --kind other --listen 10.0.0.5:514 && ! run_install --kind syslog --listen 10.0.0.5 &&
        ! run_install --kind syslog --listen 10.0.0.5:514 --source 999.1.1.1 && ! run_install --kind syslog --listen 10.0.0.5:514 --bogus &&
        ! run_install --kind syslog --listen 10.0.0.5:514 --source -x
}

agent_absent_refused() {
    new_root
    rmdir "$ROOT/var/lib/ostyr-agent"
    refused_naming "install the Linux agent first" run_install --kind syslog --listen 10.0.0.5:514
}

stage_tampered_refused() {
    local copy="$HARNESS/tampered"
    cp -a "$HARNESS/stage" "$copy"
    printf 'x' >>"$copy/usr/local/bin/ostyr-healthcheck"
    new_root
    ! SITE_INSTALL_ROOT="$ROOT" /bin/bash -p "$INSTALL" "$copy" --kind syslog --listen 10.0.0.5:514 >"$HARNESS/last.out" 2>&1
}

good_existing_account_is_accepted_unchanged() {
    new_root
    add_account ostyr-site-syslog 990
    run_install --kind syslog --listen 10.0.0.5:514 && [ ! -e "$ROOT/useradd.log" ]
}

account_refusals() {
    new_root
    add_account ostyr-site-syslog 990 /bin/bash
    refused_naming "the account ostyr-site-syslog has the shell /bin/bash, not nologin" run_install --kind syslog --listen 10.0.0.5:514 || { echo shell; return 1; }
    new_root
    add_account ostyr-site-syslog 990
    printf 'wheel:x:10:ostyr-site-syslog\n' >>"$ROOT/etc/group"
    refused_naming "the account ostyr-site-syslog is a member of other groups (wheel)" run_install --kind syslog --listen 10.0.0.5:514 || { echo supplementary; return 1; }
    new_root
    add_account ostyr-site-syslog 990
    printf 'ostyr-site-syslog:x:990:eve\n' >"$ROOT/etc/group"
    printf 'root:x:0:\n' >>"$ROOT/etc/group"
    refused_naming "the group ostyr-site-syslog has members (eve)" run_install --kind syslog --listen 10.0.0.5:514 || { echo members; return 1; }
    new_root
    add_account ostyr-site-syslog 990
    add_account ostyr-site-netflow 990
    refused_naming "the uid 990 of the account ostyr-site-syslog is shared with another account" run_install --kind syslog --listen 10.0.0.5:514 || { echo shared; return 1; }
    new_root
    printf 'ostyr-site-syslog:x:0:0::/root:/usr/sbin/nologin\n' >"$ROOT/etc/passwd"
    printf 'ostyr-site-syslog:x:0:\n' >"$ROOT/etc/group"
    refused_naming "the account ostyr-site-syslog has uid 0, which is not a system uid" run_install --kind syslog --listen 10.0.0.5:514 || { echo root; return 1; }
    new_root
    add_account ostyr-site-syslog 1000
    refused_naming "the account ostyr-site-syslog has uid 1000, which is not a system uid" run_install --kind syslog --listen 10.0.0.5:514 || { echo range; return 1; }
    new_root
    add_account ostyr-site-syslog 990
    printf 'ostyr-site-syslog:x:991:\n' >>"$ROOT/etc/group"
    refused_naming "the group ostyr-site-syslog does not appear exactly once" run_install --kind syslog --listen 10.0.0.5:514 || { echo duplicate group; return 1; }
    new_root
    printf 'ostyr-site-syslog:x:990:995::/nonexistent:/usr/sbin/nologin\n' >>"$ROOT/etc/passwd"
    printf 'ostyr-site-syslog:x:990:\n' >>"$ROOT/etc/group"
    refused_naming "the primary group of the account ostyr-site-syslog is not the group ostyr-site-syslog" run_install --kind syslog --listen 10.0.0.5:514 ||
        { echo gid; return 1; }
}

state_root_must_be_a_real_root_directory() {
    new_root
    mkdir -p "$ROOT/var/lib/real"
    ln -s real "$ROOT/var/lib/ostyr-site"
    refused_naming "/var/lib/ostyr-site is not a real root 0755 directory" run_install --kind syslog --listen 10.0.0.5:514 || { echo symlink; return 1; }
    new_root
    mkdir -m 0700 "$ROOT/var/lib/ostyr-site"
    refused_naming "/var/lib/ostyr-site is not a real root 0755 directory" run_install --kind syslog --listen 10.0.0.5:514 || { echo mode; return 1; }
    new_root
    mkdir -m 0755 "$ROOT/var/lib/ostyr-site"
    chown 65534 "$ROOT/var/lib/ostyr-site"
    refused_naming "/var/lib/ostyr-site is not a real root 0755 directory" run_install --kind syslog --listen 10.0.0.5:514 || { echo owner; return 1; }
    new_root
    mkdir -m 0750 "$ROOT/etc/ostyr-site"
    refused_naming "/etc/ostyr-site is not a root 0755 directory" run_install --kind syslog --listen 10.0.0.5:514
}

new_kea_root() {
    new_root "${1:-default}"
    mkdir -p "$ROOT/var/lib/kea"
    chmod 0755 "$ROOT/var/lib/kea"
}

kea_installs() {
    new_kea_root
    run_install --kind kea
}

kea_unit_has() {
    grep -Fxq -- "$1" "$ROOT/$KEA_UNIT"
}

kea_unit_matches_golden_and_is_hardened() {
    local line
    kea_installs || return 1
    cmp -s "$ROOT/$KEA_UNIT" "$EXPECTED_DIR/ostyr-site-kea.service" || { echo golden; return 1; }
    for line in 'User=ostyr-site-kea' 'Group=ostyr-site-kea' 'SupplementaryGroups=' 'ExecStart=/usr/local/bin/ostyr-site-kea /etc/ostyr-site/kea.yaml' \
        'StateDirectory=ostyr-site/kea/state ostyr-site/kea/outbox' 'StateDirectoryMode=0700' 'UMask=0077' 'CapabilityBoundingSet=' 'AmbientCapabilities=' \
        'NoNewPrivileges=yes' 'ProtectSystem=strict' 'ReadOnlyPaths=/run /dev/shm' 'InaccessiblePaths=/etc/ostyr /var/lib/ostyr-agent' 'PrivateNetwork=yes' \
        'RestrictAddressFamilies=AF_UNIX' 'IPAddressDeny=any' 'PrivateDevices=yes' 'PrivateIPC=yes' 'MemoryDenyWriteExecute=yes' 'SystemCallFilter=@system-service' \
        'MemoryMax=512M' 'TasksMax=64' 'LimitNOFILE=1024'; do
        kea_unit_has "$line" || { echo "missing: $line"; return 1; }
    done
    [ "$(grep -c '^StateDirectory=' "$ROOT/$KEA_UNIT")" -eq 1 ] && [ "$(grep -c '^CapabilityBoundingSet=\|^AmbientCapabilities=' "$ROOT/$KEA_UNIT")" -eq 2 ] &&
        [ "$(grep -c '^ReadWritePaths=\|^BindPaths=\|^ReadWriteDirectories=\|^BindReadOnlyPaths=\|^RuntimeDirectory=\|^DynamicUser=\|^SocketBind' "$ROOT/$KEA_UNIT")" -eq 0 ] &&
        ! grep -q 'AF_INET\|%i\|%I\|^User=root' "$ROOT/$KEA_UNIT" &&
        [ ! -e "$ROOT/etc/systemd/system/ostyr-site-collector-health@.timer" ] && [ ! -e "$ROOT/usr/local/bin/ostyr-healthcheck" ] &&
        [ ! -e "$ROOT/usr/local/bin/ostyr-site-collector" ]
}

kea_settings_are_exact() {
    local gid
    kea_installs || return 1
    gid="$(awk -F: '$1 == "ostyr-site-kea" { print $3 }' "$ROOT/etc/passwd")"
    [ "$(stat -c '%u:%g %a' "$ROOT/etc/ostyr-site/kea.yaml")" = "0:$gid 640" ] && [ "$(stat -c '%u:%g %a' "$ROOT/var/lib/ostyr-site/kea")" = "0:0 755" ] &&
        [ "$(cat "$ROOT/etc/ostyr-site/kea.yaml")" = 'tenant: "default"
lease_files:
  - "/var/lib/kea/kea-leases4.csv"
agent_spool_file: /var/lib/ostyr-site/kea/outbox/events
audit_file: /var/lib/ostyr-site/kea/state/audit.log
state_dir: /var/lib/ostyr-site/kea/state
interval_seconds: 5' ] &&
        [ "$(cat "$ROOT/useradd.log")" = '--system --user-group --no-create-home --shell /usr/sbin/nologin ostyr-site-kea' ] &&
        grep -Fq 'enable ostyr-site-kea.service' "$ROOT/systemctl.log" && [ "$(actions)" = 'restart ostyr-site-kea.service' ] &&
        ! grep -q 'timer' "$ROOT/systemctl.log"
}

kea_tenant_is_the_agents() {
    new_kea_root acme
    run_install --kind kea && grep -Fxq 'tenant: "acme"' "$ROOT/etc/ostyr-site/kea.yaml"
}

kea_two_lease_files() {
    new_kea_root
    mkdir -p "$ROOT/var/lib/kea6"
    run_install --kind kea --lease-file /var/lib/kea/kea-leases4.csv --lease-file /var/lib/kea6/kea-leases6.csv &&
        grep -Fxq '  - "/var/lib/kea/kea-leases4.csv"' "$ROOT/etc/ostyr-site/kea.yaml" && grep -Fxq '  - "/var/lib/kea6/kea-leases6.csv"' "$ROOT/etc/ostyr-site/kea.yaml"
}

kea_install_is_idempotent() {
    local before after
    kea_installs || return 1
    before="$(cd "$ROOT" && find etc usr/local var -type f -printf '%p %i %T@ %m\n' | sort | sha256sum)"
    run_install --kind kea || return 1
    after="$(cd "$ROOT" && find etc usr/local var -type f -printf '%p %i %T@ %m\n' | sort | sha256sum)"
    [ "$before" = "$after" ] && [ "$(wc -l <"$ROOT/useradd.log")" -eq 1 ] || { echo rerun; return 1; }
    mkdir -p "$ROOT/var/lib/kea6"
    refused_naming "other settings than these arguments" run_install --kind kea --lease-file /var/lib/kea6/kea-leases6.csv
}

kea_refuses_listener_arguments() {
    new_kea_root
    refused_naming "--listen is refused for the kind kea" run_install --kind kea --listen 10.0.0.5:514 || { echo listen; return 1; }
    refused_naming "--source is refused for the kind kea" run_install --kind kea --source 10.0.0.9 || { echo source; return 1; }
    refused_naming "--any is refused for the kind kea" run_install --kind kea --any || { echo any; return 1; }
    refused_naming "--listen is refused for the kind kea" run_install --kind kea --listen 0.0.0.0:514 --any || { echo both; return 1; }
    [ ! -e "$ROOT/etc/ostyr-site/kea.yaml" ] && [ ! -e "$ROOT/useradd.log" ]
}

lease_file_flag_refused_for_collectors() {
    new_kea_root
    refused_naming "--lease-file is for the kind kea only" run_install --kind syslog --listen 10.0.0.5:514 --lease-file /var/lib/kea/kea-leases4.csv
}

kea_refuses_bad_lease_files() {
    local value
    new_kea_root
    for value in relative/kea-leases4.csv kea-leases4.csv '' '/var/lib/kea/kea leases4.csv' '/var/lib/kea/kea-leases4.csv;id' '/var/lib/kea/$(id)/kea-leases4.csv' \
        '/var/lib/kea/../kea/kea-leases4.csv' '/var/lib/kea/./kea-leases4.csv' '/var/lib/kea//kea-leases4.csv' '/var/lib/kea/..' '/../var/lib/kea/kea-leases4.csv' \
        /var/lib/kea/kea-leases4.csv/ /var/lib/kea/kea-leases5.csv /var/lib/kea/kea-leases4.csv.2 /var/lib/kea/xkea-leases4.csv /var/lib/kea/kea-leases4.CSV \
        '/var/lib/kea/kea-leases4.csv
/etc/passwd' -x; do
        ! run_install --kind kea --lease-file "$value" || { echo "accepted: $value"; return 1; }
        [ ! -e "$ROOT/etc/ostyr-site/kea.yaml" ] || { echo "written: $value"; return 1; }
    done
    refused_naming "holds a . or .. path component" run_install --kind kea --lease-file /var/lib/kea/../kea/kea-leases4.csv || { echo dotdot; return 1; }
    refused_naming "holds a . or .. path component" run_install --kind kea --lease-file /var/lib/kea/./kea-leases4.csv || { echo dot; return 1; }
    mkdir -p "$ROOT/var/lib/kea dir" "$ROOT/var/lib/q\"x" "$ROOT/var/lib/a\$b"
    for value in '/var/lib/kea dir/kea-leases4.csv' '/var/lib/q"x/kea-leases4.csv' '/var/lib/a$b/kea-leases4.csv'; do
        refused_naming "--lease-file is not an absolute path of letters" run_install --kind kea --lease-file "$value" || { echo "charset: $value"; return 1; }
    done
    refused_naming "the two --lease-file values are the same path" run_install --kind kea --lease-file /var/lib/kea/kea-leases4.csv \
        --lease-file /var/lib/kea/kea-leases4.csv || { echo same; return 1; }
    refused_naming "more than 2 --lease-file values" run_install --kind kea --lease-file /var/lib/kea/kea-leases4.csv --lease-file /var/lib/kea/kea-leases6.csv \
        --lease-file /var/lib/kea/kea-leases4.csv
}

kea_lease_directory_is_checked() {
    new_root
    refused_naming "is not a real directory: start Kea first" run_install --kind kea || { echo absent; return 1; }
    new_kea_root
    chmod 0775 "$ROOT/var/lib/kea"
    refused_naming "is group- or other-writable" run_install --kind kea || { echo writable; return 1; }
    new_kea_root
    chown 1000 "$ROOT/var/lib/kea"
    refused_naming "is not owned by root or a system account" run_install --kind kea || { echo user-owned; return 1; }
    new_kea_root
    chown 104 "$ROOT/var/lib/kea"
    run_install --kind kea || { echo "system-owned refused"; return 1; }
    new_root
    mkdir -p "$ROOT/var/lib/real"
    ln -s real "$ROOT/var/lib/kea"
    refused_naming "is not a real directory: start Kea first" run_install --kind kea || { echo link; return 1; }
    new_root
    mkdir -p "$ROOT/var/lib/real/kea"
    ln -s real "$ROOT/var/lib/alias"
    refused_naming "has a symbolic link in its path" run_install --kind kea --lease-file /var/lib/alias/kea/kea-leases4.csv || { echo ancestor-link; return 1; }
    new_kea_root
    chmod 0777 "$ROOT/var/lib"
    refused_naming "is group- or other-writable" run_install --kind kea || { echo ancestor-writable; return 1; }
    new_kea_root
    chown 1000 "$ROOT/var/lib"
    refused_naming "is not owned by root" run_install --kind kea || { echo ancestor-owner; return 1; }
}

kea_leaves_are_checked() {
    local leaf uid
    new_kea_root
    run_install --kind kea || return 1
    uid="$(awk -F: '$1 == "ostyr-site-kea" { print $3 }' "$ROOT/etc/passwd")"
    for leaf in state outbox; do
        mkdir -p "$ROOT/var/lib/ostyr-site/kea/$leaf"
        chown "$uid:$uid" "$ROOT/var/lib/ostyr-site/kea/$leaf"
    done
    run_install --kind kea || { echo "good leaves refused"; return 1; }
    chown 0:0 "$ROOT/var/lib/ostyr-site/kea/outbox"
    refused_naming "/var/lib/ostyr-site/kea/outbox is not a real directory owned by ostyr-site-kea" run_install --kind kea || { echo root-owned; return 1; }
    new_kea_root
    mkdir -p "$ROOT/var/lib/ostyr-site/kea"
    chmod 0700 "$ROOT/var/lib/ostyr-site/kea"
    refused_naming "/var/lib/ostyr-site/kea is not a real directory owned by root:root with mode 0755" run_install --kind kea
}

unit_link_to_a_file_refused() {
    local unit="$1"
    local target="$ROOT/elsewhere.service" link="$ROOT/etc/systemd/system/$1"
    local before
    shift
    mkdir -p "$ROOT/etc/systemd/system"
    printf '[Unit]\nDescription=elsewhere\n' >"$target"
    before="$(stat -c '%u:%g %a %y' "$target" && cat "$target")"
    rm -f "$link"
    ln -s "$target" "$link"
    refused_naming "$unit in /etc/systemd/system is not a regular file" "$@" && [ -L "$link" ] && [ "$(stat -c '%u:%g %a %y' "$target" && cat "$target")" = "$before" ]
}

kea_planted_units_refused() {
    local directory
    for directory in "${UNIT_PATHS[@]}"; do
        new_kea_root
        mkdir -p "$ROOT$directory/ostyr-site-kea.service.d"
        refused_naming "ostyr-site-kea.service.d already exists in $directory" run_install --kind kea || { echo "dropin: $directory"; return 1; }
        new_kea_root
        mkdir -p "$ROOT$directory"
        : >"$ROOT$directory/ostyr-site-kea.service"
        if [ "$directory" = /etc/systemd/system ]; then
            run_install --kind kea || { echo "own unit refused"; return 1; }
        else
            refused_naming "ostyr-site-kea.service already exists in $directory" run_install --kind kea || { echo "unit: $directory"; return 1; }
        fi
    done
    new_kea_root
    mkdir -p "$ROOT/etc/systemd/system"
    ln -s /dev/null "$ROOT/etc/systemd/system/ostyr-site-kea.service"
    refused_naming "ostyr-site-kea.service in /etc/systemd/system is not a regular file" run_install --kind kea || { echo "link to nothing"; return 1; }
    new_kea_root
    unit_link_to_a_file_refused ostyr-site-kea.service run_install --kind kea || { echo "link to a file"; return 1; }
}

kea_loaded_unit_is_read_back() {
    local property
    for property in DropInPaths=/etc/systemd/system/ostyr-site-kea.service.d/x.conf FragmentPath=/run/systemd/system/ostyr-site-kea.service SourcePath=/x \
        NeedDaemonReload=yes LoadState=masked; do
        new_kea_root
        printf '%s\n' "${property#*=}" >"$ROOT/stub/ostyr-site-kea.service.${property%%=*}"
        ! run_install --kind kea || { echo "accepted: $property"; return 1; }
    done
    for property in 'User=root' 'Group=root' 'SupplementaryGroups=wheel' 'CapabilityBoundingSet=cap_net_bind_service' 'AmbientCapabilities=cap_kill' 'ReadOnlyPaths=/run' \
        'PrivateNetwork=no' 'RestrictAddressFamilies=AF_INET AF_UNIX' 'IPAddressDeny='; do
        new_kea_root
        printf '%s\n' "${property#*=}" >"$ROOT/stub/ostyr-site-kea.service.${property%%=*}"
        refused_naming "${property%%=*} of ostyr-site-kea.service" run_install --kind kea || { echo "accepted: $property"; return 1; }
    done
}

sums_must_name_four_files() {
    local copy name
    for name in kea canary; do
        copy="$HARNESS/without-$name"
        cp -a "$HARNESS/stage" "$copy"
        rm "$copy/usr/local/bin/ostyr-site-$name"
        (cd "$copy" && sha256sum usr/local/bin/* >SHA256SUMS)
        new_kea_root
        refused_naming "does not name exactly the four installed files" run_install_stage "$copy" --kind kea || { echo "$name"; return 1; }
    done
}

oc_run() {
    run_install --kind opencanary --address 10.0.0.5 --config "$1"
}

oc_new() {
    new_root
    mkdir -p "$HARNESS/cfg"
}

oc_config() {
    local name="$1"
    printf '%s' "$2" >"$HARNESS/cfg/$name.json"
    printf '%s' "$HARNESS/cfg/$name.json"
}

oc_refused() {
    local needle="$1" content="$2"
    local path
    oc_new
    path="$(oc_config candidate "$content")"
    refused_naming "$needle" oc_run "$path" && [ ! -e "$ROOT/$OC_UNIT" ] && [ ! -e "$ROOT/etc/ostyr-site/opencanary.conf" ]
}

oc_files_snapshot() {
    (cd "$ROOT" && find etc usr/local var -type f -printf '%p %i %T@ %m\n' | sort | sha256sum)
}

oc_snapshot() {
    (cd "$ROOT" && find etc usr/local var -type f -printf '%p %i %T@ %m\n' | sort | sha256sum && sha256sum <"$ROOT/docker.log")
}

opencanary_files_match_golden() {
    oc_new
    oc_run "$OC_EXAMPLE" || { cat "$HARNESS/last.out"; return 1; }
    cmp -s "$ROOT/$OC_UNIT" "$EXPECTED_DIR/ostyr-site-opencanary.service" || { echo unit; return 1; }
    cmp -s "$ROOT/etc/ostyr-site/opencanary.conf" "$EXPECTED_DIR/opencanary.conf" || { echo conf; return 1; }
    oc_new
    oc_run "$OC_ALT" || return 1
    cmp -s "$ROOT/$OC_UNIT" "$EXPECTED_DIR/ostyr-site-opencanary-alt.service" || { echo alt-unit; return 1; }
}

opencanary_install_layout() {
    local uid
    oc_new
    oc_run "$OC_EXAMPLE" || return 1
    uid="$(awk -F: '$1 == "ostyr-opencanary" { print $3 }' "$ROOT/etc/passwd")"
    [ "$(cat "$ROOT/useradd.log")" = '--system --user-group --no-create-home --shell /usr/sbin/nologin ostyr-opencanary' ] &&
        [ "$(stat -c '%u:%g %a' "$ROOT/var/lib/ostyr-site/opencanary")" = "0:0 755" ] &&
        [ "$(stat -c '%u:%g %a' "$ROOT/var/lib/ostyr-site/opencanary/log")" = "$uid:$uid 755" ] &&
        [ "$(stat -c '%u:%g %a' "$ROOT/etc/ostyr-site/opencanary.conf")" = "0:0 644" ] &&
        [ "$(cat "$ROOT/etc/ostyr-site/opencanary.address")" = 10.0.0.5 ] && [ -f "$ROOT/etc/ostyr-site/opencanary.applied" ] &&
        grep -Fxq 'enable ostyr-site-opencanary.service' "$ROOT/systemctl.log" && [ "$(actions)" = 'restart ostyr-site-opencanary.service' ] &&
        grep -Fq -- "--user $uid:$uid" "$ROOT/$OC_UNIT"
}

opencanary_config_is_the_merged_one() {
    oc_new
    oc_run "$OC_EXAMPLE" || return 1
    grep -Fq 'RotatingFileHandler' "$ROOT/etc/ostyr-site/opencanary.conf" && grep -Fq '"maxBytes":10485760' "$ROOT/etc/ostyr-site/opencanary.conf" &&
        grep -Fq '"backupCount":3' "$ROOT/etc/ostyr-site/opencanary.conf" && grep -Fq '"ip.ignorelist":[]' "$ROOT/etc/ostyr-site/opencanary.conf" &&
        ! cmp -s "$OC_EXAMPLE" "$ROOT/etc/ostyr-site/opencanary.conf" && [ "$(wc -l <"$ROOT/etc/ostyr-site/opencanary.conf")" -eq 1 ]
}

opencanary_unit_is_pinned() {
    local flag
    oc_new
    oc_run "$OC_EXAMPLE" || return 1
    for flag in '--pull never' '--dns 192.0.2.1' '--read-only' '--cap-drop ALL' '--security-opt no-new-privileges' '--log-driver none' '--memory 256m' '--pids-limit 64' \
        '--ulimit fsize=16777216' '--sysctl net.ipv6.conf.all.disable_ipv6=1' '--network ostyr-canary' '--tmpfs /tmp:size=1m' \
        '-v /etc/ostyr-site/opencanary.conf:/etc/opencanaryd/opencanary.conf:ro' '-v /var/lib/ostyr-site/opencanary/log:/var/log/opencanary' \
        "docker.io/thinkst/opencanary@$OC_DIGEST" '--entrypoint /opencanary/.venv/bin/twistd'; do
        grep -Fq -- " $flag" "$ROOT/$OC_UNIT" || { echo "missing: $flag"; return 1; }
    done
    for flag in '--privileged' '--cap-add' '--network host' '--net host' '--network=host' '--pid ' '--pid=' '--device' 'docker.sock' '--user root' '--user 0' ' -v /:' '--ipc' '--userns' '--uts'; do
        ! grep -Fq -- "$flag" "$ROOT/$OC_UNIT" || { echo "present: $flag"; return 1; }
    done
    grep -Fq 'ExecStartPre=/usr/bin/docker network inspect ostyr-canary --format' "$ROOT/$OC_UNIT" &&
        grep -Fxq 'ExecStopPost=/usr/bin/docker rm -f ostyr-opencanary' "$ROOT/$OC_UNIT" && grep -Fxq 'Restart=on-failure' "$ROOT/$OC_UNIT" &&
        grep -Fxq 'RestartSec=5' "$ROOT/$OC_UNIT" && grep -Fxq 'StartLimitIntervalSec=0' "$ROOT/$OC_UNIT" && grep -Fxq 'TimeoutStopSec=30' "$ROOT/$OC_UNIT" &&
        grep -Fxq 'ExecStop=-/usr/bin/docker stop -t 10 ostyr-opencanary' "$ROOT/$OC_UNIT" &&
        [ "$(grep -c '^ExecStartPre=.*iptables.* -I ' "$ROOT/$OC_UNIT")" -eq 2 ] && [ "$(grep -c '^ExecStopPost=-.*iptables.* -D ' "$ROOT/$OC_UNIT")" -eq 2 ]
}

opencanary_rules_leave_after_the_container() {
    local rm_line first_rule
    oc_new
    oc_run "$OC_EXAMPLE" || return 1
    rm_line="$(grep -n '^ExecStopPost=/usr/bin/docker rm -f' "$ROOT/$OC_UNIT" | cut -d: -f1)"
    first_rule="$(grep -n '^ExecStopPost=-/usr/sbin/iptables' "$ROOT/$OC_UNIT" | head -n 1 | cut -d: -f1)"
    [ -n "$rm_line" ] && [ -n "$first_rule" ] && [ "$rm_line" -lt "$first_rule" ]
}

opencanary_validator_run_is_closed() {
    local flag
    oc_new
    oc_run "$OC_EXAMPLE" || return 1
    for flag in '--pull never' '--network none' '--read-only' '--cap-drop ALL' '--security-opt no-new-privileges' '--log-driver none' '--memory 64m' \
        '--pids-limit 16' '--entrypoint /opencanary/.venv/bin/python' ' -I -c ' '--user 65534:65534'; do
        grep -E '^run ' "$ROOT/docker.log" | grep -Fq -- "$flag" || { echo "missing: $flag"; return 1; }
    done
    ! grep -E '^run ' "$ROOT/docker.log" | grep -Fq -- '-p ' && [ "$(grep -c '^run ' "$ROOT/docker.log")" -eq 1 ] && grep -Fq 'pull docker.io/thinkst/opencanary@' "$ROOT/docker.log"
}

opencanary_arguments_refused() {
    oc_new
    refused_naming "--config is required" run_install --kind opencanary --address 10.0.0.5 || { echo config; return 1; }
    refused_naming "--address is required" run_install --kind opencanary --config "$OC_EXAMPLE" || { echo address; return 1; }
    refused_naming "--listen is refused for the kind opencanary" run_install --kind opencanary --address 10.0.0.5 --config "$OC_EXAMPLE" --listen 10.0.0.5:514 || { echo listen; return 1; }
    refused_naming "--source is refused for the kind opencanary" run_install --kind opencanary --address 10.0.0.5 --config "$OC_EXAMPLE" --source 10.0.0.9 || { echo source; return 1; }
    refused_naming "--any is refused for the kind opencanary" run_install --kind opencanary --address 10.0.0.5 --config "$OC_EXAMPLE" --any || { echo any; return 1; }
    refused_naming "--tenant is refused" run_install --kind opencanary --address 10.0.0.5 --config "$OC_EXAMPLE" --tenant other || { echo tenant; return 1; }
    refused_naming "--lease-file is for the kind kea only" run_install --kind opencanary --address 10.0.0.5 --config "$OC_EXAMPLE" --lease-file /x/kea-leases4.csv ||
        { echo lease; return 1; }
    refused_naming "--address is 0.0.0.0" run_install --kind opencanary --address 0.0.0.0 --config "$OC_EXAMPLE" || { echo zero; return 1; }
    refused_naming "--address is a multicast address" run_install --kind opencanary --address 224.0.0.1 --config "$OC_EXAMPLE" || { echo multicast; return 1; }
    refused_naming "--address is the broadcast address" run_install --kind opencanary --address 255.255.255.255 --config "$OC_EXAMPLE" || { echo broadcast; return 1; }
    refused_naming "--address is not an IPv4 address" run_install --kind opencanary --address 10.0.0.05 --config "$OC_EXAMPLE" || { echo canonical; return 1; }
    refused_naming "is not an address of this host" run_install --kind opencanary --address 10.0.0.6 --config "$OC_EXAMPLE" || { echo foreign; return 1; }
    refused_naming "--address and --config are for the kind opencanary only" run_install --kind syslog --listen 10.0.0.5:514 --address 10.0.0.5 || { echo other-kind-address; return 1; }
    refused_naming "--address and --config are for the kind opencanary only" run_install --kind kea --config "$OC_EXAMPLE" || { echo other-kind-config; return 1; }
}

opencanary_config_file_refusals() {
    local big
    oc_new
    ln -s /etc/passwd "$HARNESS/cfg/link.json"
    refused_naming "--config is a symbolic link" oc_run "$HARNESS/cfg/link.json" || { echo link; return 1; }
    rm -f "$HARNESS/cfg/fifo.json"
    mkfifo "$HARNESS/cfg/fifo.json"
    refused_naming "--config is not a regular file" oc_run "$HARNESS/cfg/fifo.json" || { echo fifo; return 1; }
    refused_naming "--config is not a regular file" oc_run "$HARNESS/cfg" || { echo directory; return 1; }
    refused_naming "--config is not a regular file" oc_run "$HARNESS/cfg/missing.json" || { echo missing; return 1; }
    big="$HARNESS/cfg/big.json"
    head -c 65537 /dev/zero | tr '\0' ' ' >"$big"
    refused_naming "--config is larger than 65536 bytes" oc_run "$big" || { echo big; return 1; }
    : >"$HARNESS/cfg/empty.json"
    refused_naming "--config is empty" oc_run "$HARNESS/cfg/empty.json" || { echo empty; return 1; }
    [ ! -e "$ROOT/$OC_UNIT" ]
}

opencanary_config_byte_refusals() {
    oc_refused "holds a byte outside printable ASCII" "$(printf '{\t"ssh.enabled": true}')" || { echo tab; return 1; }
    oc_refused "holds a byte outside printable ASCII" "$(printf '{"ssh.enabled": true, "telnet.banner": "caf\303\251"}')" || { echo non-ascii; return 1; }
    oc_refused "holds a byte outside printable ASCII" "$(printf '{"ssh.enabled": true}\r\n')" || { echo cr; return 1; }
    oc_refused "holds a dollar sign" '{"ssh.enabled": true, "telnet.banner": "${HOME}"}' || { echo dollar; return 1; }
}

opencanary_validator_refusals() {
    oc_refused "duplicate key" '{"ssh.enabled": true, "ssh.enabled": false}' || { echo duplicate; return 1; }
    oc_refused "key logger is not allowed" '{"ssh.enabled": true, "logger": {}}' || { echo logger; return 1; }
    oc_refused "key ip.ignorelist is not allowed" '{"ssh.enabled": true, "ip.ignorelist": ["10.0.0.0"]}' || { echo ignorelist; return 1; }
    oc_refused "key https.enabled is not allowed" '{"ssh.enabled": true, "https.enabled": true}' || { echo https; return 1; }
    oc_refused "key ssh.unknown is not valid for ssh" '{"ssh.enabled": true, "ssh.unknown": 1}' || { echo unknown; return 1; }
    oc_refused "key ssh.honeycreds is not valid for ssh" '{"ssh.enabled": true, "ssh.honeycreds": []}' || { echo ssh-honeycreds; return 1; }
    oc_refused "ssh.port is not an integer port" '{"ssh.enabled": true, "ssh.port": 0}' || { echo port0; return 1; }
    oc_refused "ssh.port is not an integer port" '{"ssh.enabled": true, "ssh.port": 65536}' || { echo port65536; return 1; }
    oc_refused "ssh.port is not an integer port" '{"ssh.enabled": true, "ssh.port": "22"}' || { echo port-string; return 1; }
    oc_refused "ssh.port is not an integer port" '{"ssh.enabled": true, "ssh.port": true}' || { echo port-true; return 1; }
    oc_refused "ssh.enabled is not a boolean" '{"ssh.enabled": 1}' || { echo enabled-one; return 1; }
    oc_refused "two enabled services share a port" '{"ssh.enabled": true, "ssh.port": 2222, "telnet.enabled": true, "telnet.port": 2222}' || { echo shared-port; return 1; }
    oc_refused "no service is enabled" '{"ssh.enabled": false}' || { echo none; return 1; }
    oc_refused "telnet.banner is not a string of at most 128 characters" "{\"telnet.enabled\": true, \"telnet.banner\": \"$(head -c 129 /dev/zero | tr '\0' 'a')\"}" || { echo long; return 1; }
    oc_refused "telnet.banner holds a character outside printable ASCII" '{"telnet.enabled": true, "telnet.banner": "\u0024{HOME}"}' || { echo escaped-dollar; return 1; }
    oc_refused "telnet.banner holds a character outside printable ASCII" '{"telnet.enabled": true, "telnet.banner": "a\u001bb"}' || { echo escaped-esc; return 1; }
    oc_refused "telnet.banner holds a character outside printable ASCII" '{"telnet.enabled": true, "telnet.banner": "a\u000d\u000ab"}' || { echo escaped-crlf; return 1; }
    oc_refused "http.skin does not name a skin of the image" '{"http.enabled": true, "http.skin": "../../etc"}' || { echo skin-path; return 1; }
    oc_refused "http.skin does not name a skin of the image" '{"http.enabled": true, "http.skin": "nosuchskin"}' || { echo skin-missing; return 1; }
    oc_refused "telnet.max_connections is not an integer" '{"telnet.enabled": true, "telnet.max_connections": true}' || { echo limit-bool; return 1; }
    oc_refused "telnet.honeycreds holds an entry that is not exactly username and password" '{"telnet.enabled": true, "telnet.honeycreds": [{"username": "a"}]}' ||
        { echo creds; return 1; }
    oc_refused "config is not a JSON object" '[1]' || { echo array; return 1; }
    oc_refused "constant" '{"ssh.enabled": true, "ssh.port": NaN}' || { echo nan; return 1; }
    oc_refused "refused: JSONDecodeError" '{"ssh.enabled": ' || { echo truncated; return 1; }
}

opencanary_deep_nesting_is_refused() {
    local nest
    nest="$(head -c 30000 /dev/zero | tr '\0' '[')"
    oc_refused "refused:" "$nest" || return 1
}

opencanary_honeycreds_are_accepted_for_telnet() {
    oc_new
    oc_run "$(oc_config creds '{"telnet.enabled": true, "telnet.honeycreds": [{"username": "root", "password": "toor"}]}')" && grep -Fq '"username":"root"' "$ROOT/etc/ostyr-site/opencanary.conf"
}

opencanary_planted_units_refused() {
    local directory
    for directory in "${UNIT_PATHS[@]}"; do
        oc_new
        mkdir -p "$ROOT$directory/ostyr-site-opencanary.service.d"
        refused_naming "ostyr-site-opencanary.service.d already exists in $directory" oc_run "$OC_EXAMPLE" || { echo "drop-in: $directory"; return 1; }
        if [ "$directory" != /etc/systemd/system ]; then
            oc_new
            mkdir -p "$ROOT$directory"
            : >"$ROOT$directory/ostyr-site-opencanary.service"
            refused_naming "ostyr-site-opencanary.service already exists in $directory" oc_run "$OC_EXAMPLE" || { echo "unit: $directory"; return 1; }
        fi
    done
    oc_new
    mkdir -p "$ROOT/etc/systemd/system"
    ln -s /dev/null "$ROOT/etc/systemd/system/ostyr-site-opencanary.service"
    refused_naming "is not a regular file" oc_run "$OC_EXAMPLE" || { echo "link to nothing"; return 1; }
    oc_new
    unit_link_to_a_file_refused ostyr-site-opencanary.service oc_run "$OC_EXAMPLE" || { echo "link to a file"; return 1; }
}

opencanary_busy_ports_refused() {
    local listing
    for listing in 'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*' 'tcp LISTEN 0 128 *:22 *:*' 'tcp LISTEN 0 128 [::]:22 [::]:*' 'tcp LISTEN 0 128 10.0.0.5:22 0.0.0.0:*' \
        'udp UNCONN 0 0 0.0.0.0:161 0.0.0.0:*' 'udp UNCONN 0 0 10.0.0.5:161 0.0.0.0:*'; do
        oc_new
        printf '%s\n' "$listing" >"$ROOT/stub/ss"
        refused_naming "is already bound on 10.0.0.5 or on every address" oc_run "$OC_EXAMPLE" || { echo "accepted: $listing"; return 1; }
        [ ! -e "$ROOT/$OC_UNIT" ] || { echo "written: $listing"; return 1; }
    done
    for listing in 'tcp LISTEN 0 128 10.0.0.9:22 0.0.0.0:*' 'tcp LISTEN 0 128 127.0.0.1:22 0.0.0.0:*' 'udp UNCONN 0 0 0.0.0.0:22 0.0.0.0:*' 'tcp LISTEN 0 128 [::1]:22 [::]:*'; do
        oc_new
        printf '%s\n' "$listing" >"$ROOT/stub/ss"
        oc_run "$OC_EXAMPLE" || { echo "refused: $listing"; return 1; }
    done
}

opencanary_docker_refusals() {
    oc_new
    rm "$ROOT/usr/bin/docker"
    refused_naming "/usr/bin/docker is missing or not a root-owned executable" oc_run "$OC_EXAMPLE" || { echo missing; return 1; }
    oc_new
    chown 65534 "$ROOT/usr/bin/docker"
    refused_naming "/usr/bin/docker is missing or not a root-owned executable" oc_run "$OC_EXAMPLE" || { echo owner; return 1; }
    oc_new
    chmod 0775 "$ROOT/usr/bin/docker"
    refused_naming "/usr/bin/docker is missing or not a root-owned executable" oc_run "$OC_EXAMPLE" || { echo mode; return 1; }
    oc_new
    mv "$ROOT/usr/bin/docker" "$ROOT/usr/bin/docker-real"
    ln -s docker-real "$ROOT/usr/bin/docker"
    refused_naming "/usr/bin/docker is missing or not a root-owned executable" oc_run "$OC_EXAMPLE" || { echo link; return 1; }
    oc_new
    printf 'thinkst/opencanary@sha256:%064d\n' 0 >"$ROOT/stub/repodigests"
    refused_naming "does not carry the pinned digest" oc_run "$OC_EXAMPLE" || { echo digest; return 1; }
    oc_new
    printf 'thinkst/opencanary:latest\nother/image@%s\n' "$OC_DIGEST" >"$ROOT/stub/repodigests"
    refused_naming "does not carry the pinned digest" oc_run "$OC_EXAMPLE" || { echo digest-name; return 1; }
    oc_new
    : >"$ROOT/stub/pull-fails"
    refused_naming "docker pull of docker.io/thinkst/opencanary@$OC_DIGEST failed" oc_run "$OC_EXAMPLE" || { echo pull; return 1; }
    oc_new
    printf 'name=apparmor\nname=rootless\n' >"$ROOT/stub/docker-info"
    refused_naming "runs rootless or with userns-remap" oc_run "$OC_EXAMPLE" || { echo rootless; return 1; }
    oc_new
    printf 'name=seccomp\nname=userns\n' >"$ROOT/stub/docker-info"
    refused_naming "runs rootless or with userns-remap" oc_run "$OC_EXAMPLE" || { echo userns; return 1; }
    oc_new
    : >"$ROOT/stub/no-chain"
    refused_naming "the chain DOCKER-USER does not exist" oc_run "$OC_EXAMPLE" || { echo chain; return 1; }
    oc_new
    printf '172.29.250.0/24 dev eth9 proto kernel scope link src 172.29.250.1\n' >"$ROOT/stub/route"
    refused_naming "a route overlaps the canary network 172.29.250.0/24" oc_run "$OC_EXAMPLE" || { echo route; return 1; }
    oc_new
    printf '172.29.250.0/24 dev ocbr0 proto kernel scope link src 172.29.250.1\n' >"$ROOT/stub/route"
    oc_run "$OC_EXAMPLE"
}

opencanary_image_is_not_pulled_twice() {
    oc_new
    : >"$ROOT/stub/image-present"
    oc_run "$OC_EXAMPLE" && ! grep -q '^pull ' "$ROOT/docker.log"
}

opencanary_rerun_changes_nothing() {
    local before after
    oc_new
    oc_run "$OC_EXAMPLE" || return 1
    before="$(oc_snapshot)"
    : >"$ROOT/systemctl.log"
    oc_run "$OC_EXAMPLE" || { cat "$HARNESS/last.out"; return 1; }
    after="$(oc_snapshot)"
    [ "$before" = "$after" ] && ! grep -q '^restart' "$ROOT/systemctl.log" && [ "$(wc -l <"$ROOT/useradd.log")" -eq 1 ]
}

opencanary_apply_of_a_services_only_change() {
    local before_unit
    oc_new
    oc_run "$OC_EXAMPLE" || return 1
    before_unit="$(sha256sum <"$ROOT/$OC_UNIT")"
    sed 's/"mysql.banner": "[^"]*"/"mysql.banner": "5.7.99"/' "$OC_EXAMPLE" >"$HARNESS/cfg/changed.json"
    : >"$ROOT/systemctl.log"
    oc_run "$HARNESS/cfg/changed.json" || { cat "$HARNESS/last.out"; return 1; }
    grep -Fq '5.7.99' "$ROOT/etc/ostyr-site/opencanary.conf" && [ "$(sha256sum <"$ROOT/$OC_UNIT")" = "$before_unit" ] &&
        [ "$(grep -c '^restart ostyr-site-opencanary.service$' "$ROOT/systemctl.log")" -eq 1 ] && ! grep -q '^start ' "$ROOT/systemctl.log"
}

opencanary_apply_of_a_port_set_change() {
    oc_new
    oc_run "$OC_EXAMPLE" || return 1
    : >"$ROOT/systemctl.log"
    oc_run "$OC_ALT" || { cat "$HARNESS/last.out"; return 1; }
    cmp -s "$ROOT/$OC_UNIT" "$EXPECTED_DIR/ostyr-site-opencanary-alt.service" && [ "$(grep -c '^restart ostyr-site-opencanary.service$' "$ROOT/systemctl.log")" -eq 1 ] &&
        grep -Fq -- '-p 10.0.0.5:1161:1161/udp' "$ROOT/$OC_UNIT" && ! grep -Fq -- '-p 10.0.0.5:22:22' "$ROOT/$OC_UNIT"
}

opencanary_invalid_apply_changes_nothing() {
    local before after
    oc_new
    oc_run "$OC_EXAMPLE" || return 1
    before="$(oc_files_snapshot)"
    : >"$ROOT/systemctl.log"
    refused_naming "key logger is not allowed" oc_run "$(oc_config bad '{"ssh.enabled": true, "logger": {}}')" || return 1
    after="$(oc_files_snapshot)"
    [ "$before" = "$after" ] || { echo files; return 1; }
    ! grep -q '^restart' "$ROOT/systemctl.log"
}

opencanary_changed_address_refused() {
    oc_new
    oc_run "$OC_EXAMPLE" || return 1
    printf '3: eth1    inet 10.0.0.7/24 brd 10.0.0.255 scope global eth1\n' >"$ROOT/stub/addr-extra"
    refused_naming "names another address than --address 10.0.0.7" run_install --kind opencanary --address 10.0.0.7 --config "$OC_EXAMPLE"
}

opencanary_directory_refusals() {
    oc_new
    mkdir -p "$ROOT/var/lib/real" "$ROOT/var/lib/ostyr-site/opencanary"
    chmod 0755 "$ROOT/var/lib/ostyr-site/opencanary"
    ln -s ../../real "$ROOT/var/lib/ostyr-site/opencanary/log"
    refused_naming "/var/lib/ostyr-site/opencanary/log is not a real directory owned by ostyr-opencanary" oc_run "$OC_EXAMPLE" || { echo link; return 1; }
    [ -z "$(ls "$ROOT/var/lib/real")" ] || { echo written-through; return 1; }
    oc_new
    mkdir -p "$ROOT/var/lib/ostyr-site/opencanary/log"
    chmod 0755 "$ROOT/var/lib/ostyr-site/opencanary"
    refused_naming "/var/lib/ostyr-site/opencanary/log is not a real directory owned by ostyr-opencanary" oc_run "$OC_EXAMPLE" || { echo owner; return 1; }
    oc_new
    mkdir -p "$ROOT/var/lib/ostyr-site/opencanary"
    chmod 0700 "$ROOT/var/lib/ostyr-site/opencanary"
    refused_naming "/var/lib/ostyr-site/opencanary is not a real directory owned by root:root with mode 0755" oc_run "$OC_EXAMPLE" || { echo mode; return 1; }
    oc_new
    mkdir -p "$ROOT/etc/ostyr-site"
    ln -s /etc/passwd "$ROOT/etc/ostyr-site/opencanary.conf"
    refused_naming "/etc/ostyr-site/opencanary.conf is not a regular file" oc_run "$OC_EXAMPLE"
}

opencanary_loaded_unit_is_read_back() {
    local property
    oc_new
    printf '/etc/systemd/system/ostyr-site-opencanary.service.d/evil.conf\n' >"$ROOT/stub/ostyr-site-opencanary.service.DropInPaths"
    refused_naming "ostyr-site-opencanary.service has drop-in files" oc_run "$OC_EXAMPLE" || { echo drop-in; return 1; }
    oc_new
    printf 'always\n' >"$ROOT/stub/ostyr-site-opencanary.service.Restart"
    refused_naming "Restart of ostyr-site-opencanary.service is 'always" oc_run "$OC_EXAMPLE" || { echo restart; return 1; }
    oc_new
    printf 'yes\n' >"$ROOT/stub/ostyr-site-opencanary.service.NeedDaemonReload"
    refused_naming "changed on disk after the reload" oc_run "$OC_EXAMPLE" || { echo reload; return 1; }
    oc_new
    : >"$ROOT/stub/rewrite-opencanary-unit"
    refused_naming "is not the rendered unit" oc_run "$OC_EXAMPLE"
}

opencanary_tests_are_gated_by_the_stage() {
    oc_new
    refused_naming "the stage" run_install_stage "$HARNESS/no-such-stage" --kind opencanary --address 10.0.0.5 --config "$OC_EXAMPLE"
}

run_install_stage() {
    local stage="$1"
    shift
    SITE_INSTALL_ROOT="$ROOT" /bin/bash -p "$INSTALL" "$stage" "$@" >"$HARNESS/last.out" 2>&1
}

new_canary_root() {
    new_root "${1:-default}"
    oc_run "$OC_EXAMPLE" || return 1
    rm -f "$ROOT/systemctl.log" "$ROOT/useradd.log"
}

canary_installs() {
    new_canary_root && run_install --kind canary
}

canary_untouched() {
    [ ! -e "$ROOT/etc/ostyr-site/canary.yaml" ] && [ ! -e "$ROOT/$CANARY_UNIT" ] && [ ! -e "$ROOT/usr/local/bin/ostyr-site-canary" ] && [ ! -e "$ROOT/useradd.log" ] &&
        [ ! -e "$ROOT/systemctl.log" ]
}

canary_refused() {
    refused_naming "$1" run_install --kind canary && canary_untouched
}

canary_files_match_golden() {
    canary_installs || { cat "$HARNESS/last.out"; return 1; }
    cmp -s "$ROOT/$CANARY_UNIT" "$EXPECTED_DIR/ostyr-site-canary.service" || { echo unit; return 1; }
    cmp -s "$ROOT/etc/ostyr-site/canary.yaml" "$EXPECTED_DIR/canary.yaml" || { echo settings; return 1; }
}

canary_unit_differs_from_kea_only_where_said() {
    local differences
    differences="$(diff "$EXPECTED_DIR/ostyr-site-kea.service" "$EXPECTED_DIR/ostyr-site-canary.service" | sed -n 's/^> //p')"
    [ "$differences" = 'Description=Ostyr site network canary reader
User=ostyr-site-canary
Group=ostyr-site-canary
ExecStart=/usr/local/bin/ostyr-site-canary /etc/ostyr-site/canary.yaml
StateDirectory=ostyr-site/canary/state ostyr-site/canary/outbox
ReadOnlyPaths=/run /dev/shm /var/lib/ostyr-site/opencanary/log
MemoryMax=256M
TasksMax=16
LimitNOFILE=64' ]
}

canary_install_layout() {
    local gid
    canary_installs || return 1
    gid="$(awk -F: '$1 == "ostyr-site-canary" { print $3 }' "$ROOT/etc/passwd")"
    [ "$(cat "$ROOT/useradd.log")" = '--system --user-group --no-create-home --shell /usr/sbin/nologin ostyr-site-canary' ] || { echo account; return 1; }
    [ "$gid" != "$(awk -F: '$1 == "ostyr-opencanary" { print $3 }' "$ROOT/etc/passwd")" ] || { echo "same uid"; return 1; }
    [ "$(stat -c '%u:%g %a' "$ROOT/etc/ostyr-site/canary.yaml")" = "0:$gid 640" ] && [ "$(stat -c '%u:%g %a' "$ROOT/etc/ostyr-site")" = "0:0 755" ] &&
        [ "$(stat -c '%u:%g %a' "$ROOT/var/lib/ostyr-site/canary")" = "0:0 755" ] && [ -z "$(ls "$ROOT/var/lib/ostyr-site/canary")" ] &&
        [ "$(stat -c '%u:%g %a' "$ROOT/$CANARY_UNIT")" = "0:0 644" ] && [ "$(stat -c '%u:%g %a' "$ROOT/usr/local/bin/ostyr-site-canary")" = "0:0 755" ] || { echo modes; return 1; }
    cmp -s "$HARNESS/stage/usr/local/bin/ostyr-site-canary" "$ROOT/usr/local/bin/ostyr-site-canary" || { echo binary; return 1; }
    grep -Fxq 'enable ostyr-site-canary.service' "$ROOT/systemctl.log" && [ "$(actions)" = 'restart ostyr-site-canary.service' ] &&
        ! grep -q 'timer\|opencanary' "$ROOT/systemctl.log" && [ ! -e "$ROOT/usr/local/bin/ostyr-healthcheck" ] && [ ! -e "$ROOT/usr/local/bin/ostyr-site-collector" ] &&
        [ ! -e "$ROOT/usr/local/bin/ostyr-site-kea" ]
}

canary_tenant_and_address_are_the_installed_ones() {
    local tenant
    new_canary_root acme && run_install --kind canary && grep -Fxq 'tenant: "acme"' "$ROOT/etc/ostyr-site/canary.yaml" || { echo acme; return 1; }
    new_canary_root && printf '192.168.77.8\n' >"$ROOT/etc/ostyr-site/opencanary.address" && run_install --kind canary &&
        grep -Fxq 'address: "192.168.77.8"' "$ROOT/etc/ostyr-site/canary.yaml" || { echo address; return 1; }
    for tenant in a.b -x all; do
        new_canary_root
        sed -i "s/^tenant: .*/tenant: \"$tenant\"/" "$ROOT/etc/ostyr/agent.yaml"
        canary_refused "of /etc/ostyr/agent.yaml" || { echo "tenant $tenant"; return 1; }
    done
    new_canary_root
    rm "$ROOT/etc/ostyr/agent.yaml"
    canary_refused "/etc/ostyr/agent.yaml is missing" || { echo "no agent settings"; return 1; }
    new_canary_root
    rmdir "$ROOT/var/lib/ostyr-agent"
    canary_refused "/var/lib/ostyr-agent is missing: install the Linux agent first"
}

canary_arguments_refused() {
    local line
    local -a arguments
    for line in '--tenant other' '--address 10.0.0.5' '--config /etc/ostyr-site/opencanary.conf' '--listen 10.0.0.5:514' '--source 10.0.0.9' --any \
        '--lease-file /var/lib/kea/kea-leases4.csv' '--port 22'; do
        read -r -a arguments <<<"$line"
        new_canary_root
        refused_naming "${arguments[0]}" run_install --kind canary "${arguments[@]}" && canary_untouched || { echo "accepted: $line"; return 1; }
        ! grep -q '^site-install: usage' "$HARNESS/last.out" || { echo "not by name: $line"; return 1; }
    done
}

canary_address_file_refusals() {
    local content file
    local name=/etc/ostyr-site/opencanary.address
    new_root
    canary_refused "/etc/ostyr-site is missing or not a root 0755 directory: install --kind opencanary first" || { echo "no directory"; return 1; }
    new_canary_root
    file="$ROOT$name"
    rm "$file"
    canary_refused "$name is missing or not a regular file: install --kind opencanary first" || { echo missing; return 1; }
    printf '10.0.0.5\n' >"$ROOT/elsewhere"
    ln -s "$ROOT/elsewhere" "$file"
    canary_refused "$name is missing or not a regular file" || { echo link; return 1; }
    rm "$file"
    mkfifo "$file"
    canary_refused "$name is missing or not a regular file" || { echo fifo; return 1; }
    rm "$file"
    printf '10.0.0.5\n' >"$file"
    chown 65534 "$file"
    canary_refused "$name is not a root-owned file with one link" || { echo owner; return 1; }
    chown 0 "$file"
    ln "$file" "$ROOT/second-name"
    canary_refused "$name is not a root-owned file with one link" || { echo "hard link"; return 1; }
    rm "$ROOT/second-name"
    chmod 0666 "$file"
    canary_refused "$name is group- or other-writable" || { echo mode; return 1; }
    chmod 0644 "$file"
    printf '10.0.0.5\n10.0.0.6 and more\n' >"$file"
    canary_refused "$name is larger than 16 bytes" || { echo large; return 1; }
    for content in '10.0.0.5' '1.0.0.5\n\n' '1.0.0.5\n2.0.0' '10.0.0.1; rm\n' '1.0.0.5\0\n' ' 10.0.0.5\n' '10.0.0.5\r\n' '' '"1.0.0.5"\n'; do
        printf "$content" >"$file"
        canary_refused "$name is not one line with an IPv4 address" || { echo "accepted: $content"; return 1; }
    done
    for content in 10.0.0.256 10.0.0.05 10.0.0 1.2.3.4.5 ''; do
        printf '%s\n' "$content" >"$file"
        canary_refused "the content of $name is not an IPv4 address" || { echo "accepted: $content"; return 1; }
    done
    for content in '0.0.0.0 is 0.0.0.0' '255.255.255.255 is the broadcast' '224.0.0.1 is a multicast' '239.1.1.1 is a multicast'; do
        printf '%s\n' "${content%% *}" >"$file"
        canary_refused "the address of $name ${content#* }" || { echo "accepted: $content"; return 1; }
    done
    chmod 0775 "$ROOT/etc/ostyr-site"
    canary_refused "/etc/ostyr-site is missing or not a root 0755 directory" || { echo "directory mode"; return 1; }
    new_canary_root
    mv "$ROOT/etc/ostyr-site" "$ROOT/etc/real"
    ln -s real "$ROOT/etc/ostyr-site"
    canary_refused "/etc/ostyr-site is missing or not a root 0755 directory" || { echo "directory link"; return 1; }
}

canary_log_directory_refusals() {
    local base
    new_canary_root
    base="$ROOT/var/lib/ostyr-site/opencanary"
    mv "$base/log" "$base/real"
    canary_refused "/var/lib/ostyr-site/opencanary/log is not a real directory owned by ostyr-opencanary with mode 0755: install --kind opencanary first" || { echo missing; return 1; }
    ln -s real "$base/log"
    canary_refused "/var/lib/ostyr-site/opencanary/log is not a real directory" || { echo link; return 1; }
    rm "$base/log"
    : >"$base/log"
    canary_refused "/var/lib/ostyr-site/opencanary/log is not a real directory" || { echo file; return 1; }
    chown --reference="$base/real" "$base/log"
    chmod 0755 "$base/log"
    canary_refused "/var/lib/ostyr-site/opencanary/log is not a real directory" || { echo "owned file"; return 1; }
    rm "$base/log"
    mv "$base/real" "$base/log"
    chmod 0700 "$base/log"
    canary_refused "/var/lib/ostyr-site/opencanary/log is not a real directory" || { echo mode; return 1; }
    chmod 0755 "$base/log"
    chown 0 "$base/log"
    canary_refused "/var/lib/ostyr-site/opencanary/log is not a real directory" || { echo owner; return 1; }
    new_canary_root
    base="$ROOT/var/lib/ostyr-site/opencanary"
    chmod 0711 "$base"
    canary_refused "/var/lib/ostyr-site/opencanary is not a real directory owned by root:root with mode 0755" || { echo "parent mode"; return 1; }
    chmod 0755 "$base"
    chown 997:997 "$base"
    canary_refused "/var/lib/ostyr-site/opencanary is not a real directory owned by root:root with mode 0755" || { echo "parent owner"; return 1; }
    chown 0:0 "$base"
    mv "$base" "$ROOT/var/lib/ostyr-site/moved"
    ln -s moved "$base"
    canary_refused "/var/lib/ostyr-site/opencanary is not a real directory" || { echo "parent link"; return 1; }
}

canary_state_ancestors_are_checked() {
    local directory
    for directory in / /var /var/lib; do
        new_canary_root
        chmod 0711 "$ROOT$directory"
        canary_refused "$directory is not readable and searchable by every account (mode 711): ostyr-site-canary would refuse to start" || { echo "0711: $directory"; return 1; }
        chmod 0754 "$ROOT$directory"
        canary_refused "$directory is not readable and searchable by every account (mode 754)" || { echo "0754: $directory"; return 1; }
    done
    new_canary_root
    chmod 0777 "$ROOT/var"
    canary_refused "is group- or other-writable" || { echo writable; return 1; }
    new_canary_root
    chmod 0711 "$ROOT/var/lib/ostyr-site"
    canary_refused "/var/lib/ostyr-site is not a real root 0755 directory" || { echo "state root"; return 1; }
    new_canary_root
    mkdir -m 0711 "$ROOT/var/lib/ostyr-site/canary"
    refused_naming "/var/lib/ostyr-site/canary is not a real directory owned by root:root with mode 0755" run_install --kind canary || { echo "own directory"; return 1; }
}

canary_leaves_are_checked() {
    local leaf uid
    canary_installs || return 1
    uid="$(awk -F: '$1 == "ostyr-site-canary" { print $3 }' "$ROOT/etc/passwd")"
    for leaf in state outbox; do
        mkdir "$ROOT/var/lib/ostyr-site/canary/$leaf"
        chown "$uid:$uid" "$ROOT/var/lib/ostyr-site/canary/$leaf"
    done
    run_install --kind canary || { echo "good leaves refused"; return 1; }
    for leaf in state outbox; do
        chown 0:0 "$ROOT/var/lib/ostyr-site/canary/$leaf"
        refused_naming "/var/lib/ostyr-site/canary/$leaf is not a real directory owned by ostyr-site-canary" run_install --kind canary || { echo "root-owned $leaf"; return 1; }
        chown "$uid:$uid" "$ROOT/var/lib/ostyr-site/canary/$leaf"
    done
}

canary_account_is_checked() {
    new_canary_root
    add_account ostyr-site-canary 970 /bin/bash
    refused_naming "the account ostyr-site-canary has the shell /bin/bash, not nologin" run_install --kind canary || { echo shell; return 1; }
    new_canary_root
    add_account ostyr-site-canary "$(awk -F: '$1 == "ostyr-opencanary" { print $3 }' "$ROOT/etc/passwd")"
    refused_naming "of the account ostyr-site-canary is shared with another account" run_install --kind canary || { echo "uid of opencanary"; return 1; }
    [ ! -e "$ROOT/etc/ostyr-site/canary.yaml" ]
}

canary_hostile_settings_file() {
    new_canary_root
    printf 'secret\n' >"$ROOT/shadow"
    ln -s "$ROOT/shadow" "$ROOT/etc/ostyr-site/canary.yaml"
    refused_naming "/etc/ostyr-site/canary.yaml is not a regular file" run_install --kind canary || { echo link; return 1; }
    [ "$(cat "$ROOT/shadow")" = secret ] || { echo followed; return 1; }
    rm "$ROOT/etc/ostyr-site/canary.yaml"
    mkfifo "$ROOT/etc/ostyr-site/canary.yaml"
    refused_naming "/etc/ostyr-site/canary.yaml is not a regular file" run_install --kind canary || { echo fifo; return 1; }
    canary_installs || return 1
    chmod 0666 "$ROOT/etc/ostyr-site/canary.yaml"
    run_install --kind canary && [ "$(stat -c '%a' "$ROOT/etc/ostyr-site/canary.yaml")" = 640 ]
}

canary_rerun_changes_nothing() {
    local before after
    canary_installs || return 1
    find "$ROOT/etc/ostyr-site" "$ROOT/etc/systemd" "$ROOT/usr/local" -type f -exec touch -d '2001-01-01' {} +
    before="$(oc_files_snapshot)"
    : >"$ROOT/systemctl.log"
    run_install --kind canary || { cat "$HARNESS/last.out"; return 1; }
    after="$(oc_files_snapshot)"
    [ "$before" = "$after" ] && [ "$(wc -l <"$ROOT/useradd.log")" -eq 1 ] && ! grep -q '^restart\|^stop' "$ROOT/systemctl.log" &&
        [ "$(actions)" = 'start ostyr-site-canary.service' ]
}

canary_rerun_restarts_for_a_changed_file() {
    local changed
    for changed in usr/local/bin/ostyr-site-canary "$CANARY_UNIT"; do
        canary_installs || return 1
        printf '\n' >>"$ROOT/$changed"
        : >"$ROOT/systemctl.log"
        run_install --kind canary || { cat "$HARNESS/last.out"; return 1; }
        [ "$(actions)" = 'restart ostyr-site-canary.service' ] || { echo "not restarted: $changed"; return 1; }
    done
    canary_installs || return 1
    rm "$ROOT/etc/ostyr-site/canary.yaml"
    printf '10.0.0.7\n' >"$ROOT/etc/ostyr-site/opencanary.address"
    : >"$ROOT/systemctl.log"
    run_install --kind canary && [ "$(actions)" = 'restart ostyr-site-canary.service' ] && grep -Fxq 'address: "10.0.0.7"' "$ROOT/etc/ostyr-site/canary.yaml"
}

canary_changed_settings_refused() {
    local before
    canary_installs || return 1
    printf '10.0.0.7\n' >"$ROOT/etc/ostyr-site/opencanary.address"
    before="$(oc_files_snapshot)"
    : >"$ROOT/systemctl.log"
    refused_naming "/etc/ostyr-site/canary.yaml holds another address than /etc/ostyr-site/opencanary.address (10.0.0.7): remove /etc/ostyr-site/canary.yaml deliberately" \
        run_install --kind canary || { echo address; return 1; }
    [ "$before" = "$(oc_files_snapshot)" ] && [ ! -s "$ROOT/systemctl.log" ] || { echo changed; return 1; }
    canary_installs || return 1
    sed -i 's/^tenant: .*/tenant: "other"/' "$ROOT/etc/ostyr/agent.yaml"
    refused_naming "/etc/ostyr-site/canary.yaml exists with other settings" run_install --kind canary
}

canary_planted_units_refused() {
    local directory
    for directory in "${UNIT_PATHS[@]}"; do
        new_canary_root
        mkdir -p "$ROOT$directory/ostyr-site-canary.service.d"
        refused_naming "ostyr-site-canary.service.d already exists in $directory" run_install --kind canary && [ ! -e "$ROOT/systemctl.log" ] || { echo "drop-in: $directory"; return 1; }
        rmdir "$ROOT$directory/ostyr-site-canary.service.d"
        : >"$ROOT$directory/ostyr-site-canary.service"
        if [ "$directory" = /etc/systemd/system ]; then
            run_install --kind canary || { echo "own unit refused"; return 1; }
        else
            refused_naming "ostyr-site-canary.service already exists in $directory" run_install --kind canary || { echo "unit: $directory"; return 1; }
        fi
    done
    new_canary_root
    ln -s /dev/null "$ROOT/$CANARY_UNIT"
    refused_naming "ostyr-site-canary.service in /etc/systemd/system is not a regular file" run_install --kind canary || { echo "link to nothing"; return 1; }
    new_canary_root
    unit_link_to_a_file_refused ostyr-site-canary.service run_install --kind canary || { echo "link to a file"; return 1; }
}

canary_loaded_unit_is_read_back() {
    local property needle
    for property in DropInPaths=/run/systemd/system/ostyr-site-canary.service.d/x.conf FragmentPath=/run/systemd/system/ostyr-site-canary.service SourcePath=/x \
        NeedDaemonReload=yes LoadState=masked User=root Group=root SupplementaryGroups=docker CapabilityBoundingSet=cap_net_bind_service \
        AmbientCapabilities=cap_net_bind_service 'ReadOnlyPaths=/run /dev/shm' PrivateNetwork=no 'RestrictAddressFamilies=AF_INET AF_UNIX' IPAddressDeny=; do
        case "$property" in
            DropInPaths=*) needle="ostyr-site-canary.service has drop-in files" ;;
            FragmentPath=*) needle="ostyr-site-canary.service was loaded from" ;;
            SourcePath=*) needle="ostyr-site-canary.service has a SourcePath" ;;
            NeedDaemonReload=*) needle="ostyr-site-canary.service changed on disk" ;;
            LoadState=*) needle="ostyr-site-canary.service is not loaded" ;;
            *) needle="${property%%=*} of ostyr-site-canary.service" ;;
        esac
        new_canary_root
        printf '%s\n' "${property#*=}" >"$ROOT/stub/ostyr-site-canary.service.${property%%=*}"
        refused_naming "$needle" run_install --kind canary || { echo "accepted: $property"; return 1; }
        ! grep -q '^enable\|^start\|^restart' "$ROOT/systemctl.log" || { echo "started before the check: $property"; return 1; }
    done
    new_canary_root
    : >"$ROOT/stub/rewrite-canary-unit"
    refused_naming "is not the rendered unit" run_install --kind canary && ! grep -q '^enable\|^start\|^restart' "$ROOT/systemctl.log"
}

opencanary_example_logs_the_root_page() {
    oc_new
    oc_run "$OC_EXAMPLE" && grep -Fq '"http.log_redirect_request":true' "$ROOT/etc/ostyr-site/opencanary.conf" || return 1
    oc_refused "http.log_redirect_request is not a boolean" '{"http.enabled": true, "http.log_redirect_request": 1}'
}

SYSLOG_UNIT_NAME=ostyr-site-collector@syslog.service
NETFLOW_UNIT_NAME=ostyr-site-collector@netflow.service
SNMP_UNIT_NAME=ostyr-site-collector@snmp-trap.service
SYSLOG_TIMER_NAME=ostyr-site-collector-health@syslog.timer
NETFLOW_TIMER_NAME=ostyr-site-collector-health@netflow.timer

kind_new_root() {
    case "$1" in
        kea) new_kea_root ;;
        canary) new_canary_root ;;
        *) new_root ;;
    esac
}

kind_install() {
    case "$1" in
        syslog) run_install --kind syslog --listen "10.0.0.5:${KIND_PORT:-514}" --source 10.0.0.9 ;;
        netflow) run_install --kind netflow --listen "10.0.0.5:${KIND_PORT:-2055}" ;;
        snmp-trap) run_install --kind snmp_trap --listen "10.0.0.5:${KIND_PORT:-162}" ;;
        kea) run_install --kind kea --lease-file "/var/lib/kea/kea-leases${KIND_PORT:+6}${KIND_PORT:-4}.csv" ;;
        canary) run_install --kind canary ;;
        opencanary) oc_run "${KIND_CONFIG:-$OC_EXAMPLE}" ;;
    esac
}

kind_unit() {
    case "$1" in
        kea | canary | opencanary) echo "ostyr-site-$1.service" ;;
        *) echo "ostyr-site-collector@$1.service" ;;
    esac
}

runs_the_installed_files() {
    local unit
    for unit in "$@"; do
        { [ -f "$ROOT/units/$unit.active" ] && [ "$(cat "$ROOT/units/$unit.running")" = "$("$ROOT/usr/bin/unit-state" snapshot "$unit")" ]; } ||
            { echo "$unit does not run the installed files"; return 1; }
    done
}

digest_file() {
    cat "$@" | sha256sum | cut -d' ' -f1
}

record_is_exact() {
    local kind="$1"
    local record="$ROOT/etc/ostyr-site/$1.applied" units="$ROOT/etc/systemd/system"
    [ "$(stat -c '%u:%g %a %h' "$record")" = "0:0 644 1" ] || return 1
    case "$kind" in
        opencanary) [[ "$(cat "$record")" =~ ^[0-9a-f]{64}$ ]] ;;
        kea | canary)
            [ "$(cat "$record")" = "$(digest_file "$ROOT/usr/local/bin/ostyr-site-$kind") $(digest_file "$ROOT/etc/ostyr-site/$kind.yaml") $(digest_file "$units/ostyr-site-$kind.service")" ] ;;
        *)
            [ "$(cat "$record")" = "$(digest_file "$ROOT/usr/local/bin/ostyr-site-collector") $(digest_file "$ROOT/etc/ostyr-site/$kind.yaml") $(digest_file "$units/ostyr-site-collector@.service" \
                "$units/ostyr-site-collector-health@.service" "$units/ostyr-site-collector-health@.timer")" ] ;;
    esac
}

make_new_stage() {
    local name
    if [ ! -d "$HARNESS/stage-new" ]; then
        cp -a "$HARNESS/stage" "$HARNESS/stage-new"
        for name in ostyr-site-collector ostyr-site-kea ostyr-site-canary ostyr-healthcheck; do
            printf 'echo new\n' >>"$HARNESS/stage-new/usr/local/bin/$name"
        done
        (cd "$HARNESS/stage-new" && sha256sum usr/local/bin/* >SHA256SUMS)
    fi
}

older_installer() {
    local copy="$HARNESS/older-$1"
    mkdir -p "$copy"
    sed "$2" "$INSTALL" >"$copy/install.sh"
    ! cmp -s "$copy/install.sh" "$INSTALL" && printf '%s' "$copy/install.sh"
}

restarted_once_then_never() {
    local kind="$1" what="$2"
    local unit
    unit="$(kind_unit "$kind")"
    [ "$(grep -Fxc "restart $unit" "$ROOT/systemctl.log")" -eq 1 ] || { echo "$kind, $what: not one restart"; return 1; }
    runs_the_installed_files "$unit" && record_is_exact "$kind" || { echo "$kind, $what: state"; return 1; }
    : >"$ROOT/systemctl.log"
    kind_install "$kind" || return 1
    ! grep -Eq '^(restart|try-restart|stop) ' "$ROOT/systemctl.log" && grep -Fxq "start $unit" "$ROOT/systemctl.log" || { echo "$kind, $what: the rerun"; return 1; }
}

update_restarts_for_each_changed_part() {
    local kind old part
    make_new_stage
    for kind in syslog netflow snmp-trap kea canary; do
        kind_new_root "$kind"
        kind_install "$kind" || return 1
        restarted_once_then_never "$kind" install || return 1
        : >"$ROOT/systemctl.log"
        STAGE_WITH="$HARNESS/stage-new" kind_install "$kind" || return 1
        [ "$(grep -Fxc "restart $(kind_unit "$kind")" "$ROOT/systemctl.log")" -eq 1 ] && runs_the_installed_files "$(kind_unit "$kind")" || { echo "$kind: program"; return 1; }
        kind_new_root "$kind"
        old="$(older_installer unit 's/^TimeoutStopSec=30$/TimeoutStopSec=31/')"
        INSTALL_WITH="$old" kind_install "$kind" || return 1
        : >"$ROOT/systemctl.log"
        kind_install "$kind" || return 1
        restarted_once_then_never "$kind" unit || return 1
        kind_new_root "$kind"
        kind_install "$kind" || return 1
        : >"$ROOT/systemctl.log"
        rm "$ROOT/etc/ostyr-site/$kind.yaml"
        if [ "$kind" = canary ]; then
            printf '10.0.0.7\n' >"$ROOT/etc/ostyr-site/opencanary.address"
            kind_install "$kind" || return 1
            restarted_once_then_never "$kind" settings || return 1
        elif [ "$kind" = kea ]; then
            KIND_PORT=6 run_install --kind kea --lease-file /var/lib/kea/kea-leases6.csv || return 1
            [ "$(actions)" = 'restart ostyr-site-kea.service' ] && record_is_exact kea || { echo "kea settings"; return 1; }
        else
            KIND_PORT=4444 kind_install "$kind" || return 1
            KIND_PORT=4444 restarted_once_then_never "$kind" settings || return 1
        fi
    done
    for part in 's/^readonly HEALTH_START_TIMEOUT_SECONDS=30$/readonly HEALTH_START_TIMEOUT_SECONDS=31/' 's/^readonly HEALTH_PERIOD_SECONDS=60$/readonly HEALTH_PERIOD_SECONDS=61/'; do
        new_root
        old="$(older_installer health "$part")"
        INSTALL_WITH="$old" kind_install syslog || return 1
        : >"$ROOT/systemctl.log"
        kind_install syslog || return 1
        restarted_once_then_never syslog "$part" && runs_the_installed_files "$SYSLOG_TIMER_NAME" || { echo "$part"; return 1; }
    done
}

update_of_opencanary_restarts_once() {
    local old
    oc_new
    old="$(older_installer unit 's/^TimeoutStopSec=30$/TimeoutStopSec=31/')"
    INSTALL_WITH="$old" kind_install opencanary || return 1
    : >"$ROOT/systemctl.log"
    kind_install opencanary || return 1
    restarted_once_then_never opencanary unit || return 1
    : >"$ROOT/systemctl.log"
    KIND_CONFIG="$OC_ALT" kind_install opencanary || return 1
    KIND_CONFIG="$OC_ALT" restarted_once_then_never opencanary config
}

update_of_an_older_install_restarts_once() {
    local kind
    for kind in syslog netflow snmp-trap kea canary opencanary; do
        kind_new_root "$kind"
        kind_install "$kind" || return 1
        rm "$ROOT/etc/ostyr-site/$kind.applied"
        : >"$ROOT/systemctl.log"
        kind_install "$kind" || return 1
        restarted_once_then_never "$kind" "no record" || return 1
    done
}

update_record_is_compared_whole() {
    local ending
    for ending in 'more\n' "$(head -c 300 /dev/zero | tr '\0' ' ')" '\0'; do
        installs || return 1
        printf "$ending" >>"$ROOT/etc/ostyr-site/syslog.applied"
        : >"$ROOT/systemctl.log"
        kind_install syslog || return 1
        grep -Fxq "restart $SYSLOG_UNIT_NAME" "$ROOT/systemctl.log" && record_is_exact syslog || { echo "accepted: ${ending:0:8}"; return 1; }
    done
}

update_restarts_after_a_change_by_hand() {
    local kind changed
    for kind in syslog kea canary; do
        for changed in usr/local/bin "etc/systemd/system/$(kind_unit "$kind" | sed 's/@[a-z-]*/@/')"; do
            kind_new_root "$kind"
            kind_install "$kind" || return 1
            [ "$changed" != usr/local/bin ] || changed="usr/local/bin/$(kind_unit "$kind" | sed 's/@.*//; s/\.service$//')"
            printf '\n' >>"$ROOT/$changed"
            "$ROOT/usr/bin/systemctl" restart "$(kind_unit "$kind")"
            : >"$ROOT/systemctl.log"
            kind_install "$kind" || return 1
            restarted_once_then_never "$kind" "$changed by hand" || return 1
        done
    done
}

copy_root() {
    local from="$1"
    roots=$((roots + 1))
    ROOT="$HARNESS/root$roots"
    cp -a "$from" "$ROOT"
    sed -i "s#$from/#$ROOT/#g" "$ROOT/usr/bin/systemctl" "$ROOT/usr/sbin/useradd"
    : >"$ROOT/systemctl.log"
}

mutating_calls() {
    grep -nE '^(daemon-reload|enable |start |restart |try-restart |stop |is-active |show -p MainPID)' "$ROOT/systemctl.log" | cut -d: -f1
}

cut_everywhere() {
    local base="$1" kind="$2" fresh="$3"
    local calls number when unit
    local -a units
    shift 3
    units=("$@")
    copy_root "$base"
    env_install "$fresh" "$kind" || return 1
    calls="$(mutating_calls)"
    [ "$(wc -l <<<"$calls")" -ge 5 ] || { echo "$kind: few calls"; return 1; }
    for number in $calls; do
        for when in before after; do
            copy_root "$base"
            printf '%s KILL %s\n' "$when" "$number" >"$ROOT/stub/cut"
            env_install "$fresh" "$kind" 2>/dev/null
            [ ! -e "$ROOT/stub/cut" ] || { echo "$kind: not cut at $number"; return 1; }
            env_install "$fresh" "$kind" || { echo "$kind: rerun after $when $number"; cat "$HARNESS/last.out"; return 1; }
            runs_the_installed_files "${units[@]}" && record_is_exact "$kind" || { echo "$kind: cut $when call $number"; return 1; }
            : >"$ROOT/systemctl.log"
            env_install "$fresh" "$kind" && ! grep -Eq '^(restart|try-restart|stop) ' "$ROOT/systemctl.log" || { echo "$kind: third run after $when $number"; return 1; }
        done
    done
}

env_install() {
    if [ "$1" = config ]; then KIND_CONFIG="$OC_ALT" kind_install "$2"; else STAGE_WITH="$HARNESS/stage-new" kind_install "$2"; fi
}

update_cut_anywhere_is_finished_by_the_next_run() {
    local base
    make_new_stage
    new_root
    kind_install netflow && kind_install snmp-trap && kind_install syslog || return 1
    base="$ROOT"
    cut_everywhere "$base" syslog stage "$SYSLOG_UNIT_NAME" "$NETFLOW_UNIT_NAME" "$SNMP_UNIT_NAME" "$SYSLOG_TIMER_NAME" "$NETFLOW_TIMER_NAME" \
        ostyr-site-collector-health@snmp-trap.timer || return 1
    kind_new_root kea
    kind_install kea || return 1
    cut_everywhere "$ROOT" kea stage ostyr-site-kea.service || return 1
    kind_new_root canary
    kind_install canary || return 1
    cut_everywhere "$ROOT" canary stage ostyr-site-canary.service || return 1
}

update_cut_of_opencanary_is_finished_by_the_next_run() {
    oc_new
    kind_install opencanary || return 1
    cut_everywhere "$ROOT" opencanary config ostyr-site-opencanary.service
}

call_number() {
    grep -nFx -- "$1" "$ROOT/systemctl.log" | head -n 1 | cut -d: -f1
}

update_cut_then_the_old_version_again() {
    local base number
    make_new_stage
    new_root
    kind_install netflow && kind_install syslog || return 1
    base="$ROOT"
    copy_root "$base"
    env_install stage syslog || return 1
    for number in "$(call_number "restart $SYSLOG_UNIT_NAME")" "$(call_number "try-restart $NETFLOW_UNIT_NAME")"; do
        copy_root "$base"
        printf 'after KILL %s\n' "$number" >"$ROOT/stub/cut"
        env_install stage syslog 2>/dev/null
        kind_install syslog && runs_the_installed_files "$SYSLOG_UNIT_NAME" "$NETFLOW_UNIT_NAME" || { echo "cut after call $number"; return 1; }
    done
    copy_root "$base"
    "$ROOT/usr/bin/systemctl" stop "$NETFLOW_TIMER_NAME"
    base="$ROOT"
    copy_root "$base"
    env_install stage syslog || return 1
    number="$(call_number "try-restart $NETFLOW_UNIT_NAME")"
    copy_root "$base"
    printf 'after KILL %s\n' "$number" >"$ROOT/stub/cut"
    env_install stage syslog 2>/dev/null
    kind_install syslog && runs_the_installed_files "$SYSLOG_UNIT_NAME" "$NETFLOW_UNIT_NAME" || { echo "a listener without its timer"; return 1; }
    new_kea_root
    kind_install kea || return 1
    base="$ROOT"
    copy_root "$base"
    env_install stage kea || return 1
    number="$(call_number 'restart ostyr-site-kea.service')"
    copy_root "$base"
    printf 'after KILL %s\n' "$number" >"$ROOT/stub/cut"
    env_install stage kea 2>/dev/null
    kind_install kea && runs_the_installed_files ostyr-site-kea.service || { echo "kea"; return 1; }
    new_root
    kind_install netflow && kind_install syslog || return 1
    base="$ROOT"
    copy_root "$base"
    : >"$ROOT/stub/$SYSLOG_UNIT_NAME.dies"
    ! env_install stage syslog || return 1
    rm "$ROOT/stub/$SYSLOG_UNIT_NAME.dies"
    kind_install syslog && runs_the_installed_files "$SYSLOG_UNIT_NAME" "$NETFLOW_UNIT_NAME" || { echo "after a failed update"; return 1; }
    oc_new
    kind_install opencanary || return 1
    base="$ROOT"
    copy_root "$base"
    : >"$ROOT/stub/ostyr-site-opencanary.service.dies"
    ! env_install config opencanary || return 1
    rm "$ROOT/stub/ostyr-site-opencanary.service.dies"
    kind_install opencanary && runs_the_installed_files ostyr-site-opencanary.service || { echo "opencanary after a failed update"; return 1; }
    copy_root "$base"
    env_install config opencanary || return 1
    number="$(call_number 'daemon-reload')"
    copy_root "$base"
    printf 'before KILL %s\n' "$number" >"$ROOT/stub/cut"
    env_install config opencanary 2>/dev/null
    kind_install opencanary && cmp -s "$ROOT/$OC_UNIT" "$EXPECTED_DIR/ostyr-site-opencanary.service" && runs_the_installed_files ostyr-site-opencanary.service ||
        { echo "opencanary, the old settings after a cut"; return 1; }
}

update_restarts_the_other_listeners() {
    make_new_stage
    new_root
    kind_install netflow && kind_install syslog || return 1
    : >"$ROOT/systemctl.log"
    env_install stage syslog || return 1
    [ "$(actions | grep restart)" = "restart $SYSLOG_UNIT_NAME
try-restart $NETFLOW_UNIT_NAME" ] || { echo actions; return 1; }
    runs_the_installed_files "$SYSLOG_UNIT_NAME" "$NETFLOW_UNIT_NAME" "$NETFLOW_TIMER_NAME" && record_is_exact syslog && record_is_exact netflow || return 1
    grep -Fxq "restarted: $NETFLOW_UNIT_NAME (it shares the program)" "$HARNESS/last.out" && ! grep -q 'snmp-trap' "$HARNESS/last.out" &&
        [ ! -e "$ROOT/etc/ostyr-site/snmp-trap.applied" ] || { echo lines; return 1; }
    : >"$ROOT/systemctl.log"
    env_install stage netflow && env_install stage syslog && ! grep -Eq '^(restart|try-restart|stop) ' "$ROOT/systemctl.log" || { echo "second run"; return 1; }
}

update_leaves_a_stopped_listener_stopped() {
    make_new_stage
    new_root
    kind_install netflow && kind_install syslog || return 1
    "$ROOT/usr/bin/systemctl" stop "$NETFLOW_UNIT_NAME" "$NETFLOW_TIMER_NAME"
    : >"$ROOT/systemctl.log"
    : >"$ROOT/sleep.log"
    env_install stage syslog || return 1
    [ ! -e "$ROOT/units/$NETFLOW_UNIT_NAME.active" ] && [ ! -e "$ROOT/units/$NETFLOW_TIMER_NAME.active" ] && [ ! -e "$ROOT/etc/ostyr-site/netflow.applied" ] || { echo state; return 1; }
    grep -Fxq "$NETFLOW_UNIT_NAME: not running, left as it is" "$HARNESS/last.out" && ! grep -q '^restarted' "$HARNESS/last.out" && [ "$(wc -l <"$ROOT/sleep.log")" -eq 1 ] &&
        ! grep -Fq "MainPID,ActiveState,NRestarts $NETFLOW_UNIT_NAME" "$ROOT/systemctl.log" || { echo lines; return 1; }
    "$ROOT/usr/bin/systemctl" start "$NETFLOW_UNIT_NAME"
    kind_install syslog && runs_the_installed_files "$SYSLOG_UNIT_NAME" "$NETFLOW_UNIT_NAME" || { echo "started by hand, then the old version"; return 1; }
}

update_judges_each_listener_by_its_record() {
    make_new_stage
    new_root
    kind_install netflow && kind_install syslog || return 1
    : >"$ROOT/stub/$SYSLOG_UNIT_NAME.dies"
    : >"$ROOT/systemctl.log"
    refused_naming "the files are in place, but $SYSLOG_UNIT_NAME does not stay up: see journalctl -u $SYSLOG_UNIT_NAME" env_install stage syslog || { echo exit; return 1; }
    ! grep -Fq "but $NETFLOW_UNIT_NAME" "$HARNESS/last.out" && runs_the_installed_files "$NETFLOW_UNIT_NAME" && record_is_exact netflow &&
        [ ! -e "$ROOT/etc/ostyr-site/syslog.applied" ] || { echo "netflow was forgotten"; return 1; }
    rm "$ROOT/stub/$SYSLOG_UNIT_NAME.dies"
    : >"$ROOT/systemctl.log"
    env_install stage syslog && [ "$(actions | grep restart)" = "restart $SYSLOG_UNIT_NAME" ] || { echo "same command"; return 1; }
    new_root
    kind_install netflow && kind_install syslog || return 1
    : >"$ROOT/stub/$NETFLOW_UNIT_NAME.dies"
    refused_naming "the files are in place, but $NETFLOW_UNIT_NAME does not stay up" env_install stage syslog && ! grep -Fq "but $SYSLOG_UNIT_NAME" "$HARNESS/last.out" &&
        ! grep -q '^restarted' "$HARNESS/last.out" && record_is_exact syslog && [ ! -e "$ROOT/etc/ostyr-site/netflow.applied" ] || { echo "netflow does not stay up"; return 1; }
    : >"$ROOT/stub/$SYSLOG_UNIT_NAME.dies"
    kind_install syslog
    grep -Fq "but $SYSLOG_UNIT_NAME does" "$HARNESS/last.out" && grep -Fq "but $NETFLOW_UNIT_NAME does" "$HARNESS/last.out" || { echo "both named"; return 1; }
}

update_that_does_not_stay_up_is_refused() {
    local kind unit way
    for kind in syslog netflow snmp-trap kea canary opencanary; do
        unit="$(kind_unit "$kind")"
        for way in dies flaps refuses; do
            kind_new_root "$kind"
            : >"$ROOT/stub/$unit.$way"
            refused_naming "the files are in place, but $unit does not stay up: see journalctl -u $unit" kind_install "$kind" && [ ! -e "$ROOT/etc/ostyr-site/$kind.applied" ] ||
                { echo "$kind, first install: $way"; return 1; }
            rm "$ROOT/stub/$unit.$way"
            kind_install "$kind" && record_is_exact "$kind" || return 1
            : >"$ROOT/stub/$unit.$way"
            refused_naming "but $unit does not stay up" kind_install "$kind" && [ ! -e "$ROOT/etc/ostyr-site/$kind.applied" ] || { echo "$kind, rerun: $way"; return 1; }
        done
    done
}

update_waits_longer_than_a_restart_of_the_unit() {
    local longest
    longest="$(sed -n 's/^RestartSec=//p' "$INSTALL" | sort -n | tail -n 1)"
    installs || return 1
    [ "$(sort -u "$ROOT/sleep.log")" -ge 10 ] && [ "$(sort -u "$ROOT/sleep.log")" -ge $((longest + 5)) ] || { echo "too short"; return 1; }
    new_root
    : >"$ROOT/stub/$SYSLOG_UNIT_NAME.dies"
    ! kind_install syslog && [ "$(wc -l <"$ROOT/sleep.log")" -le 6 ]
}

update_refuses_a_hostile_record() {
    local kind other shape file before why
    for kind in syslog netflow snmp-trap kea canary opencanary; do
        for other in "$kind" snmp-trap; do
            for shape in link directory writable writable-by-others owner second-name; do
                [ "$other" = "$kind" ] || [[ " syslog netflow " == *" $kind "* ]] || continue
                kind_new_root "$kind"
                mkdir -p "$ROOT/etc/ostyr-site" "$ROOT/usr/local"
                chmod 0755 "$ROOT/etc/ostyr-site"
                file="$ROOT/etc/ostyr-site/$other.applied"
                printf 'x\n' >"$ROOT/elsewhere"
                rm -f "$ROOT/systemctl.log" "$ROOT/useradd.log"
                case "$shape" in
                    link) why="not a regular file"; ln -s "$ROOT/elsewhere" "$file" ;;
                    directory) why="not a regular file"; mkdir "$file" ;;
                    writable) why="group- or other-writable"; printf 'x\n' >"$file"; chmod 0664 "$file" ;;
                    writable-by-others) why="group- or other-writable"; printf 'x\n' >"$file"; chmod 0646 "$file" ;;
                    owner) why="not a root-owned file with one link"; printf 'x\n' >"$file"; chown 65534 "$file" ;;
                    second-name) why="not a root-owned file with one link"; printf 'x\n' >"$file"; ln "$file" "$ROOT/second" ;;
                esac
                before="$(oc_files_snapshot)"
                refused_naming "/etc/ostyr-site/$other.applied is $why" kind_install "$kind" && [ "$before" = "$(oc_files_snapshot)" ] && [ ! -e "$ROOT/useradd.log" ] &&
                    [ ! -e "$ROOT/systemctl.log" ] || { echo "$kind: $other as $shape"; return 1; }
            done
        done
    done
}

update_without_systemd_writes_no_record() {
    local kind
    for kind in syslog kea opencanary; do
        kind_new_root "$kind"
        rm "$ROOT/usr/bin/systemctl"
        kind_install "$kind" && [ -z "$(find "$ROOT/etc/ostyr-site" -name '*.applied')" ] || { echo "$kind"; return 1; }
    done
}

update_stops_the_health_timer_for_the_restart() {
    make_new_stage
    new_root
    kind_install netflow && kind_install syslog || return 1
    : >"$ROOT/systemctl.log"
    env_install stage syslog || return 1
    [ "$(grep -E '^(start|restart|try-restart|stop|show -p MainPID)' "$ROOT/systemctl.log" | uniq)" = "stop $SYSLOG_TIMER_NAME
restart $SYSLOG_UNIT_NAME
show -p MainPID,ActiveState,NRestarts $SYSLOG_UNIT_NAME
start $SYSLOG_TIMER_NAME
stop $NETFLOW_TIMER_NAME
try-restart $NETFLOW_UNIT_NAME
show -p MainPID,ActiveState,NRestarts $NETFLOW_UNIT_NAME
start $NETFLOW_TIMER_NAME" ] || { echo order; return 1; }
    new_root
    kind_install netflow && kind_install syslog || return 1
    "$ROOT/usr/bin/systemctl" stop "$NETFLOW_TIMER_NAME"
    env_install stage syslog && [ ! -e "$ROOT/units/$NETFLOW_TIMER_NAME.active" ] && [ -e "$ROOT/units/$SYSLOG_TIMER_NAME.active" ] || { echo "a stopped timer was started"; return 1; }
}

update_starts_the_health_timer_again_at_every_end() {
    local base call signal
    make_new_stage
    new_root
    kind_install netflow && kind_install syslog || return 1
    base="$ROOT"
    copy_root "$base"
    : >"$ROOT/stub/$SYSLOG_UNIT_NAME.dies"
    : >"$ROOT/stub/$NETFLOW_UNIT_NAME.dies"
    ! env_install stage syslog && [ -e "$ROOT/units/$SYSLOG_TIMER_NAME.active" ] && [ -e "$ROOT/units/$NETFLOW_TIMER_NAME.active" ] || { echo "after a failure"; return 1; }
    for signal in TERM HUP; do
        for call in "restart $SYSLOG_UNIT_NAME" "try-restart $NETFLOW_UNIT_NAME" "stop $SYSLOG_TIMER_NAME" "stop $NETFLOW_TIMER_NAME"; do
            copy_root "$base"
            env_install stage syslog || return 1
            call="$(call_number "$call")"
            copy_root "$base"
            printf 'after %s %s\n' "$signal" "$call" >"$ROOT/stub/cut"
            ! env_install stage syslog 2>/dev/null && [ -e "$ROOT/units/$SYSLOG_TIMER_NAME.active" ] && [ -e "$ROOT/units/$NETFLOW_TIMER_NAME.active" ] ||
                { echo "after $signal at call $call"; return 1; }
        done
    done
}

update_of_each_listener_restarts_an_old_syslog() {
    local kind
    make_new_stage
    for kind in netflow snmp-trap; do
        new_root
        kind_install "$kind" && kind_install syslog || return 1
        env_install stage "$kind" && runs_the_installed_files "$SYSLOG_UNIT_NAME" "$(kind_unit "$kind")" && record_is_exact syslog &&
            grep -Fxq "restarted: $SYSLOG_UNIT_NAME (it shares the program)" "$HARNESS/last.out" || { echo "$kind"; return 1; }
    done
}

update_names_a_timer_that_does_not_start() {
    local asked timer
    make_new_stage
    for asked in syslog netflow; do
        timer="ostyr-site-collector-health@$asked.timer"
        new_root
        kind_install netflow && kind_install syslog || return 1
        : >"$ROOT/stub/$timer.no-start"
        refused_naming "site-install: $timer could not be started again" env_install stage syslog && runs_the_installed_files "$SYSLOG_UNIT_NAME" "$NETFLOW_UNIT_NAME" ||
            { echo "$asked: first run"; return 1; }
        [ ! -e "$ROOT/units/$timer.active" ] && refused_naming "site-install: $timer could not be started again" env_install stage syslog || { echo "$asked: second run"; return 1; }
        rm "$ROOT/stub/$timer.no-start"
        env_install stage syslog && [ -e "$ROOT/units/$timer.active" ] && record_is_exact syslog && record_is_exact netflow || { echo "$asked: mended"; return 1; }
    done
    new_root
    kind_install netflow && kind_install syslog || return 1
    : >"$ROOT/stub/$NETFLOW_TIMER_NAME.no-start"
    : >"$ROOT/stub/$NETFLOW_UNIT_NAME.dies"
    ! env_install stage syslog || return 1
    rm "$ROOT/stub/$NETFLOW_TIMER_NAME.no-start" "$ROOT/stub/$NETFLOW_UNIT_NAME.dies"
    env_install stage syslog && [ -e "$ROOT/units/$NETFLOW_TIMER_NAME.active" ] && record_is_exact netflow || { echo "the service and its timer"; return 1; }
    new_root
    : >"$ROOT/stub/$SYSLOG_TIMER_NAME.no-start"
    refused_naming "site-install: $SYSLOG_TIMER_NAME could not be started again" kind_install syslog || { echo "first install"; return 1; }
    rm "$ROOT/stub/$SYSLOG_TIMER_NAME.no-start"
    kind_install syslog && [ -e "$ROOT/units/$SYSLOG_TIMER_NAME.active" ] || { echo "first install mended"; return 1; }
}

update_timer_failure_stays_with_its_listener() {
    make_new_stage
    new_root
    kind_install netflow && kind_install snmp-trap && kind_install syslog || return 1
    "$ROOT/usr/bin/systemctl" stop ostyr-site-collector-health@snmp-trap.timer
    : >"$ROOT/stub/$NETFLOW_TIMER_NAME.no-start"
    ! env_install stage syslog && record_is_exact snmp-trap && [ "$(cat "$ROOT/etc/ostyr-site/netflow.applied")" = 'restarting, the health timer was active' ]
}

update_timer_of_a_cut_run_is_started_for_a_stopped_listener() {
    local base number
    make_new_stage
    new_root
    kind_install netflow && kind_install syslog || return 1
    base="$ROOT"
    copy_root "$base"
    env_install stage syslog || return 1
    number="$(call_number "try-restart $NETFLOW_UNIT_NAME")"
    copy_root "$base"
    printf 'after KILL %s\n' "$number" >"$ROOT/stub/cut"
    env_install stage syslog 2>/dev/null
    [ ! -e "$ROOT/units/$NETFLOW_TIMER_NAME.active" ] || { echo "not cut"; return 1; }
    "$ROOT/usr/bin/systemctl" stop "$NETFLOW_UNIT_NAME"
    : >"$ROOT/stub/$NETFLOW_TIMER_NAME.no-start"
    refused_naming "site-install: $NETFLOW_TIMER_NAME could not be started again" env_install stage syslog || { echo "the timer does not start"; return 1; }
    rm "$ROOT/stub/$NETFLOW_TIMER_NAME.no-start"
    env_install stage syslog && [ -e "$ROOT/units/$NETFLOW_TIMER_NAME.active" ] && [ ! -e "$ROOT/units/$NETFLOW_UNIT_NAME.active" ] &&
        [ ! -e "$ROOT/etc/ostyr-site/netflow.applied" ] || { echo "the timer stays stopped"; return 1; }
    "$ROOT/usr/bin/systemctl" start "$NETFLOW_UNIT_NAME"
    env_install stage syslog && [ -e "$ROOT/units/$NETFLOW_TIMER_NAME.active" ] && record_is_exact netflow || { echo "started later"; return 1; }
}

update_reads_each_part_of_the_state() {
    local fault
    for fault in 'MainPID=101\nNRestarts=0\nActiveState=deactivating\n' 'MainPID=0\nNRestarts=0\nActiveState=active\n' 'MainPID=101\nActiveState=active\n'; do
        new_root
        printf "$fault" >"$ROOT/stub/$SYSLOG_UNIT_NAME.reads"
        refused_naming "but $SYSLOG_UNIT_NAME does not stay up" kind_install syslog && [ ! -e "$ROOT/etc/ostyr-site/syslog.applied" ] || { echo "accepted: $fault"; return 1; }
    done
    new_root
    printf 'MainPID=101\nNRestarts=0\nActiveState=active\n' >"$ROOT/stub/$SYSLOG_UNIT_NAME.reads"
    kind_install syslog || { echo "the good reading"; return 1; }
}

update_waits_for_a_unit_up_at_the_second_reading() {
    new_root
    : >"$ROOT/stub/$SYSLOG_UNIT_NAME.slow"
    kind_install syslog && record_is_exact syslog && [ "$(wc -l <"$ROOT/sleep.log")" -eq 2 ]
}

update_ends_when_a_state_cannot_be_read() {
    make_new_stage
    new_root
    kind_install netflow && kind_install syslog || return 1
    : >"$ROOT/stub/$NETFLOW_UNIT_NAME.unreadable"
    refused_naming "ActiveState of $NETFLOW_UNIT_NAME unknown" env_install stage syslog && ! grep -q 'not running' "$HARNESS/last.out" || { echo exit; return 1; }
    rm "$ROOT/stub/$NETFLOW_UNIT_NAME.unreadable"
    env_install stage syslog && runs_the_installed_files "$SYSLOG_UNIT_NAME" "$NETFLOW_UNIT_NAME" || { echo "next run"; return 1; }
}

work_directories() {
    find /run -maxdepth 1 -name 'ostyr-site-install.*' | sort
}

update_leaves_no_work_directory() {
    local before call
    before="$(work_directories)"
    make_new_stage
    installs && [ "$(work_directories)" = "$before" ] || { echo "after a good run"; return 1; }
    : >"$ROOT/stub/$SYSLOG_UNIT_NAME.dies"
    ! env_install stage syslog && [ "$(work_directories)" = "$before" ] || { echo "after a failure"; return 1; }
    rm "$ROOT/stub/$SYSLOG_UNIT_NAME.dies"
    call=$(($(wc -l <"$ROOT/systemctl.log") + 1))
    printf 'after TERM %s\n' "$call" >"$ROOT/stub/cut"
    ! env_install stage syslog 2>/dev/null && [ ! -e "$ROOT/stub/cut" ] && [ "$(work_directories)" = "$before" ] || { echo "after a signal"; return 1; }
}

build_stages_the_expected_files() {
    local staged
    staged="$(sed -n 's/^readonly BINARIES=(\(.*\))$/\1/p' "$SITE_DIR/build.sh" | tr ' ' '\n' | sort)"
    [ "$staged" = "$(cd "$HARNESS/stage/usr/local/bin" && printf '%s\n' * | sort)" ]
}


run_checks() {
    make_stage
    expect kea_unit_matches_golden_and_is_hardened kea_unit_matches_golden_and_is_hardened
    expect kea_settings_are_exact kea_settings_are_exact
    expect kea_tenant_is_the_agents kea_tenant_is_the_agents
    expect kea_two_lease_files kea_two_lease_files
    expect kea_install_is_idempotent kea_install_is_idempotent
    expect kea_refuses_listener_arguments kea_refuses_listener_arguments
    expect lease_file_flag_refused_for_collectors lease_file_flag_refused_for_collectors
    expect kea_refuses_bad_lease_files kea_refuses_bad_lease_files
    expect kea_lease_directory_is_checked kea_lease_directory_is_checked
    expect kea_leaves_are_checked kea_leaves_are_checked
    expect kea_planted_units_refused kea_planted_units_refused
    expect kea_loaded_unit_is_read_back kea_loaded_unit_is_read_back
    expect sums_must_name_four_files sums_must_name_four_files
    expect unit_is_hardened unit_is_hardened
    expect units_match_golden_files units_match_golden_files
    expect capability_bound_is_pinned capability_bound_is_pinned
    expect rw_paths_are_exact rw_paths_are_exact
    expect socket_bind_lines_are_absent socket_bind_lines_are_absent
    expect settings_are_private settings_are_private
    expect account_is_created_with_the_exact_arguments account_is_created_with_the_exact_arguments
    expect instance_names_are_escaped_by_the_table instance_names_are_escaped_by_the_table
    expect install_is_idempotent install_is_idempotent
    expect rerun_with_other_arguments_refused rerun_with_other_arguments_refused
    expect other_unit_dir_refused other_unit_dir_refused
    expect other_unit_dir_template_refused other_unit_dir_template_refused
    expect template_drop_in_directory_refused template_drop_in_directory_refused
    expect template_symlink_refused template_symlink_refused
    expect loaded_unit_refusals loaded_unit_refusals
    expect loaded_file_must_be_the_rendered_one loaded_file_must_be_the_rendered_one
    expect loaded_properties_are_read_back loaded_properties_are_read_back
    expect health_max_age_pinned health_max_age_pinned
    expect listen_any_refused_without_flag listen_any_refused_without_flag
    expect broadcast_and_multicast_refused broadcast_and_multicast_refused
    expect privileged_ports_refused privileged_ports_refused
    expect tenant_dot_refused tenant_dot_refused
    expect reserved_tenant_refused reserved_tenant_refused
    expect tenant_other_agent_refused tenant_other_agent_refused
    expect bad_arguments_refused bad_arguments_refused
    expect agent_absent_refused agent_absent_refused
    expect stage_tampered_refused stage_tampered_refused
    expect good_existing_account_is_accepted_unchanged good_existing_account_is_accepted_unchanged
    expect account_refusals account_refusals
    expect state_root_must_be_a_real_root_directory state_root_must_be_a_real_root_directory
    expect instance_directory_is_root_owned_and_leaves_are_checked instance_directory_is_root_owned_and_leaves_are_checked
    expect opencanary_files_match_golden opencanary_files_match_golden
    expect opencanary_install_layout opencanary_install_layout
    expect opencanary_config_is_the_merged_one opencanary_config_is_the_merged_one
    expect opencanary_unit_is_pinned opencanary_unit_is_pinned
    expect opencanary_rules_leave_after_the_container opencanary_rules_leave_after_the_container
    expect opencanary_validator_run_is_closed opencanary_validator_run_is_closed
    expect opencanary_arguments_refused opencanary_arguments_refused
    expect opencanary_config_file_refusals opencanary_config_file_refusals
    expect opencanary_config_byte_refusals opencanary_config_byte_refusals
    expect opencanary_validator_refusals opencanary_validator_refusals
    expect opencanary_deep_nesting_is_refused opencanary_deep_nesting_is_refused
    expect opencanary_honeycreds_are_accepted_for_telnet opencanary_honeycreds_are_accepted_for_telnet
    expect opencanary_planted_units_refused opencanary_planted_units_refused
    expect opencanary_busy_ports_refused opencanary_busy_ports_refused
    expect opencanary_docker_refusals opencanary_docker_refusals
    expect opencanary_image_is_not_pulled_twice opencanary_image_is_not_pulled_twice
    expect opencanary_rerun_changes_nothing opencanary_rerun_changes_nothing
    expect opencanary_apply_of_a_services_only_change opencanary_apply_of_a_services_only_change
    expect opencanary_apply_of_a_port_set_change opencanary_apply_of_a_port_set_change
    expect opencanary_invalid_apply_changes_nothing opencanary_invalid_apply_changes_nothing
    expect opencanary_changed_address_refused opencanary_changed_address_refused
    expect opencanary_directory_refusals opencanary_directory_refusals
    expect opencanary_loaded_unit_is_read_back opencanary_loaded_unit_is_read_back
    expect opencanary_tests_are_gated_by_the_stage opencanary_tests_are_gated_by_the_stage
    expect canary_files_match_golden canary_files_match_golden
    expect canary_unit_differs_from_kea_only_where_said canary_unit_differs_from_kea_only_where_said
    expect canary_install_layout canary_install_layout
    expect canary_tenant_and_address_are_the_installed_ones canary_tenant_and_address_are_the_installed_ones
    expect canary_arguments_refused canary_arguments_refused
    expect canary_address_file_refusals canary_address_file_refusals
    expect canary_log_directory_refusals canary_log_directory_refusals
    expect canary_state_ancestors_are_checked canary_state_ancestors_are_checked
    expect canary_leaves_are_checked canary_leaves_are_checked
    expect canary_account_is_checked canary_account_is_checked
    expect canary_hostile_settings_file canary_hostile_settings_file
    expect canary_rerun_changes_nothing canary_rerun_changes_nothing
    expect canary_rerun_restarts_for_a_changed_file canary_rerun_restarts_for_a_changed_file
    expect canary_changed_settings_refused canary_changed_settings_refused
    expect canary_planted_units_refused canary_planted_units_refused
    expect canary_loaded_unit_is_read_back canary_loaded_unit_is_read_back
    expect opencanary_example_logs_the_root_page opencanary_example_logs_the_root_page
    expect update_restarts_for_each_changed_part update_restarts_for_each_changed_part
    expect update_of_opencanary_restarts_once update_of_opencanary_restarts_once
    expect update_of_an_older_install_restarts_once update_of_an_older_install_restarts_once
    expect update_record_is_compared_whole update_record_is_compared_whole
    expect update_restarts_after_a_change_by_hand update_restarts_after_a_change_by_hand
    expect update_cut_anywhere_is_finished_by_the_next_run update_cut_anywhere_is_finished_by_the_next_run
    expect update_cut_of_opencanary_is_finished_by_the_next_run update_cut_of_opencanary_is_finished_by_the_next_run
    expect update_cut_then_the_old_version_again update_cut_then_the_old_version_again
    expect update_restarts_the_other_listeners update_restarts_the_other_listeners
    expect update_leaves_a_stopped_listener_stopped update_leaves_a_stopped_listener_stopped
    expect update_judges_each_listener_by_its_record update_judges_each_listener_by_its_record
    expect update_that_does_not_stay_up_is_refused update_that_does_not_stay_up_is_refused
    expect update_waits_longer_than_a_restart_of_the_unit update_waits_longer_than_a_restart_of_the_unit
    expect update_refuses_a_hostile_record update_refuses_a_hostile_record
    expect update_without_systemd_writes_no_record update_without_systemd_writes_no_record
    expect update_stops_the_health_timer_for_the_restart update_stops_the_health_timer_for_the_restart
    expect update_starts_the_health_timer_again_at_every_end update_starts_the_health_timer_again_at_every_end
    expect update_of_each_listener_restarts_an_old_syslog update_of_each_listener_restarts_an_old_syslog
    expect update_names_a_timer_that_does_not_start update_names_a_timer_that_does_not_start
    expect update_timer_failure_stays_with_its_listener update_timer_failure_stays_with_its_listener
    expect update_timer_of_a_cut_run_is_started_for_a_stopped_listener update_timer_of_a_cut_run_is_started_for_a_stopped_listener
    expect update_reads_each_part_of_the_state update_reads_each_part_of_the_state
    expect update_waits_for_a_unit_up_at_the_second_reading update_waits_for_a_unit_up_at_the_second_reading
    expect update_ends_when_a_state_cannot_be_read update_ends_when_a_state_cannot_be_read
    expect update_leaves_no_work_directory update_leaves_no_work_directory
    expect build_stages_the_expected_files build_stages_the_expected_files
    printf 'static-test: %d failure(s)\n' "$failures"
    [ "$failures" -eq 0 ]
}

mutant() {
    local name="$1"
    local copy="$HARNESS/mutant-$name"
    shift
    [[ "$name" =~ ${MUTANT_ONLY:-.} ]] || return 0
    mkdir "$copy"
    cp -a "$SITE_DIR/." "$copy/"
    sed -i "$@" "$copy/install.sh"
    if cmp -s "$copy/install.sh" "$INSTALL"; then
        printf 'FAIL mutant %s changed nothing\n' "$name"
        mutant_failures=$((mutant_failures + 1))
    elif env SITE_DIR="$copy" CHECKS_ONLY="${MUTANT_CHECKS:-$MUTANT_DEFAULT_CHECKS}" "$copy/tests/static-test.sh" >"$HARNESS/mutant.out" 2>&1; then
        printf 'FAIL mutant %s survived\n' "$name"
        mutant_failures=$((mutant_failures + 1))
    else
        printf 'ok   mutant %s refused: %s\n' "$name" "$(grep -m1 '^FAIL' "$HARNESS/mutant.out")"
    fi
}

ocmutant() {
    local name="$1" checks="$2"
    shift 2
    MUTANT_CHECKS="$checks" mutant "$name" "$@"
}

run_opencanary_mutants() {
    local pinned=opencanary_unit_is_pinned
    ocmutant oc_image_as_tag "$pinned|opencanary_files_match_golden" 's/^\(readonly OPENCANARY_IMAGE=.*\)@sha256:[0-9a-f]*$/\1:latest/'
    ocmutant oc_cap_add "$pinned" 's/ --cap-drop ALL --security-opt no-new-privileges --read-only/ --cap-drop ALL --cap-add NET_BIND_SERVICE --security-opt no-new-privileges --read-only/'
    ocmutant oc_privileged "$pinned" 's/ --cap-drop ALL --security-opt no-new-privileges --read-only/ --privileged --cap-drop ALL --security-opt no-new-privileges --read-only/'
    ocmutant oc_network_host "$pinned" 's/--name \$OPENCANARY_CONTAINER --network \$OPENCANARY_NETWORK --user/--name $OPENCANARY_CONTAINER --network host --user/'
    ocmutant oc_read_only_removed "$pinned" 's/ --read-only --tmpfs \/tmp:size=1m/ --tmpfs \/tmp:size=1m/'
    ocmutant oc_user_root "$pinned" 's/--user \$ACCOUNT_UID:\$ACCOUNT_GID/--user root/'
    ocmutant oc_log_driver_removed "$pinned" 's/ --sysctl net.ipv6.conf.all.disable_ipv6=1 --log-driver none/ --sysctl net.ipv6.conf.all.disable_ipv6=1/'
    ocmutant oc_dns_flag_removed "$pinned|opencanary_files_match_golden" 's/ --dns \$OPENCANARY_DNS --memory/ --memory/'
    ocmutant oc_docker_socket "$pinned" 's/ --memory 256m --pids-limit 64/ -v \/var\/run\/docker.sock:\/var\/run\/docker.sock --memory 256m --pids-limit 64/'
    ocmutant oc_log_directory_at_root "$pinned" 's/:\/var\/log\/opencanary \\\\$/:\/ \\\\/'
    ocmutant oc_pull_never_dropped_unit "$pinned" 's/run --rm --pull never --name/run --rm --name/'
    ocmutant oc_pull_never_dropped_validator "opencanary_validator_run_is_closed" 's/run --rm -i --pull never --network none/run --rm -i --network none/'
    ocmutant oc_validator_network_open "opencanary_validator_run_is_closed" 's/ --pull never --network none --read-only/ --pull never --read-only/'
    ocmutant oc_validator_allows_logger "opencanary_validator_refusals" 's/^    elif service not in ORDER:$/    elif service not in ORDER and key != "logger":/'
    ocmutant oc_validator_accepts_bool_port "opencanary_validator_refusals" 's/if kind == "port" and (type(value) is not int or/if kind == "port" and (not isinstance(value, int) or/'
    ocmutant oc_validator_skips_decoded_strings "opencanary_validator_refusals" 's/ or c in "\$\\\\" for c in value/ for c in value/'
    ocmutant oc_validator_skin_unchecked "opencanary_validator_refusals" 's/^    if kind == "skin" and not (SKIN_RE.fullmatch(value) and os.path.isdir(os.path.join(SKIN_ROOT, value))):$/    if False:/'
    ocmutant oc_validator_shared_port_accepted "opencanary_validator_refusals" 's/^    if len(set(numbers)) != len(numbers):$/    if False:/'
    ocmutant oc_port_conflict_unchecked "opencanary_busy_ports_refused" '/^        refuse_busy_opencanary_ports$/d'
    ocmutant oc_wildcard_v6_not_seen "opencanary_busy_ports_refused" 's/ || local_address == "\[::\]")/)/'
    ocmutant oc_egress_rule_removed "$pinned" '/^ExecStartPre=\$IPTABLES_PATH -w 5 -I INPUT/d'
    ocmutant oc_config_from_operator "opencanary_config_is_the_merged_one|opencanary_files_match_golden" 's/^    printf .%s\\n. "\$first" >"\$WORK\/opencanary.conf"$/    cp "$WORK\/candidate.json" "$WORK\/opencanary.conf"/'
    ocmutant oc_restart_removed "$pinned" '/^Restart=on-failure$/d'
    ocmutant oc_network_readback_removed "$pinned" "/^ExecStartPre=\\\$DOCKER_PATH network inspect/d"
    ocmutant oc_rules_removed_before_container "opencanary_rules_leave_after_the_container" 's/^ExecStopPost=\$DOCKER_PATH rm -f \$OPENCANARY_CONTAINER$/ExecStopPost=-\/bin\/true/'
    ocmutant oc_digest_unchecked "opencanary_docker_refusals" 's/^    grep -Fxq -- "\$OPENCANARY_REPO_DIGEST" <<<"\$digests" .*/    true/'
    ocmutant oc_userns_accepted "opencanary_docker_refusals" 's/^        \*rootless\* | \*userns\*) fail .*/        *rootless* | *userns*) ;;/'
    ocmutant oc_chain_unchecked "opencanary_docker_refusals" 's/^    "\$DEST\$IPTABLES_PATH" -w 5 -S DOCKER-USER >\/dev\/null 2>&1 ||$/    true ||/'
    ocmutant oc_address_change_accepted "opencanary_changed_address_refused" 's/^        \[ "\$(cat "\$DEST\$CONFIG_DIR\/\$OPENCANARY_ADDRESS_FILE")" = "\$ADDRESS" \] ||$/        true ||/'
    ocmutant oc_foreign_address_accepted "opencanary_arguments_refused" 's/^        fail "--address \$ADDRESS is not an address of this host.*/        true/'
    ocmutant oc_symlink_config_followed "opencanary_config_file_refusals" 's/^    \[ ! -L "\$CONFIG_ARG" \] || fail.*/    true/'
    ocmutant oc_config_cap_removed "opencanary_config_file_refusals" 's/^    \[ "\$size" -le "\$OPENCANARY_MAX_CONFIG_BYTES" \] || fail.*/    true/'
    ocmutant oc_dollar_accepted "opencanary_config_byte_refusals" '/^    ! grep -qF .\$. "\$WORK\/candidate.json"/d'
    ocmutant oc_tab_accepted "opencanary_config_byte_refusals" "s/tr -d '\\\\n -~'/tr -d '\\\\n\\\\t -~'/"
    ocmutant oc_planted_unit_ignored "opencanary_planted_units_refused" 's/^        refuse_planted_opencanary_units$/        true/'
    ocmutant oc_loaded_unit_unchecked "opencanary_loaded_unit_is_read_back" '/^        check_loaded_opencanary_unit$/d'
    ocmutant oc_invalid_apply_writes_first "opencanary_invalid_apply_changes_nothing" 's/^        validate_opencanary_config$/        cp "$WORK\/candidate.json" "$DEST$CONFIG_DIR\/$OPENCANARY_CONF"; validate_opencanary_config/'
    ocmutant oc_log_leaf_unchecked "opencanary_directory_refusals" 's/^    LEAVES=(log)$/    LEAVES=()/'
}

canarymutant() {
    local name="$1" check="$2"
    shift 2
    MUTANT_CHECKS="^$check\$" mutant "$name" "$@"
}

run_canary_mutants() {
    local golden=canary_files_match_golden loaded=canary_loaded_unit_is_read_back address=canary_address_file_refusals
    local unit='/^render_canary_unit()/,/^}/'
    canarymutant canary_user_root "$golden" "$unit"'s/^User=\$ACCOUNT$/User=root/'
    canarymutant canary_network_open "$golden" "$unit"'{/^PrivateNetwork=yes$/d}'
    canarymutant canary_ambient_added "$golden" "$unit"'s/^AmbientCapabilities=$/AmbientCapabilities=CAP_NET_BIND_SERVICE/'
    canarymutant canary_inet_allowed "$golden" "$unit"'s/^RestrictAddressFamilies=AF_UNIX$/RestrictAddressFamilies=AF_INET/'
    canarymutant canary_state_parent_added "$golden" "$unit"'s/^StateDirectory=/StateDirectory=ostyr-site\/$INSTANCE /'
    canarymutant canary_log_writable "$golden" "$unit"'s/^\(ReadOnlyPaths=\/run \/dev\/shm\) \$OPENCANARY_LOG_DIR$/\1\nReadWritePaths=$OPENCANARY_LOG_DIR/'
    canarymutant canary_ip_deny_dropped "$golden" "$unit"'{/^IPAddressDeny=any$/d}'
    canarymutant canary_inaccessible_dropped "$golden" "$unit"'{/^InaccessiblePaths=/d}'
    canarymutant canary_memory_unbounded "$golden" 's/^readonly CANARY_MEMORY_MAX=256M$/readonly CANARY_MEMORY_MAX=256G/'
    canarymutant canary_tasks_unbounded "$golden" 's/^readonly CANARY_TASKS_MAX=16$/readonly CANARY_TASKS_MAX=16000/'
    canarymutant canary_nofile_unbounded "$golden" 's/^readonly CANARY_NOFILE=64$/readonly CANARY_NOFILE=64000/'
    canarymutant canary_interval_changed "$golden" 's/^readonly CANARY_INTERVAL_SECONDS=5$/readonly CANARY_INTERVAL_SECONDS=3600/'
    canarymutant canary_address_from_an_argument canary_arguments_refused -e 's/^\[ "\$KIND" = opencanary \] || \[ -z "\$ADDRESS\$CONFIG_ARG" \] ||.*/true/' \
        -e 's/^    read_canary_address$/    [ -n "$ADDRESS" ] || read_canary_address/'
    canarymutant canary_not_in_sums sums_must_name_four_files -e '/^usr\/local\/bin\/\$CANARY_BINARY$/d'
    canarymutant canary_listen_accepted canary_arguments_refused 's/^    \[ -z "\$LISTEN" \] || fail "--listen is refused for the kind canary.*/    true/'
    canarymutant canary_source_accepted canary_arguments_refused 's/^    \[ "\${#SOURCES\[@\]}" -eq 0 \] || fail "--source is refused for the kind canary.*/    true/'
    canarymutant canary_any_accepted canary_arguments_refused 's/^    \[ "\$ANY" -eq 0 \] || fail "--any is refused for the kind canary.*/    true/'
    canarymutant canary_lease_accepted canary_arguments_refused '/^check_canary_arguments()/,/^}/s/^    \[ "\${#LEASE_FILES\[@\]}" -eq 0 \] ||.*/    true/'
    canarymutant canary_port_unnamed canary_arguments_refused '/^        --port) fail/d'
    canarymutant canary_config_directory_unchecked "$address" '/^read_canary_address()/,/^}/s/^        fail "\$CONFIG_DIR is missing or not a root 0755 directory.*/        true/'
    canarymutant canary_address_link_followed "$address" 's/^    \[ -f "\$file" \] \&\& \[ ! -L "\$file" \] || fail "\$name is missing.*/    [ -f "$file" ] || fail "$name is missing or not a regular file: $OPENCANARY_FIRST"/'
    canarymutant canary_address_type_unchecked "$address" 's/^    \[ -f "\$file" \] \&\& \[ ! -L "\$file" \] || fail "\$name is missing.*/    [ ! -L "$file" ] || fail "$name is missing or not a regular file: $OPENCANARY_FIRST"/'
    canarymutant canary_address_owner_unchecked "$address" 's/^    \[ "\$(stat -c .%u %h. "\$file")" = "0 1" \] || fail "\$name is not.*/    true/'
    canarymutant canary_address_mode_unchecked "$address" 's/^    \[ \$((8#\$(stat -c %a "\$file") \& 8#022)) -eq 0 \] ||.*/    true/'
    canarymutant canary_address_size_unchecked "$address" 's/^readonly CANARY_ADDRESS_MAX_BYTES=16$/readonly CANARY_ADDRESS_MAX_BYTES=16000/'
    canarymutant canary_address_bytes_unchecked "$address" 's/^    printf .%s\\n. "\$ADDRESS" | cmp -s - "\$WORK\/canary-address" ||.*/    true/'
    canarymutant canary_address_grammar_unchecked "$address" 's/^    check_ipv4 "\$ADDRESS" "the content of \$name"$/    true/'
    canarymutant canary_address_special_accepted "$address" 's/^    refuse_special_address "\$ADDRESS" "the address of \$name"$/    true/'
    canarymutant canary_log_parent_unchecked canary_log_directory_refusals 's/^        fail "\$STATE_ROOT\/\$OPENCANARY_INSTANCE is not a real directory.*/        true/'
    canarymutant canary_log_directory_unchecked canary_log_directory_refusals 's/^        fail "\$OPENCANARY_LOG_DIR is not a real directory.*/        true/'
    canarymutant canary_log_link_accepted canary_log_directory_refusals 's/^    { \[ ! -L "\$log" \] \&\& \[ -d "\$log" \] \&\& \[ "\$(stat -c /    { [ "$(stat -L -c /'
    canarymutant canary_log_owner_unchecked canary_log_directory_refusals 's/"\$(stat -c .%u %a. "\$log")" = "\$uid 755"/"$(stat -c %a "$log")" = 755/'
    canarymutant canary_log_mode_unchecked canary_log_directory_refusals 's/"\$(stat -c .%u %a. "\$log")" = "\$uid 755"/"$(stat -c %u "$log")" = "$uid"/'
    canarymutant canary_log_not_a_directory_accepted canary_log_directory_refusals '/^check_canary_log_directory()/,/^}/s/ \[ -d "\$log" \] \&\&//'
    canarymutant canary_ancestor_dropped canary_state_ancestors_are_checked 's/^readonly CANARY_STATE_ANCESTORS=.*/readonly CANARY_STATE_ANCESTORS=(\/ \/var)/'
    canarymutant canary_ancestor_search_only canary_state_ancestors_are_checked 's/ \& 8#005)) -eq 5 \]/ \& 8#001)) -eq 1 ]/'
    canarymutant canary_ancestor_read_only canary_state_ancestors_are_checked 's/ \& 8#005)) -eq 5 \]/ \& 8#004)) -eq 4 ]/'
    canarymutant canary_ancestor_writable canary_state_ancestors_are_checked 's/^    refuse_unsafe_ancestors "\$(dirname "\$DEST\$STATE_ROOT")"$/    true/'
    canarymutant canary_leaves_unchecked canary_leaves_are_checked 's/^    LEAVES=("\${CANARY_STATE_LEAVES\[@\]}")$/    LEAVES=()/'
    canarymutant canary_outbox_leaf_unchecked canary_leaves_are_checked 's/^readonly CANARY_STATE_LEAVES=(state outbox)$/readonly CANARY_STATE_LEAVES=(state)/'
    canarymutant canary_planted_unit_ignored canary_planted_units_refused 's/^        refuse_planted_canary_units$/        true/'
    canarymutant canary_planted_drop_in_ignored canary_planted_units_refused '/^refuse_planted_single_unit()/,/^}/{/"\$DEST\$unit_directory\/\$unit.d"/d}'
    canarymutant canary_changed_address_unnamed canary_changed_settings_refused '/^        \[ "\$KIND" != canary \] || grep -Fxq/,/^            fail/d'
    canarymutant canary_other_settings_accepted canary_changed_settings_refused 's/^        cmp -s "\$WORK\/settings.yaml" "\$DEST\$CONFIG_DIR\/\$INSTANCE.yaml" ||$/        true ||/'
    canarymutant canary_loaded_unit_unchecked "$loaded" '/^        check_loaded_canary_unit$/d'
    canarymutant canary_enabled_before_the_check "$loaded" '/^install_canary()/,/^}/s/^        check_loaded_canary_unit$/        "$SYSTEMCTL" enable "$CANARY_UNIT"\n        check_loaded_canary_unit/'
    for property in User Group SupplementaryGroups CapabilityBoundingSet AmbientCapabilities ReadOnlyPaths PrivateNetwork RestrictAddressFamilies IPAddressDeny; do
        canarymutant "canary_loaded_${property}_unchecked" "$loaded" '/^    check_property "\$CANARY_UNIT" '"$property"' /d'
    done
    canarymutant canary_loaded_file_unchecked "$loaded" '/^    check_loaded_unit "\$CANARY_UNIT" "\$CANARY_UNIT"$/d'
    canarymutant canary_rerun_rewrites canary_rerun_changes_nothing 's/^    if \[ -f "\$target" \] \&\& \[ ! -L "\$target" \] \&\& cmp -s .*/    if false; then/'
    canarymutant oc_redirect_key_untyped opencanary_example_logs_the_root_page 's/"log_redirect_request": "bool"/"log_redirect_request": "any"/'
}

run_update_mutants() {
    local parts=update_restarts_for_each_changed_part cut=update_cut_anywhere_is_finished_by_the_next_run again=update_cut_then_the_old_version_again
    local others=update_restarts_the_other_listeners stopped=update_leaves_a_stopped_listener_stopped judged=update_judges_each_listener_by_its_record
    local up=update_that_does_not_stay_up_is_refused timer=update_stops_the_health_timer_for_the_restart ends=update_starts_the_health_timer_again_at_every_end
    local record=update_refuses_a_hostile_record refused=update_names_a_timer_that_does_not_start read=update_reads_each_part_of_the_state
    local marked=update_timer_of_a_cut_run_is_started_for_a_stopped_listener
    canarymutant update_always_start "$parts" 's/ restart "\$expected" "\$timer"$/ start "$expected" "$timer"/'
    canarymutant update_always_restart "$parts" '/^apply_unit()/,/^}/s/^    if record_holds .*/    if false; then/'
    canarymutant update_program_not_digested "$parts" 's/^    program_digest="\$(digest_of "\$program")"$/    program_digest=""/'
    canarymutant update_settings_not_digested "$parts" 's/^    settings_digest="\$(digest_of "\$settings")"$/    settings_digest=""/'
    canarymutant update_units_not_digested "$parts" 's/^    units_digest="\$(digest_of "\$@")"$/    units_digest=""/'
    canarymutant update_health_units_not_digested "$parts" '/^instance_digests()/,/^}/{s/ "\$DEST\$UNIT_DIR\/\$HEALTH_UNIT" \\$//;/^                "\$DEST\$UNIT_DIR\/\$HEALTH_TIMER"$/d}'
    canarymutant update_timer_not_digested "$parts" '/^instance_digests()/,/^}/s/^                "\$DEST\$UNIT_DIR\/\$HEALTH_TIMER"$/                \/dev\/null/'
    canarymutant update_absence_read_as_equal update_of_an_older_install_restarts_once 's/^    \[ -f "\$record" \] \&\& head -c/    [ ! -f "$record" ] || head -c/'
    canarymutant update_record_read_in_part update_record_is_compared_whole 's/head -c "\$((RECORD_MAX_BYTES + 1))"/head -c "$(stat -c %s "$expected")"/'
    canarymutant update_record_before_the_restart "$cut" -e '/^settle_unit()/,/^}/s/^    if bring_up "\$unit" "\$action"; then$/    write_record "$instance" "$expected"\n&/'
    canarymutant update_record_before_the_reading "$cut" -e 's/^    "\$SYSTEMCTL" "\$action" "\$unit" \&\& wait_until_stable "\$unit"$/    "$SYSTEMCTL" "$action" "$unit" \&\& write_record "$instance" "$expected" \&\& wait_until_stable "$unit"/'
    canarymutant update_old_record_kept_for_an_older_version "$again" 's/^for_each_record forget_changed_files$/true/'
    canarymutant update_other_old_record_kept "$again" 's/^for_each_record forget_changed_files$/forget_changed_files "$INSTANCE"/'
    canarymutant update_timer_not_marked "$cut" '/^restart_unit()/,/^}/s/^        write_record "\$instance" "\$WORK\/timer-mark"$/        true/'
    canarymutant update_changed_by_hand_not_restarted update_restarts_after_a_change_by_hand 's/^for_each_record forget_changed_files$/true/'
    canarymutant update_timer_mark_forgotten "$cut" 's/ \&\& ! record_holds "\$instance" "\$WORK\/timer-mark"; then$/; then/'
    canarymutant update_sibling_timer_forgotten_after_a_cut "$cut" 's/ || record_holds "\$instance" "\$WORK\/timer-mark"; }/; }/'
    canarymutant update_timer_after_the_record "$cut" '/^settle_unit()/,/^}/{0,/^        start_stopped_timer$/{/^        start_stopped_timer$/d};s/^        \[ -n "\$STOPPED_TIMER" \] || write_record "\$instance" "\$expected"$/        write_record "$instance" "$expected"\n        start_stopped_timer/}'
    canarymutant update_others_forgotten "$others" 's/^            apply_other_listener "\$instance"$/            true/'
    canarymutant update_others_only_when_changed_in_this_run "$cut" -e 's/^    place_file "\$WORK\/stage\$BIN_DIR\/\$COLLECTOR_BINARY" .*/    CHANGED=0; cmp -s "$WORK\/stage$BIN_DIR\/$COLLECTOR_BINARY" "$DEST$BIN_DIR\/$COLLECTOR_BINARY" || CHANGED=1\n&/' \
        -e 's/^        if \[ "\$instance" != "\$INSTANCE" \] \&\&/& [ "$CHANGED" -eq 1 ] \&\&/'
    canarymutant update_stopped_one_restarted "$stopped" -e 's/^            active | activating)$/            *)/' -e 's/ try-restart "\$expected"/ restart "$expected"/'
    canarymutant update_stopped_one_keeps_its_record "$stopped" '/^apply_other_listener()/,/^}/{/^                \[ -n "\$STOPPED_TIMER" \] || remove_record "\$instance"$/d}'
    canarymutant update_other_listener_not_named "$others" 's/ || echo "restarted: .*/ || true/'
    canarymutant update_failure_ends_before_the_others "$judged" '/^settle_unit()/,/^}/s/^        FAILED=1$/        fail "the files are in place, but $unit does not stay up: see journalctl -u $unit"/'
    canarymutant update_failure_exits_zero "$up" '/^settle_unit()/,/^}/{/^        FAILED=1$/d}'
    canarymutant update_failure_keeps_a_record "$up" '/^settle_unit()/,/^}/s/^        \[ -n "\$STOPPED_TIMER" \] || remove_record "\$instance"$/        write_record "$instance" "$expected"/'
    canarymutant update_failure_of_opencanary_exits_zero "$up" 's/^    exit "\$FAILED"$/    exit 0/'
    canarymutant update_reading_dropped "$up" 's/ \&\& wait_until_stable "\$unit"$//'
    canarymutant update_one_reading_only "$up" 's/^        if \[ "\$current" = "\$previous" \] \&\& reading_is_up/        if reading_is_up/'
    canarymutant update_state_not_read "$up" 's/^        if \[ "\$current" = "\$previous" \] \&\& reading_is_up "\$current"; then/        if [ "$current" = "$previous" ]; then/'
    canarymutant update_failed_restart_accepted "$up" 's/^    "\$SYSTEMCTL" "\$action" "\$unit" \&\& wait_until_stable/    "$SYSTEMCTL" "$action" "$unit"; wait_until_stable/'
    canarymutant update_wait_shorter_than_a_restart update_waits_longer_than_a_restart_of_the_unit 's/^readonly STABLE_WAIT_SECONDS=10$/readonly STABLE_WAIT_SECONDS=2/'
    canarymutant update_wait_unbounded update_waits_longer_than_a_restart_of_the_unit 's/^readonly STABLE_ATTEMPTS=3$/readonly STABLE_ATTEMPTS=300/'
    canarymutant update_opencanary_judged_by_its_files update_cut_of_opencanary_is_finished_by_the_next_run -e 's/^        remove_record "\$INSTANCE"$/        ACTION=start; cmp -s "$WORK\/render\/$OPENCANARY_UNIT" "$unit" \&\& cmp -s "$WORK\/opencanary.conf" "$conf" || ACTION=restart/' \
        -e 's/ restart "\$expected" "\$timer"$/ "${ACTION:-restart}" "$expected" "$timer"/'
    canarymutant update_opencanary_old_record_kept "$again" 's/^        remove_record "\$INSTANCE"$/        true/'
    canarymutant update_opencanary_record_with_the_files update_cut_of_opencanary_is_finished_by_the_next_run 's/^        place_file "\$WORK\/render\/\$OPENCANARY_UNIT" "\$unit" 644$/&\n        write_record "$INSTANCE" "$WORK\/record"/'
    canarymutant update_record_link_accepted "$record" '/^refuse_unsafe_record()/,/^}/s/ \&\& \[ ! -L "\$file" \]//'
    canarymutant update_record_directory_accepted "$record" '/^refuse_unsafe_record()/,/^}/s/\[ -f "\$file" \] \&\& //'
    canarymutant update_record_owner_unchecked "$record" '/^refuse_unsafe_record()/,/^}/s/^        \[ "\$(stat -c .%u %h. .*/        true/'
    canarymutant update_record_mode_unchecked "$record" '/^refuse_unsafe_record()/,/^}/s/^        \[ \$((8#.*/        true/'
    canarymutant update_other_records_unchecked "$record" '/^for_each_record()/,/^}/s/^            "\$action" "\$instance"$/            "$action" "$INSTANCE"/'
    canarymutant update_records_unchecked "$record" 's/^    for_each_record refuse_unsafe_record$/    true/'
    canarymutant update_timer_not_stopped "$timer" 's/^        "\$SYSTEMCTL" stop "\$timer"$/        true/'
    canarymutant update_timer_stopped_after_the_restart "$timer" -e '/^        "\$SYSTEMCTL" stop "\$timer"$/d' -e 's/^    settle_unit "\$instance" "\$unit" "\$action" "\$expected"$/&\n    "$SYSTEMCTL" stop "$timer"/'
    canarymutant update_inactive_timer_started "$timer" 's/{ "\$SYSTEMCTL" is-active --quiet "\$timer" || record_holds .*; }; then$/true; then/'
    canarymutant update_timer_left_stopped_on_failure "$ends" '/^settle_unit()/,/^}/{/^    else$/,/^    fi$/{/^        start_stopped_timer$/d}};/^finish()/,/^}/{/^    start_stopped_timer$/d}'
    canarymutant update_timer_left_stopped_on_a_signal "$ends" '/^finish()/,/^}/{/^    start_stopped_timer$/d}'
    canarymutant update_timer_noted_after_the_stop "$ends" -e '/^restart_unit()/,/^}/{/^        STOPPED_TIMER="\$timer"$/d;s/^        "\$SYSTEMCTL" stop "\$timer"$/&\n        "$SYSTEMCTL" is-active --quiet "$timer" || true\n        STOPPED_TIMER="$timer"/}'
    canarymutant update_syslog_skipped update_of_each_listener_restarts_an_old_syslog '/^apply_listeners()/,/^}/s/^        if \[ "\$instance" != "\$INSTANCE" \]/        if [ "$instance" != syslog ] \&\& [ "$instance" != "$INSTANCE" ]/'
    canarymutant update_timer_failure_exits_zero "$refused" '/^start_stopped_timer()/,/^}/{/^            FAILED=1$/d}'
    canarymutant update_timer_failure_silent "$refused" '/^start_stopped_timer()/,/^}/{/could not be started again/d}'
    canarymutant update_failed_timer_forgotten "$refused" '/^start_stopped_timer()/,/^}/s/^    if \[ -n "\$timer" \]; then$/    STOPPED_TIMER=""\n&/'
    canarymutant update_failed_timer_loses_its_mark "$refused" '/^settle_unit()/,/^}/s/^        \[ -n "\$STOPPED_TIMER" \] || write_record /        write_record /'
    canarymutant update_failed_timer_and_unit_lose_the_mark "$refused" '/^settle_unit()/,/^}/s/^        \[ -n "\$STOPPED_TIMER" \] || remove_record /        remove_record /'
    canarymutant update_timer_failure_kept_for_the_next_listener update_timer_failure_stays_with_its_listener '/^restart_unit()/,/^}/s/^        STOPPED_TIMER=""$/        true/'
    canarymutant update_marked_timer_of_a_stopped_one_forgotten "$marked" '/^                start_marked_timer /d'
    canarymutant update_marked_timer_failure_forgotten "$marked" '/^apply_other_listener()/,/^}/s/^                \[ -n "\$STOPPED_TIMER" \] || remove_record /                remove_record /'
    canarymutant update_unmarked_timer_of_a_stopped_one_started "$stopped" '/^start_marked_timer()/,/^}/s/^    if record_holds .*/    if true; then/'
    canarymutant update_active_unread "$read" '/^reading_is_up()/,/^}/s/\[\[ \$reading == [^]]* \]\] && //'
    canarymutant update_pid_unread "$read" '/^reading_is_up()/,/^}/s/ && \[\[ \$reading =~ [^ ]*MainPID=[^ ]* \]\]//'
    canarymutant update_nrestarts_unread "$read" '/^reading_is_up()/,/^}/s/ && \[\[ \$reading =~ [^ ]*NRestarts=.*$//'
    canarymutant update_one_attempt update_waits_for_a_unit_up_at_the_second_reading 's/^readonly STABLE_ATTEMPTS=3$/readonly STABLE_ATTEMPTS=1/'
    canarymutant update_other_state_unread update_ends_when_a_state_cannot_be_read 's/^        state="\$(unit_property "\$unit" ActiveState)"$/        state="$("$SYSTEMCTL" show -p ActiveState --value "$unit")" || state=inactive/'
    canarymutant update_record_writable_by_others_accepted "$record" '/^refuse_unsafe_record()/,/^}/s/8#022/8#020/'
    canarymutant update_work_left_behind update_leaves_no_work_directory '/^finish()/,/^}/{/^    rm -rf /d}'
}


run_mutants() {
    local directory
    mutant_failures=0
    mutant cap_added 's/^CapabilityBoundingSet=CAP_NET_BIND_SERVICE$/CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN/'
    mutant ambient_widened 's/^AmbientCapabilities=CAP_NET_BIND_SERVICE$/AmbientCapabilities=CAP_NET_BIND_SERVICE CAP_NET_ADMIN/'
    mutant protect_system_off -e '0,/^ProtectSystem=strict$/s//ProtectSystem=full/'
    mutant rw_path_widened 's/^StateDirectoryMode=0700$/&\nReadWritePaths=\/var\/lib\/ostyr-agent/'
    mutant run_writable '/^ReadOnlyPaths=\/run \/dev\/shm$/d'
    mutant user_root -e '0,/^User=\$ACCOUNT_PREFIX%i$/s//User=root/'
    mutant state_parent_added 's/^StateDirectory=ostyr-site\/%i\/spool/StateDirectory=ostyr-site\/%i ostyr-site\/%i\/spool/'
    mutant runtime_directory_added 's/^StateDirectoryMode=0700$/&\nRuntimeDirectory=ostyr-site\/%i/'
    mutant dynamic_user_added 's/^StateDirectoryMode=0700$/&\nDynamicUser=yes/'
    mutant second_state_directory_added 's/^StateDirectoryMode=0700$/&\nStateDirectory=ostyr-site/'
    mutant instance_directory_unchecked 's/fail "\$STATE_ROOT\/\$INSTANCE is not a real directory.*/true/'
    mutant leaf_unchecked 's/fail "\$STATE_ROOT\/\$INSTANCE\/\$leaf is not a real directory owned by \$ACCOUNT: refused"/true/'
    mutant leaf_gid_unchecked 's/"\$(stat -c '"'"'%u:%g'"'"' "\$directory\/\$leaf")" = "\$ACCOUNT_UID:\$ACCOUNT_GID"/"$(stat -c '"'"'%u'"'"' "$directory\/$leaf")" = "$ACCOUNT_UID"/'
    mutant kind_gid_unchecked 's/'"'"'%u:%g %a'"'"' "\$directory")" = "0:0 755"/'"'"'%u %a'"'"' "$directory")" = "0 755"/'
    mutant instance_directory_not_created '/install -d -o root -g root -m 0755 "\$DEST\$STATE_ROOT\/\$INSTANCE"/d'
    mutant socket_bind_added 's/^StateDirectoryMode=0700$/&\nSocketBindDeny=any/'
    mutant instance_unescaped 's/%i/%I/g'
    mutant instance_name_unchecked 's/snmp_trap) INSTANCE=snmp-trap/snmp_trap) INSTANCE=snmp_trap/'
    mutant listen_any_default 's/\[ "\$ANY" -eq 1 \] || fail/true || fail/'
    mutant broadcast_accepted 's/\[ "\$LISTEN_ADDRESS" != 255.255.255.255 \] ||/true ||/'
    mutant multicast_accepted 's/\[ "\$first_octet" -lt "\$MULTICAST_FIRST_OCTET_MIN" \] ||/true ||/'
    mutant privileged_port_accepted 's/^            \*) fail "--listen port.*/            *) ;;/'
    mutant tenant_dot_accepted -e 's/\[A-Za-z0-9_-\]+)/[A-Za-z0-9_.-]+)/' -e 's/^readonly NAME_RE=.*/readonly NAME_RE='"'"'^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$'"'"'/'
    mutant reserved_tenant_accepted 's/^        all | platform) fail.*/        all | platform) ;;/'
    mutant reserved_tenant_case_sensitive 's/case "\${TENANT,,}" in/case "$TENANT" in/'
    mutant dropin_accepted 's/\[ -z "\$drop_ins" \] ||/true ||/'
    mutant fragment_unchecked 's/\[ "\$fragment" = "\$SYSTEM_UNIT_DIR\/\$template" \] ||/true ||/'
    mutant source_path_unchecked 's/\[ -z "\$(unit_property "\$unit" SourcePath)" \] ||/true ||/'
    mutant load_state_unchecked 's/\[ "\$(unit_property "\$unit" LoadState)" = loaded \] ||/true ||/'
    mutant reload_state_unchecked 's/\[ "\$(unit_property "\$unit" NeedDaemonReload)" = no \] ||/true ||/'
    mutant rendered_file_unchecked 's/\[ "\$(sha256sum <"\$DEST\$fragment")" = .* ||/true ||/'
    mutant collector_unit_unchecked '/^    check_loaded_unit "\$collector" /d'
    mutant health_unit_unchecked '/^    check_loaded_unit "\$health" /d'
    mutant timer_unit_unchecked '/^    check_loaded_unit "\$timer" /d'
    mutant collector_properties_unchecked '/^    check_property "\$collector" /d'
    mutant health_properties_unchecked '/^    check_property "\$health" /d'
    mutant health_age_changed 's/^readonly HEARTBEAT_MAX_AGE_SECONDS=180$/readonly HEARTBEAT_MAX_AGE_SECONDS=18000/'
    mutant health_protect_home_dropped '/^render_health_unit()/,/^}/{/^ProtectHome=yes$/d}'
    mutant health_user_dropped '/^render_health_unit()/,/^}/{/^User=/d}'
    mutant settings_mode_widened 's/"\$DEST\$CONFIG_DIR\/\$INSTANCE.yaml" 640/"$DEST$CONFIG_DIR\/$INSTANCE.yaml" 644/'
    mutant digest_unchecked 's/^(cd "\$WORK\/stage" \&\& sha256sum -c --strict --quiet SHA256SUMS) ||.*/true/'
    mutant rerun_differing_accepted 's/cmp -s "\$WORK\/settings.yaml" "\$DEST\$CONFIG_DIR\/\$INSTANCE.yaml" ||/true ||/'
    mutant state_root_unchecked 's/fail "\$STATE_ROOT is not a real root 0755 directory"/true/'
    mutant config_dir_unchecked 's/fail "\$CONFIG_DIR is not a root 0755 directory"/true/'
    mutant planted_instance_ignored 's/^            for instance in "\${KNOWN_INSTANCES\[@\]}"; do/            for instance in; do/'
    mutant template_drop_in_dir_ignored '/! exists_or_link "\$DEST\$unit_directory\/\$template.d"/d'
    mutant system_dir_not_scanned 's/in "\${OTHER_UNIT_DIRS\[@\]}" "\$SYSTEM_UNIT_DIR"; do/in "${OTHER_UNIT_DIRS[@]}"; do/'
    for directory in "${UNIT_PATHS[@]}"; do
        case "$directory" in
            /etc/systemd/system) ;;
            *) mutant "unit_dir_dropped_${directory//\//_}" -E "/^readonly OTHER_UNIT_DIRS=/,/\)\$/ s#([( ])$directory([ )]|\$)#\1/nonexistent\2#" ;;
        esac
    done
    mutant uid_shared_accepted 's/\[ "\$same_uid" -eq 1 \] ||/true ||/'
    mutant uid_range_unchecked 's/\[ "\$uid" -ge 1 \] \&\& \[ "\$uid" -le "\$SYSTEM_UID_MAX" \] ||/true ||/'
    mutant group_member_accepted 's/\[ -z "\$group_members" \] ||/true ||/'
    mutant supplementary_group_accepted 's/\[ -z "\$member_of" \] ||/true ||/'
    mutant shell_accepted 's/^        \*) fail "the account \$name has the shell.*/        *) ;;/'
    mutant group_gid_unchecked 's/\[ "\$group_gid" = "\$gid" \] ||/true ||/'
    mutant group_duplicate_accepted 's/\[ "\$group_names" -eq 1 \] ||/true ||/'
    mutant account_not_checked 's/^    check_account "\$ACCOUNT"$/    true/'
    mutant useradd_arguments_changed 's/--no-create-home --shell/--create-home --shell/'
    mutant kea_listen_accepted 's/^    \[ -z "\$LISTEN" \] || fail "--listen is refused.*/    true/'
    mutant kea_source_accepted 's/^    \[ "\${#SOURCES\[@\]}" -eq 0 \] || fail "--source is refused.*/    true/'
    mutant kea_any_accepted 's/^    \[ "\$ANY" -eq 0 \] || fail "--any is refused.*/    true/'
    mutant kea_caps_added 's/^CapabilityBoundingSet=$/CapabilityBoundingSet=CAP_NET_BIND_SERVICE/'
    mutant kea_ambient_added 's/^AmbientCapabilities=$/AmbientCapabilities=CAP_NET_BIND_SERVICE/'
    mutant kea_network_open '/^PrivateNetwork=yes$/d'
    mutant kea_inet_allowed 's/^RestrictAddressFamilies=AF_UNIX$/RestrictAddressFamilies=AF_UNIX AF_INET/'
    mutant kea_ip_deny_dropped '/^IPAddressDeny=any$/d'
    mutant kea_state_parent_added 's/^StateDirectory=ostyr-site\/\$INSTANCE\/state ostyr-site\/\$INSTANCE\/outbox$/StateDirectory=ostyr-site\/$INSTANCE ostyr-site\/$INSTANCE\/state ostyr-site\/$INSTANCE\/outbox/'
    mutant kea_rw_path_added 's/^StateDirectoryMode=0700$/&\nReadWritePaths=\/var\/lib\/kea/'
    mutant kea_user_root '/^render_kea_unit()/,/^}/{s/^User=\$ACCOUNT$/User=root/}'
    mutant lease_basename_unchecked 's/^    \[ "\$matched" -eq 1 \] ||.*/    true/'
    canarymutant canary_log_parent_owner_unchecked canary_log_directory_refusals \
        '/^check_canary_log_directory()/,/^}/s/stat -c .%u:%g %a. "\$parent")" = "0:0 755"/stat -c %a "$parent")" = 755/'
    local link_followed='/^refuse_planted_single_unit()/,/^}/s/ \&\& \[ ! -L "\$DEST\$unit_directory\/\$unit" \]//'
    canarymutant kea_unit_link_followed kea_planted_units_refused "$link_followed"
    canarymutant opencanary_unit_link_followed opencanary_planted_units_refused "$link_followed"
    canarymutant canary_unit_link_followed canary_planted_units_refused "$link_followed"
    mutant lease_dot_component_accepted 's/^    \[\[ ! "\$value\/" =~ \$LEASE_DOT_COMPONENT_RE \]\] ||.*/    true/'
    mutant lease_charset_widened "s/^readonly LEASE_PATH_RE=.*/readonly LEASE_PATH_RE='^\/.+\$'/"
    mutant lease_trailing_slash_accepted 's/^    \[\[ \$value != \*\/ \]\] ||.*/    true/'
    mutant lease_double_slash_accepted 's/^    \[\[ \$value != \*\/\/\* \]\] ||.*/    true/'
    mutant lease_directory_unchecked 's/^    check_lease_directory "\$(dirname "\$value")"$/    true/'
    mutant lease_ancestors_unchecked 's/^    refuse_unsafe_ancestors "\$(dirname "\$real")"$/    true/'
    mutant lease_symlink_in_path_accepted 's/^    \[ "\$(realpath -e "\$real")" = .* ||.*/    true/'
    mutant lease_directory_owner_unchecked 's/^    \[ "\$(stat -c %u "\$real")" -le "\$SYSTEM_UID_MAX" \] ||.*/    true/'
    mutant lease_directory_writable_accepted 's/^    \[ \$((8#\$(stat -c %a "\$real") \& 8#022)) -eq 0 \] ||.*/    true/'
    mutant lease_duplicate_accepted 's/^        \[ "\${LEASE_FILES\[0\]}" != "\$other" \] ||.*/        true/'
    mutant lease_count_unchecked 's/^    \[ "\${#LEASE_FILES\[@\]}" -le "\$KEA_MAX_LEASE_FILES" \] ||.*/    true/'
    mutant lease_flag_on_collector_accepted 's/^    \[ "\${#LEASE_FILES\[@\]}" -eq 0 \] || fail "--lease-file is for.*/    true/'
    mutant kea_leaves_unchecked 's/^    LEAVES=("\${KEA_STATE_LEAVES\[@\]}")$/    LEAVES=()/'
    mutant kea_planted_unit_ignored 's/^        refuse_planted_kea_units$/        true/'
    mutant kea_loaded_unit_unchecked '/^ *check_loaded_kea_unit$/d'
    mutant kea_properties_unchecked '/^    check_property "\$KEA_UNIT" /d'
    mutant kea_binary_not_in_sums 's/^usr\/local\/bin\/\$KEA_BINARY"$/x"/'
    mutant kea_settings_tenant_changed 's/^tenant: "\$TENANT"$/tenant: "all"/'
    mutant kea_interval_changed 's/^readonly KEA_INTERVAL_SECONDS=5$/readonly KEA_INTERVAL_SECONDS=9999/'
    run_opencanary_mutants
    run_canary_mutants
    run_update_mutants
    printf 'mutants: %d surviving\n' "$mutant_failures"
    [ "$mutant_failures" -eq 0 ]
}

if [ "${1:-}" = mutants ]; then
    run_mutants
else
    run_checks
fi
