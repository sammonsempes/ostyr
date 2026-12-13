#!/bin/bash -p
# Usage: deploy/site/tests/static-test.sh [mutants]      (by hand, as root; it is not part of the gate)
# Checks of the site collector installer by behaviour: install.sh runs in a scratch root (SITE_INSTALL_ROOT) with a stub systemctl and useradd and a stage of
# dummy binaries, and the installed units, settings and accounts are read back; the rendered units are compared byte for byte with tests/expected/.
# `mutants` runs the same checks against mutated copies of deploy/site, each of which must fail. SITE_DIR points the checks at another copy.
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
readonly UNIT_PATHS=(/etc/systemd/system.control /run/systemd/system.control /run/systemd/transient /run/systemd/generator.early /etc/systemd/system
    /etc/systemd/system.attached /run/systemd/system /run/systemd/system.attached /run/systemd/generator /usr/local/lib/systemd/system /usr/lib/systemd/system
    /run/systemd/generator.late)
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
    if "$@"; then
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
if [ "\$1" = daemon-reload ] && [ -f "$ROOT/stub/rewrite-unit" ]; then
    printf '[Service]\nUser=root\n' >"$ROOT/etc/systemd/system/ostyr-site-collector@.service"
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
            User | Group) echo "ostyr-site-\$instance" ;;
            CapabilityBoundingSet | AmbientCapabilities) case "\$unit" in *health*) echo ;; *) echo cap_net_bind_service ;; esac ;;
            ReadOnlyPaths) echo "/run /dev/shm" ;;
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
}

add_account() {
    local name="$1" uid="$2" shell="${3:-/usr/sbin/nologin}" gid="${4:-$2}"
    printf '%s:x:%s:%s::/nonexistent:%s\n' "$name" "$uid" "$gid" "$shell" >>"$ROOT/etc/passwd"
    printf '%s:x:%s:\n' "$name" "$gid" >>"$ROOT/etc/group"
}

run_install() {
    SITE_INSTALL_ROOT="$ROOT" /bin/bash -p "$INSTALL" "$HARNESS/stage" "$@" >"$HARNESS/last.out" 2>&1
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

run_checks() {
    make_stage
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
    printf 'static-test: %d failure(s)\n' "$failures"
    [ "$failures" -eq 0 ]
}

mutant() {
    local name="$1"
    local copy="$HARNESS/mutant-$name"
    shift
    mkdir "$copy"
    cp -a "$SITE_DIR/." "$copy/"
    sed -i "$@" "$copy/install.sh"
    if cmp -s "$copy/install.sh" "$INSTALL"; then
        printf 'FAIL mutant %s changed nothing\n' "$name"
        mutant_failures=$((mutant_failures + 1))
    elif env SITE_DIR="$copy" "$copy/tests/static-test.sh" >"$HARNESS/mutant.out" 2>&1; then
        printf 'FAIL mutant %s survived\n' "$name"
        mutant_failures=$((mutant_failures + 1))
    else
        printf 'ok   mutant %s refused: %s\n' "$name" "$(grep -m1 '^FAIL' "$HARNESS/mutant.out")"
    fi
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
    printf 'mutants: %d surviving\n' "$mutant_failures"
    [ "$mutant_failures" -eq 0 ]
}

if [ "${1:-}" = mutants ]; then
    run_mutants
else
    run_checks
fi
