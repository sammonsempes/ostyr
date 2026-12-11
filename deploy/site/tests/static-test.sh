#!/bin/bash -p
# Usage: deploy/site/tests/static-test.sh [mutants]      (by hand, as root; it is not part of the gate)
# Checks of the site collector installer by behaviour: install.sh runs in a scratch root (SITE_INSTALL_ROOT) with a stub systemctl and a stage of
# dummy binaries, and the installed units and settings are read back. `mutants` runs the same checks against mutated copies of deploy/site, each of which
# must fail. SITE_DIR points the checks at another copy.
set -euo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(dirname "$(dirname "$(dirname "$TESTS_DIR")")")"
SITE_DIR="${SITE_DIR:-$(dirname "$TESTS_DIR")}"
readonly TESTS_DIR REPO_DIR SITE_DIR
readonly INSTALL="$SITE_DIR/install.sh"
readonly COLLECTOR_UNIT=etc/systemd/system/ostyr-site-collector@.service
readonly HEALTH_UNIT=etc/systemd/system/ostyr-site-collector-health@.service
readonly HEALTH_TIMER=etc/systemd/system/ostyr-site-collector-health@.timer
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
    mkdir -p "$ROOT/etc/ostyr" "$ROOT/var/lib/ostyr-agent" "$ROOT/usr/bin"
    printf 'server: "10.0.0.1:7443"\ntenant: "%s"\nagent_id: "pc01"\n' "$tenant" >"$ROOT/etc/ostyr/agent.yaml"
    printf '#!/bin/sh\necho "$@" >>"%s/systemctl.log"\nif [ "$1" = show ]; then cat "%s/dropins" 2>/dev/null || true; fi\n' "$ROOT" "$ROOT" >"$ROOT/usr/bin/systemctl"
    chmod 0755 "$ROOT/usr/bin/systemctl"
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
User=root
After=network-online.target ostyr-agent-linux.service
StartLimitIntervalSec=0
Restart=on-failure
RestartSec=2
TimeoutStopSec=30
StateDirectory=ostyr-site/%i
StateDirectoryMode=0700
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
InaccessiblePaths=/etc/ostyr
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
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
    ! grep -q 'ProcSubset' "$ROOT/$COLLECTOR_UNIT" && ! grep -q 'AF_UNIX' "$ROOT/$COLLECTOR_UNIT"
}

capability_bound_is_pinned() {
    installs || return 1
    unit_count 'CapabilityBoundingSet=CAP_NET_BIND_SERVICE' 1 && unit_count 'AmbientCapabilities=' 1 &&
        [ "$(grep -c '^CapabilityBoundingSet=\|^AmbientCapabilities=' "$ROOT/$COLLECTOR_UNIT")" -eq 2 ]
}

rw_paths_are_exact() {
    installs || return 1
    unit_count 'ReadWritePaths=/var/lib/ostyr-agent' 1 && [ "$(grep -c '^ReadWritePaths=' "$ROOT/$COLLECTOR_UNIT")" -eq 1 ] &&
        [ "$(grep -c '^ReadOnlyPaths=\|^BindPaths=\|^ReadWriteDirectories=' "$ROOT/$COLLECTOR_UNIT")" -eq 0 ]
}

settings_are_private() {
    installs || return 1
    [ "$(stat -c '%U:%G %a' "$ROOT/etc/ostyr-site")" = "root:root 700" ] && [ "$(stat -c '%U:%G %a' "$ROOT/etc/ostyr-site/syslog.yaml")" = "root:root 640" ] &&
        grep -Fxq 'tenant: "default"' "$ROOT/etc/ostyr-site/syslog.yaml" && grep -Fxq 'listen: "10.0.0.5:514"' "$ROOT/etc/ostyr-site/syslog.yaml" &&
        grep -Fxq 'drop_unknown: true' "$ROOT/etc/ostyr-site/syslog.yaml" && grep -Fxq '  - "10.0.0.9"' "$ROOT/etc/ostyr-site/syslog.yaml" &&
        grep -Fxq 'heartbeat_file: /var/lib/ostyr-site/syslog/state/heartbeat' "$ROOT/etc/ostyr-site/syslog.yaml" &&
        grep -Fxq 'agent_spool_file: /var/lib/ostyr-agent/spool' "$ROOT/etc/ostyr-site/syslog.yaml"
}

install_is_idempotent() {
    local before after
    installs || return 1
    before="$(cd "$ROOT" && find etc usr/local -type f -printf '%p %i %T@ %m\n' | sort | sha256sum)"
    SITE_INSTALL_ROOT="$ROOT" /bin/bash -p "$INSTALL" "$HARNESS/stage" --kind syslog --listen 10.0.0.5:514 --source 10.0.0.9 >"$HARNESS/last.out" 2>&1 || return 1
    after="$(cd "$ROOT" && find etc usr/local -type f -printf '%p %i %T@ %m\n' | sort | sha256sum)"
    [ "$before" = "$after" ]
}

rerun_with_other_arguments_refused() {
    installs || return 1
    refused_naming "other settings than these arguments" run_install --kind syslog --listen 10.0.0.6:514 --source 10.0.0.9
}

other_unit_dir_refused() {
    new_root
    mkdir -p "$ROOT/usr/lib/systemd/system"
    : >"$ROOT/usr/lib/systemd/system/ostyr-site-collector@.service"
    refused_naming "already exists in /usr/lib/systemd/system" run_install --kind syslog --listen 10.0.0.5:514
}

dropin_refused() {
    new_root
    printf '/etc/systemd/system/ostyr-site-collector@syslog.service.d/evil.conf\n' >"$ROOT/dropins"
    refused_naming "has drop-in files" run_install --kind syslog --listen 10.0.0.5:514
}

health_max_age_pinned() {
    installs || return 1
    grep -Fxq 'ExecStart=/usr/local/bin/ostyr-healthcheck file-age /var/lib/ostyr-site/%i/state/heartbeat 180' "$ROOT/$HEALTH_UNIT" &&
        grep -Fxq 'CapabilityBoundingSet=' "$ROOT/$HEALTH_UNIT" && grep -Fxq 'PrivateNetwork=yes' "$ROOT/$HEALTH_UNIT" &&
        grep -Fxq 'ProtectSystem=strict' "$ROOT/$HEALTH_UNIT" && grep -Fxq 'NoNewPrivileges=yes' "$ROOT/$HEALTH_UNIT" &&
        grep -Fxq 'Type=oneshot' "$ROOT/$HEALTH_UNIT" && ! grep -q '^Restart' "$ROOT/$HEALTH_UNIT" &&
        grep -Fxq 'OnActiveSec=180' "$ROOT/$HEALTH_TIMER" && grep -Fxq 'OnUnitActiveSec=60' "$ROOT/$HEALTH_TIMER" &&
        grep -Fq 'heartbeat_file: /var/lib/ostyr-site/syslog/state/heartbeat' "$ROOT/etc/ostyr-site/syslog.yaml"
}

listen_any_refused_without_flag() {
    new_root
    refused_naming "--any" run_install --kind syslog --listen 0.0.0.0:514 && run_install --kind syslog --listen 0.0.0.0:514 --any &&
        grep -Fq WARNING "$HARNESS/last.out"
}

tenant_dot_refused() {
    new_root 'a.b'
    ! run_install --kind syslog --listen 10.0.0.5:514 && new_root '-x' && ! run_install --kind syslog --listen 10.0.0.5:514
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

run_checks() {
    make_stage
    expect unit_is_hardened unit_is_hardened
    expect capability_bound_is_pinned capability_bound_is_pinned
    expect rw_paths_are_exact rw_paths_are_exact
    expect settings_are_private settings_are_private
    expect install_is_idempotent install_is_idempotent
    expect rerun_with_other_arguments_refused rerun_with_other_arguments_refused
    expect other_unit_dir_refused other_unit_dir_refused
    expect dropin_refused dropin_refused
    expect health_max_age_pinned health_max_age_pinned
    expect listen_any_refused_without_flag listen_any_refused_without_flag
    expect tenant_dot_refused tenant_dot_refused
    expect tenant_other_agent_refused tenant_other_agent_refused
    expect bad_arguments_refused bad_arguments_refused
    expect agent_absent_refused agent_absent_refused
    expect stage_tampered_refused stage_tampered_refused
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
    mutant_failures=0
    mutant cap_added 's/^CapabilityBoundingSet=CAP_NET_BIND_SERVICE$/CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_NET_ADMIN/'
    mutant protect_system_off -e '0,/^ProtectSystem=strict$/s//ProtectSystem=full/'
    mutant rw_path_widened 's/^ReadWritePaths=\$AGENT_STATE_DIR$/ReadWritePaths=\/var\/lib/'
    mutant user_changed_to_nonroot_without_spool_access '0,/^User=root$/s//User=nobody/'
    mutant listen_any_default 's/\[ "\$ANY" -eq 1 \] || fail/true || fail/'
    mutant tenant_dot_accepted -e 's/\[A-Za-z0-9_-\]+)/[A-Za-z0-9_.-]+)/' -e 's/^readonly NAME_RE=.*/readonly NAME_RE='"'"'^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$'"'"'/'
    mutant dropin_accepted 's/\[ -z "\$drop_ins" \] ||/true ||/'
    mutant health_age_changed 's/^readonly HEARTBEAT_MAX_AGE_SECONDS=180$/readonly HEARTBEAT_MAX_AGE_SECONDS=18000/'
    mutant settings_mode_widened 's/"\$DEST\$CONFIG_DIR\/\$KIND.yaml" 640/"$DEST$CONFIG_DIR\/$KIND.yaml" 644/'
    mutant other_unit_dir_ignored 's/^readonly OTHER_UNIT_DIRS=(\/run\/systemd\/system \/lib\/systemd\/system \/usr\/lib\/systemd\/system/readonly OTHER_UNIT_DIRS=(\/run\/systemd\/system \/lib\/systemd\/system/'
    mutant digest_unchecked 's/^(cd "\$WORK\/stage" \&\& sha256sum -c --strict --quiet SHA256SUMS) ||.*/true/'
    mutant rerun_differing_accepted 's/cmp -s "\$WORK\/settings.yaml" "\$DEST\$CONFIG_DIR\/\$KIND.yaml" ||/true ||/'
    printf 'mutants: %d surviving\n' "$mutant_failures"
    [ "$mutant_failures" -eq 0 ]
}

if [ "${1:-}" = mutants ]; then
    run_mutants
else
    run_checks
fi
