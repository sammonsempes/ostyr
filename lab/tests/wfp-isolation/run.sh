#!/usr/bin/env bash
# Usage: lab/tests/wfp-isolation/run.sh <task> <phase>
# Live proof of the sys-windows WFP isolation on a `windows-domain` lab (T954A3). Phases: setup, main, forward, dhcp, reboot, user, logs.
# The probe and the proof script run as SYSTEM scheduled tasks on ws (isolation drops the SSH session); the DC runs the echo server on 8443 and 9999.
# A watchdog task releases the isolation on ws after WATCHDOG_MINUTES whatever happens.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../../.." && pwd)"
task="${1:?usage: run.sh <task> <phase>}"
phase="${2:?phase}"
state="$repo/lab/state/$task"
key="$state/id_ed25519"
read -r _ dc_user dc_address < <(awk '$1 == "dc"' "$state/vms.txt")
read -r _ ws_user ws_address < <(awk '$1 == "ws"' "$state/vms.txt")
readonly WATCHDOG_MINUTES=14
readonly WATCHDOG_BOOT_MINUTES=4
readonly MAIN_SECONDS=560
readonly BASELINE_SCAN_AT=20
readonly ISOLATED_SCAN_AT=110
readonly FORWARD_BASELINE_AT=70
readonly FORWARD_ISOLATED_AT=125
readonly FORWARD_SECONDS=220
readonly DHCP_SECONDS=150
readonly REBOOT_SECONDS=300
readonly USER_SECONDS=270
readonly HELD_SERVER_SECONDS=15
readonly HELD_WS_SECONDS=20
readonly HELD_ISOLATE_AFTER=60
readonly HELD_SECONDS=300
readonly HELD_CLIENT_SECONDS=420
readonly HELD_TAIL_SECONDS=200
ssh_options=(-i "$key" -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)

ps_on() {
    local user="$1" address="$2" script="$3"
    ssh -n "${ssh_options[@]}" "$user@$address" "powershell -NoProfile -NonInteractive -EncodedCommand $(printf '%s' "\$ProgressPreference = 'SilentlyContinue'; $script" | iconv -f UTF-8 -t UTF-16LE | base64 -w0)" | tr -d '\r'
}

run_as_system() {
    local user="$1" address="$2" name="$3" command="$4"
    ps_on "$user" "$address" "Unregister-ScheduledTask -TaskName '$name' -Confirm:\$false -ErrorAction SilentlyContinue; \
\$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -ExecutionPolicy Bypass $command'; \
Register-ScheduledTask -TaskName '$name' -Action \$action -User 'SYSTEM' -RunLevel Highest -Force | Out-Null; Start-ScheduledTask -TaskName '$name'"
}

watchdog() {
    ps_on "$ws_user" "$ws_address" "\$a = New-ScheduledTaskAction -Execute 'C:\\proof\\isolation_probe.exe' -Argument 'release'; \
\$t1 = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes($WATCHDOG_MINUTES); \
\$t2 = New-ScheduledTaskTrigger -AtStartup; \$t2.Delay = 'PT$WATCHDOG_BOOT_MINUTES' + 'M'; \
Register-ScheduledTask -TaskName ostyr-watchdog -Action \$a -Trigger \$t1, \$t2 -User SYSTEM -RunLevel Highest -Force | Out-Null"
}

pause_seconds() {
    timeout "$1" tail -f /dev/null || true
}

ws_phase() {
    run_as_system "$ws_user" "$ws_address" "ostyr-proof-$1" "-File C:\\proof\\ws-proof.ps1 -Dc $dc_address -Phase $1"
}

collect() {
    ps_on "$ws_user" "$ws_address" "Get-ChildItem C:\\proof\\log-*.txt | ForEach-Object { '== ' + \$_.Name; Get-Content \$_.FullName }; '== sink'; Get-Content C:\\proof\\sink.txt -ErrorAction SilentlyContinue; exit 0"
    ps_on "$dc_user" "$dc_address" "Get-ChildItem C:\\proof\\dc-probe-*.txt | ForEach-Object { '== ' + \$_.Name; Get-Content \$_.FullName }"
}

collect_held() {
    ps_on "$ws_user" "$ws_address" "Get-Content C:\\proof\\log-held.txt, C:\\proof\\log-held-rx.txt | Sort-Object"
    ps_on "$dc_user" "$dc_address" "Get-Content C:\\proof\\dc-clients-held.txt, C:\\proof\\dc-tx-held.txt | Sort-Object"
}

case "$phase" in
setup)
    ps_on "$ws_user" "$ws_address" "New-Item -ItemType Directory -Force C:\\proof | Out-Null; Get-ChildItem C:\\proof -Include log-*,dc-*,sink* -Recurse | Remove-Item -Force"
    scp "${ssh_options[@]}" "$repo/target/x86_64-pc-windows-gnu/debug/examples/isolation_probe.exe" "$ws_user@$ws_address:C:/proof/isolation_probe.exe"
    scp "${ssh_options[@]}" "$here/ws-proof.ps1" "$ws_user@$ws_address:C:/proof/ws-proof.ps1"
    ps_on "$dc_user" "$dc_address" "New-Item -ItemType Directory -Force C:\\proof | Out-Null; Get-ChildItem C:\\proof -Include dc-probe-* -Recurse | Remove-Item -Force; \
\$nic = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { \$_.IPAddress -like '192.168.*' } | Select-Object -First 1); \
New-NetIPAddress -InterfaceAlias \$nic.InterfaceAlias -IPAddress ('192.168.' + (\$nic.IPAddress.Split('.')[2]) + '.200') -PrefixLength 24 -SkipAsSource \$false -ErrorAction SilentlyContinue | Out-Null; \
New-NetIPAddress -InterfaceAlias \$nic.InterfaceAlias -IPAddress 'fd00:954::1' -PrefixLength 64 -ErrorAction SilentlyContinue | Out-Null; \
Get-NetFirewallRule -DisplayName '*Echo Request*' | Enable-NetFirewallRule; \
(Get-NetIPAddress -InterfaceAlias \$nic.InterfaceAlias | ForEach-Object { \$_.IPAddress }) -join ' '"
    ps_on "$ws_user" "$ws_address" "Get-NetFirewallRule -DisplayName '*Echo Request*' | Enable-NetFirewallRule"
    scp "${ssh_options[@]}" "$here/dc-echo.ps1" "$here/dc-probe.ps1" "$here/dc-forward.ps1" "$dc_user@$dc_address:C:/proof/"
    run_as_system "$dc_user" "$dc_address" ostyr-echo "-File C:\\proof\\dc-echo.ps1"
    echo "dc ip $dc_address ws ip $ws_address"
    ;;
main)
    second="${dc_address%.*}.200"
    listening="$(ps_on "$ws_user" "$ws_address" "(Get-NetTCPConnection -State Listen | Select-Object -ExpandProperty LocalPort | Sort-Object -Unique) -join ','" | tail -1)"
    scan="-File C:\\proof\\dc-probe.ps1 -Ws $ws_address -Ws6 fd00:954::2 -Listed $dc_address -Second $second -Ports $listening,7777"
    watchdog
    ws_phase main
    pause_seconds "$BASELINE_SCAN_AT"
    run_as_system "$dc_user" "$dc_address" ostyr-probe-baseline "$scan -Tag baseline"
    pause_seconds "$((ISOLATED_SCAN_AT - BASELINE_SCAN_AT))"
    run_as_system "$dc_user" "$dc_address" ostyr-probe-isolated "$scan -Tag isolated"
    pause_seconds "$((MAIN_SECONDS - ISOLATED_SCAN_AT))"
    collect
    ;;
forward)
    watchdog
    ws_phase forward
    pause_seconds "$FORWARD_BASELINE_AT"
    run_as_system "$dc_user" "$dc_address" ostyr-forward-baseline "-File C:\\proof\\dc-forward.ps1 -Ws $ws_address -Tag forward-baseline"
    pause_seconds "$((FORWARD_ISOLATED_AT - FORWARD_BASELINE_AT))"
    run_as_system "$dc_user" "$dc_address" ostyr-forward-isolated "-File C:\\proof\\dc-forward.ps1 -Ws $ws_address -Tag forward-isolated"
    pause_seconds "$((FORWARD_SECONDS - FORWARD_ISOLATED_AT))"
    collect
    ;;
dhcp)
    watchdog
    ws_phase dhcp
    pause_seconds "$DHCP_SECONDS"
    collect
    ;;
reboot)
    watchdog
    ws_phase prep
    pause_seconds "$REBOOT_SECONDS"
    collect
    ;;
user)
    watchdog
    ws_phase user
    pause_seconds "$USER_SECONDS"
    collect
    ;;
held)
    watchdog
    second="${dc_address%.*}.200"
    scp "${ssh_options[@]}" "$here/dc-srv.ps1" "$here/dc-clients.ps1" "$dc_user@$dc_address:C:/proof/"
    scp "${ssh_options[@]}" "$here/ws-held.ps1" "$ws_user@$ws_address:C:/proof/"
    for pair in "$ws_user $ws_address ws-held" "$dc_user $dc_address dc-srv" "$dc_user $dc_address dc-clients"; do
        read -r who where script <<<"$pair"
        ps_on "$who" "$where" "Get-CimInstance Win32_Process -Filter \"Name='powershell.exe'\" | Where-Object { \$_.CommandLine -match '$script.ps1' } | ForEach-Object { Stop-Process -Id \$_.ProcessId -Force }; exit 0"
    done
    ps_on "$ws_user" "$ws_address" "Remove-Item C:\\proof\\log-held*.txt -ErrorAction SilentlyContinue; exit 0"
    ps_on "$dc_user" "$dc_address" "Remove-Item C:\\proof\\dc-clients-*.txt, C:\\proof\\dc-tx-*.txt -ErrorAction SilentlyContinue; exit 0"
    run_as_system "$dc_user" "$dc_address" ostyr-held-srv "-File C:\\proof\\dc-srv.ps1"
    pause_seconds "$HELD_SERVER_SECONDS"
    run_as_system "$ws_user" "$ws_address" ostyr-held-ws "-File C:\\proof\\ws-held.ps1 -Dc $dc_address -Dc6 fd00:954::1 -IsolateAfter $HELD_ISOLATE_AFTER -Seconds $HELD_SECONDS"
    pause_seconds "$HELD_WS_SECONDS"
    run_as_system "$dc_user" "$dc_address" ostyr-held-clients "-File C:\\proof\\dc-clients.ps1 -Ws $ws_address -Ws6 fd00:954::2 -Second $second -Dc $dc_address -Dc6 fd00:954::1 -Seconds $HELD_CLIENT_SECONDS -Tag held"
    pause_seconds "$((HELD_ISOLATE_AFTER + HELD_SECONDS + HELD_TAIL_SECONDS))"
    collect_held
    ;;
logs)
    collect
    ;;
*)
    echo "unknown phase $phase" >&2
    exit 2
    ;;
esac
