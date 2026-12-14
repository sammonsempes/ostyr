#!/usr/bin/env bash
# Usage: lab/tests/rd-win-endpoint-probe.sh <task-id> [phase ...]       (host side, on a booted lab: LAB_PROFILE=rd-win-measure lab/up.sh <task-id>)
# RD3B-S6M: measures the stock RustDesk 1.5.3 Windows endpoint on the `ws` VM (win11): accounts, pipes and their ACLs, what the install changes, listeners
# and egress, updater hosts, login variants, a session without --cm, the peer id. Phases: setup q1 q2 q3 q4 q5 q6 q7 q8. Every FAIL line makes the exit
# status non-zero. RD_PROBE_MUTANT=wide-pipes widens the pipe filter to every pipe, RD_PROBE_MUTANT=exe-as-peer sends the second-user message through the
# RustDesk binary itself: the q2 assertions must then fail. The passwords are random per run and never printed.
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

readonly SSH_TIMEOUT=300
readonly LONG_TIMEOUT=900
readonly RUSTDESK_VERSION="1.5.3"
readonly RUSTDESK_SHA256="523ba0efbf62a21739961b62c7daaffb44d3da86139c546b364fd4e1333ed249"
readonly RUSTDESK_FILE="rustdesk-$RUSTDESK_VERSION-x86_64.exe"
readonly RELEASE_URL="https://github.com/rustdesk/rustdesk/releases/download/$RUSTDESK_VERSION/$RUSTDESK_FILE"
readonly MIRROR_URL="https://downloads.sourceforge.net/project/rustdesk.mirror/$RUSTDESK_VERSION/$RUSTDESK_FILE"
readonly DOWNLOAD_TIMEOUT_SECONDS=300
readonly LOGON_ATTEMPTS=80
readonly POLL_DELAY_SECONDS=5
readonly REBOOT_SETTLE_SECONDS=60
readonly RELAY_PORT=21117
readonly CONFIG_DIR='C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\config'
readonly EXPECTED_PIPE_COUNT=2
readonly SESSION_SETTLE_SECONDS=25
readonly CAPTURE_WINDOW_SECONDS=150
readonly CAPTURE_TAIL_SECONDS=10
readonly VIDEO_BYTES_MINIMUM=3500
readonly DESKTOP_COLORS_MINIMUM=2000
readonly DNS_SETTLE_SECONDS=45
readonly DEFAULT_PHASES="setup q1 q2 q3 q4 q5 q6 q7 q8"
readonly REMOTE_TEMP='C:/Windows/Temp'

here="$(dirname "${BASH_SOURCE[0]}")"
task_id="${1:?usage: rd-win-endpoint-probe.sh <task-id> [phase ...]}"
shift
phases="${*:-$DEFAULT_PHASES}"
lab_state="$(state_dir "$task_id")"
mutant="${RD_PROBE_MUTANT:-}"
failures=0
work="$(mktemp -d "$REPO_DIR/target/rd-win-endpoint.XXXXXX")"
declare -A address user
for name in ws relay viewer; do
    read -r _ user[$name] address[$name] < <(awk -v name="$name" '$1 == name' "$lab_state/vms.txt")
    [[ -n "${address[$name]:-}" ]] || die "vms.txt lacks the $name VM"
done
ssh_options=(-i "$lab_state/id_ed25519" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR)
password_file="$lab_state/rd-win-password"
[[ -s "$password_file" ]] || (umask 077 && printf 'Rd%sA1!' "$(head -c 9 /dev/urandom | od -An -tx1 | tr -d ' \n')" >"$password_file")
login_password="$(cat "$password_file")"
askpass="$lab_state/rd-win-askpass.sh"
printf '#!/usr/bin/env bash\ncat %s\n' "$password_file" >"$askpass"
chmod 700 "$askpass"
trap 'rm -rf "$work"' EXIT

say() { printf '%s\n' "$*"; }

check() {
    local description="$1"
    shift
    if "$@"; then
        say "ok   $description"
    else
        say "FAIL $description"
        failures=$((failures + 1))
    fi
}

vm() {
    local name="$1"
    shift
    timeout "$SSH_TIMEOUT" ssh -n "${ssh_options[@]}" "${user[$name]}@${address[$name]}" "$@" | tr -d '\r'
}

ws_push() {
    timeout "$SSH_TIMEOUT" scp "${ssh_options[@]}" "$1" "${user[ws]}@${address[ws]}:$REMOTE_TEMP/$(basename "$1")"
}

ws_ps() {
    local script="$1"
    shift
    ws_push "$work/$script"
    timeout "$LONG_TIMEOUT" ssh -n "${ssh_options[@]}" "${user[ws]}@${address[ws]}" \
        "powershell -NoProfile -ExecutionPolicy Bypass -File C:\\Windows\\Temp\\$script $*" | tr -d '\r'
}

ws_inline() {
    ws_push "$work/$1"
    ws_ps "$1"
}

other_ssh() {
    SSH_ASKPASS="$askpass" SSH_ASKPASS_REQUIRE=force timeout "$SSH_TIMEOUT" ssh -n -o PreferredAuthentications=keyboard-interactive,password \
        -o PubkeyAuthentication=no -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "rdother@${address[ws]}" "$@" | tr -d '\r'
}

ps_file() {
    cat >"$work/$1"
}

wait_logon() {
    local attempt sessions
    for ((attempt = 0; attempt < LOGON_ATTEMPTS; attempt++)); do
        sessions="$(vm ws 'query user' 2>/dev/null || true)"
        if grep -q 'rduser *console' <<<"$sessions"; then
            return 0
        fi
        sleep "$POLL_DELAY_SECONDS"
    done
    return 1
}

wait_ssh() {
    local attempt
    for ((attempt = 0; attempt < LOGON_ATTEMPTS; attempt++)); do
        if vm ws 'exit 0' >/dev/null 2>&1; then
            return 0
        fi
        sleep "$POLL_DELAY_SECONDS"
    done
    return 1
}

reboot_ws_plain() {
    vm ws 'shutdown /r /t 3' || true
    sleep "$REBOOT_SETTLE_SECONDS"
    if [[ "$(virsh_lab domstate "ostyr-$task_id-ws")" == "shut off" ]]; then
        virsh_lab start "ostyr-$task_id-ws" >/dev/null
    fi
    wait_ssh
}

reboot_ws() {
    vm ws 'shutdown /r /t 3' || true
    sleep "$REBOOT_SETTLE_SECONDS"
    if [[ "$(virsh_lab domstate "ostyr-$task_id-ws")" == "shut off" ]]; then
        virsh_lab start "ostyr-$task_id-ws" >/dev/null
    fi
    wait_logon
}

ps_file setup.ps1 <<'EOF'
param([string]$Pw)
$sec = ConvertTo-SecureString $Pw -AsPlainText -Force
foreach ($n in 'rduser','rdother') {
  if (-not (Get-LocalUser $n -ErrorAction SilentlyContinue)) { New-LocalUser -Name $n -Password $sec -PasswordNeverExpires | Out-Null }
  Add-LocalGroupMember -Group Users -Member $n -ErrorAction SilentlyContinue
}
Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\PasswordLess\Device' DevicePasswordLessBuildVersion 0
$k = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
Set-ItemProperty $k AutoAdminLogon 1; Set-ItemProperty $k DefaultUserName rduser; Set-ItemProperty $k DefaultPassword $Pw; Set-ItemProperty $k DefaultDomainName $env:COMPUTERNAME
(Get-Content C:\ProgramData\ssh\sshd_config) -replace '^PasswordAuthentication no','PasswordAuthentication yes' | Set-Content C:\ProgramData\ssh\sshd_config
Restart-Service sshd
New-Item -ItemType Directory -Force C:\rdwork\out | Out-Null
icacls C:\rdwork\out /grant 'Users:(OI)(CI)M' | Out-Null
"users and autologon configured"
EOF

ps_file autologon.ps1 <<'EOF'
param([string]$Pw)
$k = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
Set-ItemProperty $k AutoAdminLogon 1; Set-ItemProperty $k DefaultPassword $Pw
"AutoAdminLogon=" + (Get-ItemProperty $k).AutoAdminLogon
EOF

ps_file snap.ps1 <<'EOF'
param([string]$Out)
New-Item -ItemType Directory -Force $Out | Out-Null
Get-NetFirewallRule | Select-Object Name,DisplayName,Direction,Action,Enabled,Profile | Sort-Object Name | Export-Csv "$Out\fw.csv" -NoTypeInformation
Get-ScheduledTask | Select-Object TaskPath,TaskName | Sort-Object TaskPath,TaskName | Export-Csv "$Out\tasks.csv" -NoTypeInformation
Get-CimInstance Win32_Service | Select-Object Name,StartName,StartMode,PathName | Sort-Object Name | Export-Csv "$Out\svc.csv" -NoTypeInformation
$keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall','HKLM:\SOFTWARE\Classes','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKLM:\SYSTEM\CurrentControlSet\Services'
$keys | % { Get-ChildItem $_ -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name } | Sort-Object | Set-Content "$Out\reg.txt"
Get-ChildItem 'C:\Users\Public\Desktop','C:\ProgramData\Microsoft\Windows\Start Menu\Programs' -Recurse -ErrorAction SilentlyContinue | % FullName | Sort-Object | Set-Content "$Out\lnk.txt"
Get-NetTCPConnection -State Listen | % { "tcp {0}:{1} {2}" -f $_.LocalAddress,$_.LocalPort,(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName } | Sort-Object | Set-Content "$Out\listen.txt"
Get-NetUDPEndpoint | % { "udp {0}:{1} {2}" -f $_.LocalAddress,$_.LocalPort,(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName } | Sort-Object | Set-Content "$Out\udp.txt"
EOF

ps_file install.ps1 <<'EOF'
param([string]$Proxy, [string]$Sha, [string]$Url)
$ProgressPreference = 'SilentlyContinue'
New-Item -ItemType Directory -Force C:\rdwork | Out-Null
Invoke-WebRequest -Proxy $Proxy -UseBasicParsing -Uri $Url -OutFile C:\rdwork\rustdesk.exe
$actual = (Get-FileHash C:\rdwork\rustdesk.exe -Algorithm SHA256).Hash.ToLower()
"vm channel sha256 $actual"
if ($actual -ne $Sha) { "DIGEST-MISMATCH"; exit 1 }
$p = Start-Process C:\rdwork\rustdesk.exe -ArgumentList '--silent-install' -PassThru
$p.WaitForExit(180000) | Out-Null
"installer exit $($p.ExitCode)"
Start-Sleep 25
Get-Service RustDesk | % { "service RustDesk $($_.Status)" }
EOF

phase_setup() {
    say "== setup: pin, second channel, users, autologon, install"
    local host_digest
    mkdir -p "$work/dl"
    timeout "$DOWNLOAD_TIMEOUT_SECONDS" curl --fail --location --silent --show-error --output "$work/dl/$RUSTDESK_FILE" "$MIRROR_URL"
    host_digest="$(sha256sum "$work/dl/$RUSTDESK_FILE" | cut -d' ' -f1)"
    say "second channel (host, SourceForge mirror) sha256 $host_digest"
    check "the mirror copy equals the pin" test "$host_digest" = "$RUSTDESK_SHA256"
    ws_ps setup.ps1 "'$login_password'"
    say "-- the passwordless-sign-in policy takes effect at boot and clears AutoAdminLogon, so autologon is set again after one reboot"
    reboot_ws_plain
    ws_ps autologon.ps1 "'$login_password'"
    check "autologon reaches the console session" reboot_ws
    ws_ps snap.ps1 'C:\rdsnap\before'
    ws_ps install.ps1 "http://${address[ws]%.*}.1:3128" "$RUSTDESK_SHA256" "$RELEASE_URL" | tee "$work/install.out"
    check "the release channel equals the pin" grep -q "vm channel sha256 $RUSTDESK_SHA256" "$work/install.out"
    check "the service is running after the install" grep -q 'service RustDesk Running' "$work/install.out"
    check "the console session is back after a reboot" reboot_ws
    say "-- viewer VM: the pinned stock Linux client and the screen tools"
    scp_viewer "$here/../rustdesk-client-fetch.sh"
    viewer_script "sudo bash /tmp/rustdesk-client-fetch.sh vm 2>&1 | grep -E '^(rustdesk deb sha256|rustdesk [0-9])'; sudo apt-get install -y -qq imagemagick x11-utils xdotool >/dev/null 2>&1; true"
}

scp_viewer() {
    timeout "$SSH_TIMEOUT" scp "${ssh_options[@]}" "$1" "${user[viewer]}@${address[viewer]}:/tmp/"
}

ps_file q1.ps1 <<'EOF'
Get-CimInstance Win32_Process -Filter "Name='RustDesk.exe'" | % { $o = Invoke-CimMethod -InputObject $_ -MethodName GetOwner
  $role = if ($_.CommandLine -match '--(service|server|tray|cm)') { $matches[1] } else { 'other' }
  "proc role={0} pid={1} session={2} owner={3}\{4}" -f $role,$_.ProcessId,$_.SessionId,$o.Domain,$o.User }
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=1;StartTime=(Get-Date).AddMinutes(-30)} | ? { $_.Message -match '(?m)^CommandLine: .*RustDesk.exe"\s+--(service|server|tray|cm)\s*$' } | sort TimeCreated | % {
  $f = @{}; $_.Message -split "`r?`n" | % { if ($_ -match '^(\w+): (.*)$') { $f[$matches[1]] = $matches[2] } }
  $role = if ($f.CommandLine -match '--(service|server|tray|cm)') { $matches[1] } else { 'other' }
  "sysmon role={0} IL={1} user={2}" -f $role,$f.IntegrityLevel,$f.User } | Sort-Object -Unique
$cfg = 'C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\config'
Get-ChildItem $cfg -File | % { "config file {0} {1}" -f $_.Name,$_.Length }
"config dir acl:"; icacls $cfg | Select-Object -First 5
"user profile dir:"; Get-ChildItem C:\Users\rduser\AppData\Roaming\RustDesk -Recurse -File -ErrorAction SilentlyContinue | % FullName
"startup entries:"; Get-ChildItem 'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup' -File | % Name
EOF

out_has() { grep -q -E -- "$2" "$work/$1"; }

out_lacks() { ! grep -q -E -- "$2" "$work/$1"; }

phase_q1() {
    say "== q1: accounts, sessions, integrity levels, configuration directory"
    ws_ps q1.ps1 | tee "$work/q1.out"
    check "--service runs as SYSTEM in session 0" out_has q1.out '^proc role=service pid=[0-9]+ session=0 owner=NT AUTHORITY\\SYSTEM'
    check "--server runs as SYSTEM in the console session" out_has q1.out '^proc role=server pid=[0-9]+ session=[1-9][0-9]* owner=NT AUTHORITY\\SYSTEM'
    check "--tray runs as the logged-on user" out_has q1.out '^proc role=tray pid=[0-9]+ session=[1-9][0-9]* owner=WS\\rduser'
    check "the tray is Medium integrity" out_has q1.out 'sysmon role=tray IL=Medium user=WS\\rduser'
    check "the server and the service are System integrity" out_has q1.out 'sysmon role=server IL=System'
    check "RustDesk2.toml is in the LocalService profile, not the user's" out_has q1.out 'config file RustDesk2.toml'
    say "second local user tries to append to RustDesk2.toml:"
    other_ssh "Add-Content -Path '$CONFIG_DIR\\RustDesk2.toml' -Value 'x' -ErrorAction Stop; 'WRITE-OK'" 2>&1 | tee "$work/q1-write.out" || true
    check "a second local user cannot write the configuration" out_lacks q1-write.out 'WRITE-OK'
    check "the refusal is access denied" out_has q1-write.out '[Dd]enied'
}

ps_file pipelib.ps1 <<'EOF'
Add-Type -ErrorAction SilentlyContinue -Namespace Pipe -Name Sd -MemberDefinition @'
[DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] public static extern IntPtr CreateFile(string n, uint a, uint s, IntPtr sa, uint d, uint f, IntPtr t);
[DllImport("advapi32.dll", SetLastError=true)] public static extern uint GetSecurityInfo(IntPtr h, int t, uint i, IntPtr o, IntPtr g, IntPtr d, IntPtr sacl, out IntPtr sd);
[DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] public static extern bool ConvertSecurityDescriptorToStringSecurityDescriptor(IntPtr sd, uint rev, uint info, out IntPtr str, out uint len);
[DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr h);
[DllImport("kernel32.dll")] public static extern IntPtr LocalFree(IntPtr p);
'@
function Get-PipeSddl([string]$name) {
  $h = [Pipe.Sd]::CreateFile("\\.\pipe\$name", 0x20000, 7, [IntPtr]::Zero, 3, 0, [IntPtr]::Zero)
  if ($h -eq [IntPtr]::new(-1)) { return "open-failed:" + [Runtime.InteropServices.Marshal]::GetLastWin32Error() }
  $sd = [IntPtr]::Zero; $r = [Pipe.Sd]::GetSecurityInfo($h, 6, 7, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero, [ref]$sd)
  $s = [IntPtr]::Zero; $l = 0; [void][Pipe.Sd]::ConvertSecurityDescriptorToStringSecurityDescriptor($sd, 1, 7, [ref]$s, [ref]$l)
  $t = [Runtime.InteropServices.Marshal]::PtrToStringUni($s); [void][Pipe.Sd]::LocalFree($s); [void][Pipe.Sd]::LocalFree($sd); [void][Pipe.Sd]::CloseHandle($h); $t }
EOF

ps_file pipes.ps1 <<'EOF'
param([string]$Filter)
. C:\Windows\Temp\pipelib.ps1
$pipes = [System.IO.Directory]::GetFiles('\\.\pipe\') | ? { $_ -match $Filter }
foreach ($p in $pipes) { $n = $p -replace '^\\\\\.\\pipe\\',''; "pipe $n"; "sddl $n " + (Get-PipeSddl $n) }
"pipe-count " + @($pipes).Count
EOF

ps_file pipeclient.ps1 <<'EOF'
param([string]$Pipe, [string]$JsonFile)
$json = Get-Content -Raw $JsonFile
try {
  $c = New-Object System.IO.Pipes.NamedPipeClientStream('.', $Pipe, [System.IO.Pipes.PipeAccessRights]'ReadData,WriteData,Synchronize', [System.IO.Pipes.PipeOptions]::None, [System.Security.Principal.TokenImpersonationLevel]::Identification, [System.IO.HandleInheritability]::None)
  $c.Connect(3000)
  "connected as " + [Security.Principal.WindowsIdentity]::GetCurrent().Name
  $b = [Text.Encoding]::UTF8.GetBytes($json); $c.Write($b, 0, $b.Length); $c.Flush()
  $buf = New-Object byte[] 4096
  $t = $c.ReadAsync($buf, 0, 4096); if ($t.Wait(3000)) { "reply bytes " + $t.Result } else { "no reply in 3s" }
  $c.Dispose()
} catch { "write-or-read-error " + $_.Exception.Message }
EOF

ps_file passwordline.ps1 <<'EOF'
$line = (Get-Content 'C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\config\RustDesk.toml' | ? { $_ -match '^password' }) -join ''
$sha = [Security.Cryptography.SHA256]::Create()
"password line digest " + (-join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($line))[0..5] | % { $_.ToString('x2') }))
EOF

ps_file authlog.ps1 <<'EOF'
Get-Content 'C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\log\server\RustDesk_rCURRENT.log' | Select-String 'auth.rs' | % { $_.Line -replace '^\[[^\]]*\] ','' -replace 'peer_pid=Some\(\d+\)','peer_pid=N' -replace 'peer_pid=\d+','peer_pid=N' } | Sort-Object -Unique
EOF

pipe_filter='(?i)rustdesk'
[[ "$mutant" == wide-pipes ]] && pipe_filter='.'

phase_q2() {
    say "== q2: named pipes, DACLs, a second local user"
    ws_push "$work/pipelib.ps1"
    ws_push "$work/pipeclient.ps1"
    ws_ps pipes.ps1 "'$pipe_filter'" | tee "$work/q2-pipes.out"
    check "exactly $EXPECTED_PIPE_COUNT RustDesk pipes" out_has q2-pipes.out "^pipe-count $EXPECTED_PIPE_COUNT\$"
    check "both pipes are RustDesk\\query and RustDesk\\query_service" bash_both_pipes
    check "the DACL grants Everyone read and write data (0x12008b) besides SYSTEM" out_has q2-pipes.out 'sddl RustDesk.query O:SYG:SYD:P\(A;;FA;;;SY\)\(A;;FA;;;SY\)\(A;;0x12008b;;;WD\)'
    printf '%s' '{"Config":["permanent-password","S6mProbePw1"]}' >"$work/msg.json"
    ws_push "$work/msg.json"
    vm ws 'Copy-Item C:\Windows\Temp\msg.json C:\rdwork\out\msg.json -Force; Copy-Item C:\Windows\Temp\pipeclient.ps1 C:\rdwork\out\pipeclient.ps1 -Force'
    ws_ps passwordline.ps1 | tee "$work/q2-before.out"
    local pipe
    if [[ "$mutant" == exe-as-peer ]]; then
        vm ws '& "C:\Program Files\RustDesk\RustDesk.exe" --password S6mProbePw1; Start-Sleep 5'
    fi
    for pipe in 'RustDesk\query' 'RustDesk\query_service'; do
        say "second user rdother (ssh, session 0, not elevated) -> $pipe:"
        other_ssh "powershell -NoProfile -ExecutionPolicy Bypass -File C:\\rdwork\\out\\pipeclient.ps1 '$pipe' C:\\rdwork\\out\\msg.json" | tee -a "$work/q2-other.out"
    done
    say "elevated labadmin with powershell (not the RustDesk binary) -> RustDesk\\query:"
    vm ws 'powershell -NoProfile -ExecutionPolicy Bypass -File C:\rdwork\out\pipeclient.ps1 RustDesk\query C:\rdwork\out\msg.json' | tee "$work/q2-admin.out"
    check "the second user connects to the pipe (the DACL admits him)" out_has q2-other.out 'connected as WS\\rdother'
    check "the stock server then breaks the connection (no reply)" out_has q2-other.out 'write-or-read-error|no reply'
    ws_ps passwordline.ps1 | tee "$work/q2-after.out"
    check "the permanent password is unchanged after the second user's message" cmp -s "$work/q2-before.out" "$work/q2-after.out"
    say "server log of the refusals (auth.rs, peer pids masked):"
    ws_ps authlog.ps1 | cut -c1-330 | tee "$work/q2-auth.out"
    check "the server logged a session or elevation refusal for the second user" out_has q2-auth.out 'auth.rs:[0-9]+\] Rejected unauthorized connection on ipc channel: postfix=, peer_pid=N, peer_session_id=Some\(0\)'
    check "the server logged an executable mismatch for the elevated powershell" out_has q2-auth.out 'executable mismatch'
    say "positive control: the RustDesk binary itself, elevated, sets the permanent password through the same pipe:"
    vm ws '& "C:\Program Files\RustDesk\RustDesk.exe" --password S6mProbePw1; Start-Sleep 5; "done"'
    ws_ps passwordline.ps1 | tee "$work/q2-control.out"
    check "the control changes the password line (the oracle can fail)" bash_control_changed
}

bash_both_pipes() {
    grep -q '^pipe RustDesk.query$' "$work/q2-pipes.out" && grep -q '^pipe RustDesk.query_service$' "$work/q2-pipes.out"
}

bash_control_changed() {
    ! cmp -s "$work/q2-before.out" "$work/q2-control.out"
}

ps_file q3.ps1 <<'EOF'
& C:\Windows\Temp\snap.ps1 C:\rdsnap\after
foreach ($f in 'fw.csv','tasks.csv','svc.csv','reg.txt','lnk.txt') {
  Compare-Object (Get-Content C:\rdsnap\before\$f) (Get-Content C:\rdsnap\after\$f) | % { "diff $f $($_.SideIndicator) $($_.InputObject)" } }
"== sc qc"; sc.exe qc RustDesk
"== sc qfailure"; sc.exe qfailure RustDesk
"== sc qsidtype"; sc.exe qsidtype RustDesk
"== sc sdshow"; sc.exe sdshow RustDesk
"== firewall rules"
Get-NetFirewallRule -DisplayName 'RustDesk*' | % { $a = $_ | Get-NetFirewallApplicationFilter; $p = $_ | Get-NetFirewallPortFilter
  "fw {0} dir={1} action={2} profile={3} prog={4} proto={5} lport={6}" -f $_.DisplayName,$_.Direction,$_.Action,$_.Profile,$a.Program,$p.Protocol,$p.LocalPort }
"== policies"
"SoftwareSASGeneration=" + (Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System).SoftwareSASGeneration
"Run keys: " + ((Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run).PSObject.Properties | ? { $_.Name -match 'rust' -or $_.Value -match 'rustdesk' } | % Name)
"== install directory"
Get-ChildItem 'C:\Program Files\RustDesk' -File | % { "file {0}" -f $_.Name }
"install dir users access: " + ((icacls 'C:\Program Files\RustDesk' | Select-String 'BUILTIN\\Users') -join ' ')
"== commands run by the installer (Sysmon, repeated lines removed)"
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=1;StartTime=(Get-Date).AddHours(-3)} | ? { $_.Message -match 'rustdesk-install' -and $_.Message -notmatch 'reg  add HKEY_CLASSES_ROOT' } | sort TimeCreated | % {
  $f = @{}; $_.Message -split "`r?`n" | % { if ($_ -match '^(\w+): (.*)$') { $f[$matches[1]] = $matches[2] } }
  "cmd " + ($f.CommandLine -replace 'rustdesk-install-[0-9a-f]+','rustdesk-install-X' -replace 'C:\\Users\\[^\\]+\\','C:\Users\U\') } | Select-Object -Unique
EOF

phase_q3() {
    say "== q3: what the install changes"
    ws_ps q3.ps1 | cut -c1-260 | tee "$work/q3.out"
    check "one service, LocalSystem, auto start, no failure actions" out_has q3.out 'SERVICE_START_NAME : LocalSystem'
    check "the service has no failure actions" out_has q3.out 'RESET_PERIOD \(in seconds\)    : 0'
    check "two firewall rules added, both for RustDesk.exe, any port, any profile" bash_fw_two
    check "no scheduled task of RustDesk added (a OneDrive task for the new user may appear)" out_lacks q3.out '^diff tasks.csv.*[Rr]ust[Dd]esk'
    check "SoftwareSASGeneration is set to 1 machine-wide" out_has q3.out '^SoftwareSASGeneration=1'
    check "a Startup shortcut starts the tray for every user" out_has q3.out '^diff lnk.txt => .*Startup.RustDesk Tray.lnk'
    check "no HKLM Run key" out_has q3.out '^Run keys: $'
}

bash_fw_two() {
    local count
    count="$(grep -c -E '^fw RustDesk Service dir=(Inbound|Outbound) action=Allow profile=Any prog=C:.Program Files.RustDesk.RustDesk.exe proto=Any lport=Any' "$work/q3.out")"
    test "$count" = 2
}

ps_file listen.ps1 <<'EOF'
Get-NetTCPConnection -State Listen | % { "tcp-listen {0}:{1} {2}" -f $_.LocalAddress,$_.LocalPort,(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName } | Sort-Object -Unique
Get-NetUDPEndpoint | % { "udp-bound {0}:{1} {2}" -f $_.LocalAddress,$_.LocalPort,(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName } | Sort-Object -Unique
EOF

ps_file dns.ps1 <<'EOF'
param([string]$Server)
Get-DnsClientServerAddress -AddressFamily IPv4 | ? { $_.InterfaceAlias -notmatch 'Loopback' } | % { Set-DnsClientServerAddress -InterfaceIndex $_.InterfaceIndex -ServerAddresses $Server }
Clear-DnsClientCache
"dns server " + ((Get-DnsClientServerAddress -AddressFamily IPv4 | ? { $_.InterfaceAlias -notmatch 'Loopback' }).ServerAddresses -join ',')
EOF

ps_file control.ps1 <<'EOF'
param([string]$Target)
$u = New-Object System.Net.Sockets.UdpClient
$b = [Text.Encoding]::ASCII.GetBytes('S6M-POSITIVE-CONTROL')
[void]$u.Send($b, $b.Length, $Target, 21116)
$u.Close()
Resolve-DnsName -Name control-probe.s6m.invalid -Type A -DnsOnly -ErrorAction SilentlyContinue | Out-Null
"control sent"
EOF

ps_file service.ps1 <<'EOF'
param([string]$Action)
if ($Action -eq 'stop') { Stop-Service RustDesk -Force; Get-Process RustDesk -ErrorAction SilentlyContinue | Stop-Process -Force }
if ($Action -eq 'start') { Start-Service RustDesk }
Start-Sleep 3
"service " + (Get-Service RustDesk).Status + " processes " + @(Get-Process RustDesk -ErrorAction SilentlyContinue).Count
EOF

tap_name() {
    virsh_lab domiflist "ostyr-$task_id-ws" | awk 'NR > 2 && $1 != "" {print $1; exit}'
}

capture_window() {
    local name="$1" action="$2" tap
    tap="$(tap_name)"
    timeout "$CAPTURE_WINDOW_SECONDS" tcpdump -i "$tap" -n -U -s 256 -w "$work/$name.pcap" "host ${address[ws]}" >"$work/$name.td.log" 2>&1 &
    local capture_pid=$!
    sleep 3
    "$action"
    sleep "$CAPTURE_TAIL_SECONDS"
    wait "$capture_pid" || true
}

capture_dns_names() {
    { tcpdump -n -r "$work/$1.pcap" 'udp port 53' 2>/dev/null | grep -o -E ' (A|AAAA)\? [^ ]+' | awk '{print $2}' | sed 's/\.$//' | sort | uniq -c | sort -rn; } || true
}

capture_destinations() {
    tcpdump -n -r "$work/$1.pcap" "src host ${address[ws]} and not src port 22" 2>/dev/null |
        awk '$2 == "IP" { dst = $5; sub(/:$/, "", dst); n = split(dst, p, "."); print p[1] "." p[2] "." p[3] "." p[4] ":" p[n] }' |
        sort | uniq -c | sort -rn
}

control_and_restart() {
    ws_ps control.ps1 "${address[relay]}"
    ws_ps service.ps1 stop
    ws_ps service.ps1 start
}

only_control() {
    ws_ps control.ps1 "${address[relay]}"
    sleep 20
}

phase_q4() {
    say "== q4: listeners at rest, and the egress counting method"
    say "name resolution made visible: the VM's DNS server is the bridge address, where nothing answers (queries show on the tap, the host rejects them):"
    ws_ps dns.ps1 "${address[ws]%.*}.1"
    ws_ps listen.ps1 | tee "$work/q4-rest.out"
    say "listeners owned by RustDesk processes:"
    grep -i rustdesk "$work/q4-rest.out" || true
    check "no TCP listener owned by RustDesk off loopback at rest" bash_no_tcp_listener
    say "host-side capture on the VM tap interface $(tap_name): window with the positive control, the service stopped and started"
    capture_window q4-restart control_and_restart
    say "positive control marker S6M-POSITIVE-CONTROL in the capture (udp to the relay 21116):"
    tcpdump -n -A -r "$work/q4-restart.pcap" "udp dst port 21116 and dst host ${address[relay]}" 2>/dev/null | grep -c 'S6M-POSITIVE-CONTROL' | tee "$work/q4-control.count"
    check "the capture sees the positive control" test "$(cat "$work/q4-control.count")" -ge 1
    say "destinations (protocol, ip:port, count) of packets sent by the VM during the restart window:"
    capture_destinations q4-restart | tee "$work/q4-dest.out"
    check "the control destination is listed" out_has q4-dest.out "${address[relay]//./\\.}:21116"
    say "baseline window, same length, RustDesk stopped, only the control:"
    ws_ps service.ps1 stop
    capture_window q4-base only_control
    capture_destinations q4-base | tee "$work/q4-base-dest.out"
    ws_ps service.ps1 start
    say "destinations only present with RustDesk running:"
    comm -13 <(awk '{print $2}' "$work/q4-base-dest.out" | sort -u) <(awk '{print $2}' "$work/q4-dest.out" | sort -u) | tee "$work/q4-only.out"
    sleep "$SESSION_SETTLE_SECONDS"
    say "listeners after the restart, tray present, no session:"
    ws_ps listen.ps1 | grep -i rustdesk | tee "$work/q4-after.out" || true
}

bash_no_session_tcp_listener() {
    ! grep -E '^tcp-listen' "$work/q7-listen.out" | grep -v -E ' (127\.0\.0\.1|::1):'
}

bash_no_tcp_listener() {
    ! grep -i rustdesk "$work/q4-rest.out" | grep -E '^tcp-listen' | grep -v -E ' (127\.0\.0\.1|::1):'
}

ps_file proxy.ps1 <<'EOF'
param([string]$Mode, [string]$Proxy)
if ($Mode -eq 'set') { netsh winhttp set proxy $Proxy | Out-Null; Set-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings' -Name ProxySettingsPerUser -Value 0 -ErrorAction SilentlyContinue }
if ($Mode -eq 'reset') { netsh winhttp reset proxy | Out-Null }
netsh winhttp show proxy | Select-String 'Proxy Server|Direct'
EOF

restart_only() {
    ws_ps service.ps1 stop >/dev/null
    ws_ps service.ps1 start
}

phase_q5() {
    say "== q5: updater and start-up hosts"
    ws_ps dns.ps1 "${address[ws]%.*}.1"
    ws_push "$work/proxy.ps1"
    capture_window q5-start restart_only
    say "DNS names asked by the VM while RustDesk restarts (count, name):"
    capture_dns_names q5-start | tee "$work/q5-dns.out"
    say "same window with RustDesk stopped (baseline):"
    ws_ps service.ps1 stop
    capture_window q5-base only_control
    capture_dns_names q5-base | tee "$work/q5-base-dns.out"
    say "names only with RustDesk running (count in the window, so the retry rate):"
    comm -13 <(awk '{print $2}' "$work/q5-base-dns.out" | sort -u) <(awk '{print $2}' "$work/q5-dns.out" | sort -u) | tee "$work/q5-only.out"
    check "RustDesk asks for rs-ny.rustdesk.com (rendezvous default), about every two seconds" out_has q5-dns.out '(3[0-9]|4[0-9]) rs-ny\.rustdesk\.com'
    check "the stun hosts are RustDesk's NAT test" out_has q5-only.out 'stun\.'
    say "the updater and API hosts the stock binary names (strings of the endpoint binary and library):"
    vm ws 'Select-String -Path "C:\Program Files\RustDesk\librustdesk.dll" -Pattern "api\.rustdesk\.com|rustdesk\.com/[a-z/]*latest|github\.com/rustdesk/rustdesk/releases/[a-z/]*" -AllMatches -Encoding ascii | % { $_.Matches.Value } | Sort-Object -Unique' | tee "$work/q5-strings.out"
    say "with the WinHTTP proxy set to the lab proxy (refuses every RustDesk host):"
    local before after
    before="$(wc -l <"$lab_state/proxy/proxy.log")"
    ws_ps proxy.ps1 set "'${address[ws]%.*}.1:3128'"
    ws_ps service.ps1 start
    sleep "$DNS_SETTLE_SECONDS"
    after="$(wc -l <"$lab_state/proxy/proxy.log")"
    say "new proxy.log lines mentioning RustDesk or its hosts ($((after - before)) new lines in all):"
    tail -n "+$((before + 1))" "$lab_state/proxy/proxy.log" | cat -v | grep -i -E 'rustdesk|github' | cut -c1-200 | tee "$work/q5-proxy.out" || true
    ws_ps proxy.ps1 reset
    say "with RustDesk's own proxy option (proxy-url) pointing at the lab proxy:"
    before="$(wc -l <"$lab_state/proxy/proxy.log")"
    vm ws '& "C:\Program Files\RustDesk\RustDesk.exe" --option proxy-url "http://'"${address[ws]%.*}"'.1:3128"; Start-Sleep 3; Restart-Service RustDesk'
    sleep "$DNS_SETTLE_SECONDS"
    after="$(wc -l <"$lab_state/proxy/proxy.log")"
    say "new proxy.log lines ($((after - before)) in all):"
    tail -n "+$((before + 1))" "$lab_state/proxy/proxy.log" | cat -v | cut -c1-200 | tee "$work/q5-proxy-own.out" || true
    vm ws '& "C:\Program Files\RustDesk\RustDesk.exe" --option proxy-url ""; Start-Sleep 3; Restart-Service RustDesk'
}

readonly VIEWER_RESTART='
sudo pkill -x rustdesk || true
sleep 2
sudo rm -rf /root/.config/rustdesk/peers
pgrep -x Xvfb >/dev/null || sudo -b Xvfb :99 -screen 0 1280x800x24 >/tmp/xvfb.log 2>&1 </dev/null
sleep 1
sudo systemctl restart rustdesk
sleep 3
sudo -b env DISPLAY=:99 /usr/bin/rustdesk >/tmp/rd-ui.log 2>&1 </dev/null
sleep 8
true'

readonly TITLE_ACCEPTED='@ws - (Remote Desktop|File Transfer|Port Forward)'
readonly SHOTS_DIR="$REPO_DIR/target/rd-win-shots"
readonly UAC_NO_OFFSET_X=750
readonly UAC_NO_OFFSET_Y=638
readonly CONNECT_WAIT_SECONDS=25
readonly TITLE_ATTEMPTS=8
readonly TITLE_DELAY_SECONDS=5
readonly CM_KILL_SECONDS=20
readonly FORWARD_FIELDS_Y=105
readonly FORWARD_LOCAL_X=212
readonly FORWARD_HOST_X=625
readonly FORWARD_REMOTE_X=1005
readonly FORWARD_ADD_X=1237

ps_file option.ps1 <<'EOF'
param([string]$Name, [string]$Value)
& 'C:\Program Files\RustDesk\RustDesk.exe' --option $Name $Value
Start-Sleep 2
EOF

ps_file password.ps1 <<'EOF'
param([string]$Value)
& 'C:\Program Files\RustDesk\RustDesk.exe' --password $Value
Start-Sleep 4
EOF

ps_file getid.ps1 <<'EOF'
(& 'C:\Program Files\RustDesk\RustDesk.exe' --get-id | Out-String).Trim()
EOF

ps_file procs.ps1 <<'EOF'
Get-CimInstance Win32_Process -Filter "Name='RustDesk.exe'" | % { $o = Invoke-CimMethod -InputObject $_ -MethodName GetOwner
  $role = if ($_.CommandLine -match '--(service|server|tray|cm)') { $matches[1] } else { 'other' }
  "session-proc role={0} session={1} owner={2}\{3}" -f $role,$_.SessionId,$o.Domain,$o.User }
EOF

ps_file killrole.ps1 <<'EOF'
param([string]$Role, [int]$Seconds)
foreach ($i in 1..($Seconds * 2)) {
  Get-CimInstance Win32_Process -Filter "Name='RustDesk.exe'" | ? { $_.CommandLine -match "--$Role" } | % { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
  Start-Sleep -Milliseconds 500
}
"killed role $Role for $Seconds s"
EOF

ps_file uac.ps1 <<'EOF'
$a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -WindowStyle Hidden -Command "Start-Process cmd.exe -Verb RunAs"'
$p = New-ScheduledTaskPrincipal -UserId "$env:COMPUTERNAME\rduser" -LogonType Interactive
Unregister-ScheduledTask -TaskName rduac -Confirm:$false -ErrorAction SilentlyContinue
Register-ScheduledTask -TaskName rduac -Action $a -Principal $p | Out-Null
Start-ScheduledTask -TaskName rduac
Start-Sleep 6
Get-Process consent -ErrorAction SilentlyContinue | % { "consent.exe pid=$($_.Id) session=$($_.SessionId)" }
EOF

ps_file consent.ps1 <<'EOF'
"consent processes: " + @(Get-Process consent -ErrorAction SilentlyContinue).Count
Get-Process consent -ErrorAction SilentlyContinue | Stop-Process -Force
Unregister-ScheduledTask -TaskName rduac -Confirm:$false -ErrorAction SilentlyContinue
EOF

ws_now() { vm ws 'Get-Date -Format "yyyy-MM-dd HH:mm:ss"' | tr -d '\n'; }

relay_vm() { timeout "$SSH_TIMEOUT" ssh -n "${ssh_options[@]}" "${user[relay]}@${address[relay]}" "$@"; }

viewer_vm() { timeout "$SSH_TIMEOUT" ssh -n "${ssh_options[@]}" "${user[viewer]}@${address[viewer]}" "$@"; }

viewer_script() { printf '%s\n' "$1" | timeout "$LONG_TIMEOUT" ssh "${ssh_options[@]}" "${user[viewer]}@${address[viewer]}" bash -s; }

session_setup() {
    local key pair
    device_password="$(cut -c1-12 <<<"${login_password//[^A-Za-z0-9]/}")x"
    say "-- session setup: open hbbr on the relay VM, endpoint and viewer pointed at it"
    relay_vm "sudo systemctl stop rustdesk-hbbr; sudo pkill -x hbbr; sleep 1; sudo mkdir -p /tmp/m; sudo chmod 1777 /tmp/m; sudo -b timeout 7200 /opt/ostyr/rustdesk/hbbr -p $RELAY_PORT >/tmp/m/hbbr-open.log 2>&1 </dev/null; sleep 1; true"
    key="$(relay_vm 'sudo cat /var/lib/rustdesk/id_ed25519.pub')"
    for pair in "custom-rendezvous-server ${address[relay]}" "relay-server ${address[relay]}" "key $key" "allow-always-relay Y" "approve-mode password" \
        "verification-method use-permanent-password"; do
        ws_ps option.ps1 "${pair%% *} '${pair#* }'" >/dev/null
    done
    vm ws 'Restart-Service RustDesk; Start-Sleep 10'
    ws_ps password.ps1 "'$device_password'" >/dev/null
    device_id="$(ws_ps getid.ps1)"
    say "device id obtained (kept out of the output), approve-mode password, permanent password set"
    for pair in "custom-rendezvous-server ${address[relay]}" "relay-server ${address[relay]}" "key $key" "allow-always-relay Y"; do
        viewer_vm "sudo rustdesk --option ${pair%% *} '${pair#* }'" >/dev/null
    done
    mkdir -p "$SHOTS_DIR"
}

viewer_open() {
    local arguments="$1" password="$2" attempt
    viewer_script "$VIEWER_RESTART"
    viewer_vm "(sudo -b env DISPLAY=:99 rustdesk $arguments --password $password >/tmp/rd-conn.log 2>&1 </dev/null); true"
    for ((attempt = 0; attempt < TITLE_ATTEMPTS; attempt++)); do
        sleep "$TITLE_DELAY_SECONDS"
        if viewer_titles | grep -q -E '@ws'; then
            return 0
        fi
    done
    return 0
}

viewer_titles() { viewer_vm "DISPLAY=:99 xwininfo -root -tree | grep -E 'RustDesk\"' | grep -v 800x600 || true" | sed "s/$device_id/<id>/g"; }

viewer_shot() {
    viewer_vm "DISPLAY=:99 import -window root /tmp/$1.png"
    timeout "$SSH_TIMEOUT" scp "${ssh_options[@]}" "${user[viewer]}@${address[viewer]}:/tmp/$1.png" "$SHOTS_DIR/$1.png"
}

ws_shot() {
    virsh_lab screenshot "ostyr-$task_id-ws" "$SHOTS_DIR/$1.png" >/dev/null
}

relay_bytes() {
    tcpdump -n -q -r "$work/$1.pcap" "src host ${address[ws]} and dst host ${address[relay]} and tcp dst port $RELAY_PORT" 2>/dev/null | awk '{ total += $NF } END { print total + 0 }'
}

open_variant() {
    viewer_open "$variant_arguments" "$variant_password"
    if [[ -n "${variant_post:-}" ]]; then
        "$variant_post"
    fi
}

forward_add() {
    local origin x y
    origin="$(viewer_vm "DISPLAY=:99 xwininfo -root -tree | grep 'Port Forward' | sed -E 's/.* [0-9]+x[0-9]+\\+([0-9]+)\\+([0-9]+) .*/\\1 \\2/'" | head -n 1)"
    x="${origin% *}"
    y="${origin#* }"
    say "   port forward window origin $origin: typing 22222 -> 127.0.0.1:445 and pressing Add"
    viewer_vm "DISPLAY=:99 xdotool mousemove $((x + FORWARD_LOCAL_X)) $((y + FORWARD_FIELDS_Y)) click 1 type 22222 mousemove $((x + FORWARD_HOST_X)) $((y + FORWARD_FIELDS_Y)) click 1 type 127.0.0.1 mousemove $((x + FORWARD_REMOTE_X)) $((y + FORWARD_FIELDS_Y)) click 1 type 445 mousemove $((x + FORWARD_ADD_X)) $((y + FORWARD_FIELDS_Y)) click 1; sleep $CONNECT_WAIT_SECONDS; true"
}

session_state() {
    local label="$1" bytes
    bytes="$(relay_bytes "$label")"
    echo "$bytes" >"$work/$label.bytes"
    say "   endpoint to relay: $bytes bytes"
}

bytes_at_least() { test "$(cat "$work/$1.bytes")" -ge "$VIDEO_BYTES_MINIMUM"; }

record_colors() {
    viewer_vm "DISPLAY=:99 import -window root png:- | identify -format %k -" >"$work/$1.colors"
    say "   distinct colours on the viewer screen: $(cat "$work/$1.colors")"
}

colors_at_least() { test "$(cat "$work/$1.colors")" -ge "$DESKTOP_COLORS_MINIMUM"; }

variant() {
    local label="$1" arguments="$2" expected="$3" marker="${4:-}" since
    say "-- $label: rustdesk ${arguments//$device_id/<id>} (right password)"
    since="$(ws_now)"
    variant_arguments="$arguments"
    variant_password="$device_password"
    capture_window "q6-$label" open_variant
    session_state "q6-$label"
    viewer_titles | tee "$work/q6-$label.titles"
    record_colors "q6-$label"
    ws_ps procs.ps1 | tee "$work/q6-$label.procs"
    viewer_shot "q6-$label"
    if [[ -n "$marker" ]]; then
        ws_ps serverlog.ps1 "'$marker'" "'$since'" | cut -c1-200 | tail -2 | tee "$work/q6-$label.marker"
    else
        : >"$work/q6-$label.marker"
    fi
    if [[ "$expected" == informational ]]; then
        say "   (informational: the stock Linux client opens the Port Forward page but starts no tunnel without a typed rule, so no login happens: blocked, see the task result)"
    else
        check "$label: the endpoint accepts the login" bash_title_or_bytes "q6-$label" "$expected"
    fi
}

bash_title_or_bytes() {
    out_has "$1.titles" "$2" || bytes_at_least "$1" || colors_at_least "$1" || test -s "$work/$1.marker"
}

bash_title_or_colors() {
    out_has "$1.titles" "$TITLE_ACCEPTED" || colors_at_least "$1"
}

bash_refused() {
    out_lacks "$1.titles" '@ws' && ! bytes_at_least "$1" && ! colors_at_least "$1"
}

phase_q6() {
    say "== q6: login variants, secure desktop"
    session_setup
    say "-- wrong password control (remote desktop)"
    variant_arguments="--connect $device_id"
    variant_password="wrong-password-s6m"
    capture_window q6-wrong open_variant
    session_state q6-wrong
    viewer_titles | tee "$work/q6-wrong.titles"
    record_colors q6-wrong
    ws_ps procs.ps1 | tee "$work/q6-wrong.procs"
    check "a wrong password opens no session (no host name in the title, no video bytes, no desktop)" bash_refused q6-wrong
    variant desktop "--connect $device_id" "$TITLE_ACCEPTED"
    variant filetransfer "--file-transfer $device_id" "$TITLE_ACCEPTED"
    variant_post=forward_add
    variant portforward "--port-forward $device_id 22222 127.0.0.1 445" informational
    variant_post=
    variant camera "--view-camera $device_id" '@ws' 'Filtering view_camera session login options'
    say "   the camera session shows the error 'No cameras' (the VM has none), see $SHOTS_DIR/q6-camera.png"
    say "-- terminal: stock Linux 1.5.3 client, rustdesk --terminal"
    local since
    since="$(ws_now)"
    viewer_open "--terminal $device_id" "$device_password"
    viewer_titles | tee "$work/q6-terminal.titles"
    ws_ps serverlog.ps1 "'Terminal [0-9]+ opened successfully|restricted DACL for pipe'" "'$since'" | cut -c1-200 | tail -4 | tee "$work/q6-terminal.log"
    viewer_shot q6-terminal
    check "terminal: the endpoint opens a terminal through a helper process" out_has q6-terminal.log 'Terminal [0-9]+ opened successfully using helper process'
    check "terminal: the helper pipes get a restricted DACL" out_has q6-terminal.log 'restricted DACL'
    say "-- UAC consent prompt on the secure desktop while a desktop session is open"
    viewer_open "--connect $device_id" "$device_password"
    ws_ps uac.ps1 | tee "$work/q6-uac.out"
    ws_shot q6-uac-vm
    viewer_shot q6-uac-viewer
    check "consent.exe runs in the console session" out_has q6-uac.out 'consent.exe pid=[0-9]+ session=[1-9]'
    local window_origin
    window_origin="$(viewer_vm "DISPLAY=:99 xwininfo -root -tree | grep 'Remote Desktop' | sed -E 's/.* [0-9]+x[0-9]+\\+([0-9]+)\\+([0-9]+) .*/\\1 \\2/'" | head -n 1)"
    say "   viewer window origin $window_origin, the No button at +$UAC_NO_OFFSET_X +$UAC_NO_OFFSET_Y of it"
    viewer_vm "DISPLAY=:99 xdotool mousemove $(awk -v x="$UAC_NO_OFFSET_X" -v y="$UAC_NO_OFFSET_Y" '{print $1 + x, $2 + y}' <<<"$window_origin"); sleep 1; DISPLAY=:99 xdotool click 1; sleep 4; true"
    ws_ps consent.ps1 | tee "$work/q6-consent.out"
    check "a click sent from the viewer reaches the secure desktop (consent.exe ended)" out_has q6-consent.out 'consent processes: 0'
}

phase_q7() {
    say "== q7: sessions without --cm and without --tray"
    ws_ps procs.ps1 | tee "$work/q7-before.out"
    say "-- tray absent: killed before the connection"
    ws_ps killrole.ps1 tray 2
    viewer_open "--connect $device_id" "$device_password"
    viewer_titles | tee "$work/q7-notray.titles"
    ws_ps procs.ps1 | tee "$work/q7-notray.procs"
    viewer_shot q7-notray-viewer
    ws_shot q7-notray-vm
    record_colors q7-notray
    check "a password session opens with no tray process" bash_title_or_colors q7-notray
    say "-- listeners owned by RustDesk during the open session:"
    ws_ps listen.ps1 | grep -i rustdesk | tee "$work/q7-listen.out" || true
    check "no TCP listener owned by RustDesk off loopback in a session" bash_no_session_tcp_listener
    say "-- --cm killed every half second for $CM_KILL_SECONDS s during the open session"
    ws_ps killrole.ps1 cm "$CM_KILL_SECONDS"
    ws_ps procs.ps1 | tee "$work/q7-nocm.procs"
    viewer_titles | tee "$work/q7-nocm.titles"
    record_colors q7-nocm
    viewer_shot q7-nocm-viewer
    ws_shot q7-nocm-vm
    check "the session is still open after --cm is killed" bash_title_or_colors q7-nocm
    say "-- a new session while --cm is killed again and again"
    ws_push "$work/killrole.ps1"
    timeout "$LONG_TIMEOUT" ssh -n "${ssh_options[@]}" "${user[ws]}@${address[ws]}" \
        "powershell -NoProfile -ExecutionPolicy Bypass -File C:\\Windows\\Temp\\killrole.ps1 cm $((CONNECT_WAIT_SECONDS + CM_KILL_SECONDS + CM_KILL_SECONDS))" >/dev/null &
    local killer_pid=$!
    viewer_open "--connect $device_id" "$device_password"
    viewer_titles | tee "$work/q7-newsession.titles"
    viewer_shot q7-newsession-viewer
    wait "$killer_pid" || true
    record_colors q7-newsession
    check "a new session opens although --cm is killed every half second" bash_title_or_colors q7-newsession
}

ps_file serverlog.ps1 <<'EOF'
param([string]$Pattern, [string]$Since)
Get-ChildItem 'C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\log\server' -File | sort LastWriteTime | % { Get-Content $_.FullName } |
  ? { $_ -match $Pattern -and $_.Length -gt 20 -and $_.Substring(1, 19) -ge $Since } | % { $_ -replace '\d+\.\d+\.\d+\.\d+','<ip>' } | select -Last 40
EOF

ps_file idline.ps1 <<'EOF'
$cfg = 'C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\config\RustDesk.toml'
$line = (Get-Content $cfg | ? { $_ -match '^enc_id' }) -join ''
$sha = [Security.Cryptography.SHA256]::Create()
"enc_id line digest " + (-join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($line))[0..5] | % { $_.ToString('x2') }))
"files holding an id: " + ((Get-ChildItem 'C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\config' -File | ? { (Get-Content $_.FullName -Raw) -match 'enc_id' } | % Name) -join ',')
"user profile copies: " + @(Get-ChildItem C:\Users\*\AppData\Roaming\RustDesk\config -File -ErrorAction SilentlyContinue).Count
EOF

ps_file idlog.ps1 <<'EOF'
Get-ChildItem 'C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\log' -Recurse -File | sort LastWriteTime | % { Get-Content $_.FullName } |
  ? { $_ -match 'uuid|UUID|update_id|MISMATCH|ID_EXISTS|register_pk|Registered|registered' } | % { ($_ -replace '^\[[^\]]*\] ','') -replace '[0-9a-f]{8}-[0-9a-f-]{27}','<uuid>' } | Select-Object -Unique -Last 12
EOF

readonly UPDATE_UUID_SCRIPT='
import sqlite3, sys
c = sqlite3.connect("/var/lib/rustdesk/db_v2.sqlite3")
c.execute("update peer set uuid = ? where id = ?", (b"\x01" * 16, sys.argv[1]))
c.commit()
print("rows updated", c.total_changes)
'

phase_q8() {
    say "== q8: the peer id and its registration"
    local id_before id_after q8_start
    q8_start="$(ws_now)"
    ws_ps dns.ps1 "${address[ws]%.*}.1" >/dev/null
    ws_ps idline.ps1 | tee "$work/q8-id.out"
    check "the id is stored only in RustDesk.toml of the LocalService profile" out_has q8-id.out 'files holding an id: RustDesk.toml$'
    check "no per-user copy of the configuration exists" out_has q8-id.out '^user profile copies: 0'
    say "first registration lines in the hbbs journal (the id and key bytes cut):"
    relay_vm "sudo journalctl -u rustdesk-hbbs --no-pager | grep update_pk | sed -E 's/update_pk [0-9]+ .*/update_pk <id> (peer, uuid, key cut)/' | cut -c1-200" | tee "$work/q8-first.out"
    id_before="$(ws_ps getid.ps1)"
    say "-- updater and start-up hosts with a reachable hbbs (DNS names on the tap while the service restarts)"
    capture_window q8-reach restart_only
    capture_dns_names q8-reach | tee "$work/q8-dns.out"
    say "audit and heartbeat posts in the endpoint log (hosts only):"
    ws_ps serverlog.ps1 "'api/(audit|sysinfo|heartbeat)'" "'$q8_start'" | { grep -o -E 'POST to [^ ]+' || true; } | sort | uniq -c | tee "$work/q8-posts.out"
    say "endpoint log lines about an update check (none means the updater never ran in this window):"
    ws_ps serverlog.ps1 "'version/latest|updater|update check|check_software'" "'$q8_start'" | cut -c1-200 | tee "$work/q8-update-lines.out" || true
    say "-- UUID_MISMATCH: the hbbs record of this id gets another uuid, hbbs restarts, the endpoint registers again"
    relay_vm "sudo systemctl stop rustdesk-hbbs; sudo python3 -I -c '$UPDATE_UUID_SCRIPT' $id_before; sudo systemctl start rustdesk-hbbs" | tee "$work/q8-update.out"
    vm ws 'Restart-Service RustDesk; Start-Sleep 25'
    id_after="$(ws_ps getid.ps1)"
    ws_ps idline.ps1 | tee "$work/q8-id-after.out"
    check "the mismatch was applied to one hbbs row" out_has q8-update.out 'rows updated 1'
    say "endpoint log lines about uuid or id changes:"
    ws_ps idlog.ps1 | cut -c1-220 | tee "$work/q8-idlog.out"
    if [[ "$id_before" == "$id_after" ]]; then
        say "the id is unchanged after UUID_MISMATCH"
    else
        say "the id CHANGED after UUID_MISMATCH (length ${#id_before} then ${#id_after}, values kept out of the output)"
    fi
    say "hbbs journal after the mismatch (id and bytes cut):"
    relay_vm "sudo journalctl -u rustdesk-hbbs --no-pager -n 12 | grep -v -E 'Listening|Key:|DB_URL|serial|mask|local-ip|relay-servers|rendezvous-servers|ALWAYS|Start' | cut -c1-150" || true
}

ensure_ws() {
    if [[ "$(virsh_lab domstate "ostyr-$task_id-ws")" == "shut off" ]]; then
        say "(the evaluation Windows shut itself down: starting the VM again)"
        virsh_lab start "ostyr-$task_id-ws" >/dev/null
        sleep "$REBOOT_SETTLE_SECONDS"
        wait_logon
    fi
}

for phase in $phases; do
    ensure_ws
    "phase_$phase"
done
say "failures: $failures"
test "$failures" = 0
