#!/usr/bin/env bash
# Usage: LAB_PROFILE=v0-win lab/up.sh <task-id> && lab/tests/update-windows-proof.sh <task-id> <section>...
# Live proof of an ordered update of the Windows agent (W13D): a good build is installed and confirmed, a build that crashes or never confirms goes back to the former
# program by itself. Sections, in this order (a version is only taken when it is above all those installed before it):
#   setup      server, passkey, release key, agent win01 with N; the recovery actions of the service are kept for the last section
#   good       N+1 is installed and confirmed; then the same version again: refused, and the checks of a good update must fail on it
#   crash      a build that ends right after its start was counted: back to N+1 (starts); the same version again is refused
#   silent     a build that never confirms: back to N+1 (watchdog); the same version again is taken, and goes back again
#   absent     the PC off: the request is refused by name, nothing leaves; the PC on: the same update leaves and is confirmed
#   planted    a file at the name of the update's temporary: install_failed, and the next start removes it
#   stopped    an administrator stops the service while the confirmation is awaited: started in time it confirms, started after 420 s it goes back (age)
#   healthy    the checks of `crash` and of `planted` on a healthy build: they must fail
#   user       a standard user against the programs and the files of the update
#   end        the recovery actions again, the requests left open
#   scan       no release seed in the transcripts of UPDATE_PROOF_LOGS
# Inputs built on the host before the lab is up, by the environment:
#   WINDOWS_PROOF_STAGE   the stage of deploy/agent-windows/build.sh (N), with its printed digest in <stage>.digest
#   WINDOWS_PROOF_BUILDS  <version>.exe for each version below
#   WINDOWS_PROOF_HEALTHY the version of the section healthy, to run it once more (0.1.7)
#   UPDATE_PROOF_TOOL     command_tool (keygen, release-sign), run on this host only
# The helpers are those of update-linux-proof.sh, loaded with no section. Every wait is a capped poll on a read-back state, every assertion is on a state or on an order of
# states. A check is shown to fail once on a wrong input (inverted, must_fail). A state of the PC counts only when it was read to its end.
set -euo pipefail

# shellcheck source=lab/tests/update-linux-proof.sh
source "$(dirname "${BASH_SOURCE[0]}")/update-linux-proof.sh" "${1:?usage: update-windows-proof.sh <task-id> <section>...}"
task_id="$1"
shift

readonly PC=win01
readonly DOMAIN="ostyr-$task_id-ws"
readonly N=0.1.0
readonly GOOD=0.1.1
readonly CRASH=0.1.2
readonly SILENT=0.1.3
readonly AFTER_ABSENCE=0.1.4
readonly STOPPED_IN_TIME=0.1.5
readonly STOPPED_TOO_LONG=0.1.6
readonly HEALTHY="${WINDOWS_PROOF_HEALTHY:-0.1.7}"
readonly INSTALL_DIR='C:\Program Files\ostyr-install'
readonly INSTALL_DIR_SCP='C:/Program Files/ostyr-install'
readonly POWERSHELL='C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File'
readonly HELPER='C:\Users\labadmin\ostyr-proof.ps1'
readonly PC_POLLS=110
readonly ABSENT_AGE_SECONDS=125
readonly TOO_LATE_AGE_SECONDS=425
readonly NO_RESTART_WAIT_SECONDS=80
readonly WINDOW_SECONDS=420
pc_ip="$(awk '$1 == "ws" { print $3 }' "$lab_state/vms.txt")"
[[ -n "$pc_ip" ]] || { echo "update-windows-proof: $lab_state/vms.txt names no ws" >&2; exit 1; }

pc_ssh() { timeout "$SSH_TIMEOUT" ssh -n "${ssh_options[@]}" -o ConnectTimeout=10 "labadmin@$pc_ip" "$@" | tr -d '\r'; }

pc_copy() { timeout "$SSH_TIMEOUT" scp -q -r "${ssh_options[@]}" "${@:1:$#-1}" "labadmin@$pc_ip:${!#}"; }

pc() { pc_ssh "$POWERSHELL $HELPER $*"; }

# The state of the PC as key=value lines; it counts only with its last line. `look` opens no program file: a reader of the former program at the moment of the swap
# makes the agent answer install_failed, so nothing but `look` runs while an update may be installed or undone.
pc_state() {
    STATE_TEXT="$(pc "${1:-state}")" || return 2
    grep -q -x 'end=yes' <<<"$STATE_TEXT"
}

value() { sed -n "s/^$1=//p" <<<"$STATE_TEXT"; }

value_is() { [[ -n "$2" && "$(value "$1")" == "$2" ]]; }

at_least() { [[ "$1" =~ ^[0-9]+$ ]] && (($1 >= $2)); }

greater() { [[ "$1" =~ ^[0-9]+$ && "$2" =~ ^[0-9]+$ ]] && (($1 > $2)); }

read_state() { pc_state || { say "FAIL the state of the PC was not read"; failures=$((failures + 1)); return 1; }; }

show_state() { sed 's/^/     /' <<<"$STATE_TEXT"; }

around() { say "$1: domain $(virsh domstate "$DOMAIN" | head -n 1), booted $(value boot), service $(value service) pid $(value pid)"; }

build() { printf '%s/%s.exe\n' "${WINDOWS_PROOF_BUILDS:?}" "$1"; }

build_digest() { digest_of "$(build "$1")"; }

agents_view() { gate get /agents </dev/null; }

pc_seen() { jq -r --arg agent "$PC" '.agents[] | select(.agent == $agent) | .last_seen' <<<"$1"; }

pc_heard_since() {
    local seen
    seen="$(pc_seen "$(agents_view)")" || return 1
    [[ -n "$seen" && "$seen" > "$1" ]]
}

pc_silent() {
    local view seen now
    view="$(agents_view)" || return 1
    seen="$(pc_seen "$view")"
    now="$(jq -r .now <<<"$view")"
    [[ -n "$seen" && -n "$now" ]] && (($(date -d "$now" +%s) - $(date -d "$seen" +%s) > ABSENT_AGE_SECONDS))
}

wait_heard() {
    local now
    now="$(server 'date -u +%Y-%m-%dT%H:%M:%S')"
    poll "the platform heard $PC after $now" "$POLL_ATTEMPTS" pc_heard_since "$now"
}

events() {
    clickhouse_query "SELECT \"agent.update.state\", \"agent.update.version\", \"agent.update.reason\", \"agent.update.detail\", count(), min(\"@timestamp\"), max(\"@timestamp\") FROM ostyr.events WHERE \"agent.id\" = '$PC' AND \"tenant\" = '$TENANT' AND \"agent.update.state\" != '' GROUP BY 1, 2, 3, 4 ORDER BY 6 FORMAT TSV"
}

# event_count <state> <version> [<reason>]
event_count() {
    clickhouse_query "SELECT count() FROM ostyr.events WHERE \"agent.id\" = '$PC' AND \"tenant\" = '$TENANT' AND \"agent.update.state\" = '$1' AND \"agent.update.version\" = '$2'${3:+ AND \"agent.update.reason\" = '$3'}"
}

event_count_is() { [[ "$(event_count "$1" "$2" "$3")" == "$4" ]]; }

pc_outcome_known() {
    OUTCOME="$(clickhouse_query "SELECT DISTINCT \"event.outcome\", \"agent.command.reason\" FROM ostyr.events WHERE \"tenant\" = '$TENANT' AND \"agent.id\" = '$PC' AND \"event.dataset\" = 'ostyr.agent.command' AND \"agent.command.kind\" = 'update' AND \"agent.command.sequence\" = $ORDER_SEQUENCE AND \"agent.command.issued_at\" = $ORDER_ISSUED FORMAT CSV")"
    [[ "$OUTCOME" == \"* ]]
}

# request_update <version>: the request alone; its answer is REQUEST_ANSWER, its identifier goes to a file.
request_update() {
    local file digest signature
    file="$(build "$1")"
    digest="$(digest_of "$file")"
    signature="$(sign_as release.seed windows "$1" "$digest" "$(stat -c %s "$file")")"
    [[ "$signature" =~ ^[0-9a-f]{128}$ ]] || { say "FAIL no signature for $1"; failures=$((failures + 1)); return 1; }
    printf '{"agent":"%s","version":"%s","sha256":"%s","size":%s,"release_signature":"%s"' "$PC" "$1" "$digest" "$(stat -c %s "$file")" "$signature" >"$work/order-body"
    REQUEST_ANSWER="$(gate post /commands/update/requests <<<"$(<"$work/order-body"),\"ticket\":\"CHG-W13D\"}")"
    cut -d' ' -f3 <<<"$REQUEST_ANSWER" >"$work/order-request"
}

# send_order <version>: the passkey on the request kept in the file, then the order.
send_order() {
    local request proof
    request="$(<"$work/order-request")"
    [[ "$request" =~ ^[0-9a-f]+$ ]] || { say "FAIL there is no request of $1 to confirm: $REQUEST_ANSWER"; failures=$((failures + 1)); return 1; }
    proof="$(gate passkey update "$request" </dev/null)"
    ORDER_ANSWER="$(gate post /commands/update <<<"$(<"$work/order-body"),\"request_id\":\"$request\"}")"
    read -r ORDER_SEQUENCE ORDER_ISSUED <<<"$(cut -d' ' -f4,5 <<<"$ORDER_ANSWER")" || true
    say "order $1: passkey $proof, order $ORDER_ANSWER"
    expect "the order of $1 answered 201" grep -q '^201 [^ ]* *[0-9]' <<<"$ORDER_ANSWER"
    [[ "$ORDER_SEQUENCE" =~ ^[0-9]+$ && "$ORDER_ISSUED" =~ ^[0-9]+$ ]]
}

# begin_order <version>: the PC is heard, its state, the counters and the clock of before are kept, then the order leaves.
begin_order() {
    api_login
    wait_heard
    read_state
    around "before the order of $1"
    BEFORE_TEXT="$STATE_TEXT"
    BEFORE_COUNTS="$(counts_line)"
    SINCE="$(value now)"
    request_update "$1"
    say "request of $1: ${REQUEST_ANSWER%% *}"
    send_order "$1"
}

before() { sed -n "s/^$1=//p" <<<"$BEFORE_TEXT"; }

settle_order() {
    poll "the platform stored the outcome of order $ORDER_SEQUENCE" "$POLL_ATTEMPTS" pc_outcome_known
    say "outcome of order $ORDER_SEQUENCE: $OUTCOME"
}

read_served() {
    read_counts_after
    say "counters: $(counts_text "$BEFORE_COUNTS") then $(counts_text "$COUNTS_AFTER")"
}

served_moved() { counter_moved packages_served "$BEFORE_COUNTS" "$COUNTS_AFTER" "$1"; }

# watch_until <description> <test> [arguments]: polls the PC, keeping every value of the marker that was seen; an unread state is one more poll.
watch_until() {
    local description="$1" attempt line
    shift
    MARKERS="" LAST_PID=""
    for attempt in $(seq 1 "$PC_POLLS"); do
        if pc_state look; then
            line="$(value starts)"
            [[ -z "$line" || "$MARKERS" == *" $line" ]] || { MARKERS+=" $line"; say "marker: version $(value pending_version), starts $line, age $(value pending_age) s, service $(value service)"; }
            [[ -z "$line" ]] || MARKER_PID="$(value pid)"
            if "$@"; then
                say "ok   $description (look $attempt)"
                read_state
                return
            fi
            LAST_PID="$(value pid)"
        fi
        sleep "$POLL_PAUSE_SECONDS"
    done
    say "FAIL $description (gave up after $PC_POLLS looks)"
    failures=$((failures + 1))
    show_state
    return 1
}

confirmed_here() { value_is pending absent && value_is highest "$1" && value_is service Running; }

installed_here() { value_is pending_version "$1" && ! value_is pid "$(before pid)"; }

# The former program runs: no process seen with the marker, and the same one in two looks, since the program that goes back still runs for a moment after its marker is gone.
back_here() { value_is pending absent && value_is highest "$1" && value_is service Running && value_is pid "$LAST_PID" && ! value_is pid "$MARKER_PID" && ! value_is pid "$(before pid)"; }

marker_starts() { value_is pending_version "$1" && at_least "$(value starts)" "$2" && value_is service Running; }

# checks_good <version> <former version> <digest of the former program>
checks_good() {
    expect "the outcome is a success" test "$OUTCOME" = '"success","ok"'
    expect "one package was served" served_moved 1
    expect "the program has the digest of $1" value_is program "$(build_digest "$1")"
    expect "the program says it is $1" value_is program_version "$1"
    expect "the former program has the digest of $2" value_is previous "$3"
    expect "the service runs" value_is service Running
    expect "it is another process than before" greater "$(value started)" "$(before started)"
    expect "no update waits for its confirmation" value_is pending absent
    expect "highest is $1" value_is highest "$1"
    expect "the platform has one update_confirmed of $1" event_count_is update_confirmed "$1" '' 1
    expect "the platform has no rollback of $1" event_count_is update_rolled_back "$1" '' 0
}

# checks_back <version> <reason> <version that stays> <starts of the bad program> <rollbacks told> <listed: yes or no>
checks_back() {
    expect "the program has the digest of $3 again" value_is program "$(build_digest "$3")"
    expect "the program says it is $3" value_is program_version "$3"
    expect "the service runs" value_is service Running
    expect "no update waits for its confirmation" value_is pending absent
    expect "highest is $3" value_is highest "$3"
    expect "the program of $1 was started $4 times" test "$(starts_of "$1")" = "$4"
    expect "the platform has $5 update_rolled_back of $1, reason $2" event_count_is update_rolled_back "$1" "$2" "$5"
    expect "the platform has no other rollback of $1" event_count_is update_rolled_back "$1" '' "$5"
    expect "the platform has no update_confirmed of $1" event_count_is update_confirmed "$1" '' 0
    if [[ "$6" == yes ]]; then
        expect "$1 is in the list of refused versions" grep -q " $1 " <<<" $(value rolled_back) "
    else
        expect "$1 is not in the list of refused versions" value_lacks rolled_back "$1"
    fi
}

value_lacks() { [[ -n "$(value "$1")" && " $(value "$1") " != *" $2 "* ]]; }

# Every start of the program since the order, read in the log of Sysmon with the version of the file that was started.
read_starts() {
    STARTS_TEXT="$(pc starts "$SINCE")"
    sed 's/^/     /' <<<"$STARTS_TEXT"
    expect "the log of the starts was read to its end" grep -q -x 'end=yes' <<<"$STARTS_TEXT"
}

starts_of() { grep -c -F "start $1 $(build_digest "$1")" <<<"$STARTS_TEXT" || true; }

# must_fail <label> <check that has to fail> <function> [arguments]: the same checks on a wrong input.
must_fail() {
    local label="$1" wanted="$2" output
    shift 2
    say "== wrong input: $label"
    output="$("$@" 2>&1)" || true
    sed 's/^/   | /' <<<"$output"
    expect "wrong input, $label: this check fails: $wanted" grep -q -F "FAIL $wanted" <<<"$output"
}

evidence_pc() {
    show_state
    say "-- events of the update on the platform"
    events
    say "-- the service manager, the agent's log and its audit since the order"
    pc manager "$SINCE"
    pc log "$SINCE"
    pc audit
}

# refused_order <version> <word>: ordered, refused by the agent, nothing fetched, nothing moved.
refused_order() {
    begin_order "$1"
    settle_order
    read_served
    read_state
    refused_checks "$2"
}

refused_checks() {
    expect "the agent's word is $1" test "$OUTCOME" = "\"failure\",\"$1\""
    expect "nothing was served" served_moved 0
    nothing_moved
}

nothing_moved() {
    expect "the program is the one of before" value_is program "$(before program)"
    expect "the service is the same process" value_is pid "$(before pid)"
    expect "highest is the one of before" value_is highest "$(before highest)"
    expect "no update waits for its confirmation" value_is pending absent
}

install_helper() {
    cat >"$work/ostyr-proof.ps1" <<'WINDOWS'
param([string]$Verb, [string]$First = '', [string]$Second = '')
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$programs = 'C:\Program Files\Ostyr'
$program = "$programs\ostyr-agent-windows.exe"
$previous = "$programs\ostyr-agent-windows.previous.exe"
$temporary = "$programs\.ostyr-agent-windows.update"
$state = 'C:\ProgramData\Ostyr\state'
$update = "$state\update"
$spool = 'C:\ProgramData\Ostyr\spool'
$scratch = 'C:\Users\Public\ostyr-visitor'
$visitor = 'ostyrvisitor'
$epoch = [DateTime]::new(1970, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)

function Seconds([DateTime]$time) { [long][math]::Floor(($time.ToUniversalTime() - $epoch).TotalSeconds) }
function Now { Seconds ([DateTime]::UtcNow) }
function Shared([string]$path) {
    $share = [IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete
    $file = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, $share)
    try { ([IO.StreamReader]::new($file)).ReadToEnd() } finally { $file.Dispose() }
}
function Digest([string]$path) { if (Test-Path -LiteralPath $path) { (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() } else { 'absent' } }
function Programs {
    "program=$(Digest $program)"
    "program_version=$(Version $program)"
    "previous=$(Digest $previous)"
    "previous_version=$(Version $previous)"
    "temporary=$(Digest $temporary)"
}
function Version([string]$path) { if (Test-Path -LiteralPath $path) { (Get-Item -LiteralPath $path -Force).VersionInfo.FileVersion } else { 'absent' } }
function Words([string]$name) { if (Test-Path -LiteralPath "$update\$name") { (@((Shared "$update\$name") -split "`n" | Where-Object { $_ }) -join ' ') } else { 'absent' } }

switch ($Verb) {
    'clock' {
        Set-TimeZone -Id 'UTC'
        Set-Date -Date ($epoch.AddSeconds([long]$First).ToLocalTime()) | Out-Null
        wevtutil.exe clear-log Microsoft-Windows-Sysmon/Operational
        "now=$(Now)"
    }
    'closed-directory' {
        New-Item -ItemType Directory -Path $First | Out-Null
        icacls.exe $First /setowner '*S-1-5-32-544' | Out-Null
        icacls.exe $First /inheritance:r /grant '*S-1-5-18:(OI)(CI)F' /grant '*S-1-5-32-544:(OI)(CI)F' | Out-Null
        "entries=$(@(Get-ChildItem -Force -LiteralPath $First).Count)"
        icacls.exe $First
        if ($Second) { New-Item -ItemType Directory -Path "$First\$Second" | Out-Null }
    }
    'remove-directory' { Remove-Item -Recurse -Force -LiteralPath $First; "present=$(Test-Path -LiteralPath $First)" }
    { $_ -in 'state', 'look' } {
        $service = Get-CimInstance Win32_Service -Filter "Name='OstyrAgent'"
        "now=$(Now)"
        "boot=$((Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss'))"
        "service=$($service.State)"
        "exit=$($service.ExitCode)"
        "pid=$($service.ProcessId)"
        $process = if ($service.ProcessId) { Get-Process -Id $service.ProcessId -ErrorAction SilentlyContinue } else { $null }
        "started=$(if ($process) { Seconds $process.StartTime } else { 0 })"
        if ($Verb -eq 'state') { Programs }
        $pending = Words 'pending'
        if ($pending -eq 'absent') { 'pending=absent' } else {
            'pending=present'
            if ($pending -match '^version (\S+) .* starts (\d+) created (\d+) ') {
                "pending_version=$($Matches[1])"
                "starts=$($Matches[2])"
                "created=$($Matches[3])"
                "pending_age=$((Now) - [long]$Matches[3])"
            }
        }
        "highest=$(Words 'highest')"
        "rolled_back=$(Words 'rolled_back')"
        "stage=$(@(Get-ChildItem -Force -LiteralPath "$update\stage" -ErrorAction SilentlyContinue).Count)"
        "spool=$([long](Get-ChildItem -LiteralPath $spool -File -Filter 'spool*' | Where-Object Name -ne 'spool.lock' | Measure-Object Length -Sum).Sum)"
        'end=yes'
    }
    'starts' {
        $age = ((Now) - [long]$First + 1) * 1000
        $filter = "*[System[EventID=1 and TimeCreated[timediff(@SystemTime) <= $age]] and EventData[Data[@Name='Image']='$program']]"
        $found = @(Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -FilterXPath $filter -ErrorAction SilentlyContinue)
        [array]::Reverse($found)
        foreach ($entry in $found) {
            $data = @{}
            ([xml]$entry.ToXml()).Event.EventData.Data | ForEach-Object { $data[$_.Name] = $_.'#text' }
            $hash = if ($data['Hashes'] -match 'SHA256=([0-9A-F]{64})') { $Matches[1].ToLowerInvariant() } else { 'nohash' }
            "start $($data['FileVersion']) $hash $($data['UtcTime']) pid $($data['ProcessId'])"
        }
        $oldest = Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 1 -Oldest
        if ((Seconds $oldest.TimeCreated) -le [long]$First) { 'end=yes' } else { 'the log begins after the order' }
    }
    'manager' {
        $since = $epoch.AddSeconds([long]$First).ToLocalTime()
        Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Service Control Manager'; StartTime = $since } -ErrorAction SilentlyContinue |
            Where-Object { $_.Message -match 'Ostyr' } | Sort-Object TimeCreated | ForEach-Object {
                "  $($_.TimeCreated.ToUniversalTime().ToString('HH:mm:ss')) $($_.Id) $(($_.Message -split "`r?`n")[0])" }
    }
    'log' {
        $since = $epoch.AddSeconds([long]$First).ToString('yyyy-MM-ddTHH:mm:ss')
        (Shared "$state\agent.log") -split "`n" | Where-Object { $_ -gt $since -and $_ -match 'agent started|update|fetch|stopped|ERROR' -and $_ -notmatch 'windows event' } |
            Select-Object -Last 25 | ForEach-Object { "  $($_.Substring(0, [math]::Min(230, $_.Length)))" }
    }
    'audit' {
        (Shared "$state\audit-log") -split "`n" | Where-Object { $_ -match '"(command\.update|update\.[a-z_]+)"' } | Select-Object -Last 4 | ForEach-Object {
            "  " + ((@([regex]::Matches($_, '"(action|result|reason|target|justification)":"[^"]*"')) | ForEach-Object { $_.Value }) -join ' ') }
    }
    'qfailure' { sc.exe qfailure OstyrAgent; sc.exe qfailureflag OstyrAgent }
    'query' { sc.exe query OstyrAgent }
    'stop' { sc.exe stop OstyrAgent }
    'start' { sc.exe start OstyrAgent }
    'plant' {
        [IO.File]::WriteAllText($temporary, 'planted by an administrator')
        icacls.exe $temporary /grant '*S-1-5-32-545:(M)'
    }
    'shutdown' { shutdown.exe /s /t 0 }
    'permissions' { foreach ($path in $programs, $program, $previous, $state, $update, "$update\highest", "$update\stage") { icacls.exe $path } }
    'visitor' {
        $secret = 'Ostyr-' + [guid]::NewGuid().ToString('N') + '-Aa1x'
        New-LocalUser -Name $visitor -Password (ConvertTo-SecureString $secret -AsPlainText -Force) -AccountNeverExpires | Out-Null
        Add-LocalGroupMember -SID 'S-1-5-32-559' -Member $visitor
        New-Item -ItemType Directory -Path $scratch | Out-Null
        icacls.exe $scratch /grant "${visitor}:(OI)(CI)M" | Out-Null
        [IO.File]::Copy($PSCommandPath, "$scratch\proof.ps1")
        $action = New-ScheduledTaskAction -Execute 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -Argument "-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $scratch\proof.ps1 visitor-tries"
        Register-ScheduledTask -TaskName $visitor -Action $action -User $visitor -Password $secret -RunLevel Limited | Out-Null
        Start-ScheduledTask -TaskName $visitor
        for ($i = 0; $i -lt 90 -and -not (Test-Path "$scratch\done"); $i++) { Start-Sleep 1 }
        Get-Content "$scratch\out.txt"
        Unregister-ScheduledTask -TaskName $visitor -Confirm:$false
        Remove-LocalUser -Name $visitor
        Remove-Item -Recurse -Force -LiteralPath $scratch
        "visitor left: $(@(Get-LocalUser | Where-Object Name -eq $visitor).Count)"
    }
    'visitor-tries' {
        $lines = [Collections.Generic.List[string]]::new()
        $token = [Security.Principal.WindowsIdentity]::GetCurrent()
        $elevated = ([Security.Principal.WindowsPrincipal]$token).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        $lines.Add("who $($token.Name) administrator=$elevated")
        [IO.File]::WriteAllText("$scratch\own", 'mine')
        [IO.File]::WriteAllText("$scratch\mine", 'mine')
        $tries = [ordered]@{
            'control: write his own file'      = { [IO.File]::WriteAllText("$scratch\own", 'again') }
            'control: rename his own file'     = { [IO.File]::Move("$scratch\own", "$scratch\own2") }
            'control: delete his own file'     = { [IO.File]::Delete("$scratch\own2") }
            'write the former program'         = { [IO.File]::Open($previous, 'Open', 'Write', 'ReadWrite, Delete').Dispose() }
            'rename the former program'        = { [IO.File]::Move($previous, "$programs\away") }
            'delete the former program'        = { [IO.File]::Delete($previous) }
            'copy over the former program'     = { [IO.File]::Copy("$scratch\mine", $previous, $true) }
            'write the program'                = { [IO.File]::Open($program, 'Open', 'Write', 'ReadWrite, Delete').Dispose() }
            'rename the program'               = { [IO.File]::Move($program, "$programs\away") }
            'copy over the program'            = { [IO.File]::Copy("$scratch\mine", $program, $true) }
            'create the temporary'             = { [IO.File]::WriteAllText($temporary, 'x') }
            'create in update'                 = { [IO.File]::WriteAllText("$update\pending", 'x') }
            'write highest'                    = { [IO.File]::WriteAllText("$update\highest", '9.9.9') }
            'copy over highest'                = { [IO.File]::Copy("$scratch\mine", "$update\highest", $true) }
            'delete highest'                   = { [IO.File]::Delete("$update\highest") }
            'write rolled_back'                = { [IO.File]::WriteAllText("$update\rolled_back", 'x') }
            'create in stage'                  = { [IO.File]::WriteAllText("$update\stage\x", 'x') }
            'list update'                      = { [IO.Directory]::GetFileSystemEntries($update) | Out-Null }
            'rename update'                    = { [IO.Directory]::Move($update, "$scratch\update") }
            'stop the service'                 = { $answer = sc.exe stop OstyrAgent; if ($LASTEXITCODE) { throw [UnauthorizedAccessException]::new("sc.exe exit $LASTEXITCODE") } }
        }
        foreach ($name in $tries.Keys) {
            try { & $tries[$name]; $lines.Add("DONE    $name") } catch {
                $error_seen = $_.Exception
                if ($error_seen.InnerException) { $error_seen = $error_seen.InnerException }
                $lines.Add("refused $name (0x$($error_seen.HResult.ToString('X8'))$(if ($error_seen.Message -match 'sc.exe exit \d+') { ' ' + $Matches[0] }))")
            }
        }
        $lines.Add('end=yes')
        [IO.File]::WriteAllLines("$scratch\out.txt", $lines)
        [IO.File]::WriteAllText("$scratch\done", '')
    }
    default { throw "unknown verb $Verb" }
}
WINDOWS
    pc_copy "$work/ostyr-proof.ps1" "C:/Users/labadmin/ostyr-proof.ps1"
}

# The server is built from the tree under test, then the administrator's passkey is registered on client; the link stays in a variable.
install_server() {
    local output link ca
    say "install.sh $HOST --from-source on server"
    output="$(timeout "$INSTALL_TIMEOUT" ssh -n "${ssh_options[@]}" "ubuntu@$server_ip" "cd $COMPOSE_DIR && sudo ./install.sh $HOST --from-source" 2>&1)" || {
        say "FAIL install.sh"
        printf '%s\n' "$output" | sed -E 's|(enrol#[A-Za-z0-9_-]+\.)[A-Za-z0-9_-]{43}|\1<code>|' | tail -n 30
        exit 1
    }
    link="$(sed -n 's/^admin_enrolment_link: //p' <<<"$output")"
    say "$(grep -x 'install: done' <<<"$output")"
    client "install -d -m 0700 $CLIENT_DIR"
    ca="$(server "sudo cat $COMPOSE_DIR/secrets/ca.crt")"
    client_stdin "cat >$CLIENT_DIR/ca.crt" <<<"$ca"
    client_stdin "cat >$CLIENT_DIR/v0-web-client.sh" <"$TESTS_DIR/v0-web-client.sh"
    client_stdin "cat >$CLIENT_DIR/lab-passkey.py" <"$COMPOSE_TESTS_DIR/lab-passkey.py"
    client_stdin "cat >$CLIENT_DIR/softauth.py" <"$COMPOSE_TESTS_DIR/softauth.py"
    printf '%s\n' "$link" | client_stdin "bash $CLIENT_DIR/v0-web-client.sh $CLIENT_DIR enrol $server_ip" | grep -c enrolled
    expect "the passkey was registered" client "test -s $CLIENT_DIR/admin.json"
}

release_key() {
    local public key start
    install -d -m 0700 "$work/release"
    (cd "$work/release" && "$UPDATE_PROOF_TOOL" keygen >keygen.out)
    sed -n 's/^seed //p' "$work/release/keygen.out" >"$work/release/release.seed"
    public="$(sed -n 's/^public //p' "$work/release/keygen.out")"
    rm -f "$work/release/keygen.out"
    key="$(printf '%s' "$public" | xxd -r -p | base64 -w0)"
    start="$(date +%s)"
    printf 'keys:\n  - id: owner-lab\n    public_key: %s\n    not_before: %s\n    not_after: %s\n    revoked: false\n' "$key" "$((start - 3600))" "$((start + 86400))" >"$work/release/release-keys.yaml"
    say "release public key $key"
}

install_agent_on_pc() {
    local output bundle_digest stage_digest keys_digest closed
    output="$(server "cd $COMPOSE_DIR && sudo ./issue-agent.sh $TENANT $PC /root/bundle-$PC $server_ip")"
    bundle_digest="$(sed -n 's/^manifest_digest: //p' <<<"$output")"
    stage_digest="$(<"$WINDOWS_PROOF_STAGE.digest")"
    keys_digest="$(digest_of "$work/release/release-keys.yaml")"
    closed="$(pc closed-directory "\"$INSTALL_DIR\"" bundle)"
    printf '%s\n' "$closed"
    expect "the new closed directory was empty" grep -q -x 'entries=0' <<<"$closed"
    pc_copy "$WINDOWS_PROOF_STAGE" "$INSTALL_DIR_SCP/stage"
    pc_copy "$REPO_DIR/deploy/agent-windows/install.ps1" "$work/release/release-keys.yaml" "$INSTALL_DIR_SCP"
    server "sudo tar -C /root/bundle-$PC -cf - ." | timeout "$SSH_TIMEOUT" ssh "${ssh_options[@]}" "labadmin@$pc_ip" "tar -xf - -C \"$INSTALL_DIR\\bundle\""
    server "sudo rm -rf /root/bundle-$PC"
    output="$(pc_ssh "$POWERSHELL \"$INSTALL_DIR\\install.ps1\" -Stage \"$INSTALL_DIR\\stage\" -Enrol \"$INSTALL_DIR\\bundle\" -BundleDigest $bundle_digest -StageDigest $stage_digest -ReleaseKeys \"$INSTALL_DIR\\release-keys.yaml\" -ReleaseKeysDigest $keys_digest" 2>&1)" || true
    printf '%s\n' "$output"
    expect "the installer says that the service runs" grep -q '^service OstyrAgent is running' <<<"$output"
    expect "the release keys were installed" grep -q "release-keys.yaml SHA-256 $keys_digest" <<<"$output"
    expect "the closed directory is gone" test "$(pc remove-directory "\"$INSTALL_DIR\"")" = present=False
}

section_setup() {
    local vm log="$work/v0-flow-setup.log"
    for vm in server client; do
        "$vm" 'sudo timeout 600 cloud-init status --wait; sudo systemctl stop apt-daily.timer apt-daily-upgrade.timer unattended-upgrades'
    done
    V0_FLOW_ONLY='^prep_' "$TESTS_DIR/v0-flow.sh" "$task_id" >"$log" 2>&1 || { tail -n 30 "$log"; exit 1; }
    install_server
    helpers
    release_key
    say "clocks: PC $(pc clock "$(date +%s)"), host $(date +%s)"
    printf 'tenant: %s\nagents:\n  - agent_id: %s\n    asset: %s\n    criticality: high\n' "$TENANT" "$PC" "$PC" | server_stdin "sudo tee $COMPOSE_DIR/config/command-agents.yaml >/dev/null"
    install_agent_on_pc
    api_login
    wait_heard
    read_state
    show_state
    expect "the program is N" value_is program "$(digest_of "$WINDOWS_PROOF_STAGE/ostyr-agent-windows.exe")"
    expect "the program says it is $N" value_is program_version "$N"
    say "/agents: $(agents_view)"
    pc qfailure | tee "$work/qfailure-before"
    expect "three restarts after 60 s are set" three_restarts "$work/qfailure-before"
}

three_restarts() { [[ "$(grep -c 'RESTART -- Delay = 60000 milliseconds' "$1")" == 3 ]] && grep -q ': 86400' "$1" && grep -q 'TRUE' "$1"; }

pc_spool_low() {
    local first second
    pc_state || return 1
    first="$(value spool)"
    sleep "$POLL_PAUSE_SECONDS"
    pc_state || return 1
    second="$(value spool)"
    say "spool bytes: $first then $second"
    [[ "$first" =~ ^[0-9]+$ && "$second" =~ ^[0-9]+$ ]] && ((first <= SPOOL_LOW_BYTES && second <= SPOOL_LOW_BYTES))
}

placed_build() {
    local digest
    digest="$(build_digest "$1")"
    expect "the store holds $1" test "$(place "$(build "$1")")" = "$digest"
}

# good_order <version>: ordered, installed and confirmed; what is read afterwards is judged by checks_good.
good_order() {
    placed_build "$1"
    begin_order "$1"
    watch_until "$1 is installed and confirmed" confirmed_here "$1"
    settle_order
    read_served
    poll "the platform was told the confirmation of $1" "$POLL_ATTEMPTS" event_count_is update_confirmed "$1" '' 1
    read_state
    around "after the order of $1"
}

section_good() {
    local former
    say "== step a: $N runs, $GOOD is ordered"
    poll "the spool is drained before the first order" "$POLL_ATTEMPTS" pc_spool_low
    good_order "$GOOD"
    former="$(before program)"
    checks_good "$GOOD" "$N" "$former"
    expect "the former program is the one of the stage" test "$former" = "$(digest_of "$WINDOWS_PROOF_STAGE/ostyr-agent-windows.exe")"
    api_login
    wait_heard
    expect "/agents says $GOOD" test "$(jq -r --arg agent "$PC" '.agents[] | select(.agent == $agent) | .version' <<<"$(agents_view)")" = "$GOOD"
    read_starts
    evidence_pc
    inverted "the program has the digest of $GOOD (given N's digest)" value_is program "$former"
    say "== step a, the version not raised: $GOOD is ordered again"
    refused_order "$GOOD" not_newer
    must_fail "the version is not raised" "the outcome is a success" checks_good "$GOOD" "$N" "$former"
}

section_crash() {
    say "== step b: $CRASH ends with an error right after its start was counted"
    placed_build "$CRASH"
    begin_order "$CRASH"
    watch_until "$CRASH is installed" installed_here "$CRASH"
    watch_until "$GOOD runs again" back_here "$GOOD"
    settle_order
    expect "the install itself was a success" test "$OUTCOME" = '"success","ok"'
    poll "the platform was told the rollback" "$POLL_ATTEMPTS" event_count_is update_rolled_back "$CRASH" starts 1
    read_state
    around "after the rollback"
    read_starts
    checks_back "$CRASH" starts "$GOOD" 3 1 yes
    expect "the marker was seen with one start, then two" grep -q ' 1 2$' <<<"$MARKERS"
    must_fail "the two reasons swapped" "the platform has 1 update_rolled_back of $CRASH, reason watchdog" checks_back "$CRASH" watchdog "$GOOD" 3 1 yes
    evidence_pc
    say "== step b, $CRASH ordered again"
    refused_order "$CRASH" rolled_back_before
}

section_silent() {
    say "== step c: $SILENT runs and never confirms"
    placed_build "$SILENT"
    begin_order "$SILENT"
    watch_until "$SILENT runs and waits for its confirmation" marker_starts "$SILENT" 1
    expect "the program that runs is $SILENT" value_is program "$(build_digest "$SILENT")"
    watch_until "$GOOD runs again" back_here "$GOOD"
    poll "the platform was told the rollback" "$POLL_ATTEMPTS" event_count_is update_rolled_back "$SILENT" watchdog 1
    settle_order
    read_state
    around "after the rollback"
    read_starts
    checks_back "$SILENT" watchdog "$GOOD" 1 1 no
    must_fail "the two reasons swapped" "the platform has 1 update_rolled_back of $SILENT, reason starts" checks_back "$SILENT" starts "$GOOD" 1 1 no
    evidence_pc
    say "== step c, $SILENT ordered again: taken, since a rollback by the watchdog lists nothing"
    begin_order "$SILENT"
    settle_order
    expect "the same version is taken again" test "$OUTCOME" = '"success","ok"'
    watch_until "$SILENT runs a second time" marker_starts "$SILENT" 1
    watch_until "$GOOD runs again" back_here "$GOOD"
    poll "the platform was told the second rollback" "$POLL_ATTEMPTS" event_count_is update_rolled_back "$SILENT" watchdog 2
    read_state
    read_starts
    checks_back "$SILENT" watchdog "$GOOD" 1 2 no
}

domain_is() { [[ "$(virsh domstate "$DOMAIN" | head -n 1)" == "$1" ]]; }

service_is() { pc_state look && value_is service "$1"; }

orders_last() { nats_run 'nats stream info orders --json | jq .state.last_seq' | tail -n 1; }

checks_absent() {
    request_update "$1"
    say "request of $1: $REQUEST_ANSWER"
    expect "the request is refused by name" grep -q '^409 machine_absent ' <<<"$REQUEST_ANSWER"
    expect "no request was made" test -z "$(<"$work/order-request")"
}

section_absent() {
    local last
    say "== step d: the PC is off, $AFTER_ABSENCE is ordered"
    placed_build "$AFTER_ABSENCE"
    server 'touch /tmp/la4c3b-envelope'
    read_state
    around "before the PC goes off"
    pc shutdown
    poll "the PC is off" "$POLL_ATTEMPTS" domain_is 'shut off'
    api_login
    poll "the PC was not heard for more than $ABSENT_AGE_SECONDS s" "$POLL_ATTEMPTS" pc_silent
    last="$(orders_last)"
    expect "the number of the last order was read" at_least "$last" 1
    checks_absent "$AFTER_ABSENCE"
    expect "no order entered the stream" test "$(orders_last)" = "$last"
    virsh start "$DOMAIN"
    poll "the service runs after the start" "$POLL_ATTEMPTS" service_is Running
    say "clocks: host $(date +%s), PC $(value now)"
    api_login
    wait_heard
    must_fail "the PC is on" "the request is refused by name" checks_absent "$AFTER_ABSENCE"
    read_state
    BEFORE_TEXT="$STATE_TEXT"
    BEFORE_COUNTS="$(counts_line)"
    SINCE="$(value now)"
    send_order "$AFTER_ABSENCE"
    watch_until "$AFTER_ABSENCE is installed and confirmed" confirmed_here "$AFTER_ABSENCE"
    settle_order
    read_served
    poll "the platform was told the confirmation" "$POLL_ATTEMPTS" event_count_is update_confirmed "$AFTER_ABSENCE" '' 1
    read_state
    checks_good "$AFTER_ABSENCE" "$GOOD" "$(build_digest "$GOOD")"
    expect "an order entered the stream" greater "$(orders_last)" "$last"
    evidence_pc
}

checks_planted() {
    expect "the agent's word is install_failed" test "$OUTCOME" = '"failure","install_failed"'
    nothing_moved
}

section_planted() {
    local planted
    say "== attack 1: a file planted at the name of the temporary, writable by Users"
    placed_build "$STOPPED_IN_TIME"
    pc plant
    read_state
    planted="$(value temporary)"
    expect "the planted file is there" test "$planted" != absent
    begin_order "$STOPPED_IN_TIME"
    settle_order
    read_state
    checks_planted
    expect "the planted file was not written" value_is temporary "$planted"
    say "files left in the stage: $(value stage)"
    evidence_pc
    say "== the same order again, before any restart"
    begin_order "$STOPPED_IN_TIME"
    settle_order
    read_state
    nothing_moved
    pc stop
    poll "the service is stopped" "$POLL_ATTEMPTS" service_is Stopped
    pc start
    poll "the service runs" "$POLL_ATTEMPTS" service_is Running
    read_state
    expect "the start removed the planted file" value_is temporary absent
    expect "the start emptied the stage" value_is stage 0
    expect "the program did not change" value_is program "$(before program)"
}

# stopped_order <version>: installed with the gateway stopped, so that the confirmation is awaited, then stopped by an administrator.
stopped_order() {
    placed_build "$1"
    begin_order "$1"
    watch_until "$1 is installed" installed_here "$1"
    gateway stop
    watch_until "$1 runs and waits for its confirmation" marker_starts "$1" 1
    pc stop
    poll "the service is stopped" "$POLL_ATTEMPTS" service_is Stopped
    pc query
    expect "it stopped with exit code 0" value_is exit 0
    sleep "$NO_RESTART_WAIT_SECONDS"
    read_state
    expect "nothing started it again" value_is service Stopped
    expect "the marker still has one start" value_is starts 1
    gateway start
}

marker_too_old() { pc_state look && at_least "$(value pending_age)" "$TOO_LATE_AGE_SECONDS"; }

section_stopped() {
    local kept
    say "== attack 3, first half: $STOPPED_IN_TIME stopped while its confirmation is awaited, started in time"
    kept="$(build_digest "$AFTER_ABSENCE")"
    stopped_order "$STOPPED_IN_TIME"
    pc start
    read_state
    expect "it was started within the $WINDOW_SECONDS s" test "$(($(value now) - $(before now)))" -lt "$WINDOW_SECONDS"
    watch_until "$STOPPED_IN_TIME is confirmed" confirmed_here "$STOPPED_IN_TIME"
    poll "the platform was told the confirmation" "$POLL_ATTEMPTS" event_count_is update_confirmed "$STOPPED_IN_TIME" '' 1
    expect "the former program is $AFTER_ABSENCE" value_is previous "$kept"
    inverted "nothing started it again (given the service that runs)" value_is service Stopped
    read_starts
    evidence_pc
    say "== attack 3, second half: $STOPPED_TOO_LONG started after the window"
    stopped_order "$STOPPED_TOO_LONG"
    poll "the marker is older than $TOO_LATE_AGE_SECONDS s" "$POLL_ATTEMPTS" marker_too_old
    expect "the service is still stopped" value_is service Stopped
    pc start || true
    watch_until "$STOPPED_IN_TIME runs again" back_here "$STOPPED_IN_TIME"
    poll "the platform was told the rollback" "$POLL_ATTEMPTS" event_count_is update_rolled_back "$STOPPED_TOO_LONG" age 1
    read_state
    read_starts
    checks_back "$STOPPED_TOO_LONG" age "$STOPPED_IN_TIME" 2 1 no
    must_fail "the reason watchdog in place of age" "the platform has 1 update_rolled_back of $STOPPED_TOO_LONG, reason watchdog" checks_back "$STOPPED_TOO_LONG" watchdog "$STOPPED_IN_TIME" 2 1 no
    evidence_pc
}

section_healthy() {
    local former
    say "== a healthy build in place of the one that crashes: $HEALTHY"
    good_order "$HEALTHY"
    former="$(before program)"
    checks_good "$HEALTHY" "$(before program_version)" "$former"
    read_starts
    must_fail "a healthy build" "the program has the digest of $(before program_version) again" checks_back "$HEALTHY" starts "$(before program_version)" 3 1 yes
    must_fail "no planted file" "the agent's word is install_failed" checks_planted
}

# Since W13E a user who cannot read a program is told 0x80070002 when he renames it: taken for these two tries only, and only while the state shows the same file there.
# hidden_rename <what the try renames> <key of the state> <answers of the visitor>
hidden_rename() {
    grep -q -x "refused rename $1 (0x80070002)" <<<"$3" && value_lacks "$2" absent && value_is "$2" "$(before "$2")"
}

# user_refusals <answers of the visitor>: how many tries were refused for the lack of a right.
user_refusals() {
    local count
    count="$(grep -c -E '^refused .*\(0x80070005( sc\.exe exit 5)?\)$' <<<"$1" || true)"
    if hidden_rename 'the former program' previous "$1"; then count=$((count + 1)); fi
    if hidden_rename 'the program' program "$1"; then count=$((count + 1)); fi
    printf '%s\n' "$count"
}

section_user() {
    local output count other after
    say "== attack 2: a standard user against the programs and the files of the update"
    read_state
    expect "a former program is there to be attacked (the section comes after a confirmed update)" value_lacks previous absent
    pc permissions
    BEFORE_TEXT="$STATE_TEXT"
    output="$(pc visitor)"
    printf '%s\n' "$output"
    expect "the tries ran to their end, as no administrator" grep -q 'administrator=False' <<<"$(grep -q -x 'end=yes' <<<"$output" && printf '%s' "$output")"
    read_state
    count="$(user_refusals "$output")"
    expect "the seventeen tries are refused for the lack of a right (got $count)" test "$count" = 17
    other="$(sed 's/^refused delete highest (0x80070005)$/refused delete highest (0x80070002)/' <<<"$output")"
    inverted "seventeen refusals (given 0x80070002 for the deletion of highest)" test "$(user_refusals "$other")" = 17
    after="$STATE_TEXT"
    STATE_TEXT="$(sed 's/^previous=.*/previous=absent/' <<<"$after")"
    inverted "seventeen refusals (given no former program after the tries)" test "$(user_refusals "$output")" = 17
    STATE_TEXT="$(sed "s/^program=.*/program=$(before previous)/" <<<"$after")"
    inverted "seventeen refusals (given another file as the program after the tries)" test "$(user_refusals "$output")" = 17
    STATE_TEXT="$after"
    expect "only the three controls were done" test "$(grep '^DONE ' <<<"$output" | grep -v -c 'control: ' || true)$(grep -c '^DONE .*control: ' <<<"$output" || true)" = 03
    nothing_moved
    expect "the former program is the one of before" value_is previous "$(before previous)"
    expect "the list of refused versions is the one of before" value_is rolled_back "$(before rolled_back)"
}

section_end() {
    say "== step e: the recovery actions of the service, before and after"
    pc qfailure | tee "$work/qfailure-after"
    expect "they are three restarts, as before" cmp "$work/qfailure-before" "$work/qfailure-after"
    expect "three restarts after 60 s are set" three_restarts "$work/qfailure-after"
    sed '0,/RESTART -- /{/RESTART -- /d}' "$work/qfailure-after" >"$work/qfailure-two"
    inverted "three restarts after 60 s are set (given two)" three_restarts "$work/qfailure-two"
    say "requests by state: $(server "cd $COMPOSE_DIR && sudo docker compose exec -T postgres psql -XAtq -U postgres -d ostyr -c \"select state, count(*) from remote_shell_requests group by 1 order by 1\"" | tr '\n' ' ')"
    say "/agents: $(api_login; agents_view)"
    events
}

section_scan_windows() {
    section_scan "${UPDATE_PROOF_LOGS:?}"/*.log
}

[[ "$*" == scan ]] || install_helper
for section in "$@"; do
    begun="$(date +%s)"
    case "$section" in
    scan) section_scan_windows ;;
    setup | good | crash | silent | absent | planted | stopped | healthy | user | end) "section_$section" ;;
    *)
        echo "update-windows-proof: unknown section $section" >&2
        exit 2
        ;;
    esac
    say "section $section ended after $(($(date +%s) - begun)) s, failures so far: $failures"
done
((failures == 0))
