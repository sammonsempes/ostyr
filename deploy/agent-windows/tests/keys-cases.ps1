param([string]$Root, [string]$Script, [string]$Case)
# Usage: keys-cases.ps1 -Root <dir with install.ps1 and bundles\r_*> -Script <install.ps1 or a mutated copy in that dir> -Case <name>
# One case of install.ps1 -ReplaceKeys (R02K1A, R02K2AW) against the real installed agent, called by bundle-test.sh on a throwaway VM. The bundles come from there.
# The agent has no server: it reads, watches and records its keys file with its own cycle. A case that needs an agent that says nothing keeps the audit file
# open for writing, so the runs of the agent fail; the case then writes the agent's own last record with another digest or result. The next Reset cuts the
# file back, because such a line breaks the chain. Every wait is a capped poll on a state (a hang guard); the last line is "case <name>: ok" or FAIL.
$ErrorActionPreference = 'Stop'
$state = 'C:\ProgramData\Ostyr\state'
$keys = "$state\command-keys.yaml"
$previous = "$state\command-keys.previous"
$new = "$state\command-keys.new"
$lock = "$state\command-keys.lock"
$audit = "$state\channel-audit.log"
$pending = "$state\update\pending"
$lengthFile = "$Root\audit-length"
$countFile = "$Root\count"
$quietFiles = @('agent.key', 'agent.crt', 'platform-ca.pem', 'agent.yaml', 'settings.yaml', 'release-keys.yaml', 'executed.log', 'update\highest')
$growingFiles = @('audit-log', 'channel-audit.log')
$recordExpression = '"file_sha256":"([0-9a-f]{64})".*"result":"(applied|refused)"'
$guardPolls = 1200
$pollMillis = 200
$oldLine = 'the old keys are in place again and are still obeyed'
$noProof = 'no proof that the agent took the new keys: its program is older than this script'
$script:out = ''
$script:code = -1
$script:bad = @()
$script:held = $null

function Check([string]$Name, [bool]$Good) { if (-not $Good) { $script:bad += $Name } }
function Says([string]$Text) { Check "says '$Text'" $script:out.Contains($Text) }
function Exits([int]$Code) { Check "exit $Code (got $script:code)" ($script:code -eq $Code) }
function Bytes([string]$Path) {
    $f = [System.IO.FileStream]::new($Path, 'Open', 'Read', 'ReadWrite, Delete')
    try { $b = [byte[]]::new($f.Length); $null = $f.Read($b, 0, $b.Length); , $b } finally { $f.Dispose() }
}
function Hex([byte[]]$Bytes) { [BitConverter]::ToString($Bytes) }
function Sha([byte[]]$Bytes) { [BitConverter]::ToString([System.Security.Cryptography.SHA256]::Create().ComputeHash($Bytes)).Replace('-', '').ToLowerInvariant() }
function KeysOf([string]$Bundle) { , (Bytes "$Root\bundles\$Bundle\command-keys.yaml") }
function Holds([string]$Path, [byte[]]$Bytes) { try { (Hex (Bytes $Path)) -ceq (Hex $Bytes) } catch { $false } }
function KeysAre([byte[]]$Bytes) { Check 'the keys file is the expected one' (Holds $keys $Bytes) }
function CopyIs([byte[]]$Bytes) { Check 'the copy is the expected one' (Holds $previous $Bytes) }
function Descriptor([string]$Path) { [System.IO.File]::GetAccessControl($Path).GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]'Owner,Access') }
function Clean {
    foreach ($p in $previous, $new, $lock) { Check "no leftover $(Split-Path -Leaf $p)" (-not (Test-Path $p)) }
    Check 'the keys file has the descriptor of the installer' ((Test-Path $keys) -and @('O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)', 'O:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)') -ccontains (Descriptor $keys))
}
function Put([string]$Path, [byte[]]$Bytes) {
    [System.IO.File]::Delete($Path)
    $sd = [System.Security.AccessControl.FileSecurity]::new()
    $sd.SetSecurityDescriptorSddlForm('O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)')
    $f = [System.IO.FileStream]::new($Path, 'CreateNew', [System.Security.AccessControl.FileSystemRights]'WriteData, ReadData', 'None', 4096, 'None', $sd)
    $f.Write($Bytes, 0, $Bytes.Length)
    $f.Dispose()
}
function Await([string]$What, [scriptblock]$Ready) {
    $done = $false
    for ($i = 0; $i -lt $guardPolls -and -not $done; $i++) { $done = [bool](& $Ready); if (-not $done) { Start-Sleep -Milliseconds $pollMillis } }
    if (-not $done) { throw "hang guard: $What" }
}
function Last-Record { $all = [regex]::Matches([System.Text.Encoding]::UTF8.GetString((Bytes $audit)), $recordExpression); if ($all.Count -gt 0) { $all[$all.Count - 1].Groups[1].Value + ' ' + $all[$all.Count - 1].Groups[2].Value } }
function Await-Record([byte[]]$Bytes, [string]$Result) { Await "the agent records $Result" { (Last-Record) -ceq "$(Sha $Bytes) $Result" } }
function Release-Audit { if ($null -ne $script:held) { $script:held.Dispose(); $script:held = $null } }
function Reset([byte[]]$Bytes, [string]$Result = 'applied') {
    Release-Audit
    Stop-Service OstyrAgent
    if (Test-Path $lengthFile) {
        $f = [System.IO.FileStream]::new($audit, 'Open', 'Write', 'None')
        $f.SetLength([int64][System.IO.File]::ReadAllText($lengthFile))
        $f.Dispose()
        [System.IO.File]::Delete($lengthFile)
    }
    foreach ($p in $previous, $new, $lock, $pending, $countFile) { [System.IO.File]::Delete($p) }
    Put $keys $Bytes
    $null = [System.IO.Directory]::CreateDirectory("$state\update")
    foreach ($n in 'executed.log', 'update\highest') { if (-not (Test-Path "$state\$n")) { [System.IO.File]::WriteAllText("$state\$n", '') } }
    $before = 0
    if (Test-Path $audit) { $before = (Bytes $audit).Length }
    Start-Service OstyrAgent
    Await 'the record of the start' { (Test-Path $audit) -and (Bytes $audit).Length -gt $before -and (Last-Record) -ceq "$(Sha $Bytes) $Result" }
    $script:quiet = @{}
    foreach ($n in $quietFiles) { if (Test-Path "$state\$n") { $script:quiet[$n] = Hex (Bytes "$state\$n") } }
    $script:growing = @{}
    foreach ($n in $growingFiles) { if (Test-Path "$state\$n") { $script:growing[$n] = Hex (Bytes "$state\$n") } }
}
function Silence {
    Stop-Service OstyrAgent
    $script:held = [System.IO.FileStream]::new($audit, 'Open', 'ReadWrite', 'Read')
    [System.IO.File]::WriteAllText($lengthFile, [string]$script:held.Length)
    $null = $script:held.Seek(0, 'End')
    Start-Service OstyrAgent
}
function Record([byte[]]$Bytes, [string]$Result) {
    $lines = [System.Text.Encoding]::UTF8.GetString((Bytes $audit)).Split([char]0x0a) -cmatch $recordExpression
    $line = [string]$lines[$lines.Count - 1]
    $null = $line -cmatch $recordExpression
    $line.Replace($Matches[1], (Sha $Bytes)).Replace("`"result`":`"$($Matches[2])`"", "`"result`":`"$Result`"")
}
function Speak([string]$Text) { $b = [System.Text.Encoding]::UTF8.GetBytes($Text); $script:held.Write($b, 0, $b.Length); $script:held.Flush($true) }
function OthersUnchanged {
    foreach ($n in $quietFiles) {
        $now = ''
        if (Test-Path "$state\$n") { $now = Hex (Bytes "$state\$n") }
        Check "$n is unchanged" ($now -ceq [string]$script:quiet[$n])
    }
    foreach ($n in $script:growing.Keys) {
        $now = ''
        if (Test-Path "$state\$n") { $now = Hex (Bytes "$state\$n") }
        Check "$n still starts with its old bytes" $now.StartsWith($script:growing[$n], [System.StringComparison]::Ordinal)
    }
}
function Derive([string]$Name, [string]$From, [string]$To, [string]$Source = $Script) {
    $text = [System.IO.File]::ReadAllText("$Root\$Source")
    if (-not $text.Contains($From)) { throw "nothing to change for ${Name}: $From" }
    [System.IO.File]::WriteAllText("$Root\$Name", $text.Replace($From, $To))
}
function Few-Reads {
    $text = [System.IO.File]::ReadAllText("$Root\$Script")
    [System.IO.File]::WriteAllText("$Root\install-few.ps1", ($text -creplace '(?m)^\$AUDIT_ATTEMPTS = \d+', '$AUDIT_ATTEMPTS = 5'))
}
function Counted([string]$Name, [string]$Line) { Derive $Name $Line "[System.IO.File]::AppendAllText('$countFile', 'x'); $Line" }
function Count { if (Test-Path $countFile) { (Bytes $countFile).Length } else { 0 } }
function Start-Replace([string]$Arguments, [string]$File = $Script) {
    $info = [System.Diagnostics.ProcessStartInfo]::new('C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe', "-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$Root\$File`" $Arguments")
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $p = [System.Diagnostics.Process]::Start($info)
    @{ Process = $p; Out = $p.StandardOutput.ReadToEndAsync(); Err = $p.StandardError.ReadToEndAsync() }
}
function End-Replace($Run, [int]$Most = [int]::MaxValue) {
    $over = $false
    for ($i = 0; $i -lt $guardPolls -and -not $over -and -not $Run.Process.WaitForExit($pollMillis); $i++) { $over = (Count) -gt $Most }
    if (-not $Run.Process.HasExited) { $Run.Process.Kill() }
    $Run.Process.WaitForExit()
    Check "at most $Most tries, before the hang guard" (-not $over -and $i -lt $guardPolls)
    $script:code = $Run.Process.ExitCode
    $script:out = $Run.Out.Result + $Run.Err.Result
    [Console]::Out.WriteLine(($script:out.TrimEnd() + "`nexit=$script:code") -replace '(?m)^', '    ')
}
function Digest([string]$Bundle) { [System.IO.File]::ReadAllText("$Root\bundles\$Bundle.digest").Trim() }
function Arguments([string]$Bundle) { "-ReplaceKeys -Enrol $Root\bundles\$Bundle -BundleDigest $(Digest $Bundle)" }
function Replace([string]$Bundle, [string]$File = $Script) { End-Replace (Start-Replace (Arguments $Bundle) $File) }
function Swapped([byte[]]$Bytes) { Await 'the swap' { Holds $keys $Bytes } }
function Cut([string]$Function, [string]$Line, [bool]$Before) {
    $text = [System.IO.File]::ReadAllText("$Root\$Script")
    $at = $text.IndexOf("    $Line", $text.IndexOf("function $Function"))
    if ($at -lt 0) { throw "no line to cut at: $Line" }
    if (-not $Before) { $at = $text.IndexOf("`n", $at) + 1 }
    [System.IO.File]::WriteAllText("$Root\install-cut.ps1", $text.Insert($at, "    [System.Diagnostics.Process]::GetCurrentProcess().Kill()`n"))
}
function Refused([string]$Text, [byte[]]$Installed) {
    Exits 1
    Says $Text
    KeysAre $Installed
    OthersUnchanged
    Clean
}
function Taken([byte[]]$Installed) {
    Exits 0
    Says 'command keys replaced: the agent took the new keys (this does not say that the PC is connected)'
    Says 'the certificate and the private key of the bundle were not installed'
    KeysAre $Installed
    OthersUnchanged
    Clean
}
function Table([string]$Pattern) {
    $names = @(Get-ChildItem "$Root\bundles" -Filter 't_*.says' | Where-Object { $_.BaseName -match "^t_$Pattern" } | ForEach-Object { $_.BaseName })
    Check "bundles of the table for '$Pattern'" ($names.Count -gt 0)
    foreach ($name in $names) {
        $says = [System.IO.File]::ReadAllText("$Root\bundles\$name.says").Trim()
        [Console]::Out.WriteLine("    ${name}:")
        Replace $name
        Check "$name is refused with '$says'" ($script:code -eq 1 -and $script:out.Contains($says))
        Check "$name leaves the keys file" (Holds $keys $base)
    }
    OthersUnchanged
    Clean
}
function Ask-Started([string]$Text, [byte[]]$Installed = $base, [string]$Bundle = 'r_newer', [string]$Result = 'applied') {
    Reset $Installed $Result
    Stop-Service OstyrAgent
    [System.IO.File]::WriteAllText($log, $Text)
    Derive 'install-ask.ps1' '        Invoke-ReplaceKeys' "        Read-Bundle`n        Confirm-StartedKeys"
    Derive 'install-count.ps1' '$buffer = [byte[]]::new($AUDIT_TAIL_BYTES)' "if (`$Path -ceq `$CHANNEL_AUDIT_PATH) { [System.IO.File]::AppendAllText('$countFile', 'x') }; `$buffer = [byte[]]::new(`$AUDIT_TAIL_BYTES)" 'install-ask.ps1'
    End-Replace (Start-Replace (Arguments $Bundle) 'install-count.ps1') 10
    KeysAre $Installed
}
function Told([string]$Text) {
    Reset $base
    Few-Reads
    Silence
    $run = Start-Replace (Arguments 'r_newer') 'install-few.ps1'
    Swapped $newer
    Speak $Text
    End-Replace $run
}

$base = KeysOf 'r_base'
$newer = KeysOf 'r_newer'
$later = KeysOf 'r_later2'
$weak = KeysOf 'r_weak'
$six = KeysOf 'r_six'
$sixLater = KeysOf 'r_six_later'
$log = "$state\agent.log"
$noKeys = [System.Text.Encoding]::ASCII.GetBytes("keys: []`n")

try {
    switch -Regex ($Case) {
        '^args-(.+)$' {
            Reset $base
            $extra = @{ stage = '-Stage C:\x'; stagedigest = "-StageDigest $('0' * 64)"; uninstall = '-Uninstall'; releasekeys = '-ReleaseKeys C:\x'; releasedigest = "-ReleaseKeysDigest $('0' * 64)" }[$Matches[1]]
            End-Replace (Start-Replace "$(Arguments 'r_newer') $extra")
            Refused '-ReplaceKeys takes -Enrol and -BundleDigest and no other argument' $base
        }
        '^no-digest$' {
            Reset $base
            End-Replace (Start-Replace "-ReplaceKeys -Enrol $Root\bundles\r_newer")
            Refused 'the -BundleDigest argument is missing or malformed' $base
        }
        '^switch-false$' {
            Reset $base
            $command = "& '$Root\$Script' -ReplaceKeys:`$false -Enrol '$Root\bundles\r_newer' -BundleDigest '$(Digest 'r_newer')'; exit `$LASTEXITCODE"
            [System.IO.File]::WriteAllText("$Root\install-call.ps1", $command)
            End-Replace (Start-Replace '' 'install-call.ps1')
            Refused '-ReplaceKeys was given as false' $base
        }
        '^location$' {
            Reset $base
            $open = 'C:\Windows\Temp\ostyr-keys'
            $null = [System.IO.Directory]::CreateDirectory($open)
            Copy-Item "$Root\$Script" "$open\install.ps1"
            [System.IO.File]::WriteAllText("$Root\install-call.ps1", "& '$open\install.ps1' $(Arguments 'r_newer'); exit `$LASTEXITCODE")
            End-Replace (Start-Replace '' 'install-call.ps1')
            [System.IO.Directory]::Delete($open, $true)
            Refused 'grants write access to a principal outside SYSTEM and Administrators' $base
        }
        '^replaced$' {
            Reset $base
            Replace 'r_newer'
            Taken $newer
            Check 'no line about the event log' (-not $script:out.Contains('defender event log'))
        }
        '^from-empty$' {
            Reset $noKeys
            Replace 'r_newer'
            Taken $newer
        }
        '^same-keys-later$' {
            Reset $base
            Replace 'r_later'
            Taken (KeysOf 'r_later')
        }
        '^again$' {
            Reset $base
            Replace 'r_newer'
            Taken $newer
            Check 'the first swap left the second text' ((Descriptor $keys) -ceq 'O:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)')
            Replace 'r_later2'
            Taken $later
        }
        '^older-last$' {
            Reset $base
            Replace 'r_older_last'
            Refused 'the key policy-1 of the bundle is not newer than the installed one' $base
        }
        '^same-date-last$' {
            Reset $base
            Replace 'r_same_date_last'
            Refused 'the key policy-1 of the bundle is not newer than the installed one' $base
        }
        '^six-(added|from-empty|newer)$' {
            switch ($Matches[1]) {
                'added' { Reset $base; Replace 'r_six'; Taken $six }
                'from-empty' { Reset $noKeys; Replace 'r_six'; Taken $six }
                'newer' { Reset $six; Replace 'r_six_later'; Taken $sixLater }
            }
        }
        '^six-older-(fourth|sixth)$' {
            $place = $Matches[1]
            $id = @{ fourth = 'scan-1'; sixth = 'shell-1' }[$place]
            Reset $six
            Replace "r_six_older_$place"
            Refused "the key $id of the bundle is not newer than the installed one" $six
        }
        '^six-older-second$' {
            Reset $base
            Replace 'r_six_older_second'
            Refused 'the key update-1 of the bundle is not newer than the installed one' $base
        }
        '^six-fewer$' {
            Reset $six
            Replace 'r_later2'
            Refused 'the bundle holds fewer command keys than the installed file: issue a new bundle with all of them' $six
        }
        '^six-cut-fewer$' {
            Reset $six
            Put $previous $base
            Replace 'r_later2'
            Exits 1
            Says 'the bundle holds fewer command keys than the installed file'
            KeysAre $six
            CopyIs $base
            Replace 'r_six'
            Taken $six
        }
        '^six-weak$' {
            Reset $base
            Replace 'r_six_weak'
            Refused 'the agent refused the new keys (reason in channel-audit.log): issue a new bundle' $base
            Says $oldLine
        }
        '^table-(.+)$' {
            $pattern = $Matches[1]
            Reset $base
            Table $pattern
        }
        '^started-(refused|reload|mention|nothing|long|long-refused)$' {
            $kind = $Matches[1]
            $refusal = '2026-12-27T00:00:00.000000Z  WARN agent_windows::session: agent run failed failure="C:\\ProgramData\\Ostyr\\state\\command-keys.yaml:0:0: at `.`: key `scan-1`: unknown action `av_scan`"' + "`n"
            $reload = '2026-12-27T00:00:00.000000Z ERROR core_config::reload: configuration reload refused, old configuration kept reason=C:\ProgramData\Ostyr\state\command-keys.yaml:0:0: at `.`' + "`n"
            $mention = '2026-12-27T00:00:00.000000Z  INFO agent: C:\ProgramData\Ostyr\state\command-keys.yaml read' + "`n" + 'agent run failed failure="cannot connect: transport error"' + "`n"
            $filler = (('x' * 1023) + "`n") * 1025
            Ask-Started @{ refused = $refusal; reload = $reload; mention = $mention; nothing = "x`n"; long = $filler; 'long-refused' = $filler + $refusal }[$kind]
            Check "10 reads (got $(Count))" ((Count) -eq 10)
            if (@('refused', 'reload', 'long-refused') -ccontains $kind) {
                Exits 1
                Says 'the agent runs but refuses its command keys and sends nothing (reason in agent.log)'
                Says "run install.ps1 -Uninstall, then install again with a stage of the platform's release"
            } else {
                Exits 0
                Says 'the agent has not said yet that it takes its command keys: look in agent.log for a line that names command-keys.yaml'
                Check 'only a long log is said to be cut' ($script:out.Contains('could not read agent.log to its end') -eq ($kind -ceq 'long'))
            }
        }
        '^started-applied$' {
            Ask-Started "agent run failed failure=`"command-keys.yaml`"`n" $newer
            Check "one read (got $(Count))" ((Count) -eq 1)
            Exits 0
            Says 'the agent took its command keys (this does not say that the PC is connected)'
        }
        '^started-record-refused$' {
            Ask-Started "x`n" $weak 'r_weak' 'refused'
            Check "one read (got $(Count))" ((Count) -eq 1)
            Exits 1
            Says 'the agent runs but refuses its command keys and sends nothing'
        }
        '^other-agent$' {
            Reset $base
            Replace 'r_other_agent'
            Refused 'its agent_id is not the one of the installed agent.yaml' $base
        }
        '^other-tenant$' {
            Reset $base
            Replace 'r_other_tenant'
            Refused 'its tenant is not the one of the installed agent.yaml' $base
        }
        '^four-files$' {
            Reset $base
            Replace 'r_four'
            Refused 'the bundle holds no command-keys.yaml' $base
        }
        '^stopped$' {
            Reset $base
            Stop-Service OstyrAgent
            Replace 'r_newer'
            Refused "the service OstyrAgent is not running (state 'Stopped')" $base
        }
        '^pending$' {
            Reset $base
            [System.IO.File]::WriteAllText($pending, 'x')
            Replace 'r_newer'
            [System.IO.File]::Delete($pending)
            Refused 'an update of the agent waits for its confirmation' $base
        }
        '^data-descriptor$' {
            Reset $base
            Derive 'install-directory.ps1' "`$DIRECTORY_READBACK = 'O:BAD:P(" "`$DIRECTORY_READBACK = 'O:SYD:P("
            Replace 'r_newer' 'install-directory.ps1'
            Refused 'the data directory does not carry the protected descriptor' $base
        }
        '^descriptor$' {
            Reset $base
            $null = icacls.exe $keys /grant '*S-1-5-32-545:R'
            Replace 'r_newer'
            Check 'the odd descriptor is still there' ((Descriptor $keys).Contains(';BU)'))
            $null = icacls.exe $keys /remove:g '*S-1-5-32-545'
            Refused 'the installed command-keys.yaml does not carry the protected descriptor' $base
        }
        '^edited$' {
            $edited = [System.Text.Encoding]::ASCII.GetBytes([System.Text.Encoding]::ASCII.GetString($base).Replace('[update]', '[change_policy]'))
            Reset $edited
            Replace 'r_newer'
            Refused "the installed command-keys.yaml is neither 'keys: []' nor the table the installer writes" $edited
        }
        '^keys-link$' {
            Reset $base
            [System.IO.File]::Delete("$Root\real-keys")
            [System.IO.File]::Move($keys, "$Root\real-keys")
            $null = cmd.exe /c mklink $keys "$Root\real-keys"
            Replace 'r_newer'
            [System.IO.File]::Delete($keys)
            [System.IO.File]::Move("$Root\real-keys", $keys)
            Refused 'the installed command-keys.yaml is a reparse point' $base
        }
        '^weak$' {
            Reset $base
            Replace 'r_weak'
            Refused 'the agent refused the new keys (reason in channel-audit.log): issue a new bundle' $base
            Says $oldLine
            Await-Record $base 'applied'
        }
        '^no-record$' {
            Reset $base
            Silence
            Counted 'install-count.ps1' '$buffer = [byte[]]::new($AUDIT_TAIL_BYTES)'
            End-Replace (Start-Replace (Arguments 'r_newer') 'install-count.ps1') 60
            Check "60 reads (got $(Count))" ((Count) -eq 60)
            Refused $noProof $base
            Says '(update it first), or it could not read or write its files (see agent.log)'
            Says $oldLine
        }
        '^old-digest$' {
            Told ((Record $base 'applied') + "`n")
            Refused $noProof $base
        }
        '^order-text$' {
            Told ((Record $base 'applied') + "`n" + '{"action":"command.refused","parameters":{"reason":"x\",\"file_sha256\":\"' + (Sha $newer) + '\",\"result\":\"applied\",\"","result":"refused"}}' + "`n")
            Refused $noProof $base
        }
        '^applied-then-refused$' {
            Told ((Record $newer 'applied') + "`n" + (Record $newer 'refused') + "`n")
            Refused 'the agent refused the new keys' $base
        }
        '^refused-then-applied$' {
            Told ((Record $newer 'refused') + "`n" + (Record $newer 'applied') + "`n")
            Taken $newer
        }
        '^unfinished$' {
            Told (Record $newer 'applied')
            Refused $noProof $base
        }
        '^halves$' {
            Reset $base
            Silence
            $line = Record $newer 'applied'
            $run = Start-Replace (Arguments 'r_newer')
            Swapped $newer
            Speak $line.Substring(0, 700)
            Start-Sleep 3
            Speak ($line.Substring(700) + "`n")
            End-Replace $run
            Taken $newer
        }
        '^twice$' {
            Reset $newer
            $day = [DateTime]::UtcNow.AddDays(-1)
            [System.IO.File]::SetLastWriteTimeUtc($keys, $day)
            Replace 'r_newer'
            Exits 0
            Says 'command keys already in place: the agent took them (this does not say that the PC is connected), nothing was changed'
            Check 'the write time is unchanged' ([System.IO.File]::GetLastWriteTimeUtc($keys) -eq $day)
            KeysAre $newer
            OthersUnchanged
            Clean
        }
        '^twice-far-record$' {
            Reset $newer
            Few-Reads
            Silence
            Speak ((('x' * 1023) + "`n") * 1025)
            $day = [DateTime]::UtcNow.AddDays(-1)
            [System.IO.File]::SetLastWriteTimeUtc($keys, $day)
            Replace 'r_newer' 'install-few.ps1'
            Refused 'the command keys are in place, but the agent has not said that it uses them: restart the service OstyrAgent, then run the same command again, nothing was changed' $newer
            Check 'the write time is unchanged' ([System.IO.File]::GetLastWriteTimeUtc($keys) -eq $day)
        }
        '^twice-refused$' {
            Reset $weak 'refused'
            Counted 'install-count.ps1' '$buffer = [byte[]]::new($AUDIT_TAIL_BYTES)'
            End-Replace (Start-Replace (Arguments 'r_weak') 'install-count.ps1') 1
            Refused 'the agent refuses the installed keys (reason in channel-audit.log): issue a new bundle, nothing was changed' $weak
        }
        '^cut-(copy|new|swap|proof)-(same|later)$' {
            $place = $Matches[1]
            $bundle = @{ same = 'r_newer'; later = 'r_later2' }[$Matches[2]]
            Reset $base
            switch ($place) {
                'copy' { Cut 'Switch-Keys' 'New-KeysFile $KEYS_PREVIOUS_PATH' $false }
                'new' { Cut 'Switch-Keys' '$script:Placed.Clear()' $false }
                'swap' { Cut 'Complete-Keys' '$verdict = Wait-Verdict' $true }
                'proof' { Cut 'Complete-Keys' '[System.IO.File]::Delete($KEYS_PREVIOUS_PATH)' $true }
            }
            Replace 'r_newer' 'install-cut.ps1'
            Check 'the cut run died' ($script:code -ne 0 -and $script:code -ne 1)
            CopyIs $base
            Replace $bundle
            Taken (KeysOf $bundle)
        }
        '^cut-weak$' {
            Reset $base
            Cut 'Complete-Keys' '$verdict = Wait-Verdict' $true
            Replace 'r_weak' 'install-cut.ps1'
            KeysAre $weak
            Replace 'r_weak'
            Refused 'the agent refused the new keys' $base
            Says $oldLine
        }
        '^cut-taken-weak$' {
            Reset $base
            Cut 'Complete-Keys' '[System.IO.File]::Delete($KEYS_PREVIOUS_PATH)' $true
            Replace 'r_newer' 'install-cut.ps1'
            CopyIs $base
            Replace 'r_weak'
            Refused 'the agent refused the new keys' $newer
            Says $oldLine
        }
        '^cut-unproved-weak$' {
            Reset $base
            Few-Reads
            Silence
            Put $previous $base
            Put $keys $newer
            $run = Start-Replace (Arguments 'r_weak') 'install-few.ps1'
            Swapped $weak
            Speak ((Record $weak 'refused') + "`n")
            End-Replace $run
            Refused 'the agent refused the new keys' $base
        }
        '^cut-older$' {
            Reset $newer
            Put $previous $base
            Replace 'r_base'
            Exits 1
            Says 'is not newer than the installed one'
            KeysAre $newer
            CopyIs $base
        }
        '^new-left$' {
            Reset $base
            Put $new $noKeys
            Replace 'r_newer'
            Taken $newer
        }
        '^copy-(damaged|descriptor|link)$' {
            Reset $newer
            $kind = $Matches[1]
            if ($kind -ceq 'damaged') { Put $previous @() }
            if ($kind -ceq 'descriptor') { Put $previous $base; $null = icacls.exe $previous /grant '*S-1-5-32-545:R' }
            if ($kind -ceq 'link') { Put "$Root\real-copy" $base; $null = cmd.exe /c mklink $previous "$Root\real-copy" }
            Replace 'r_later2'
            Exits 1
            Says "delete that copy with [System.IO.File]::Delete('$previous') and run the same command again"
            KeysAre $newer
            Check 'the copy is still there' (@([System.IO.Directory]::GetFileSystemEntries($state, 'command-keys.previous')).Count -eq 1)
            [System.IO.File]::Delete($previous)
            Replace 'r_later2'
            Taken $later
        }
        '^absent-copy$' {
            Reset $base
            Put $previous $base
            [System.IO.File]::Delete($keys)
            Replace 'r_newer'
            Taken $newer
            Says "an earlier run was cut and command-keys.yaml was missing: $oldLine"
        }
        '^absent-damaged$' {
            Reset $base
            Put $previous @()
            [System.IO.File]::Delete($keys)
            Replace 'r_newer'
            Exits 1
            Says 'the agent has no keys file: the way out is install.ps1 -Uninstall'
            Check 'no keys file was made' (-not (Test-Path $keys))
        }
        '^absent-nothing$' {
            Reset $base
            [System.IO.File]::Delete($keys)
            Replace 'r_newer'
            Exits 1
            Says 'command-keys.yaml is missing and no copy of it is left: the way out is install.ps1 -Uninstall'
            Check 'no keys file was made' (-not (Test-Path $keys))
            Check 'no new file is left' (-not (Test-Path $new))
        }
        '^lost$' {
            Reset $base
            Derive 'install-lost.ps1' '[System.IO.File]::Replace($Source, $KEYS_PATH, [NullString]::Value)' '[System.IO.File]::Delete($KEYS_PATH); throw [System.IO.IOException]::new("1176", 0x80070498)'
            Replace 'r_newer' 'install-lost.ps1'
            Exits 1
            Says "Windows lost command-keys.yaml while it replaced it: $oldLine"
            KeysAre $base
            Replace 'r_newer'
            Taken $newer
        }
        '^swap-held$' {
            Reset $base
            Counted 'install-count.ps1' '[System.IO.File]::Replace('
            $holder = [System.IO.FileStream]::new($keys, 'Open', 'Read', 'Read')
            End-Replace (Start-Replace (Arguments 'r_newer') 'install-count.ps1') 10
            $holder.Dispose()
            Check "10 attempts (got $(Count))" ((Count) -eq 10)
            Refused 'command-keys.yaml could not be replaced (another program held the file open during 10 attempts), nothing was changed' $base
        }
        '^swap-held-cut$' {
            Reset $newer
            Few-Reads
            Silence
            Put $previous $base
            Speak ((Record $base 'applied') + "`n")
            $holder = [System.IO.FileStream]::new($keys, 'Open', 'Read', 'Read')
            Replace 'r_later2' 'install-few.ps1'
            $holder.Dispose()
            Exits 1
            Says 'nothing was changed'
            KeysAre $newer
            CopyIs $base
        }
        '^swap-refused$' {
            Reset $base
            Counted 'install-count.ps1' '[System.IO.File]::Replace('
            [System.IO.File]::SetAttributes($keys, 'ReadOnly')
            End-Replace (Start-Replace (Arguments 'r_newer') 'install-count.ps1') 1
            [System.IO.File]::SetAttributes($keys, 'Normal')
            Check "one attempt (got $(Count))" ((Count) -eq 1)
            Refused 'command-keys.yaml could not be replaced (Windows refused the change), nothing was changed' $base
        }
        '^swap-0497$' {
            Reset $base
            Derive 'install-0497.ps1' '[System.IO.File]::Replace(' "[System.IO.File]::AppendAllText('$countFile', 'x'); if ([System.IO.FileInfo]::new('$countFile').Length -lt 4) { throw [System.IO.IOException]::new('x', 0x80070497) }; [System.IO.File]::Replace("
            Replace 'r_newer' 'install-0497.ps1'
            Taken $newer
        }
        '^swap-lied$' {
            Reset $base
            Derive 'install-lied.ps1' '[System.IO.File]::Replace($Source, $KEYS_PATH, [NullString]::Value)' '[System.IO.File]::Replace($Source, $KEYS_PATH, [NullString]::Value); throw [System.IO.IOException]::new("x", 0x80070005)'
            Replace 'r_newer' 'install-lied.ps1'
            Exits 1
            Says 'command-keys.yaml is no longer the old one: the copy of the old one is kept, run the same command again'
            KeysAre $newer
            CopyIs $base
            Replace 'r_newer'
            Taken $newer
        }
        '^differs$' {
            Reset $base
            Derive 'install-differs.ps1' 'function Test-InstalledKeys([byte[]]$Expected) {' "function Test-InstalledKeys([byte[]]`$Expected) {`n    if (Test-Path '$previous') { [System.IO.File]::WriteAllText('$keys', 'planted') }"
            Replace 'r_newer' 'install-differs.ps1'
            Refused 'the agent took the new keys but the file does not read back as it was placed' $base
            Says $oldLine
        }
        '^put-back-held$' {
            Reset $base
            Counted 'install-count.ps1' '[System.IO.File]::Replace('
            Silence
            $line = Record $weak 'refused'
            $run = Start-Replace (Arguments 'r_weak') 'install-count.ps1'
            Swapped $weak
            $tries = Count
            $holder = [System.IO.FileStream]::new($keys, 'Open', 'Read', 'Read')
            Speak "$line`n"
            End-Replace $run ($tries + 10)
            $holder.Dispose()
            Check "10 attempts to put back (got $((Count) - $tries))" ((Count) - $tries -eq 10)
            Exits 1
            Says 'could not be put back (another program held the file open during 10 attempts): the NEW file is still in place, run the same command again'
            KeysAre $weak
            CopyIs $base
            Replace 'r_weak'
            Refused 'the agent refused the new keys' $base
        }
        '^lock-left$' {
            Reset $base
            Put $lock @()
            Replace 'r_newer'
            Taken $newer
        }
        '^lock-link$' {
            Reset $base
            $null = cmd.exe /c mklink $lock "$Root\nowhere"
            Replace 'r_newer'
            [System.IO.File]::Delete($lock)
            Check 'nothing was created through the link' (-not (Test-Path "$Root\nowhere"))
            Refused 'command-keys.lock is a reparse point' $base
        }
        '^second-run$' {
            Reset $base
            Silence
            $line = Record $newer 'applied'
            $first = Start-Replace (Arguments 'r_newer')
            Swapped $newer
            Replace 'r_later2'
            Exits 1
            Says 'another run of -ReplaceKeys is not finished, nothing was changed'
            KeysAre $newer
            CopyIs $base
            Speak "$line`n"
            End-Replace $first
            Taken $newer
        }
        '^bad-(.+)$' {
            $texts = @{ crlf = 'holds a byte outside the allowed set'; tab = 'holds a byte outside the allowed set'; bom = 'holds a byte outside the allowed set'; oversize = 'is larger than 2048 bytes'
                eighteen = 'is not exactly 19 or 37 LF-terminated lines'; twenty = 'is not exactly 19 or 37 LF-terminated lines'; duplicate = 'names one public key twice'; scope = 'line 13 is not the scope [update]' }
            $kind = $Matches[1]
            Reset $base
            Replace "r_bad_$kind"
            Refused $texts[$kind] $base
        }
        '^bundle-junction$' {
            Reset $base
            $null = cmd.exe /c mklink /J "$Root\bundles\r_junction" "$Root\bundles\r_newer"
            Copy-Item "$Root\bundles\r_newer.digest" "$Root\bundles\r_junction.digest"
            Replace 'r_junction'
            $null = cmd.exe /c rmdir "$Root\bundles\r_junction"
            Refused 'the enrolment directory is a reparse point' $base
        }
        '^bundle-changed$' {
            Reset $base
            Copy-Item -Recurse "$Root\bundles\r_newer" "$Root\bundles\r_changed"
            Copy-Item "$Root\bundles\r_newer.digest" "$Root\bundles\r_changed.digest"
            Derive 'install-changed.ps1' "    Assert-HealthyAgent`n    Assert-Bundle" "    Assert-HealthyAgent`n    [System.IO.File]::WriteAllText('$Root\bundles\r_changed\command-keys.yaml', 'planted')`n    Assert-Bundle"
            Replace 'r_changed' 'install-changed.ps1'
            Check 'the bundle was changed' ([System.IO.File]::ReadAllText("$Root\bundles\r_changed\command-keys.yaml") -ceq 'planted')
            [System.IO.Directory]::Delete("$Root\bundles\r_changed", $true)
            Taken $newer
        }
        '^disk-full$' {
            Reset $base
            Derive 'install-full.ps1' '    New-KeysFile $KEYS_NEW_PATH $KEYS_NEW_NAME' "    Stop-Install 'the disk is full'`n    New-KeysFile `$KEYS_NEW_PATH `$KEYS_NEW_NAME"
            Replace 'r_newer' 'install-full.ps1'
            Refused 'the disk is full' $base
        }
        default { throw "no such case: $Case" }
    }
} catch {
    $script:bad += "stopped: $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))"
} finally {
    Release-Audit
}
if ($script:bad.Count -eq 0) { "case ${Case}: ok" } else { "case ${Case}: FAIL " + ($script:bad -join '; ') }
