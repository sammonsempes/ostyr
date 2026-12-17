param(
    [Parameter(Mandatory = $true)][ValidateSet('install', 'config', 'start', 'stop', 'password', 'getid', 'listeners', 'logcount', 'logtail', 'synsent', 'idline', 'plant', 'handoffstate', 'targetstate', 'secretcount')][string]$Action,
    [string]$Needle = '',
    [string]$Variant = 'valid'
)
$ErrorActionPreference = 'Stop'
$System32 = Join-Path $env:SystemRoot 'System32'
$InstallDir = 'C:\Program Files\RustDesk'
$Exe = Join-Path $InstallDir 'RustDesk.exe'
$Staged = 'C:\ostyr-rd\rustdesk.exe'
$Control = 'C:\ostyr-rd'
$Config = 'C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\config'
$Logs = 'C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\log\server'
$TaskName = 'ostyr-rd-server'
$StartSeconds = 12
$ScanSettleSeconds = 4
$OstyrDir = 'C:\ProgramData\Ostyr'
$RdDir = 'C:\ProgramData\Ostyr\rd'
$HandoffFile = 'C:\ProgramData\Ostyr\rd\handoff'
$Elsewhere = 'C:\ostyr-rd\elsewhere'
$LowUser = 'rdlow'
$SessionHex = '0123456789abcdef0123456789abcdef'
$Token = 'AbCdEf0123-_AbCdEf0123-_AbCdEf0123-_AbCdEf0123-_'
$Icacls = Join-Path $System32 'icacls.exe'
function Protect-Directory([string]$Path) {
    New-Item -ItemType Directory -Force $Path | Out-Null
    & $Icacls $Path /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
}
function Clear-Handoff {
    Remove-Item -Recurse -Force $OstyrDir, $Elsewhere -ErrorAction SilentlyContinue
    Protect-Directory $OstyrDir
    Protect-Directory $RdDir
}
function Get-Password { (Get-Content -Raw (Join-Path $Control 'devpw')).Trim() }
function Write-Handoff([string]$Path, [string]$Text) {
    [System.IO.File]::WriteAllBytes($Path, [System.Text.Encoding]::ASCII.GetBytes($Text))
}
function Get-LowSid {
    if (-not (Get-LocalUser -Name $LowUser -ErrorAction SilentlyContinue)) {
        $secret = ConvertTo-SecureString ([guid]::NewGuid().ToString('N') + 'Aa1!') -AsPlainText -Force
        New-LocalUser -Name $LowUser -Password $secret -AccountNeverExpires | Out-Null
    }
    (Get-LocalUser -Name $LowUser).SID.Value
}
function Set-Plant([string]$Name) {
    $good = "$SessionHex`n$Token`n$(Get-Password)`n"
    Clear-Handoff
    switch ($Name) {
        'none' { }
        'valid' { Write-Handoff $HandoffFile $good }
        'fromfile' { [System.IO.File]::WriteAllBytes($HandoffFile, [System.IO.File]::ReadAllBytes((Join-Path $Control 'handoff-lines'))) }
        'long600' { Write-Handoff $HandoffFile ("$SessionHex`n" + ('A' * 540) + "`n$(Get-Password)`n") }
        'token513' { Write-Handoff $HandoffFile ("$SessionHex`n" + ('A' * 513) + "`n$(Get-Password)`n") }
        'tokenequals' { Write-Handoff $HandoffFile "$SessionHex`nAbCd=`n$(Get-Password)`n" }
        'tokenplus' { Write-Handoff $HandoffFile "$SessionHex`nAb+Cd`n$(Get-Password)`n" }
        'tokennul' { [System.IO.File]::WriteAllBytes($HandoffFile, [byte[]](@([System.Text.Encoding]::ASCII.GetBytes("$SessionHex`nAb")) + @(0) + @([System.Text.Encoding]::ASCII.GetBytes("Cd`n$(Get-Password)`n")))) }
        'tokencr' { Write-Handoff $HandoffFile "$SessionHex`r`n$Token`r`n$(Get-Password)`r`n" }
        'line1short' { Write-Handoff $HandoffFile ("$SessionHex".Substring(1) + "`n$Token`n$(Get-Password)`n") }
        'line1long' { Write-Handoff $HandoffFile ("${SessionHex}0`n$Token`n$(Get-Password)`n") }
        'fourlines' { Write-Handoff $HandoffFile ($good + "x`n") }
        'hardlink' {
            Write-Handoff $HandoffFile $good
            New-Item -ItemType HardLink -Path (Join-Path $OstyrDir 'other') -Target $HandoffFile | Out-Null
        }
        'symlink' {
            Protect-Directory $Elsewhere
            Write-Handoff (Join-Path $Elsewhere 'real') $good
            New-Item -ItemType SymbolicLink -Path $HandoffFile -Target (Join-Path $Elsewhere 'real') | Out-Null
        }
        'junction' {
            Protect-Directory $Elsewhere
            Write-Handoff (Join-Path $Elsewhere 'handoff') $good
            Remove-Item -Recurse -Force $RdDir
            New-Item -ItemType Junction -Path $RdDir -Target $Elsewhere | Out-Null
        }
        'otherowner' {
            Write-Handoff $HandoffFile $good
            & $Icacls $HandoffFile /setowner $LowUser | Out-Null
        }
        'usersace' {
            Write-Handoff $HandoffFile $good
            & $Icacls $HandoffFile /grant '*S-1-5-32-545:(R)' | Out-Null
        }
        'userswritedir' {
            Write-Handoff $HandoffFile $good
            & $Icacls $OstyrDir /grant '*S-1-5-32-545:(OI)(CI)(M)' | Out-Null
        }
        'usersreaddir' {
            & $Icacls $RdDir /grant '*S-1-5-32-545:(OI)(CI)(R)' | Out-Null
            Write-Handoff $HandoffFile $good
        }
        'plantedowner' {
            Write-Handoff $HandoffFile $good
            & $Icacls $OstyrDir /setowner $LowUser | Out-Null
        }
        'streamonly' { Set-Content -LiteralPath $HandoffFile -Stream payload -Value $good -NoNewline }
        default { throw "unknown variant $Name" }
    }
}
function Stop-Device {
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Get-Process -Name RustDesk -ErrorAction SilentlyContinue | Stop-Process -Force
    Start-Sleep -Seconds 2
}
function Get-DeviceProcessIds { @(Get-Process -Name RustDesk -ErrorAction SilentlyContinue | ForEach-Object { $_.Id }) }
switch ($Action) {
    'install' {
        Stop-Device
        $expected = (Get-Content -Raw (Join-Path $Control 'expected.sha256')).Trim()
        $actual = (Get-FileHash -LiteralPath $Staged -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $expected) { throw "staged exe $actual differs from the host digest $expected" }
        New-Item -ItemType Directory -Force $InstallDir | Out-Null
        Copy-Item -LiteralPath $Staged -Destination $Exe -Force
        if ((Get-FileHash -LiteralPath $Exe -Algorithm SHA256).Hash.ToLowerInvariant() -ne $expected) { throw 'the installed copy differs from the staged exe' }
        $taskAction = New-ScheduledTaskAction -Execute $Exe -Argument '--server'
        $principal = New-ScheduledTaskPrincipal -UserId SYSTEM -LogonType ServiceAccount -RunLevel Highest
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
        Register-ScheduledTask -TaskName $TaskName -Action $taskAction -Principal $principal | Out-Null
        "installed $expected"
    }
    'config' {
        Stop-Device
        Remove-Item -Recurse -Force $Config, (Split-Path $Logs) -ErrorAction SilentlyContinue
        New-Item -ItemType Directory -Force $Config | Out-Null
        Copy-Item -LiteralPath (Join-Path $Control 'RustDesk2.toml.new') -Destination (Join-Path $Config 'RustDesk2.toml') -Force
        'config written'
    }
    'start' {
        Start-ScheduledTask -TaskName $TaskName
        Start-Sleep -Seconds $StartSeconds
        "processes $((Get-DeviceProcessIds).Count)"
    }
    'stop' {
        Stop-Device
        "processes $((Get-DeviceProcessIds).Count)"
    }
    'password' {
        $value = (Get-Content -Raw (Join-Path $Control 'devpw')).Trim()
        & $Exe --password $value | Out-Null
        Start-Sleep -Seconds 4
        'password set'
    }
    'plant' {
        if ($Variant -eq 'otherowner' -or $Variant -eq 'plantedowner') { Get-LowSid | Out-Null }
        Set-Plant $Variant
        Start-Sleep -Seconds $ScanSettleSeconds
        "planted $Variant"
    }
    'handoffstate' {
        $item = Get-Item -LiteralPath $HandoffFile -Force -ErrorAction SilentlyContinue
        if ($item) { "handoff present" } else { "handoff absent" }
    }
    'targetstate' {
        if (Test-Path -LiteralPath (Join-Path $Elsewhere 'real')) { 'target present' } else { 'target absent' }
    }
    'secretcount' {
        $needles = @(Get-Content (Join-Path $Control 'needles'))
        $hits = 0
        foreach ($needle in $needles) {
            $hits += @(Get-ChildItem (Split-Path $Logs) -Recurse -File -ErrorAction SilentlyContinue | Select-String -SimpleMatch -Pattern $needle).Count
            $hits += @(Get-WinEvent -LogName Application, System -MaxEvents 2000 -ErrorAction SilentlyContinue | Where-Object { $_.Message -like "*$needle*" }).Count
            $hits += @(Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like "*$needle*" }).Count
        }
        "secrets $hits"
    }
    'getid' { (& $Exe --get-id | Out-String).Trim() }
    'idline' { (Select-String -Path (Join-Path $Config 'RustDesk.toml') -Pattern '^id = ' -ErrorAction SilentlyContinue | ForEach-Object { $_.Line }) }
    'listeners' {
        $ids = Get-DeviceProcessIds
        foreach ($id in $ids) { "proc $id session $((Get-Process -Id $id).SessionId)" }
        Get-NetTCPConnection | Where-Object { $ids -contains $_.OwningProcess } | ForEach-Object {
            "tcp $($_.State) $($_.LocalAddress):$($_.LocalPort) -> $($_.RemoteAddress):$($_.RemotePort)" }
        Get-NetUDPEndpoint | Where-Object { $ids -contains $_.OwningProcess } | ForEach-Object { "udp $($_.LocalAddress):$($_.LocalPort)" }
    }
    'logcount' {
        $matches = @(Get-ChildItem $Logs -Filter '*.log' -ErrorAction SilentlyContinue | Select-String -SimpleMatch -Pattern $Needle)
        "count $($matches.Count)"
    }
    'logtail' {
        Get-ChildItem $Logs -Filter '*.log' -ErrorAction SilentlyContinue | Get-Content -Tail 40 | ForEach-Object { $_ -replace '^\[[^\]]*\] ', '' }
    }
    'synsent' {
        $ids = Get-DeviceProcessIds
        "synsent $(@(Get-NetTCPConnection -State SynSent -ErrorAction SilentlyContinue | Where-Object { $ids -contains $_.OwningProcess }).Count)"
    }
}
