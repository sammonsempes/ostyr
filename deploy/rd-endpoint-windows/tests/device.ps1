param(
    [Parameter(Mandatory = $true)][ValidateSet('install', 'config', 'start', 'stop', 'password', 'getid', 'listeners', 'logcount', 'logtail', 'synsent', 'idline')][string]$Action,
    [string]$Needle = ''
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
