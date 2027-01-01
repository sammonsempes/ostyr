param(
    [Parameter(Mandatory = $true)][ValidatePattern('^[0-9]+$')][string]$Run,
    [Parameter(Mandatory = $true)][ValidatePattern('^[0-9]+$')][string]$Epoch,
    [Parameter(Mandatory = $true)][ValidatePattern('^[0-9]+$')][int]$DeadlineSeconds
)
$ErrorActionPreference = 'Stop'
$System32 = Join-Path $env:SystemRoot 'System32'
$InputDir = 'C:\rdinput'
$Work = 'C:\rdwork\build'
$Output = "C:\rdwork\out$Run"
$Control = 'C:\rdctl'
$Tree = Join-Path $Work 'src'
$MinGit = 'C:\mingit\cmd\git.exe'
$Tar = "$System32\tar.exe"
$PollSeconds = 10
$StartPolls = 60
$Pins = Get-Content -Raw (Join-Path $InputDir 'toolchain.json') | ConvertFrom-Json
function Assert-Equal([string]$Name, [string]$Actual, [string]$Expected) {
    if ($Actual -ne $Expected) { throw "toolchain check $Name : $Actual differs from the pin $Expected" }
    "ok $Name $Actual"
}
function Invoke-Checked([string]$File, [string[]]$Arguments) {
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $output = & $File @Arguments 2>&1
    $code = $LASTEXITCODE
    $ErrorActionPreference = $previous
    if ($code -ne 0) { throw "$File $($Arguments -join ' ') exited $code : $($output | Select-Object -Last 5)" }
    $output
}
function Get-Sha256([string]$Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }
$msvc = 'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\*\bin\Hostx64\x64'
Assert-Equal 'cl.exe' (Get-Item "$msvc\cl.exe").VersionInfo.FileVersion $Pins.clVersion
Assert-Equal 'link.exe' (Get-Item "$msvc\link.exe").VersionInfo.FileVersion $Pins.linkVersion
Assert-Equal 'libclang.dll' (Get-Sha256 'C:\LLVM\bin\libclang.dll') $Pins.libclangSha256
$rustc = (Invoke-Checked 'C:\Program Files\Rust stable MSVC 1.75\bin\rustc.exe' @('-vV')) -join ';'
if (-not $rustc.Contains('release: 1.75.0') -or -not $rustc.Contains('commit-hash: 82e1608df')) { throw "rustc is not 1.75.0 82e1608df: $rustc" }
'ok rustc 1.75.0 82e1608df'
Assert-Equal 'vcpkg commit' ((Invoke-Checked $MinGit @('-C', 'C:\vcpkg', 'rev-parse', 'HEAD')) -join '') $Pins.vcpkgCommit
$portLines = & 'C:\vcpkg\vcpkg.exe' list '--x-install-root=C:\vcpkg\installed'
$ports = (($portLines | ForEach-Object { $fields = $_ -split '\s+'; "$($fields[0]) $($fields[1])" } | Sort-Object) -join ';')
$portDigest = ([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::ASCII.GetBytes($ports))) -replace '-', '').ToLowerInvariant()
Assert-Equal 'vcpkg port list' $portDigest $Pins.portListSha256
foreach ($sciter in Get-ChildItem C:\rdwork, $InputDir -Recurse -Filter 'sciter*.dll' -ErrorAction SilentlyContinue) { throw "sciter library present: $($sciter.FullName)" }
if (Test-Path $Work) { Remove-Item -Recurse -Force $Work }
if (Test-Path $Output) { Remove-Item -Recurse -Force $Output }
New-Item -ItemType Directory $Work | Out-Null
New-Item -ItemType Directory $Tree | Out-Null
Invoke-Checked $Tar @('-xf', (Join-Path $InputDir 'tree.tar'), '-C', $Tree) | Out-Null
$gitOptions = @('-c', 'core.autocrlf=false', '-c', 'core.eol=lf', '-c', 'core.filemode=false', '-C', $Tree)
Assert-Equal 'tree commit' ((Invoke-Checked $MinGit ($gitOptions + @('rev-parse', 'HEAD'))) -join '') $Pins.rdCommit
$gitlink = (((Invoke-Checked $MinGit ($gitOptions + @('ls-tree', 'HEAD', 'libs/hbb_common'))) -join '') -split '\s+')[2]
Assert-Equal 'hbb_common gitlink' ((Invoke-Checked $MinGit @('-C', "$Tree\libs\hbb_common", 'rev-parse', 'HEAD')) -join '') $gitlink
$dirty = @(Invoke-Checked $MinGit ($gitOptions + @('status', '--porcelain', '--ignored', '--untracked-files=all')))
if ($dirty.Count -gt 0) { throw "the tree is not clean: $($dirty[0])" }
Invoke-Checked $Tar @('-xf', (Join-Path $InputDir 'vendor.tar'), '-C', $Work) | Out-Null
New-Item -ItemType Directory "$Work\cargo-home" | Out-Null
(Get-Content -Raw (Join-Path $InputDir "cargo-config.toml")).Replace("@VENDOR@", ("$Work\vendor" -replace "\\", "/")) | Set-Content -Encoding ascii "$Work\cargo-home\config.toml"
$digests = @{}
foreach ($entry in Get-Content (Join-Path $InputDir 'patch-digests.txt')) { $digest, $path = $entry -split '\s+'; $digests[$path] = $digest }
foreach ($line in Get-Content (Join-Path $InputDir 'series-windows.txt')) {
    $name, $dir = $line -split ' '
    $patch = Join-Path $InputDir "patches\$name"
    Assert-Equal "patch $name" (Get-Sha256 $patch) $digests["patches/$name"]
    Invoke-Checked $MinGit @('-C', "$Tree\$dir", 'apply', '--check', $patch) | Out-Null
    Invoke-Checked $MinGit @('-C', "$Tree\$dir", 'apply', $patch) | Out-Null
}
Copy-Item (Join-Path $InputDir 'run-build.ps1') (Join-Path $Control 'run.ps1') -Force
$buildUser = $env:COMPUTERNAME + '\rdbuild'
Invoke-Checked "$System32\icacls.exe" @($Work, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', "${buildUser}:(OI)(CI)M") | Out-Null
Set-Content -LiteralPath C:\rdwork\current.txt -Value "$Run $Epoch" -Encoding ascii
$startFile = 'C:\rdb\start.txt'
Remove-Item $startFile -ErrorAction SilentlyContinue
$starterPrincipal = New-ScheduledTaskPrincipal -UserId SYSTEM -LogonType ServiceAccount -RunLevel Highest
$starterAction = New-ScheduledTaskAction -Execute "$System32\WindowsPowerShell\v1.0\powershell.exe" -Argument '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\rdb\rd-build-win-start.ps1'
Register-ScheduledTask -TaskName rdbuild-starter -Action $starterAction -Principal $starterPrincipal -Force | Out-Null
Start-ScheduledTask -TaskName rdbuild-starter
foreach ($poll in 1..$StartPolls) { if (-not (Test-Path $startFile)) { Start-Sleep -Seconds 1 } }
Unregister-ScheduledTask -TaskName rdbuild-starter -Confirm:$false
if (-not (Test-Path $startFile) -or (Get-Content $startFile) -ne 'started') { throw 'the SYSTEM starter did not start rdbuild-run' }
$resultFile = Join-Path $Work 'result.txt'
$polls = [int]($DeadlineSeconds / $PollSeconds)
foreach ($poll in 1..$polls) { if (-not (Test-Path $resultFile)) { Start-Sleep -Seconds $PollSeconds } }
if (-not (Test-Path $resultFile)) { Stop-ScheduledTask -TaskName rdbuild-run; throw "build run $Run passed its deadline of $DeadlineSeconds s" }
Start-Sleep -Seconds 3
$result = (Get-Content $resultFile) -join ''
"result $result"
$survivors = @(Get-CimInstance Win32_Process | Where-Object { (Invoke-CimMethod -InputObject $_ -MethodName GetOwner).User -eq 'rdbuild' })
foreach ($helper in $survivors | Where-Object { $_.Name -eq 'vctip.exe' }) { Stop-Process -Id $helper.ProcessId -Force; "ok stopped vctip.exe $($helper.ProcessId) (the Visual Studio telemetry helper cl.exe starts and leaves running)" }
$leftover = @($survivors | Where-Object { $_.Name -ne 'vctip.exe' })
if ($leftover.Count -gt 0) { throw "rdbuild process survives: $($leftover[0].Name)" }
if (-not $result.StartsWith('ok ')) { throw "run $Run failed: $result" }
New-Item -ItemType Directory $Output | Out-Null
Copy-Item -LiteralPath (Join-Path $Work 'target\release\rustdesk.exe') -Destination (Join-Path $Output 'rustdesk.exe')
Assert-Equal 'kept exe' (Get-Sha256 (Join-Path $Output 'rustdesk.exe')) ($result -split ' ')[1]
