param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('disk', 'verify', 'vs', 'rust', 'llvm', 'mingit', 'vcpkg-clone', 'source', 'vcpkg-install', 'user', 'acls', 'proof')]
    [string]$Stage
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$System32 = Join-Path $env:SystemRoot 'System32'
$Root = 'C:\rdb'
$Pins = Get-Content (Join-Path $Root 'pins.json') -Raw | ConvertFrom-Json
$Marker = Join-Path $Root "done\$Stage"
$ProxyUrl = "http://$($Pins.proxy)"
$MinGitBin = 'C:\mingit\cmd'
$SourceRoot = 'C:\rdsrc'
$VcpkgRoot = 'C:\vcpkg'
$WorkDir = 'C:\rdwork'
$OutputDir = 'C:\rdout'
$ControlDir = 'C:\rdctl'
$AssetCache = 'C:\assetcache'
$BuildUser = 'rdbuild'
$VsInstallDir = 'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools'
$SdkLibDir = 'C:\Program Files (x86)\Windows Kits\10\Lib'
$SystemSid = '*S-1-5-18'
$AdministratorsSid = '*S-1-5-32-544'
$MinimumDiskBytes = 100GB
$WaitAttempts = 60
$WaitSeconds = 2

New-Item -ItemType Directory -Force (Join-Path $Root 'done') | Out-Null
$env:HTTP_PROXY = $ProxyUrl
$env:HTTPS_PROXY = $ProxyUrl
$internetSettings = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
Set-ItemProperty $internetSettings ProxyEnable 1
Set-ItemProperty $internetSettings ProxyServer $Pins.proxy
function Assert-Hash {
    param([string]$Path, [string]$Algorithm, [string]$Expected)
    $actual = (Get-FileHash -LiteralPath $Path -Algorithm $Algorithm).Hash.ToLowerInvariant()
    if ($actual -ne $Expected.ToLowerInvariant()) {
        throw "DIGEST MISMATCH $Path : $Algorithm $actual differs from the pin $Expected"
    }
    "$Algorithm $actual $(Split-Path -Leaf $Path)"
}

function Set-MachineProxy {
    param([bool]$Enabled)
    $policy = 'HKLM:\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings'
    $machine = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    New-Item -Force $policy | Out-Null
    Set-ItemProperty $policy ProxySettingsPerUser ([int](-not $Enabled)) -Type DWord
    $connections = "$machine\Connections"
    if ($Enabled) {
        $address = [Text.Encoding]::ASCII.GetBytes($Pins.proxy)
        $stream = New-Object IO.MemoryStream
        $writer = New-Object IO.BinaryWriter($stream)
        foreach ($field in 70, 1, 3, $address.Length) { $writer.Write([int]$field) }
        $writer.Write($address)
        foreach ($field in 0, 0) { $writer.Write([int]$field) }
        $writer.Write([byte[]]::new(32))
        $writer.Flush()
        New-Item -Force $connections | Out-Null
        Set-ItemProperty $connections DefaultConnectionSettings $stream.ToArray() -Type Binary
    } else {
        Remove-ItemProperty $connections DefaultConnectionSettings -ErrorAction SilentlyContinue
    }
    Set-ItemProperty $machine ProxyEnable ([int]$Enabled) -Type DWord
    Set-ItemProperty $machine ProxyServer $(if ($Enabled) { $Pins.proxy } else { '' })
    foreach ($framework in 'Framework', 'Framework64') {
        $config = "$env:SystemRoot\Microsoft.NET\$framework\v4.0.30319\Config\machine.config"
        [xml]$document = Get-Content -LiteralPath $config -Raw
        $network = $document.configuration.SelectSingleNode('system.net')
        if (-not $network) { $network = $document.configuration.AppendChild($document.CreateElement('system.net')) }
        $existing = $network.SelectSingleNode('defaultProxy')
        if ($existing) { $network.RemoveChild($existing) | Out-Null }
        if ($Enabled) {
            $proxy = $document.CreateElement('proxy')
            $proxy.SetAttribute('usesystemdefault', 'False')
            $proxy.SetAttribute('proxyaddress', $ProxyUrl)
            $proxy.SetAttribute('bypassonlocal', 'True')
            $network.AppendChild($document.CreateElement('defaultProxy')).AppendChild($proxy) | Out-Null
        }
        $document.Save($config)
    }
}

function Invoke-Native {
    param([string]$File, [string[]]$Arguments, [string]$Log)
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    & $File @Arguments *>&1 | Out-File -Encoding ascii -FilePath $Log
    $code = $LASTEXITCODE
    $ErrorActionPreference = $previous
    Get-Content $Log -Tail 12
    if ($code -ne 0) { throw "$File exited $code, log $Log" }
}

function Wait-ForFile {
    param([string]$Path)
    foreach ($attempt in 1..$WaitAttempts) {
        if (-not (Test-Path $Path)) { Start-Sleep $WaitSeconds }
    }
}

function Start-BuildTask {
    Remove-Item (Join-Path $Root 'start.txt') -ErrorAction SilentlyContinue
    $principal = New-ScheduledTaskPrincipal -UserId SYSTEM -LogonType ServiceAccount -RunLevel Highest
    $action = New-ScheduledTaskAction -Execute "$System32\WindowsPowerShell\v1.0\powershell.exe" `
        -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File $(Join-Path $Root 'rd-build-win-start.ps1')"
    Register-ScheduledTask -TaskName rd-build-start -Action $action -Principal $principal -Force | Out-Null
    Start-ScheduledTask rd-build-start
    Wait-ForFile (Join-Path $Root 'start.txt')
    Unregister-ScheduledTask rd-build-start -Confirm:$false
    $started = Get-Content (Join-Path $Root 'start.txt')
    if ($started -ne 'started') { throw "starting the build task failed: $started" }
}

function Protect-Directory {
    param([string]$Path, [string]$BuildUserRights)
    New-Item -ItemType Directory -Force $Path | Out-Null
    $grants = @("${SystemSid}:(OI)(CI)F", "${AdministratorsSid}:(OI)(CI)F")
    if ($BuildUserRights) { $grants += "${BuildUser}:(OI)(CI)$BuildUserRights" }
    & "$System32\icacls.exe" $Path /inheritance:r /grant:r @grants | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls failed on $Path" }
}

function Get-SourceTree {
    (Get-ChildItem $SourceRoot -Directory | Select-Object -First 1).FullName
}

function Invoke-Stage {
    switch ($Stage) {
        'disk' {
            $system = Get-Partition -DriveLetter C
            $blocking = @(Get-Partition -DiskNumber $system.DiskNumber | Where-Object { $_.Type -eq 'Recovery' -and $_.Offset -gt $system.Offset })
            if ($blocking.Count -gt 0) {
                & "$System32\reagentc.exe" /disable | Out-Null
                foreach ($recovery in $blocking) { Remove-Partition -DiskNumber $recovery.DiskNumber -PartitionNumber $recovery.PartitionNumber -Confirm:$false }
            }
            $maximum = (Get-PartitionSupportedSize -DriveLetter C).SizeMax
            if ((Get-Partition -DriveLetter C).Size -lt $maximum) { Resize-Partition -DriveLetter C -Size $maximum }
            $size = (Get-Volume -DriveLetter C).Size
            if ($size -lt $MinimumDiskBytes) { throw "C: is $size bytes, the profile needs at least $MinimumDiskBytes" }
            "C: size $size free $((Get-Volume -DriveLetter C).SizeRemaining)"
        }
        'verify' {
            foreach ($file in $Pins.files) { Assert-Hash (Join-Path $Root $file.name) $file.algorithm $file.digest }
            foreach ($digest in $Pins.assets) { Assert-Hash (Join-Path $AssetCache $digest) 'SHA512' $digest | Out-Null }
            "assets verified: $(@($Pins.assets).Count)"
            $signature = Get-AuthenticodeSignature (Join-Path $Root 'vs_BuildTools.exe')
            "signature $($signature.Status) $($signature.SignerCertificate.Subject) $($signature.SignerCertificate.Thumbprint)"
            if ($signature.Status -ne 'Valid') { throw "vs_BuildTools.exe signature is $($signature.Status)" }
            if (-not $signature.SignerCertificate.Subject.Contains($Pins.signer)) { throw "vs_BuildTools.exe signer is $($signature.SignerCertificate.Subject)" }
            if ($signature.SignerCertificate.Thumbprint -ne $Pins.thumbprint) { throw "vs_BuildTools.exe thumbprint is $($signature.SignerCertificate.Thumbprint)" }
        }
        'vs' {
            $channel = Join-Path $Root 'VisualStudio.17.Release.chman'
            $arguments = @()
            foreach ($component in $Pins.components) { $arguments += '--add', $component }
            $arguments += '--channelUri', $channel, '--installChannelUri', $channel, '--noUpdateInstaller', '--quiet', '--wait', '--norestart', '--nocache'
            $process = Start-Process (Join-Path $Root 'vs_BuildTools.exe') -ArgumentList $arguments -Wait -PassThru
            $exitCode = $process.ExitCode
            "vs exit $exitCode"
            $bootstrapperLog = Get-ChildItem $env:TEMP -Filter 'dd_bootstrapper*.log' | Sort-Object LastWriteTime | Select-Object -Last 1
            Select-String -LiteralPath $bootstrapperLog.FullName -Pattern "Download of '.*aka\.ms.*' succeeded|Download of '.*vs_installer.opc' succeeded|NameResolutionFailure" |
                Select-Object -First 4 | ForEach-Object { "bootstrapper log: $($_.Line.Trim())" }
            if ($exitCode -ne 0) { throw "the Visual Studio installer exited $exitCode" }
            $toolsets = @(Get-ChildItem "$VsInstallDir\VC\Tools\MSVC" -Directory | ForEach-Object { $_.Name })
            if ($toolsets.Count -ne 1 -or $toolsets[0] -ne $Pins.msvc) { throw "MSVC toolsets are $($toolsets -join ','), the pin is $($Pins.msvc)" }
            $compiler = Get-Item "$VsInstallDir\VC\Tools\MSVC\$($Pins.msvc)\bin\Hostx64\x64\cl.exe"
            if ($compiler.VersionInfo.FileVersion -ne $Pins.clVersion) { throw "cl.exe is $($compiler.VersionInfo.FileVersion), the pin is $($Pins.clVersion)" }
            if (-not (Test-Path (Join-Path $SdkLibDir $Pins.sdk))) { throw "Windows SDK $($Pins.sdk) is not installed" }
            "cl.exe $($compiler.VersionInfo.FileVersion) MSVC $($Pins.msvc) SDK $($Pins.sdk)"
        }
        'rust' {
            $process = Start-Process "$System32\msiexec.exe" -ArgumentList '/i', (Join-Path $Root 'rust.msi'), '/qn', '/norestart' -Wait -PassThru
            if ($process.ExitCode -ne 0) { throw "msiexec exited $($process.ExitCode)" }
            $cargo = (& 'C:\Program Files\Rust stable MSVC 1.75\bin\cargo.exe' --version)
            if (-not $cargo.StartsWith("cargo $($Pins.rust) ")) { throw "cargo reports $cargo" }
            $cargo
        }
        'llvm' {
            $process = Start-Process (Join-Path $Root 'LLVM.exe') -ArgumentList '/S', '/D=C:\LLVM' -Wait -PassThru
            if ($process.ExitCode -ne 0) { throw "the LLVM installer exited $($process.ExitCode)" }
            if (-not (Test-Path 'C:\LLVM\bin\libclang.dll')) { throw 'libclang.dll is missing' }
            "llvm $($Pins.llvm) installed"
        }
        'mingit' {
            Expand-Archive (Join-Path $Root 'MinGit.zip') 'C:\mingit' -Force
            $version = (& "$MinGitBin\git.exe" --version)
            if ($version -ne $Pins.gitVersion) { throw "git reports $version" }
            $version
        }
        'vcpkg-clone' {
            $env:PATH = "$MinGitBin;$env:PATH"
            Remove-Item -Recurse -Force $VcpkgRoot -ErrorAction SilentlyContinue
            Invoke-Native "$MinGitBin\git.exe" @('-c', "http.proxy=$ProxyUrl", 'clone', '--quiet', $Pins.vcpkgUrl, $VcpkgRoot) (Join-Path $Root 'vcpkg-clone.log')
            Invoke-Native "$MinGitBin\git.exe" @('-C', $VcpkgRoot, 'checkout', '--quiet', $Pins.vcpkgCommit) (Join-Path $Root 'vcpkg-checkout.log')
            $head = (& "$MinGitBin\git.exe" -C $VcpkgRoot rev-parse HEAD)
            if ($head -ne $Pins.vcpkgCommit) { throw "vcpkg is at $head, the pin is $($Pins.vcpkgCommit)" }
            $env:VCPKG_DISABLE_METRICS = '1'
            Invoke-Native "$System32\cmd.exe" @('/c', "$VcpkgRoot\bootstrap-vcpkg.bat", '-disableMetrics') (Join-Path $Root 'vcpkg-bootstrap.log')
            if (-not (Test-Path "$VcpkgRoot\vcpkg.exe")) { throw 'vcpkg.exe was not bootstrapped' }
            "vcpkg at $head"
        }
        'source' {
            Remove-Item -Recurse -Force $SourceRoot -ErrorAction SilentlyContinue
            New-Item -ItemType Directory $SourceRoot | Out-Null
            Invoke-Native "$System32\tar.exe" @('-xzf', (Join-Path $Root 'src.tgz'), '-C', $SourceRoot) (Join-Path $Root 'source-extract.log')
            $tree = Get-SourceTree
            if (-not (Test-Path (Join-Path $tree 'vcpkg.json'))) { throw "no vcpkg.json in $tree" }
            "source tree $tree"
        }
        'vcpkg-install' {
            $env:PATH = "$MinGitBin;$env:PATH"
            $env:VCPKG_DISABLE_METRICS = '1'
            $env:VCPKG_BINARY_SOURCES = 'clear'
            $env:VCPKG_DEFAULT_HOST_TRIPLET = $Pins.triplet
            $env:X_VCPKG_ASSET_SOURCES = 'clear;x-azurl,file:///C:/assetcache,,read;x-block-origin'
            Set-Location (Get-SourceTree)
            Invoke-Native "$VcpkgRoot\vcpkg.exe" @('install', '--triplet', $Pins.triplet, "--x-install-root=$VcpkgRoot\installed") (Join-Path $Root 'vcpkg-install.log')
            $listing = & "$VcpkgRoot\vcpkg.exe" list "--x-install-root=$VcpkgRoot\installed"
            $listing
            foreach ($port in 'aom', 'libyuv', 'ffmpeg', 'libvpx', 'opus', 'libjpeg-turbo') {
                if (-not ($listing | Select-String -Pattern "^${port}:$($Pins.triplet) " -Quiet)) { throw "vcpkg list lacks $port" }
            }
            "assets after install: $(@(Get-ChildItem 'C:\assetcache' -File).Count)"
        }
        'user' {
            New-Item -ItemType Directory -Force $ControlDir, $WorkDir, $OutputDir | Out-Null
            Copy-Item (Join-Path $Root 'rd-build-win-proof.ps1') (Join-Path $ControlDir 'run.ps1') -Force
            Remove-Item (Join-Path $Root 'register.txt') -ErrorAction SilentlyContinue
            $principal = New-ScheduledTaskPrincipal -UserId SYSTEM -LogonType ServiceAccount -RunLevel Highest
            $action = New-ScheduledTaskAction -Execute "$System32\WindowsPowerShell\v1.0\powershell.exe" `
                -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File $(Join-Path $Root 'rd-build-win-register.ps1')"
            Register-ScheduledTask -TaskName rd-build-register -Action $action -Principal $principal -Force | Out-Null
            Start-ScheduledTask rd-build-register
            Wait-ForFile (Join-Path $Root 'register.txt')
            Start-Sleep $WaitSeconds
            Unregister-ScheduledTask rd-build-register -Confirm:$false
            $outcome = Get-Content (Join-Path $Root 'register.txt')
            $outcome
            if ($outcome -ne 'registered') { throw "registering the build task failed: $outcome" }
            $groups = & "$System32\net.exe" user $BuildUser
            if ($groups -match 'Administrators') { throw "$BuildUser is an administrator" }
        }
        'acls' {
            foreach ($directory in $Root, $AssetCache) { Protect-Directory $directory '' }
            foreach ($directory in $VcpkgRoot, 'C:\LLVM', 'C:\mingit', $SourceRoot, $OutputDir, $ControlDir) { Protect-Directory $directory 'RX' }
            Protect-Directory $WorkDir 'M'
            foreach ($directory in $Root, $AssetCache) { Protect-Directory $directory '' }
            foreach ($directory in $Root, $AssetCache, $VcpkgRoot, 'C:\LLVM', 'C:\mingit', $SourceRoot, $OutputDir, $ControlDir, $WorkDir) {
                & "$System32\icacls.exe" $directory
            }
            Set-MachineProxy $false
        }
        'proof' {
            $head = (& "$MinGitBin\git.exe" -C $VcpkgRoot rev-parse HEAD)
            if ($head -ne $Pins.vcpkgCommit) { throw "vcpkg is at $head, the pin is $($Pins.vcpkgCommit)" }
            $changed = @(& "$MinGitBin\git.exe" -C $VcpkgRoot status --porcelain)
            if ($changed.Count -gt 0) { throw "the vcpkg checkout has changed files: $($changed -join '; ')" }
            Remove-Item (Join-Path $WorkDir 'proof.txt') -ErrorAction SilentlyContinue
            Start-BuildTask
            Wait-ForFile (Join-Path $WorkDir 'proof.txt')
            Start-Sleep $WaitSeconds
            $proof = Get-Content (Join-Path $WorkDir 'proof.txt')
            $proof
            $expected = @("user $($env:COMPUTERNAME.ToLowerInvariant())\$BuildUser")
            $expected += 'write refused C:\vcpkg', 'write refused C:\vcpkg\installed', 'write refused C:\rdsrc', 'write refused C:\rdout', 'write refused C:\LLVM'
            $expected += 'write refused C:\mingit', 'write refused C:\Windows', 'write allowed C:\rdwork'
            $expected += 'write refused C:\rdb', 'write refused C:\assetcache', 'write refused C:\rdctl'
            $expected += 'write refused C:\rdb\rd-build-win-start.ps1', 'write refused C:\rdb\rd-build-win-vm.ps1', 'write refused C:\rdctl\run.ps1'
            foreach ($line in $expected) { if (-not ($proof -contains $line)) { throw "proof lacks the line: $line" } }
            if (-not ($proof | Select-String -Pattern "^cargo $($Pins.rust) " -Quiet)) { throw 'proof lacks the cargo line' }
            if (-not ($proof | Select-String -Pattern "^cl $($Pins.clVersion)$" -Quiet)) { throw 'proof lacks the cl.exe line' }
        }
    }
}

if ((Test-Path $Marker) -and ($Stage -notin 'proof', 'verify')) {
    "stage $Stage already done"
} else {
    if ($Stage -ne 'proof') { Set-MachineProxy $true }
    Invoke-Stage
    Set-Content $Marker (Get-Date -Format o)
}
