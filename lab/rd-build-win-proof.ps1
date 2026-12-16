$out = 'C:\rdwork\proof.txt'
$lines = @()
$lines += 'user ' + (whoami)
$lines += (& 'C:\Program Files\Rust stable MSVC 1.75\bin\cargo.exe' --version)
$lines += 'cl ' + (Get-Item 'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\*\bin\Hostx64\x64\cl.exe').VersionInfo.FileVersion
foreach ($directory in 'C:\vcpkg', 'C:\vcpkg\installed', 'C:\rdsrc', 'C:\rdout', 'C:\LLVM', 'C:\mingit', 'C:\Windows', 'C:\rdb', 'C:\assetcache', 'C:\rdctl', 'C:\rdwork') {
    try {
        Set-Content -LiteralPath (Join-Path $directory 'planted.txt') -Value x -ErrorAction Stop
        $lines += "write allowed $directory"
    } catch {
        $lines += "write refused $directory"
    }
}
foreach ($file in 'C:\rdb\rd-build-win-start.ps1', 'C:\rdb\rd-build-win-vm.ps1', 'C:\rdctl\run.ps1') {
    try {
        Add-Content -LiteralPath $file -Value '' -ErrorAction Stop
        $lines += "write allowed $file"
    } catch {
        $lines += "write refused $file"
    }
}
$lines | Out-File -Encoding ascii $out
