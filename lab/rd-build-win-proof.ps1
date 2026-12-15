$out = 'C:\rdwork\proof.txt'
$lines = @()
$lines += 'user ' + (whoami)
$lines += (& 'C:\Program Files\Rust stable MSVC 1.75\bin\cargo.exe' --version)
$lines += 'cl ' + (Get-Item 'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\*\bin\Hostx64\x64\cl.exe').VersionInfo.FileVersion
foreach ($directory in 'C:\vcpkg', 'C:\vcpkg\installed', 'C:\rdsrc', 'C:\rdout', 'C:\LLVM', 'C:\mingit', 'C:\Windows', 'C:\rdwork') {
    try {
        Set-Content -LiteralPath (Join-Path $directory 'planted.txt') -Value x -ErrorAction Stop
        $lines += "write allowed $directory"
    } catch {
        $lines += "write refused $directory"
    }
}
$lines | Out-File -Encoding ascii $out
