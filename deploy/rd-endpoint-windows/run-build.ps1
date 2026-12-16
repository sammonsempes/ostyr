$Current = 'C:\rdwork\current.txt'
$Selected = (Get-Content -LiteralPath $Current -Raw).Trim() -split ' '
$Run = $Selected[0]
$Epoch = $Selected[1]
if ($Run -notmatch '^[0-9]+$' -or $Epoch -notmatch '^[0-9]+$') { throw 'current.txt is malformed' }
$ErrorActionPreference = 'Stop'
$System32 = Join-Path $env:SystemRoot 'System32'
$Work = "C:\rdwork\run$Run"
$Tree = Join-Path $Work 'src'
$Result = Join-Path $Work 'result.txt'
try {
    if ((& "$System32\whoami.exe") -notlike '*\rdbuild') { throw 'not rdbuild' }
    $vcvars = 'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat'
    $cargo = 'C:\Program Files\Rust stable MSVC 1.75\bin'
    $remap = "--remap-path-prefix=$Tree=/build/src --remap-path-prefix=$Work\cargo-home=/build/cargo-home --remap-path-prefix=C:\vcpkg=/build/vcpkg --remap-path-prefix=$Work\vendor=/build/vendor --remap-path-prefix=$Work\target=/build/target"
    $flags = "-Ctarget-feature=+crt-static -Clink-arg=/Brepro $remap"
    $script = Join-Path $Work 'build.cmd'
    $lines = @(
        '@echo off',
        'set VSCMD_SKIP_SENDTELEMETRY=1',
        "call `"$vcvars`" || exit /b 1",
        "set PATH=$cargo;C:\mingit\cmd;$System32;$env:SystemRoot;%PATH%",
        "set CARGO_HOME=$Work\cargo-home",
        "set CARGO_TARGET_DIR=$Work\target",
        "set RUSTFLAGS=$flags",
        "set SOURCE_DATE_EPOCH=$Epoch",
        'set VCPKG_ROOT=C:\vcpkg',
        'set VCPKGRS_TRIPLET=x64-windows-static',
        'set LIBCLANG_PATH=C:\LLVM\bin',
        "set CFLAGS=/Brepro /d1trimfile:$Work\",
        "set CXXFLAGS=/Brepro /d1trimfile:$Work\",
        "cd /d $Tree",
        "cargo build --release --locked --offline --bin rustdesk"
    )
    Set-Content -LiteralPath $script -Value $lines -Encoding ascii
    $started = Get-Date
    $process = Start-Process "$System32\cmd.exe" -ArgumentList '/c', $script -PassThru -NoNewWindow `
        -RedirectStandardOutput (Join-Path $Work 'build.log') -RedirectStandardError (Join-Path $Work 'build.err')
    $null = $process.Handle
    Wait-Process -Id $process.Id
    $seconds = [int]((Get-Date) - $started).TotalSeconds
    if ($process.ExitCode -ne 0) { throw "cargo build exited $($process.ExitCode) after $seconds s" }
    $exe = Join-Path $Work 'target\release\rustdesk.exe'
    $hash = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant()
    "ok $hash $seconds" | Out-File -Encoding ascii $Result
} catch {
    "FAIL $($_.Exception.Message)" | Out-File -Encoding ascii $Result
}
