param([string]$Dc)
$env:Path = "$env:SystemRoot\System32;$env:SystemRoot"
$dir = 'C:\proof'
$probe = "$dir\isolation_probe.exe"
$log = "$dir\log-hard.txt"
function Say($text) { Add-Content -Path $log -Value "$(Get-Date -Format o) $text" }
function Probe([string[]]$arguments) { $out = & $probe @arguments 2>&1 | Out-String; Say "probe $($arguments -join ' ') => exit $LASTEXITCODE $($out.Trim())" }
Probe @('isolate', "${Dc}:8450")
foreach ($layer in 'v4', 'v6') {
    $job = Start-Process -FilePath "$dir\wfp_shape.exe" -ArgumentList $layer, 'proto=6', 'rport=1', 'hard=1', 'hold=12' -PassThru -NoNewWindow -RedirectStandardOutput "$dir\hard-$layer.txt"
    Start-Sleep -Seconds 3
    Say "foreign hard permit at transport $layer : $((Get-Content "$dir\hard-$layer.txt") -join ' ')"
    $out = & $probe status "${Dc}:8450" 2>&1 | Out-String
    $found = [regex]::Matches($out, 'HardPermit \{ layer: [A-Za-z0-9]+, sublayer: \d+ \}') | ForEach-Object { $_.Value }
    Say "status during: $($found -join ' ; ')"
    Start-Sleep -Seconds 12
}
$out = & $probe status "${Dc}:8450" 2>&1 | Out-String
Say "status after: hard permits = $(([regex]::Matches($out, 'HardPermit')).Count)"
Probe @('release')
