param([string]$Dc, [int]$Seconds)
$env:Path = "$env:SystemRoot\System32;$env:SystemRoot"
$dir = 'C:\proof'
$probe = "$dir\isolation_probe.exe"
$log = "$dir\log-ipsec.txt"
function Say($text) { Add-Content -Path $log -Value "$(Get-Date -Format o) $text" }
function Probe([string[]]$arguments) { $out = & $probe @arguments 2>&1 | Out-String; Say "probe $($arguments -join ' ') => exit $LASTEXITCODE $($out.Trim())" }
function Exchange($client, [string]$text) {
    try { $s = $client.GetStream(); $s.ReadTimeout = 4000; $b = [Text.Encoding]::ASCII.GetBytes($text); $s.Write($b, 0, $b.Length); $buf = New-Object byte[] 64; $c = $s.Read($buf, 0, 64); "ok " + [Text.Encoding]::ASCII.GetString($buf, 0, $c) } catch { "FAIL " + $_.Exception.InnerException.Message }
}
function Fresh([string]$address) {
    try { $client = New-Object Net.Sockets.TcpClient; $client.ReceiveTimeout = 4000; $client.Connect($address, 8450); $r = Exchange $client 'fresh'; $client.Close(); $r } catch { "FAIL " + $_.Exception.Message }
}
Say "rules: $(Get-NetIPsecRule -DisplayName ostyr-ipsec-proof | ForEach-Object { $_.DisplayName + ' in=' + $_.InboundSecurity }) "
$held = New-Object Net.Sockets.TcpClient($Dc, 8450)
Say "before isolate: held=$(Exchange $held 'h0') fresh=$(Fresh $Dc)"
Say "main mode SAs: $(@(Get-NetIPsecMainModeSA).Count); quick mode SAs: $((Get-NetIPsecQuickModeSA | ForEach-Object { 'remote=' + $_.RemoteFirstEndpoint + ' esp=' + $_.EspTransformId + ' ah=' + $_.AhTransformId }) -join ' | ')"
Probe @('isolate', "${Dc}:8450")
foreach ($n in 1..[int]($Seconds / 10)) {
    Say "isolated n$n held=$(Exchange $held "n$n") fresh=$(Fresh $Dc)"
    Start-Sleep -Seconds 10
}
Probe @('release')
Say 'released'
