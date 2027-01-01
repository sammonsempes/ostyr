$env:Path = "$env:SystemRoot\System32;$env:SystemRoot"
$log = 'C:\proof\log-dhcp-baseline.txt'
function Say($text) { Add-Content -Path $log -Value "$(Get-Date -Format o) $text" }
Say 'baseline (not isolated): ipconfig /release'
& ipconfig /release | Out-Null
Say 'released'
& ipconfig /renew | Out-Null
Say "renewed: $((Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -like '192.168.*' } | ForEach-Object { $_.IPAddress }) -join ',')"
