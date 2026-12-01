param([string]$Ws, [string]$Tag)
$env:Path = "$env:SystemRoot\System32;$env:SystemRoot"
$log = "C:\proof\dc-probe-$Tag.txt"
function Say($text) { Add-Content -Path $log -Value "$(Get-Date -Format o) $text" }
$nic = Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -like '192.168.*' } | Select-Object -First 1
New-NetRoute -DestinationPrefix '10.99.0.0/24' -InterfaceAlias $nic.InterfaceAlias -NextHop $Ws -ErrorAction SilentlyContinue | Out-Null
Say "route 10.99.0.0/24 via $Ws"
Say "ping 10.99.0.5: $((ping -n 3 -w 1500 10.99.0.5 | Out-String) -replace '\s+', ' ')"
Remove-NetRoute -DestinationPrefix '10.99.0.0/24' -Confirm:$false -ErrorAction SilentlyContinue
Say 'done'
