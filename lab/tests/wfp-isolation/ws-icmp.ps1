param([int]$HoldSeconds, [string]$Stage)
$env:Path = "$env:SystemRoot\System32;$env:SystemRoot"
$log = 'C:\proof\log-icmp.txt'
function Say($text) { Add-Content -Path $log -Value "$(Get-Date -Format o) $text" }
& auditpol /set /subcategory:"Filtering Platform Packet Drop" /failure:enable /success:enable | Out-Null
$shape = 'C:\proof\wfp_shape.exe'
$blocks = if ($Stage -eq 'icmp') { @(@('icmp4', 'act=block'), @('icmp6', 'act=block')) } elseif ($Stage -eq 'permit') { @(@('v4', 'proto=1', 'act=block', 'weight=1'), @('v4', 'proto=1', 'lport=3', 'rport=4', 'weight=10'), @('v6', 'proto=58', 'act=block', 'weight=1'), @('v6', 'proto=58', 'lport=2', 'weight=10'), @('v6', 'proto=58', 'lport=130', 'weight=10')) } elseif ($Stage -eq 'recv') { @(@('recv4', 'proto=1', 'act=block'), @('recv6', 'proto=58', 'act=block')) } else { @(@('v4', 'proto=1', 'act=block'), @('v6', 'proto=58', 'act=block')) }
Say "stage $Stage"

$t0 = Get-Date
foreach ($block in $blocks) {
    $arguments = $block + @("hold=$HoldSeconds")
    $job = Start-Process -FilePath $shape -ArgumentList $arguments -PassThru -NoNewWindow -RedirectStandardOutput "$env:TEMP\shape-$($block -join '_').txt"
    Start-Sleep -Seconds 2
    Say "block started: $($block -join ' ') $((Get-Content "$env:TEMP\shape-$($block -join '_').txt") -join ' ')"
}
Start-Sleep -Seconds ($HoldSeconds + 6)
$events = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 5152; StartTime = $t0 } -MaxEvents 3000 -ErrorAction SilentlyContinue
$events | Sort-Object TimeCreated | ForEach-Object { $x = [xml]$_.ToXml(); $d = @{}; $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }; if ($d['Protocol'] -in '1', '58') { Say "drop at $($_.TimeCreated.ToString('o')) proto=$($d['Protocol']) src=$($d['SourceAddress']) dst=$($d['DestAddress']) rtid=$($d['LayerRTID']) filter=$($d['FilterRTID'])" } }
Say 'done'
