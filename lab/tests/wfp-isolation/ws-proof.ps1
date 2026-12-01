param([string]$Dc, [string]$Phase, [string]$Standard = '')
$ErrorActionPreference = 'Continue'
$env:Path = "$env:SystemRoot\System32;$env:SystemRoot"
$dir = 'C:\proof'
$probe = "$dir\isolation_probe.exe"
$dc6 = 'fd00:954::1'
$log = "$dir\log-$Phase.txt"
$t0 = Get-Date
function Say($text) { Add-Content -Path $log -Value "$(Get-Date -Format o) $text" }
function Probe([string[]]$arguments) { $out = & $probe @arguments 2>&1 | Out-String; Say "probe $($arguments -join ' ') => exit $LASTEXITCODE $($out.Trim())" }
function Until([int]$seconds) { $left = $seconds - ((Get-Date) - $t0).TotalSeconds; if ($left -gt 0) { Start-Sleep -Seconds ([int]$left) } }
function Reach([string]$address, [int]$port) {
    $family = if ($address.Contains(':')) { [Net.Sockets.AddressFamily]::InterNetworkV6 } else { [Net.Sockets.AddressFamily]::InterNetwork }
    $client = New-Object System.Net.Sockets.TcpClient($family)
    try { $ok = $client.ConnectAsync($address, $port).Wait(4000) -and $client.Connected } catch { $ok = $false }
    $client.Close()
    $ok
}
function EchoOnce($stream, [string]$text) {
    try {
        $bytes = [Text.Encoding]::ASCII.GetBytes($text)
        $stream.Write($bytes, 0, $bytes.Length)
        $buffer = New-Object byte[] 64
        $stream.ReadTimeout = 4000
        $count = $stream.Read($buffer, 0, 64)
        [Text.Encoding]::ASCII.GetString($buffer, 0, $count)
    } catch { "FAIL($($_.Exception.InnerException.Message))" }
}
function Ping1([string]$address) { Test-Connection -ComputerName $address -Count 1 -Quiet -ErrorAction SilentlyContinue }
function Outbound([string]$label) {
    Say "$label outbound: v4 8443=$(Reach $Dc 8443) 9999=$(Reach $Dc 9999) 445=$(Reach $Dc 445) 3389=$(Reach $Dc 3389) 5985=$(Reach $Dc 5985) ping=$(Ping1 $Dc) | v6 8443=$(Reach $dc6 8443) 9999=$(Reach $dc6 9999) 445=$(Reach $dc6 445) ping=$(Ping1 $dc6)"
}
function Dump([string]$name) { & netsh wfp show filters file="$dir\filters-$name.xml" | Out-Null; Get-Content "$dir\filters-$name.xml" -Raw }
$sink = @'
using System; using System.IO; using System.Net; using System.Net.Sockets; using System.Threading;
public static class Sink {
  public static void Start(string log) {
    var tcp = new TcpListener(IPAddress.IPv6Any, 7777); tcp.Server.DualMode = true; tcp.Start();
    new Thread(() => {
      for (int accepted = 0; accepted < 100000; accepted++) {
        var client = tcp.AcceptTcpClient();
        File.AppendAllText(log, DateTime.Now.ToString("o") + " tcp accepted " + client.Client.RemoteEndPoint + "\r\n");
        client.Close();
      }
    }).Start();
    var udp = new UdpClient(7778);
    new Thread(() => {
      for (int received = 0; received < 100000; received++) {
        var remote = new IPEndPoint(IPAddress.Any, 0);
        var bytes = udp.Receive(ref remote);
        File.AppendAllText(log, DateTime.Now.ToString("o") + " udp datagram from " + remote + "\r\n");
      }
    }).Start();
  }
}
'@

if ($Phase -eq 'main') {
    Add-Type -TypeDefinition $sink
    New-NetFirewallRule -DisplayName 'ostyr-wfp-sink' -Direction Inbound -Protocol TCP -LocalPort 7777 -Action Allow -ErrorAction SilentlyContinue | Out-Null
    New-NetFirewallRule -DisplayName 'ostyr-wfp-sink-udp' -Direction Inbound -Protocol UDP -LocalPort 7778 -Action Allow -ErrorAction SilentlyContinue | Out-Null
    [Sink]::Start("$dir\sink.txt")
    & auditpol /set /subcategory:"Filtering Platform Packet Drop" /failure:enable /success:enable | Out-Null
    & auditpol /set /subcategory:"Filtering Platform Connection" /failure:enable /success:enable | Out-Null
    $alias = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -like '192.168.*' } | Select-Object -First 1).InterfaceAlias
    New-NetIPAddress -InterfaceAlias $alias -IPAddress 'fd00:954::2' -PrefixLength 64 -ErrorAction SilentlyContinue | Out-Null
    Say "nic $alias; address v6: $((Get-NetIPAddress -AddressFamily IPv6 -InterfaceAlias $alias | Select-Object -ExpandProperty IPAddress) -join ',')"
    Outbound 'baseline'
    $held = New-Object System.Net.Sockets.TcpClient($Dc, 8443)
    $held6 = New-Object System.Net.Sockets.TcpClient($dc6, 8443)
    $heldOther = New-Object System.Net.Sockets.TcpClient($Dc, 9999)
    Say "held before: v4=$(EchoOnce $held.GetStream() 'a1') v6=$(EchoOnce $held6.GetStream() 'a1') 9999=$(EchoOnce $heldOther.GetStream() 'b1')"
    Say "filters before isolate: $((Dump 'before').Length) chars"
    Say "listening tcp ports: $((Get-NetTCPConnection -State Listen | Select-Object -ExpandProperty LocalPort | Sort-Object -Unique) -join ',')"
    Until 90
    $isolated = Get-Date
    Probe @('isolate', "${Dc}:8443", "[${dc6}]:8443")
    Probe @('status', "${Dc}:8443", "[${dc6}]:8443")
    Say "held after isolate: v4=$(EchoOnce $held.GetStream() 'a2') v6=$(EchoOnce $held6.GetStream() 'a2') 9999=$(EchoOnce $heldOther.GetStream() 'b2')"
    Outbound 'isolated'
    $own = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -like '192.168.*' } | Select-Object -First 1).IPAddress
    Say "loopback: 127.0.0.1=$(Reach '127.0.0.1' 7777) ::1=$(Reach '::1' 7777) own($own)=$(Reach $own 7777) own6=$(Reach 'fd00:954::2' 7777) ping 127.0.0.1=$(Ping1 '127.0.0.1')"
    $xml = Dump 'isolated'
    Say "isolated filters xml: $($xml.Length) chars; forward blocks: $([regex]::Matches($xml, 'FWPM_LAYER_IPFORWARD_V[46]').Count) layer mentions"
    Until 190
    New-NetFirewallRule -DisplayName 'ostyr-wfp-dummy' -Direction Outbound -Protocol TCP -RemotePort 55555 -Action Block | Out-Null
    Say "after policy change (add): v4=$(EchoOnce $held.GetStream() 'p1')"
    Remove-NetFirewallRule -DisplayName 'ostyr-wfp-dummy'
    Start-Sleep -Seconds 5
    Say "after policy change (delete): v4=$(EchoOnce $held.GetStream() 'p2') v6=$(EchoOnce $held6.GetStream() 'p2')"
    Say "fresh after policy change: v4 8443=$(Reach $Dc 8443) v6 8443=$(Reach $dc6 8443)"
    foreach ($n in 1..13) { Until (190 + 15 * $n); Say "channel t+$([int]((Get-Date) - $isolated).TotalSeconds)s: v4=$(EchoOnce $held.GetStream() "n$n") v6=$(EchoOnce $held6.GetStream() "n$n")" }
    Say "ndp cache: $((Get-NetNeighbor -AddressFamily IPv6 -IPAddress $dc6 -ErrorAction SilentlyContinue | ForEach-Object { $_.State }) -join ',')"
    Say "forwarding: $(Get-NetIPInterface -AddressFamily IPv4 | ForEach-Object { $_.Forwarding } | Sort-Object -Unique)"
    $drops = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 5152, 5157; StartTime = $isolated } -MaxEvents 1500 -ErrorAction SilentlyContinue
    $summary = $drops | ForEach-Object { $x = [xml]$_.ToXml(); $d = @{}; $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }; "$($_.Id) proto=$($d['Protocol']) src=$($d['SourceAddress']):$($d['SourcePort']) dst=$($d['DestAddress']):$($d['DestPort']) layer=$($d['LayerName'])" }
    $summary | Group-Object | Sort-Object Count -Descending | Select-Object -First 60 | ForEach-Object { Say "drop-event x$($_.Count) $($_.Name)" }
    Say "sink log: $((Get-Content "$dir\sink.txt" -ErrorAction SilentlyContinue) -join ' | ')"
    Probe @('release')
    Say "after release: 9999=$(Reach $Dc 9999) 445=$(Reach $Dc 445)"
}
elseif ($Phase -eq 'dhcp') {
    $nic = Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -like '192.168.*' } | Select-Object -First 1
    $alias = $nic.InterfaceAlias
    $gateway = ($nic.IPAddress -replace '\.\d+$', '.1')
    Say "dhcp phase on $alias address $($nic.IPAddress) bridge $gateway"
    Set-NetIPInterface -InterfaceAlias $alias -Dhcp Enabled
    Remove-NetIPAddress -InterfaceAlias $alias -IPAddress $nic.IPAddress -Confirm:$false -ErrorAction SilentlyContinue
    & ipconfig /renew | Out-Null
    Start-Sleep -Seconds 5
    Say "leased: $((Get-NetIPAddress -AddressFamily IPv4 -InterfaceAlias $alias | Select-Object -ExpandProperty IPAddress) -join ',') dhcp=$((Get-NetIPInterface -AddressFamily IPv4 -InterfaceAlias $alias).Dhcp)"
    & auditpol /set /subcategory:"Filtering Platform Packet Drop" /failure:enable /success:enable | Out-Null
    $isolated = Get-Date
    Probe @('isolate', "${Dc}:8443")
    Say "renew (unicast): $((ipconfig /renew 2>&1 | Out-String).Trim())"
    Say "address after renew: $((Get-NetIPAddress -AddressFamily IPv4 -InterfaceAlias $alias | Select-Object -ExpandProperty IPAddress) -join ',')"
    Say "release: $((ipconfig /release 2>&1 | Out-String).Trim())"
    Say "address after release: $((Get-NetIPAddress -AddressFamily IPv4 -InterfaceAlias $alias -ErrorAction SilentlyContinue | Select-Object -ExpandProperty IPAddress) -join ',')"
    Say "renew (discover): $((ipconfig /renew 2>&1 | Out-String).Trim())"
    Start-Sleep -Seconds 5
    Say "address after discover: $((Get-NetIPAddress -AddressFamily IPv4 -InterfaceAlias $alias | Select-Object -ExpandProperty IPAddress) -join ',')"
    Say "dhcpv6 release: $((ipconfig /release6 2>&1 | Out-String).Trim())"
    Say "dhcpv6 renew: $((ipconfig /renew6 2>&1 | Out-String).Trim())"
    Start-Sleep -Seconds 10
    $events = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 5152, 5157; StartTime = $isolated } -MaxEvents 4000 -ErrorAction SilentlyContinue
    $dhcpDrops = $events | Where-Object { $_.Message -match 'Port:\s+(67|68|546|547)\b' }
    Say "drop events naming a dhcp port: $(@($dhcpDrops).Count)"
    $sdhcp = ($events | Where-Object { $_.Message -match 'Port:\s+547\b' }).Count
    Say "drops to 547 (dhcpv6 server): $sdhcp"
    Probe @('release')
    Say "kept dhcp enabled on $alias"
}
elseif ($Phase -eq 'forward') {
    $nic = Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -like '192.168.*' } | Select-Object -First 1
    & auditpol /set /subcategory:"Filtering Platform Packet Drop" /failure:enable /success:enable | Out-Null
    Set-NetIPInterface -InterfaceAlias $nic.InterfaceAlias -Forwarding Enabled
    New-NetRoute -DestinationPrefix '10.99.0.0/24' -InterfaceAlias $nic.InterfaceAlias -NextHop $Dc -ErrorAction SilentlyContinue | Out-Null
    Say "forwarding now: $((Get-NetIPInterface -AddressFamily IPv4 -InterfaceAlias $nic.InterfaceAlias).Forwarding); route via $Dc"
    Until 60
    Say 'baseline window: the dc pings 10.99.0.5 through this host now'
    Until 110
    $baselineEvents = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 5152; StartTime = $t0 } -MaxEvents 500 -ErrorAction SilentlyContinue
    Say "baseline drop events naming 10.99.0.5: $(@($baselineEvents | Where-Object { $_.Message -match '10\.99\.0\.5' }).Count)"
    $isolated = Get-Date
    Probe @('isolate', "${Dc}:8443")
    Say 'isolated window: the dc pings 10.99.0.5 through this host again'
    Until 170
    $events = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 5152; StartTime = $isolated } -MaxEvents 500 -ErrorAction SilentlyContinue
    $forwarded = $events | Where-Object { $_.Message -match '10\.99\.0\.5' }
    Say "drop events naming 10.99.0.5: $(@($forwarded).Count); first: $(($forwarded | Select-Object -First 1).Message -replace '\s+', ' ')"
    Probe @('release')
    Set-NetIPInterface -InterfaceAlias $nic.InterfaceAlias -Forwarding Disabled
    Remove-NetRoute -DestinationPrefix '10.99.0.0/24' -Confirm:$false -ErrorAction SilentlyContinue
}
elseif ($Phase -eq 'prep') {
    Probe @('isolate', "${Dc}:8443")
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File $dir\ws-proof.ps1 -Dc $Dc -Phase after-reboot"
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $trigger.Delay = 'PT1M'
    Register-ScheduledTask -TaskName ostyr-proof-after-reboot -Action $action -Trigger $trigger -User SYSTEM -RunLevel Highest -Force | Out-Null
    Say "prep isolated, rebooting"
    Restart-Computer -Force
}
elseif ($Phase -eq 'after-reboot') {
    Probe @('status', "${Dc}:8443")
    Say "after reboot 8443=$(Reach $Dc 8443) 9999=$(Reach $Dc 9999) 445=$(Reach $Dc 445) ping=$(Ping1 $Dc)"
    $xml = [xml](Dump 'reboot')
    $ours = @($xml.SelectNodes("//filters/item[providerKey='{a7fde958-1202-4c8d-b72b-3286c0c1c1ab}']"))
    $names = $ours | ForEach-Object { $_.flags.item } | Sort-Object -Unique
    Say "ostyr filters after reboot: $($ours.Count); flag names seen: $($names -join ' '); disabled: $(@($ours | Where-Object { $_.flags.item -contains 'FWPM_FILTER_FLAG_DISABLED' }).Count)"
    Probe @('release')
    Say "after release 9999=$(Reach $Dc 9999) 445=$(Reach $Dc 445)"
    Unregister-ScheduledTask -TaskName ostyr-proof-after-reboot -Confirm:$false -ErrorAction SilentlyContinue
}
elseif ($Phase -eq 'release') {
    Probe @('release')
    Probe @('release')
    Say "after release 8443=$(Reach $Dc 8443) 9999=$(Reach $Dc 9999) 445=$(Reach $Dc 445) ping=$(Ping1 $Dc)"
}
elseif ($Phase -eq 'user') {
    $name = 'ostyrstd'
    $password = 'Ostyr9x!pr0be'
    & net user $name $password /add 2>&1 | Out-Null
    & icacls $dir /grant "${name}:(OI)(CI)M" | Out-Null
    & net localgroup 'Performance Log Users' $name /add 2>&1 | Out-Null
    function AsStandard([string]$task, [string]$arguments) {
        Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
        $action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument "/c $arguments"
        Register-ScheduledTask -TaskName $task -Action $action -User $name -Password $password -Force | Out-Null
        Start-ScheduledTask -TaskName $task
        Start-Sleep -Seconds 12
        Say "task $task result: $((Get-ScheduledTaskInfo -TaskName $task).LastTaskResult)"
    }
    Probe @('status', "${Dc}:8443")
    Probe @('isolate', "${Dc}:8443")
    AsStandard 'ostyr-std-isolate' "$probe isolate ${Dc}:8443 > $dir\std-isolate-while-isolated.txt 2>&1"
    AsStandard 'ostyr-std-release' "$probe release > $dir\std-release.txt 2>&1"
    AsStandard 'ostyr-std-status' "$probe status ${Dc}:8443 > $dir\std-status.txt 2>&1"
    AsStandard 'ostyr-std-whoami' "whoami > $dir\std-whoami.txt 2>&1"
    Say "standard user: $((Get-Content "$dir\std-whoami.txt") -join ' ')"
    Say "standard isolate while isolated: $((Get-Content "$dir\std-isolate-while-isolated.txt") -join ' ')"
    Say "standard release: $((Get-Content "$dir\std-release.txt") -join ' ')"
    Say "standard status: $((Get-Content "$dir\std-status.txt") -join ' ')"
    Probe @('status', "${Dc}:8443")
    Probe @('release')
    AsStandard 'ostyr-std-isolate2' "$probe isolate ${Dc}:8443 > $dir\std-isolate-clean.txt 2>&1"
    Say "standard isolate on a clean machine: $((Get-Content "$dir\std-isolate-clean.txt") -join ' ')"
    Probe @('status', "${Dc}:8443")
    AsStandard 'ostyr-std-sddl' "powershell -NoProfile -ExecutionPolicy Bypass -File $dir\ws-proof.ps1 -Dc $Dc -Phase sddl"
    Start-Sleep -Seconds 20
    Probe @('release')
    & net user $name /delete 2>&1 | Out-Null
}
elseif ($Phase -eq 'sddl') {
    $code = @'
using System; using System.Runtime.InteropServices;
public static class Wfp {
  [DllImport("fwpuclnt.dll")] public static extern uint FwpmEngineOpen0(string server, uint authn, IntPtr identity, IntPtr session, out IntPtr engine);
  [DllImport("fwpuclnt.dll")] public static extern uint FwpmEngineGetSecurityInfo0(IntPtr engine, uint info, out IntPtr owner, out IntPtr group, out IntPtr dacl, out IntPtr sacl, out IntPtr sd);
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] public static extern bool ConvertSecurityDescriptorToStringSecurityDescriptorW(IntPtr sd, uint rev, uint info, out IntPtr text, out uint length);
  public static string Sddl() {
    IntPtr engine; uint code = FwpmEngineOpen0(null, 10, IntPtr.Zero, IntPtr.Zero, out engine);
    if (code != 0) return "open failed " + code;
    IntPtr o, g, d, s, sd;
    code = FwpmEngineGetSecurityInfo0(engine, 7, out o, out g, out d, out s, out sd);
    if (code != 0) return "getsecurity failed " + code;
    IntPtr text; uint len;
    ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, 7, out text, out len);
    return Marshal.PtrToStringUni(text);
  }
}
'@
    Add-Type -TypeDefinition $code
    Say "whoami: $(whoami)"
    Say "engine SDDL: $([Wfp]::Sddl())"
}
Say "phase $Phase done"
