param([string]$Dc, [string]$Dc6, [int]$IsolateAfter, [int]$Seconds)
$ErrorActionPreference = 'Continue'
$env:Path = "$env:SystemRoot\System32;$env:SystemRoot"
$dir = 'C:\proof'
$probe = "$dir\isolation_probe.exe"
$log = "$dir\log-held.txt"
$t0 = Get-Date
function Say($text) { Add-Content -Path $log -Value "$(Get-Date -Format o) $text" }
function Probe([string[]]$arguments) { $out = & $probe @arguments 2>&1 | Out-String; Say "probe $($arguments -join ' ') => exit $LASTEXITCODE $($out.Trim())" }
$code = @'
using System; using System.IO; using System.Net; using System.Net.Sockets; using System.Text; using System.Threading;
public static class HeldClient {
  static readonly object Gate = new object();
  static void Say(string log, string text) { lock (Gate) { try { File.AppendAllText(log, DateTime.Now.ToString("o") + " " + text + "\r\n"); } catch (IOException) { } } }
  public static void ListenOn(string log, int port) {
    var tcp = new TcpListener(IPAddress.IPv6Any, port); tcp.Server.DualMode = true; tcp.Start();
    new Thread(() => {
      for (int accepted = 0; accepted < 1000; accepted++) {
        var client = tcp.AcceptTcpClient();
        new Thread(() => {
          var peer = client.Client.RemoteEndPoint.ToString(); var buffer = new byte[256]; int count;
          try { var stream = client.GetStream(); while ((count = stream.Read(buffer, 0, buffer.Length)) > 0) { Say(log, "RX tcp from " + peer + " " + Encoding.ASCII.GetString(buffer, 0, count)); } Say(log, "tcp from " + peer + " ended"); }
          catch (Exception error) { Say(log, "tcp from " + peer + " failed " + error.Message); }
        }).Start();
      }
    }).Start();
  }
  public static void Listen(string log) {
    ListenOn(log, 7777);
    foreach (var port in new[] { 3389, 5985, 445, 49700 }) {
      try { ListenOn(log, port); Say(log, "listening on " + port); } catch (Exception error) { Say(log, "listen " + port + " failed " + error.Message); }
    }
    var udp = new UdpClient(AddressFamily.InterNetworkV6); udp.Client.DualMode = true; udp.Client.Bind(new IPEndPoint(IPAddress.IPv6Any, 7778));
    new Thread(() => {
      for (int received = 0; received < 100000; received++) {
        var remote = new IPEndPoint(IPAddress.IPv6Any, 0);
        var bytes = udp.Receive(ref remote);
        Say(log, "RX udp from " + remote + " " + Encoding.ASCII.GetString(bytes));
      }
    }).Start();
  }
  public static void OutTcp(string log, string name, string remote, int port) {
    var client = new TcpClient(remote.Contains(":") ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork);
    client.Connect(IPAddress.Parse(remote), port);
    Say(log, name + " connected");
    new Thread(() => {
      var buffer = new byte[256]; int count;
      try { var stream = client.GetStream(); while ((count = stream.Read(buffer, 0, buffer.Length)) > 0) { Say(log, "RX " + name + " " + Encoding.ASCII.GetString(buffer, 0, count)); } Say(log, name + " ended"); }
      catch (Exception error) { Say(log, name + " failed " + error.Message); }
    }).Start();
  }
  public static void OutUdp(string log, string name, string remote, int port, int localPort) {
    var udp = new UdpClient(new IPEndPoint(remote.Contains(":") ? IPAddress.IPv6Any : IPAddress.Any, localPort));
    udp.Send(new byte[] { 0x68 }, 1, new IPEndPoint(IPAddress.Parse(remote), port));
    Say(log, name + " sent first datagram");
    new Thread(() => {
      for (int received = 0; received < 100000; received++) {
        var peer = new IPEndPoint(IPAddress.Any, 0);
        try { var bytes = udp.Receive(ref peer); Say(log, "RX " + name + " " + peer + " " + Encoding.ASCII.GetString(bytes)); } catch (Exception error) { Say(log, name + " failed " + error.Message); }
      }
    }).Start();
  }
  public static string Echo(string remote, int port, string text) {
    try {
      var client = new TcpClient(remote.Contains(":") ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork);
      client.Connect(IPAddress.Parse(remote), port); var stream = client.GetStream(); stream.ReadTimeout = 4000;
      stream.Write(Encoding.ASCII.GetBytes(text), 0, text.Length); var buffer = new byte[64]; var count = stream.Read(buffer, 0, 64); client.Close();
      return "ok " + Encoding.ASCII.GetString(buffer, 0, count);
    } catch (Exception error) { return "FAIL " + error.Message; }
  }
}
'@
Add-Type -TypeDefinition $code
New-NetFirewallRule -DisplayName 'ostyr-wfp-held-rx' -Direction Inbound -Protocol TCP -LocalPort 7777, 3389, 5985, 445, 49700 -Action Allow -ErrorAction SilentlyContinue | Out-Null
New-NetFirewallRule -DisplayName 'ostyr-wfp-held-rx-udp' -Direction Inbound -Protocol UDP -LocalPort 7778, 50200, 50201 -Action Allow -ErrorAction SilentlyContinue | Out-Null
& auditpol /set /subcategory:"Filtering Platform Packet Drop" /failure:enable /success:enable | Out-Null
$ws6 = 'fd00:954::2'
New-NetIPAddress -InterfaceAlias ((Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -like '192.168.*' } | Select-Object -First 1).InterfaceAlias) -IPAddress $ws6 -PrefixLength 64 -ErrorAction SilentlyContinue | Out-Null
Stop-Service -Name LanmanServer -Force -ErrorAction SilentlyContinue
Stop-Service -Name WinRM -Force -ErrorAction SilentlyContinue
foreach ($driver in 'srv2', 'srvnet') { & "$env:SystemRoot\System32\sc.exe" stop $driver | Out-Null }
Start-Sleep -Seconds 3
$rx = "$dir\log-held-rx.txt"
[HeldClient]::Listen($rx)
[HeldClient]::OutTcp($rx, 'out-tcp4-unlisted', $Dc, 9998)
[HeldClient]::OutTcp($rx, 'out-tcp6-unlisted', $Dc6, 9998)
[HeldClient]::OutUdp($rx, 'out-udp4-unlisted', $Dc, 9997, 50200)
[HeldClient]::OutUdp($rx, 'out-udp6-unlisted', $Dc6, 9997, 50201)
$chan4 = New-Object Net.Sockets.TcpClient($Dc, 8450)
$chan6 = New-Object Net.Sockets.TcpClient([Net.Sockets.AddressFamily]::InterNetworkV6)
$chan6.Connect($Dc6, 8450)
function Chan($client, [string]$text) {
    try { $s = $client.GetStream(); $s.ReadTimeout = 4000; $b = [Text.Encoding]::ASCII.GetBytes($text); $s.Write($b, 0, $b.Length); $buf = New-Object byte[] 64; $c = $s.Read($buf, 0, 64); "ok " + [Text.Encoding]::ASCII.GetString($buf, 0, $c) } catch { "FAIL " + $_.Exception.InnerException.Message }
}
Say "ready; before isolate chan4=$(Chan $chan4 'c0') chan6=$(Chan $chan6 'c0')"
Start-Sleep -Seconds $IsolateAfter
Say 'ISOLATING NOW'
Probe @('isolate', "${Dc}:8450", "[${Dc6}]:8450")
Say 'ISOLATE RETURNED'
Probe @('status', "${Dc}:8450", "[${Dc6}]:8450")
foreach ($n in 1..[int]($Seconds / 10)) {
    Say "channel n$n chan4=$(Chan $chan4 "n$n") chan6=$(Chan $chan6 "n$n") new4=$([HeldClient]::Echo($Dc, 8450, "f$n")) new6=$([HeldClient]::Echo($Dc6, 8450, "f$n"))"
    Start-Sleep -Seconds 10
}
function Sh($arguments) { $out = & "$env:SystemRoot\System32\netsh.exe" @arguments 2>&1 | Out-String; Say "netsh $($arguments -join ' ') => $($out.Trim())" }
function Echoes($tag) { Say "$tag new4=$([HeldClient]::Echo($Dc, 8450, $tag)) new6=$([HeldClient]::Echo($Dc6, 8450, $tag)) chan4=$(Chan $chan4 $tag) chan6=$(Chan $chan6 $tag)" }
Sh @('int', 'ipv4', 'set', 'dynamicport', 'tcp', 'start=40000', 'num=5000')
Probe @('status', "${Dc}:8450", "[${Dc6}]:8450")
Echoes 'range-moved'
Probe @('isolate', "${Dc}:8450", "[${Dc6}]:8450")
Probe @('status', "${Dc}:8450", "[${Dc6}]:8450")
Echoes 'reisolated'
Sh @('int', 'ipv4', 'set', 'dynamicport', 'tcp', 'start=49152', 'num=16384')
Probe @('status', "${Dc}:8450", "[${Dc6}]:8450")
Echoes 'range-restored'
Probe @('isolate', "${Dc}:8450", "[${Dc6}]:8450")
Probe @('status', "${Dc}:8450", "[${Dc6}]:8450")
Echoes 'reisolated-again'
$drops = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 5152, 5157; StartTime = $t0 } -MaxEvents 3000 -ErrorAction SilentlyContinue
$summary = $drops | Where-Object { $_.TimeCreated -gt $t0 } | ForEach-Object { $x = [xml]$_.ToXml(); $d = @{}; $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }; "$($_.Id) proto=$($d['Protocol']) src=$($d['SourceAddress']):$($d['SourcePort']) dst=$($d['DestAddress']):$($d['DestPort']) layer=$($d['LayerName']) rtid=$($d['LayerRTID'])" }
$summary | Group-Object | Sort-Object Count -Descending | Select-Object -First 80 | ForEach-Object { Say "drop-event x$($_.Count) $($_.Name)" }
Probe @('release')
Say 'released'
