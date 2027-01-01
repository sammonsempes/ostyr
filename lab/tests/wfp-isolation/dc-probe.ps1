param([string]$Ws, [string]$Ws6, [string]$Listed, [string]$Second, [string]$Tag, [string]$Ports)
$env:Path = "$env:SystemRoot\System32;$env:SystemRoot"
$log = "C:\proof\dc-probe-$Tag.txt"
function Say($text) { Add-Content -Path $log -Value "$(Get-Date -Format o) $text" }
$code = @'
using System; using System.Collections.Generic; using System.Net; using System.Net.Sockets; using System.Threading.Tasks;
public static class Scan {
  public static string Open(string source, string target, int[] ports) {
    var open = new List<int>();
    for (int i = 0; i < ports.Length; i += 400) {
      var clients = new List<TcpClient>(); var tasks = new List<Task>(); var used = new List<int>();
      for (int j = i; j < Math.Min(i + 400, ports.Length); j++) {
        var address = IPAddress.Parse(target);
        var client = new TcpClient(address.AddressFamily);
        client.Client.Bind(new IPEndPoint(IPAddress.Parse(source), 0));
        clients.Add(client); used.Add(ports[j]); tasks.Add(client.ConnectAsync(address, ports[j]));
      }
      try { Task.WaitAll(tasks.ToArray(), 2500); } catch (AggregateException) { }
      for (int k = 0; k < clients.Count; k++) { if (clients[k].Connected) open.Add(used[k]); clients[k].Close(); }
    }
    return string.Join(",", open);
  }
}
'@
Add-Type -TypeDefinition $code
$all = New-Object System.Collections.Generic.List[int]
foreach ($p in 1..1100) { $all.Add($p) }
foreach ($p in ($Ports -split ',' | Where-Object { $_ })) { $all.Add([int]$p) }
$targets = [int[]]($all | Sort-Object -Unique)
Say "ws=$Ws ws6=$Ws6 listed=$Listed unlisted=$Second ports=$($targets.Count)"
Say "tcp open from listed $Listed => [$([Scan]::Open($Listed, $Ws, $targets))]"
Say "tcp open from unlisted $Second => [$([Scan]::Open($Second, $Ws, $targets))]"
Say "tcp open v6 from fd00:954::1 => [$([Scan]::Open('fd00:954::1', $Ws6, $targets))]"
$udp = New-Object Net.Sockets.UdpClient
foreach ($n in 1..3) { [void]$udp.Send([Text.Encoding]::ASCII.GetBytes("udp$n"), 4, $Ws, 7778) }
Say 'udp datagrams sent to 7778'
Say "ping echo from listed: $(Test-Connection -ComputerName $Ws -Count 2 -Quiet -ErrorAction SilentlyContinue)"
Say 'done'
