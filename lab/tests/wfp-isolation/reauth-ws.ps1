param([string]$Dc, [string]$Variant)
$env:Path = "$env:SystemRoot\System32;$env:SystemRoot"
$dir = 'C:\proof'
$probe = "$dir\probe-$Variant.exe"
$log = "$dir\reauth-$Variant.txt"
function Say($text) { Add-Content -Path $log -Value "$(Get-Date -Format o) $text" }
function Probe([string[]]$arguments) { $out = & $probe @arguments 2>&1 | Out-String; Say "probe $($arguments -join ' ') => exit $LASTEXITCODE $($out.Trim())" }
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
$code = @'
using System; using System.IO; using System.Net; using System.Net.Sockets; using System.Threading;
public static class Sink {
  public static void Start(int port, string log) {
    var listener = new TcpListener(IPAddress.Any, port); listener.Start();
    new Thread(() => {
      for (int accepted = 0; accepted < 100; accepted++) {
        var client = listener.AcceptTcpClient();
        File.AppendAllText(log, DateTime.Now.ToString("o") + " accepted " + client.Client.RemoteEndPoint + "\r\n");
        new Thread(() => {
          var stream = client.GetStream(); var buffer = new byte[256]; int count;
          try { while ((count = stream.Read(buffer, 0, buffer.Length)) > 0) { File.AppendAllText(log, DateTime.Now.ToString("o") + " got " + System.Text.Encoding.ASCII.GetString(buffer, 0, count) + "\r\n"); } } catch (Exception e) { File.AppendAllText(log, "read ended " + e.Message + "\r\n"); }
        }).Start();
      }
    }).Start();
  }
}
'@
Add-Type -TypeDefinition $code
New-NetFirewallRule -DisplayName 'ostyr-wfp-sink' -Direction Inbound -Protocol TCP -LocalPort 7777 -Action Allow -ErrorAction SilentlyContinue | Out-Null
[Sink]::Start(7777, "$dir\sink-$Variant.txt")
$held = New-Object System.Net.Sockets.TcpClient($Dc, 8443)
Say "held before isolate: $(EchoOnce $held.GetStream() 'a1')"
Say 'ready for the dc client'
Start-Sleep -Seconds 45
Probe @('isolate', "${Dc}:8443", "${Dc}:8444")
Say 'isolated'
foreach ($n in 2..8) { Say "held channel echo a$n : $(EchoOnce $held.GetStream() "a$n")"; Start-Sleep -Seconds 5 }
$fresh = New-Object System.Net.Sockets.TcpClient
$ok = $fresh.ConnectAsync($Dc, 8443).Wait(4000) -and $fresh.Connected
Say "fresh connect 8443 = $ok"
if ($ok) { Say "fresh echo: $(EchoOnce $fresh.GetStream() 'f1')" }
Probe @('release')
Say 'released'
