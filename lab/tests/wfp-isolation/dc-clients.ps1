param([string]$Ws, [string]$Ws6, [string]$Second, [string]$Dc, [string]$Dc6, [int]$Seconds, [string]$Tag)
$env:Path = "$env:SystemRoot\System32;$env:SystemRoot"
$log = "C:\proof\dc-clients-$Tag.txt"
$tx = "C:\proof\dc-tx-$Tag.txt"
function Say($text) { Add-Content -Path $log -Value "$(Get-Date -Format o) $text" }
$code = @'
using System; using System.IO; using System.Net; using System.Net.Sockets; using System.Text; using System.Threading;
public static class Senders {
  static readonly object Gate = new object();
  static void Say(string log, string text) { lock (Gate) { try { File.AppendAllText(log, DateTime.Now.ToString("o") + " " + text + "\r\n"); } catch (IOException) { } } }
  public static void Tcp(string log, string name, string local, int localPort, string remote, int remotePort, int steps) {
    new Thread(() => {
      try {
        var socket = new Socket(local.Contains(":") ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
        socket.Bind(new IPEndPoint(IPAddress.Parse(local), localPort));
        socket.Connect(new IPEndPoint(IPAddress.Parse(remote), remotePort));
        Say(log, name + " connected");
        for (int step = 0; step < steps; step++) {
          try { socket.Send(Encoding.ASCII.GetBytes(name + step + ";")); Say(log, name + " sent " + step); } catch (Exception error) { Say(log, name + " send " + step + " failed " + error.Message); }
          Thread.Sleep(2000);
        }
        socket.Close();
      } catch (Exception error) { Say(log, name + " failed " + error.Message); }
    }).Start();
  }
  public static void Udp(string log, string name, string local, int localPort, string remote, int remotePort, int steps) {
    new Thread(() => {
      try {
        var socket = new Socket(local.Contains(":") ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
        socket.Bind(new IPEndPoint(IPAddress.Parse(local), localPort));
        for (int step = 0; step < steps; step++) {
          try { socket.SendTo(Encoding.ASCII.GetBytes(name + step + ";"), new IPEndPoint(IPAddress.Parse(remote), remotePort)); Say(log, name + " sent " + step); } catch (Exception error) { Say(log, name + " send " + step + " failed " + error.Message); }
          Thread.Sleep(2000);
        }
      } catch (Exception error) { Say(log, name + " failed " + error.Message); }
    }).Start();
  }
}
'@
Add-Type -TypeDefinition $code
$steps = [int]($Seconds / 2)
[Senders]::Tcp($tx, 'A-tcp-unlisted-addr', $Second, 50111, $Ws, 7777, $steps)
[Senders]::Tcp($tx, 'B-tcp-listed-addr-other-port', $Dc, 50112, $Ws, 7777, $steps)
[Senders]::Tcp($tx, 'C-tcp6-listed-addr-other-port', $Dc6, 50113, $Ws6, 7777, $steps)
[Senders]::Tcp($tx, 'G-tcp-listed-addr-and-port', $Dc, 8450, $Ws, 7777, $steps)
[Senders]::Tcp($tx, 'S445-tcp-listed-addr-and-port', $Dc, 8450, $Ws, 445, $steps)
[Senders]::Tcp($tx, 'S3389-tcp-listed-addr-and-port', $Dc, 8450, $Ws, 3389, $steps)
[Senders]::Tcp($tx, 'S5985-tcp-listed-addr-and-port', $Dc, 8450, $Ws, 5985, $steps)
[Senders]::Tcp($tx, 'R49700-tcp-listed-addr-and-port-in-range', $Dc, 8450, $Ws, 49700, $steps)
[Senders]::Udp($tx, 'E-udp-unlisted-addr', $Second, 50115, $Ws, 7778, $steps)
[Senders]::Udp($tx, 'F-udp-spoof-listed-addr-and-port', $Dc, 8450, $Ws, 7778, $steps)
[Senders]::Udp($tx, 'H-udp6-listed-addr', $Dc6, 50116, $Ws6, 7778, $steps)
Start-Sleep -Seconds ($Seconds + 10)
Say 'done'
