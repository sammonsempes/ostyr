$ErrorActionPreference = 'Stop'
New-NetFirewallRule -DisplayName 'ostyr-wfp-proof' -Direction Inbound -Protocol TCP -LocalPort 8443, 9999 -Action Allow -ErrorAction SilentlyContinue | Out-Null
$code = @'
using System; using System.Net; using System.Net.Sockets; using System.Threading;
public static class Echo {
  static void Serve(TcpClient client) {
    try { var stream = client.GetStream(); var buffer = new byte[256]; int count;
      while ((count = stream.Read(buffer, 0, buffer.Length)) > 0) { stream.Write(buffer, 0, count); } } catch { }
    client.Close();
  }
  static void Listen(int port) {
    var listener = new TcpListener(IPAddress.IPv6Any, port);
    listener.Server.DualMode = true;
    listener.Start();
    for (int accepted = 0; accepted < 100000; accepted++) { var client = listener.AcceptTcpClient(); new Thread(() => Serve(client)).Start(); }
  }
  public static void Run() {
    new Thread(() => Listen(8443)).Start();
    Listen(9999);
  }
}
'@
Add-Type -TypeDefinition $code
[Echo]::Run()
