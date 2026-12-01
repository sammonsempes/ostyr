$ErrorActionPreference = 'Stop'
New-NetFirewallRule -DisplayName 'ostyr-wfp-held' -Direction Inbound -Protocol TCP -LocalPort 8450, 9998 -Action Allow -ErrorAction SilentlyContinue | Out-Null
New-NetFirewallRule -DisplayName 'ostyr-wfp-held-udp' -Direction Inbound -Protocol UDP -LocalPort 9997 -Action Allow -ErrorAction SilentlyContinue | Out-Null
$code = @'
using System; using System.Net; using System.Net.Sockets; using System.Text; using System.Threading;
public static class HeldServer {
  const int PUSH_STEPS = 120;
  static void Echo(TcpClient client) {
    try { var stream = client.GetStream(); var buffer = new byte[256]; int count;
      while ((count = stream.Read(buffer, 0, buffer.Length)) > 0) { stream.Write(buffer, 0, count); } } catch { }
    client.Close();
  }
  static void Push(TcpClient client) {
    try { var stream = client.GetStream();
      for (int step = 0; step < PUSH_STEPS; step++) { var bytes = Encoding.ASCII.GetBytes("p" + step + ";"); stream.Write(bytes, 0, bytes.Length); Thread.Sleep(2000); } } catch { }
    client.Close();
  }
  static void Listen(int port, Action<TcpClient> serve) {
    var listener = new TcpListener(IPAddress.IPv6Any, port);
    listener.Server.DualMode = true;
    listener.Start();
    for (int accepted = 0; accepted < 100000; accepted++) { var client = listener.AcceptTcpClient(); new Thread(() => serve(client)).Start(); }
  }
  static void Reflect(AddressFamily family, IPAddress any) {
    var udp = new UdpClient(new IPEndPoint(any, 9997));
    var remote = new IPEndPoint(any, 0);
    var first = udp.Receive(ref remote);
    var peer = remote;
    for (int step = 0; step < PUSH_STEPS; step++) { var bytes = Encoding.ASCII.GetBytes("u" + step + ";"); udp.Send(bytes, bytes.Length, peer); Thread.Sleep(2000); }
  }
  public static void Run() {
    new Thread(() => Listen(8450, Echo)).Start();
    new Thread(() => Reflect(AddressFamily.InterNetwork, IPAddress.Any)).Start();
    new Thread(() => Reflect(AddressFamily.InterNetworkV6, IPAddress.IPv6Any)).Start();
    Listen(9998, Push);
  }
}
'@
Add-Type -TypeDefinition $code
[HeldServer]::Run()
