param([string]$Ws, [string]$Ws6, [string]$Second, [string]$Dc6, [string]$WsLinkLocal, [int]$StartDelay)
$env:Path = "$env:SystemRoot\System32;$env:SystemRoot"
$log = 'C:\proof\dc-raw.txt'
function Say($text) { Add-Content -Path $log -Value "$(Get-Date -Format o) $text" }
$code = @'
using System; using System.Net; using System.Net.Sockets;
public static class Raw {
  static ushort Checksum(byte[] data) {
    uint sum = 0;
    for (int i = 0; i < data.Length; i += 2) { sum += (uint)(data[i] << 8 | (i + 1 < data.Length ? data[i + 1] : 0)); }
    while ((sum >> 16) != 0) { sum = (sum & 0xffff) + (sum >> 16); }
    return (ushort)~sum;
  }
  public static string V4(string local, string remote, byte type, byte code, ushort mtu) {
    try {
      var socket = new Socket(AddressFamily.InterNetwork, SocketType.Raw, ProtocolType.Icmp);
      socket.Bind(new IPEndPoint(IPAddress.Parse(local), 0));
      var packet = new byte[8 + 28];
      packet[0] = type; packet[1] = code; packet[6] = (byte)(mtu >> 8); packet[7] = (byte)mtu;
      packet[8] = 0x45; packet[11] = 28; packet[16 + 6] = 6; packet[8 + 9] = 6;
      var ws = IPAddress.Parse(remote).GetAddressBytes(); var src = IPAddress.Parse(remote).GetAddressBytes();
      Array.Copy(ws, 0, packet, 8 + 12, 4); Array.Copy(src, 0, packet, 8 + 16, 4);
      var sum = Checksum(packet); packet[2] = (byte)(sum >> 8); packet[3] = (byte)sum;
      var sent = socket.SendTo(packet, new IPEndPoint(IPAddress.Parse(remote), 0));
      return "sent " + sent;
    } catch (Exception error) { return "failed " + error.Message; }
  }
  public static string V6(string local, string remote, byte type, byte code, int scope) {
    try {
      var socket = new Socket(AddressFamily.InterNetworkV6, SocketType.Raw, ProtocolType.IcmpV6);
      var target = IPAddress.Parse(remote); if (scope != 0) { target = new IPAddress(target.GetAddressBytes(), scope); }
      var packet = new byte[8 + 24];
      packet[0] = type; packet[1] = code; packet[4] = 0; packet[5] = 0; packet[6] = 0x05; packet[7] = 0xdc;
      socket.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.HopLimit, 255);
      var sent = socket.SendTo(packet, new IPEndPoint(target, 0));
      return "sent " + sent;
    } catch (Exception error) { return "failed " + error.Message; }
  }
}
'@
Add-Type -TypeDefinition $code
Start-Sleep -Seconds $StartDelay
foreach ($n in 1..3) {
    Say "v4 type 3 code 4 from ${Second}: $([Raw]::V4($Second, $Ws, 3, 4, 1400))"
    Start-Sleep -Seconds 1
}
foreach ($n in 1..3) {
    Say "v4 type 3 code 3 from ${Second}: $([Raw]::V4($Second, $Ws, 3, 3, 1400))"
    Start-Sleep -Seconds 1
}
Start-Sleep -Seconds 4
foreach ($n in 1..3) {
    Say "v6 type 2 (packet too big) from DC: $([Raw]::V6($Dc6, $Ws6, 2, 0, 0))"
    Start-Sleep -Seconds 1
}
Start-Sleep -Seconds 4
foreach ($n in 1..3) {
    Say "v6 type 130 (MLD query) to ws unicast: $([Raw]::V6($Dc6, $Ws6, 130, 0, 0))"
    Start-Sleep -Seconds 1
}
Start-Sleep -Seconds 4
foreach ($n in 1..3) {
    Say "v6 type 1 (destination unreachable) from DC: $([Raw]::V6($Dc6, $Ws6, 1, 0, 0))"
    Start-Sleep -Seconds 1
}
Say 'done'
