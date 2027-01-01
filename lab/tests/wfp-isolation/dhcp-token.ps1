$env:Path = "$env:SystemRoot\System32;$env:SystemRoot"
$out = 'C:\proof\dhcp-token.txt'
$code = @'
using System; using System.Collections.Generic; using System.Runtime.InteropServices;
public static class Tok {
  [DllImport("kernel32.dll")] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
  [DllImport("advapi32.dll", SetLastError = true)] static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
  [DllImport("advapi32.dll", SetLastError = true)] static extern bool GetTokenInformation(IntPtr token, int kind, IntPtr buffer, int length, out int needed);
  [DllImport("advapi32.dll", SetLastError = true)] static extern bool ConvertSidToStringSid(IntPtr sid, out string text);
  public static string[] Groups(int pid) {
    IntPtr process = OpenProcess(0x1000, false, pid);
    IntPtr token;
    if (process == IntPtr.Zero || !OpenProcessToken(process, 0x8, out token)) return new string[] { "open failed " + Marshal.GetLastWin32Error() };
    int needed;
    GetTokenInformation(token, 2, IntPtr.Zero, 0, out needed);
    IntPtr buffer = Marshal.AllocHGlobal(needed);
    GetTokenInformation(token, 2, buffer, needed, out needed);
    int count = Marshal.ReadInt32(buffer);
    var result = new List<string>();
    for (int i = 0; i < count; i++) {
      IntPtr entry = IntPtr.Add(buffer, 8 + i * 2 * IntPtr.Size);
      string text; ConvertSidToStringSid(Marshal.ReadIntPtr(entry), out text);
      result.Add(text + " attributes=0x" + Marshal.ReadInt32(entry, IntPtr.Size).ToString("x"));
    }
    return result.ToArray();
  }
}
'@
Add-Type -TypeDefinition $code
$service = Get-CimInstance Win32_Service -Filter "Name='Dhcp'"
Add-Content $out "dhcp service pid $($service.ProcessId) state $($service.State)"
Add-Content $out "service sid: $((& sc.exe showsid Dhcp | Out-String) -replace '\s+', ' ')"
Add-Content $out "sid type: $((& sc.exe qsidtype Dhcp | Out-String) -replace '\s+', ' ')"
foreach ($line in [Tok]::Groups([int]$service.ProcessId)) { Add-Content $out "token group $line" }
