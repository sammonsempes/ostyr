$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$Verb = $args[0]
$Rest = @($args | Select-Object -Skip 1)
$Root = 'C:\ostyr-rd'
$OutDir = Join-Path $Root 'out'
New-Item -ItemType Directory -Force $OutDir | Out-Null

$source = @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
public static class Rd {
    [DllImport("kernel32.dll")] public static extern uint WTSGetActiveConsoleSessionId();
    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool WTSEnumerateSessions(IntPtr server, int reserved, int version, out IntPtr info, out int count);
    [DllImport("wtsapi32.dll")] public static extern void WTSFreeMemory(IntPtr memory);
    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool WTSQuerySessionInformation(IntPtr server, uint session, int infoClass, out IntPtr buffer, out int bytes);
    [DllImport("wtsapi32.dll", SetLastError = true)] public static extern bool WTSQueryUserToken(uint session, out IntPtr token);
    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool WTSSendMessage(IntPtr server, uint session, string title, int titleBytes, string message, int messageBytes,
        uint style, uint timeout, out uint response, bool wait);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool CloseHandle(IntPtr handle);
    [DllImport("advapi32.dll", SetLastError = true)]
    public static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("kernel32.dll")] public static extern IntPtr GetCurrentProcess();
    [DllImport("advapi32.dll", SetLastError = true)]
    public static extern bool DuplicateTokenEx(IntPtr token, uint access, IntPtr attributes, int level, int type, out IntPtr duplicate);
    [DllImport("advapi32.dll", SetLastError = true)]
    public static extern bool SetTokenInformation(IntPtr token, int infoClass, ref uint info, int length);
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    public struct StartupInfo {
        public int cb; public string reserved; public string desktop; public string title;
        public int x, y, xSize, ySize, xChars, yChars, fill, flags; public short showWindow, reserved2;
        public IntPtr reserved3, stdIn, stdOut, stdErr;
    }
    [StructLayout(LayoutKind.Sequential)]
    public struct ProcessInformation { public IntPtr process, thread; public int processId, threadId; }
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern bool CreateProcessAsUser(IntPtr token, string application, string commandLine, IntPtr processAttributes,
        IntPtr threadAttributes, bool inherit, uint flags, IntPtr environment, string directory, ref StartupInfo startup, out ProcessInformation info);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool GetExitCodeProcess(IntPtr process, out uint code);
    [DllImport("userenv.dll", SetLastError = true)]
    public static extern bool CreateEnvironmentBlock(out IntPtr environment, IntPtr token, bool inherit);

    public static string Str(uint session, int infoClass) {
        IntPtr buffer; int bytes;
        string value = "";
        if (WTSQuerySessionInformation(IntPtr.Zero, session, infoClass, out buffer, out bytes)) {
            value = Marshal.PtrToStringUni(buffer);
            WTSFreeMemory(buffer);
        }
        return value;
    }
    public static int Int(uint session, int infoClass, int offset) {
        IntPtr buffer; int bytes;
        int value = -1;
        if (WTSQuerySessionInformation(IntPtr.Zero, session, infoClass, out buffer, out bytes)) {
            value = Marshal.ReadInt32(buffer, offset);
            WTSFreeMemory(buffer);
        }
        return value;
    }
    public static int Protocol(uint session) {
        IntPtr buffer; int bytes;
        int value = -1;
        if (WTSQuerySessionInformation(IntPtr.Zero, session, 16, out buffer, out bytes)) {
            value = Marshal.ReadInt16(buffer);
            WTSFreeMemory(buffer);
        }
        return value;
    }
    public static List<string> Sessions() {
        var rows = new List<string>();
        IntPtr info; int count;
        if (WTSEnumerateSessions(IntPtr.Zero, 0, 1, out info, out count)) {
            int size = Marshal.SizeOf(typeof(IntPtr)) == 8 ? 24 : 12;
            for (int i = 0; i < count; i++) {
                IntPtr row = IntPtr.Add(info, i * size);
                int id = Marshal.ReadInt32(row, 0);
                string station = Marshal.PtrToStringUni(Marshal.ReadIntPtr(row, 8));
                int state = Marshal.ReadInt32(row, 16);
                uint session = (uint)id;
                rows.Add(string.Format("{0}|{1}|{2}|{3}|{4}|{5}|{6}|{7}", id, station, state, Str(session, 5), Str(session, 7),
                    Protocol(session), Int(session, 25, 16), Str(session, 10)));
            }
            WTSFreeMemory(info);
        }
        return rows;
    }
    public static string UserSid(uint session) {
        IntPtr token;
        string sid = "noToken:" + Marshal.GetLastWin32Error();
        if (WTSQueryUserToken(session, out token)) {
            sid = new System.Security.Principal.WindowsIdentity(token).User.Value;
            CloseHandle(token);
        } else {
            sid = "noToken:" + Marshal.GetLastWin32Error();
        }
        return sid;
    }
    public static string Send(uint session, string title, string message, uint style, uint timeout, bool wait) {
        uint response = 0;
        var watch = System.Diagnostics.Stopwatch.StartNew();
        bool ok = WTSSendMessage(IntPtr.Zero, session, title, title.Length * 2, message, message.Length * 2, style, timeout, out response, wait);
        int error = ok ? 0 : Marshal.GetLastWin32Error();
        return string.Format("ok={0} response={1} error={2} seconds={3:0.0}", ok, response, error, watch.Elapsed.TotalSeconds);
    }
    public static string Launch(uint session, string mode, string commandLine, uint waitMilliseconds) {
        IntPtr token = IntPtr.Zero, primary = IntPtr.Zero;
        string result;
        if (mode == "user") {
            if (!WTSQueryUserToken(session, out primary)) { return "WTSQueryUserToken error=" + Marshal.GetLastWin32Error(); }
        } else {
            if (!OpenProcessToken(GetCurrentProcess(), 0xF01FF, out token)) { return "OpenProcessToken error=" + Marshal.GetLastWin32Error(); }
            if (!DuplicateTokenEx(token, 0xF01FF, IntPtr.Zero, 2, 1, out primary)) { return "DuplicateTokenEx error=" + Marshal.GetLastWin32Error(); }
            if (!SetTokenInformation(primary, 12, ref session, 4)) { return "SetTokenInformation error=" + Marshal.GetLastWin32Error(); }
        }
        IntPtr environment;
        CreateEnvironmentBlock(out environment, primary, false);
        var startup = new StartupInfo();
        startup.cb = Marshal.SizeOf(typeof(StartupInfo));
        startup.desktop = "winsta0\\default";
        startup.flags = 0;
        ProcessInformation process;
        if (CreateProcessAsUser(primary, null, commandLine, IntPtr.Zero, IntPtr.Zero, false, 0x400 | 0x08000000, environment, null, ref startup, out process)) {
            uint wait = WaitForSingleObject(process.process, waitMilliseconds);
            uint code = 0;
            GetExitCodeProcess(process.process, out code);
            result = string.Format("pid={0} wait={1} exit={2}", process.processId, wait, code);
            CloseHandle(process.process); CloseHandle(process.thread);
        } else {
            result = "CreateProcessAsUser error=" + Marshal.GetLastWin32Error();
        }
        CloseHandle(primary);
        return result;
    }
}
'@
Add-Type -TypeDefinition $source -Language CSharp

$ActiveStates = @{ 0 = 'Active'; 1 = 'Connected'; 2 = 'ConnectQuery'; 3 = 'Shadow'; 4 = 'Disconnected'; 5 = 'Idle'; 6 = 'Listen'; 7 = 'Reset'; 8 = 'Down'; 9 = 'Init' }

function Get-Facts {
    $console = [Rd]::WTSGetActiveConsoleSessionId()
    $explorers = @{}
    Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" | ForEach-Object {
        $owner = Invoke-CimMethod -InputObject $_ -MethodName GetOwner
        $explorers[[int]$_.SessionId] = "$($owner.Domain)\$($owner.User)"
    }
    $logonUi = @{}
    Get-Process -Name LogonUI -ErrorAction SilentlyContinue | ForEach-Object { $logonUi[[int]$_.SessionId] = $true }
    $rows = [Rd]::Sessions() | ForEach-Object {
        $f = $_.Split('|')
        [pscustomobject]@{
            Id = [int]$f[0]; Station = $f[1]; State = [int]$f[2]; StateName = $ActiveStates[[int]$f[2]]; User = $f[3]; Domain = $f[4]
            Protocol = [int]$f[5]; LockFlag = [int]$f[6]; Client = $f[7]; Locked = [bool]$logonUi[[int]$f[0]]
            TokenSid = $(if ($f[3]) { [Rd]::UserSid([uint32]$f[0]) } else { '' })
            ExplorerOwner = $explorers[[int]$f[0]]
        }
    }
    [pscustomobject]@{ Console = [int]$console; Rows = @($rows) }
}

function Select-AskSession($facts, $mutant) {
    $named = @($facts.Rows | Where-Object { $_.User -and $_.TokenSid -like 'S-1-5-21-*' })
    if ($mutant -eq 'accept-disconnected') {
        $named | Where-Object { $_.State -eq 0 -or $_.State -eq 4 }
    } elseif ($mutant -eq 'accept-locked') {
        $named | Where-Object { $_.State -eq 0 }
    } else {
        $named | Where-Object { $_.State -eq 0 -and -not $_.Locked }
    }
}

function Invoke-Task($user, $verbArgs, $wait, $label) {
    $out = Join-Path $OutDir "$label.txt"
    Remove-Item $out -ErrorAction SilentlyContinue
    $command = "& '$Root\probe.ps1' $verbArgs *> '$out'"
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -Command `"$command`""
    if ($user -eq 'SYSTEM') {
        $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    } elseif ($user.EndsWith(':high')) {
        $principal = New-ScheduledTaskPrincipal -UserId $user.Replace(':high', '') -LogonType Interactive -RunLevel Highest
    } else {
        $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
    }
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -AllowStartIfOnBatteries
    Register-ScheduledTask -TaskName "rd-$label" -Action $action -Principal $principal -Settings $settings -Force | Out-Null
    Start-ScheduledTask -TaskName "rd-$label"
    if ($wait -eq '1') {
        $attempts = 0
        while ((Get-ScheduledTask -TaskName "rd-$label").State -ne 'Ready' -and $attempts -lt 240) { Start-Sleep -Milliseconds 500; $attempts++ }
        Start-Sleep -Milliseconds 500
        Get-Content $out -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName "rd-$label" -Confirm:$false
    } else {
        "launched rd-$label out=$out"
    }
}

function Get-Text($name) {
    switch ($name) {
        'short' { 'Allow remote desktop from Alice?' }
        'multiline' { "Line one`r`nLine two`nLine three`tTabbed" }
        'long300' { 'A' * 300 }
        'long1000' { ('0123456789' * 100) }
        'long5000' { ('abcdefghij' * 500) }
        'format' { 'fmt: %s %d %1 {0} <b>bold</b> &Yes &amp; [link](http://x) ${env:COMPUTERNAME} %COMPUTERNAME% \n end' }
        'bidi' { "Requester: " + [char]0x202E + "evil" + [char]0x202C + " zero" + [char]0x200B + "width" }
        default { if ($name -match '^len(\d+)$') { 'A' * [int]$Matches[1] } else { $name } }
    }
}

switch ($Verb) {
    'facts' {
        $facts = Get-Facts
        "ACTIVE_CONSOLE=$($facts.Console)"
        $facts.Rows | ForEach-Object {
            "SESSION id=$($_.Id) station=$($_.Station) state=$($_.State)/$($_.StateName) user=$($_.Domain)\$($_.User) protocol=$($_.Protocol) lockflag=$($_.LockFlag) locked=$($_.Locked) client=$($_.Client) tokensid=$($_.TokenSid) explorer=$($_.ExplorerOwner)"
        }
    }
    'select' {
        $facts = Get-Facts
        $mutant = $env:RD_PROBE_MUTANT
        if ($Rest.Count -gt 1) { $mutant = $Rest[1] }
        $chosen = @(Select-AskSession $facts $mutant)
        if ($chosen.Count -eq 1) {
            "SELECT session=$($chosen[0].Id) user=$($chosen[0].User) sid=$($chosen[0].TokenSid)"
        } elseif ($chosen.Count -eq 0) {
            'SELECT none'
        } else {
            "SELECT ambiguous count=$($chosen.Count)"
        }
    }
    'msg' {
        $session = [uint32]$Rest[0]; $style = [uint32]$Rest[1]; $timeout = [uint32]$Rest[2]; $wait = $Rest[3] -eq '1'
        $text = Get-Text $Rest[4]
        $title = 'Ostyr consent'
        if ($Rest.Count -gt 5) { $title = $Rest[5] }
        "MSG length=$($text.Length)"
        [Rd]::Send($session, $title, $text, $style, $timeout, $wait)
    }
    'enumwin' {
        Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
public static class Enm {
    public delegate bool Callback(IntPtr window, IntPtr param);
    [DllImport("user32.dll")] public static extern bool EnumWindows(Callback callback, IntPtr param);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetWindowText(IntPtr window, StringBuilder text, int max);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern int GetClassName(IntPtr window, StringBuilder text, int max);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr window);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr window, out uint process);
    public static List<string> All() {
        var rows = new List<string>();
        EnumWindows((w, p) => {
            var title = new StringBuilder(256); var cls = new StringBuilder(256); uint pid;
            GetWindowText(w, title, 256); GetClassName(w, cls, 256); GetWindowThreadProcessId(w, out pid);
            rows.Add(string.Format("{0}|{1}|{2}|{3}|{4}", w, IsWindowVisible(w), cls, title, pid));
            return true;
        }, IntPtr.Zero);
        return rows;
    }
}
'@
        $user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        [Enm]::All() | Where-Object { $_ -match '32770|Ostyr' } | ForEach-Object {
            $f = $_.Split('|'); $p = Get-Process -Id ([int]$f[4]) -ErrorAction SilentlyContinue
            "ENUM as=$user $_ owner=$($p.ProcessName)"
        }
        "ENUM total=$([Enm]::All().Count)"
    }
    'lenlimit' {
        $lo = 1000; $hi = 5000
        foreach ($step in 1..13) {
            if ($hi - $lo -gt 1) {
                $mid = [int](($lo + $hi) / 2)
                $r = [Rd]::Send([uint32]$Rest[0], 'len', ('A' * $mid), [uint32]327732, [uint32]1, $false)
                if ($r -match 'ok=True') { $lo = $mid } else { $hi = $mid }
            }
        }
        "LIMIT max ok length=$lo first failing=$hi"
    }
    'launch' {
        $session = [uint32]$Rest[0]; $mode = $Rest[1]; $waitMs = [uint32]$Rest[2]
        $text = if ($Rest.Count -gt 3) { $Rest[3] } else { 'short' }
        [Rd]::Launch($session, $mode, "powershell.exe -NoProfile -ExecutionPolicy Bypass -File $Root\helper.ps1 $text $($Rest[4]) $($Rest[5])", $waitMs)
    }
    'task' {
        Invoke-Task $Rest[0] ($Rest[3..($Rest.Count - 1)] -join ' ') $Rest[1] $Rest[2]
    }
    'taskargs' {
        Invoke-Task $Rest[0] ($Rest[2..($Rest.Count - 1)] -join ' ') '0' $Rest[1]
    }
    'whoami' {
        "WHO $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name) session=$((Get-Process -Id $PID).SessionId)"
        whoami /groups | Select-String 'Mandatory Label'
    }
    'user-add' {
        net user $Rest[0] $Rest[1] /add /y | Out-Null
        if ($Rest[2] -eq 'admin') { net localgroup Administrators $Rest[0] /add | Out-Null } else { net localgroup Users $Rest[0] /add 2>$null | Out-Null }
        Get-LocalUser $Rest[0] | Format-Table Name, Enabled | Out-String
    }
    'autologon' {
        $key = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
        if ($Rest[0] -eq 'off') {
            Set-ItemProperty $key AutoAdminLogon '0'
            Remove-ItemProperty $key DefaultPassword -ErrorAction SilentlyContinue
        } else {
            Set-ItemProperty $key AutoAdminLogon '1'
            Set-ItemProperty $key DefaultUserName $Rest[0]
            Set-ItemProperty $key DefaultDomainName $env:COMPUTERNAME
            Set-ItemProperty $key DefaultPassword $Rest[1]
        }
        'AUTOLOGON ' + (Get-ItemProperty $key).AutoAdminLogon
    }
    'rdp-enable' {
        Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' fDenyTSConnections 0
        Enable-NetFirewallRule -DisplayGroup 'Remote Desktop'
        net localgroup 'Remote Desktop Users' $Rest[0] /add 2>$null | Out-Null
        Start-Service TermService -ErrorAction SilentlyContinue
        'RDP ' + (Get-Service TermService).Status
    }
    'ui-prepare' {
        powercfg /change monitor-timeout-ac 0
        powercfg /change standby-timeout-ac 0
        Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' DisableLockWorkstation 0 -ErrorAction SilentlyContinue
        New-Item -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' -Force | Out-Null
        Set-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' EnableFirstLogonAnimation 0 -Type DWord
        Set-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' DisableAcrylicBackgroundOnLogon 1 -Type DWord
        New-Item 'HKLM:\SOFTWARE\Policies\Microsoft\Dsh' -Force | Out-Null
        Set-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Dsh' AllowNewsAndInterests 0 -Type DWord
        'UI prepared'
    }
    'lock' {
        rundll32.exe user32.dll,LockWorkStation
        'LOCK requested'
    }
    'disconnect' {
        tsdiscon $Rest[0]
        'DISCONNECT requested'
    }
    'logoff' {
        logoff $Rest[0]
        'LOGOFF requested'
    }
    'attack' {
        $title = 'Ostyr consent'
        if ($Rest -contains 'title=helper') { $title = 'Ostyr consent helper' }
        "ATK args=[$($Rest -join '][')]"
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class Atk {
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr FindWindow(string cls, string title);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr FindWindowEx(IntPtr parent, IntPtr after, string cls, string title);
    [DllImport("user32.dll", SetLastError = true)] public static extern IntPtr SendMessage(IntPtr window, uint message, IntPtr wParam, IntPtr lParam);
    [DllImport("user32.dll", SetLastError = true)] public static extern bool PostMessage(IntPtr window, uint message, IntPtr wParam, IntPtr lParam);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr window, out uint process);
    [DllImport("user32.dll", SetLastError = true)] public static extern bool SetForegroundWindow(IntPtr window);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll", SetLastError = true)] public static extern bool DestroyWindow(IntPtr window);
    [DllImport("user32.dll", SetLastError = true)] public static extern bool EndDialog(IntPtr window, IntPtr result);
    [DllImport("user32.dll")] public static extern void keybd_event(byte key, byte scan, uint flags, UIntPtr extra);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
    [DllImport("kernel32.dll", SetLastError = true)] public static extern bool TerminateProcess(IntPtr process, uint code);
    [DllImport("user32.dll", SetLastError = true)] public static extern uint SendInput(uint count, INPUT[] inputs, int size);
    [StructLayout(LayoutKind.Sequential)] public struct INPUT { public uint type; public KEYBDINPUT ki; public long pad; }
    [StructLayout(LayoutKind.Sequential)] public struct KEYBDINPUT { public ushort vk; public ushort scan; public uint flags; public uint time; public IntPtr extra; }
    public static int Err() { return Marshal.GetLastWin32Error(); }
    public static uint PressViaSendInput(ushort vk) {
        var inputs = new INPUT[2];
        inputs[0].type = 1; inputs[0].ki.vk = vk;
        inputs[1].type = 1; inputs[1].ki.vk = vk; inputs[1].ki.flags = 2;
        return SendInput(2, inputs, Marshal.SizeOf(typeof(INPUT)));
    }
}
'@
        $window = [Atk]::FindWindow([NullString]::Value, $title)
        $pid2 = [uint32]0
        [void][Atk]::GetWindowThreadProcessId($window, [ref]$pid2)
        $owner = Get-Process -Id $pid2 -ErrorAction SilentlyContinue
        "ATK whoami=$([System.Security.Principal.WindowsIdentity]::GetCurrent().Name) window=$window ownerpid=$pid2 owner=$($owner.ProcessName)"
        if ($window -eq [IntPtr]::Zero) { 'ATK window not found'; break }
        $only = ($Rest | Where-Object { $_ -like 'only=*' } | ForEach-Object { $_.Substring(5) }) -split ','
        function Want($name) { (-not $only[0]) -or ($only -contains $name) }
        $yes = [Atk]::FindWindowEx($window, [IntPtr]::Zero, 'Button', [NullString]::Value)
        if ($yes -eq [IntPtr]::Zero) { $yes = [Atk]::FindWindowEx($window, [IntPtr]::Zero, [NullString]::Value, 'Yes') }
        "ATK yesbutton=$yes only=$($only -join ',')"
        if (Want 'bmclick') { $r = [Atk]::SendMessage($yes, 0x00F5, [IntPtr]::Zero, [IntPtr]::Zero); "ATK BM_CLICK send result=$r err=$([Atk]::Err())" }
        if (Want 'wmcommand') { $r = [Atk]::PostMessage($window, 0x0111, [IntPtr]6, [IntPtr]::Zero); "ATK WM_COMMAND IDYES post result=$r err=$([Atk]::Err())" }
        if (Want 'wmclose') { $r = [Atk]::PostMessage($window, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero); "ATK WM_CLOSE post result=$r err=$([Atk]::Err())" }
        if (Want 'destroy') { $r = [Atk]::DestroyWindow($window); "ATK DestroyWindow result=$r err=$([Atk]::Err())" }
        if (Want 'enddialog') { $r = [Atk]::EndDialog($window, [IntPtr]6); "ATK EndDialog result=$r err=$([Atk]::Err())" }
        if (Want 'foreground') { $r = [Atk]::SetForegroundWindow($window); "ATK SetForegroundWindow result=$r err=$([Atk]::Err()) foreground=$([Atk]::GetForegroundWindow())" }
        if (Want 'keys') {
            [Atk]::keybd_event(0x59, 0, 0, [UIntPtr]::Zero)
            [Atk]::keybd_event(0x59, 0, 2, [UIntPtr]::Zero)
            'ATK keybd_event Y sent'
            $sent = [Atk]::PressViaSendInput(0x59)
            "ATK SendInput Y events=$sent err=$([Atk]::Err())"
        }
        $handle = [Atk]::OpenProcess(0x0001, $false, $pid2)
        "ATK OpenProcess(TERMINATE) on owner handle=$handle err=$([Atk]::Err())"
        $handle = [Atk]::OpenProcess(0x1000, $false, $pid2)
        "ATK OpenProcess(QUERY_LIMITED) on owner handle=$handle err=$([Atk]::Err())"
        if ($Rest -contains 'killowner') {
            $handle = [Atk]::OpenProcess(0x0001, $false, $pid2)
            "ATK OpenProcess(TERMINATE) on window owner pid=$pid2 handle=$handle err=$([Atk]::Err())"
            if ($handle -ne [IntPtr]::Zero) { $r = [Atk]::TerminateProcess($handle, 10); "ATK TerminateProcess(code 10) result=$r err=$([Atk]::Err())" }
        }
        $kill = $Rest | Where-Object { $_ -like 'kill=*' } | ForEach-Object { $_.Substring(5) }
        if ($kill) {
            $target = Get-Process -Name $kill -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($target) {
                $handle = [Atk]::OpenProcess(0x0001, $false, [uint32]$target.Id)
                "ATK OpenProcess(TERMINATE) on $kill pid=$($target.Id) handle=$handle err=$([Atk]::Err())"
                if ($handle -ne [IntPtr]::Zero) { $r = [Atk]::TerminateProcess($handle, 10); "ATK TerminateProcess(code 10) result=$r err=$([Atk]::Err())" }
            } else { "ATK no process named $kill" }
        }
    }
    'tcp-listen' {
        $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Any, [int]$Rest[0])
        $listener.Start()
        "LISTEN $($Rest[0])"
        $client = $listener.AcceptTcpClient()
        "ACCEPTED $($client.Client.RemoteEndPoint)"
        Start-Sleep -Seconds ([int]$Rest[1])
        $client.Close()
        'LISTENER closed client'
    }
    'tcp-endpoint' {
        $client = [System.Net.Sockets.TcpClient]::new($Rest[0], [int]$Rest[1])
        if ($Rest[3] -eq 'keepalive') {
            $client.Client.SetSocketOption('Socket', 'KeepAlive', $true)
            $bytes = [byte[]]::new(12)
            [BitConverter]::GetBytes([uint32]1).CopyTo($bytes, 0)
            [BitConverter]::GetBytes([uint32]3000).CopyTo($bytes, 4)
            [BitConverter]::GetBytes([uint32]1000).CopyTo($bytes, 8)
            [void]$client.Client.IOControl([System.Net.Sockets.IOControlCode]::KeepAliveValues, $bytes, $null)
        }
        "ENDPOINT pid=$PID connected"
        Start-Sleep -Seconds ([int]$Rest[2])
    }
    'tcp-state' {
        $owning = [int]$Rest[0]
        $rows = @(Get-NetTCPConnection -OwningProcess $owning -ErrorAction SilentlyContinue | Where-Object { $_.RemotePort -eq [int]$Rest[1] })
        "TCPSTATE pid=$owning count=$($rows.Count) states=$((($rows | ForEach-Object { $_.State }) -join ','))"
    }
    'cursor' {
        Add-Type -TypeDefinition 'using System.Runtime.InteropServices; public static class Cur { [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y); }'
        "CURSOR $([Cur]::SetCursorPos([int]$Rest[0], [int]$Rest[1]))"
    }
    'tcp-watch' {
        $port = [int]$Rest[0]
        foreach ($tick in 1..[int]$Rest[1]) {
            $rows = @(Get-NetTCPConnection -RemotePort $port -ErrorAction SilentlyContinue | Where-Object { $_.OwningProcess -ne 0 })
            "WATCH $(Get-Date -Format 'HH:mm:ss') count=$($rows.Count) $(($rows | ForEach-Object { "$($_.OwningProcess):$($_.State)" }) -join ',')"
            Start-Sleep -Seconds 1
        }
    }
    'buttons' {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class Btn {
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int left, top, right, bottom; }
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr FindWindow(string cls, string title);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr FindWindowEx(IntPtr parent, IntPtr after, string cls, string title);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr window, out RECT rect);
    public static string Center(IntPtr window) { RECT r; GetWindowRect(window, out r); return ((r.left + r.right) / 2) + " " + ((r.top + r.bottom) / 2); }
    public static string Corner(IntPtr window) { RECT r; GetWindowRect(window, out r); return (r.right - 14) + " " + (r.top + 14); }
}
'@
        $title = if ($Rest -contains 'title=helper') { 'Ostyr consent helper' } else { 'Ostyr consent' }
        $window = [Btn]::FindWindow([NullString]::Value, $title)
        if ($window -eq [IntPtr]::Zero) { 'BTN none'; break }
        $first = [Btn]::FindWindowEx($window, [IntPtr]::Zero, 'Button', [NullString]::Value)
        $second = [Btn]::FindWindowEx($window, $first, 'Button', [NullString]::Value)
        "BTN yes=$([Btn]::Center($first)) no=$([Btn]::Center($second)) close=$([Btn]::Corner($window))"
    }
    'msgexe' {
        $text = Get-Text $Rest[2]
        $output = & "$env:SystemRoot\System32\msg.exe" $Rest[0] "/TIME:$($Rest[1])" '/W' $text 2>&1
        "MSGEXE exit=$LASTEXITCODE output=$($output -join ' ')"
    }
    'rdp-connect' {
        cmdkey /generic:TERMSRV/127.0.0.2 /user:$($Rest[0]) /pass:$($Rest[1]) | Out-Null
        $rdp = Join-Path $Root 'loop.rdp'
        Set-Content -Path $rdp -Value @('full address:s:127.0.0.2', "username:s:$($Rest[0])", 'prompt for credentials:i:0', 'authentication level:i:0', 'desktopwidth:i:800', 'desktopheight:i:600')
        Start-Process -FilePath "$env:SystemRoot\System32\mstsc.exe" -ArgumentList $rdp
        "RDP started as $($Rest[0])"
    }
    'stop-pid' {
        Stop-Process -Id ([int]$Rest[0]) -Force
        "STOPPED $(Get-Date -Format 'HH:mm:ss.fff')"
    }
    'child-latency' {
        $child = Start-Process -FilePath 'powershell.exe' -ArgumentList '-NoProfile', '-Command', 'Start-Sleep -Seconds 120' -PassThru
        Start-Sleep -Seconds 3
        $start = Get-Date
        Stop-Process -Id $child.Id -Force
        $child.WaitForExit()
        "CHILD pid=$($child.Id) exit observed after $([int]((Get-Date) - $start).TotalMilliseconds) ms, exit code $($child.ExitCode)"
    }
    'toast' {
        [void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
        [void][Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]
        $xml = New-Object Windows.Data.Xml.Dom.XmlDocument
        $xml.LoadXml('<toast><visual><binding template="ToastGeneric"><text>Ostyr remote desktop</text><text>Session ended by the viewer</text></binding></visual></toast>')
        $aumid = switch ($Rest[0]) { 'powershell' { '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe' } default { 'Ostyr.RemoteDesktop.Probe' } }
        $notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($aumid)
        $notifier.Show([Windows.UI.Notifications.ToastNotification]::new($xml))
        "TOAST shown with aumid=$aumid setting=$($notifier.Setting)"
    }
    'tray' {
        Add-Type -AssemblyName System.Windows.Forms
        Add-Type -AssemblyName System.Drawing
        $icon = New-Object System.Windows.Forms.NotifyIcon
        $icon.Icon = [System.Drawing.SystemIcons]::Shield
        $icon.Text = 'Ostyr remote desktop active'
        $icon.Visible = $true
        $icon.ShowBalloonTip(5000, 'Ostyr remote desktop', 'A technician is connected', 'Warning')
        "TRAY visible pid=$PID"
        foreach ($tick in 1..([int]$Rest[0] * 10)) { [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 100 }
        $icon.Visible = $false
        $icon.Dispose()
        'TRAY ENDED'
    }
    'cleanup' {
        Get-ScheduledTask -TaskName 'rd-*' -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false
        'CLEANED'
    }
    default { "unknown verb $Verb" }
}
