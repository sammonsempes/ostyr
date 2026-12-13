$ErrorActionPreference = 'Continue'
$dir = 'C:\probe'
$svc = 'probesvc'
$log = "$dir\log.txt"
New-Item -ItemType Directory -Force $dir | Out-Null

$source = @'
using System;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.ServiceProcess;
using System.Threading;
public class Probe : ServiceBase {
#if V2
    const string Ver = "v2";
#else
    const string Ver = "v1";
#endif
    protected override void OnStart(string[] args) {
        string mode = File.ReadAllText(@"C:\probe\mode.txt").Trim();
        string hash;
        using (var sha = SHA256.Create()) {
            hash = BitConverter.ToString(sha.ComputeHash(File.ReadAllBytes(Assembly.GetExecutingAssembly().Location))).Replace("-", "").Substring(0, 16);
        }
        File.AppendAllText(@"C:\probe\log.txt", DateTime.Now.ToString("HH:mm:ss.fff") + " START pid=" + System.Diagnostics.Process.GetCurrentProcess().Id + " mode=" + mode + " ver=" + Ver + " sha256=" + hash + "\r\n");
        new Thread(() => {
            Thread.Sleep(2000);
            File.AppendAllText(@"C:\probe\log.txt", DateTime.Now.ToString("HH:mm:ss.fff") + " ACT " + mode + "\r\n");
            if (mode == "crash") { Environment.Exit(1); }
            if (mode == "exit0") { Environment.Exit(0); }
            if (mode == "specific") { ExitCode = 42; Stop(); }
            if (mode == "stopzero") { ExitCode = 0; Stop(); }
        }).Start();
    }
    public static void Main() { ServiceBase.Run(new Probe()); }
}
'@
Set-Content -Path "$dir\probe.cs" -Value $source
$csc = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'
& $csc /nologo /target:exe /out:"$dir\v1.exe" /reference:System.ServiceProcess.dll "$dir\probe.cs"
& $csc /nologo /target:exe /define:V2 /out:"$dir\v2.exe" /reference:System.ServiceProcess.dll "$dir\probe.cs"

$action = @'
@echo off
echo %time% ACTION user=%USERNAME% >> C:\probe\log.txt
whoami >> C:\probe\log.txt
for /f "tokens=*" %%a in ('sc query probesvc ^| find "STATE"') do echo %time% ACTION-STATE %%a >> C:\probe\log.txt
'@
Set-Content -Path "$dir\action.cmd" -Value $action -Encoding ASCII

function Reset-Service([string]$mode, [string]$actions, [int]$reset, [int]$flag) {
    & sc.exe stop $svc | Out-Null
    Start-Sleep 2
    Get-Process -Name probe -ErrorAction SilentlyContinue | Stop-Process -Force
    & sc.exe delete $svc | Out-Null
    Start-Sleep 2
    Remove-Item -Force "$dir\probe.exe", "$dir\previous.exe" -ErrorAction SilentlyContinue
    Copy-Item "$dir\v1.exe" "$dir\probe.exe"
    Set-Content -Path "$dir\mode.txt" -Value $mode
    Remove-Item -Force $log -ErrorAction SilentlyContinue
    & sc.exe create $svc binPath= "$dir\probe.exe" start= demand obj= LocalSystem | Out-Null
    & sc.exe failure $svc reset= $reset actions= $actions command= "cmd.exe /c C:\probe\action.cmd" | Out-Null
    & sc.exe failureflag $svc $flag | Out-Null
}

function Show-Case([string]$title, [int]$seconds) {
    Write-Output "=== $title"
    & sc.exe qfailure $svc
    & sc.exe qfailureflag $svc
    Start-Sleep $seconds
    Get-Content $log -ErrorAction SilentlyContinue
    & sc.exe query $svc | Select-String STATE
}

Write-Output "=== item 1 and 2: restart/5000/run/0/restart/5000, crash, reset 86400, flag 0"
Reset-Service 'crash' 'restart/5000/run/0/restart/5000' 86400 0
& sc.exe start $svc | Out-Null
Show-Case 'item1 phase A (first start, 40 s)' 40
Write-Output '--- manual start after the run action (third failure follows)'
& sc.exe start $svc | Out-Null
Show-Case 'item1 phase B (after manual start, 25 s)' 25
Write-Output '--- manual start again (fourth failure, repeat of last action?)'
& sc.exe start $svc | Out-Null
Show-Case 'item1 phase C (after second manual start, 25 s)' 25

$modes = @('crash', 'specific', 'stopzero', 'exit0')
foreach ($flag in 0, 1) {
    foreach ($mode in $modes) {
        Reset-Service $mode 'restart/2000/restart/2000/restart/2000' 86400 $flag
        & sc.exe start $svc | Out-Null
        Show-Case "item3 mode=$mode failureflag=$flag (18 s)" 18
    }
}

Write-Output "=== item 5: reset period 5 s with restart delay 8 s: does the count return to the first action"
Reset-Service 'crash' 'restart/8000/run/0/restart/8000' 5 0
& sc.exe start $svc | Out-Null
Show-Case 'item5 reset=5 (45 s)' 45

Write-Output "=== item 4: rename a running image and restart"
Reset-Service 'run' 'restart/3000/restart/3000/restart/3000' 86400 0
& sc.exe start $svc | Out-Null
Start-Sleep 4
Write-Output "--- rename while running"
Rename-Item "$dir\probe.exe" 'previous.exe'
Copy-Item "$dir\v2.exe" "$dir\probe.exe"
Get-ChildItem $dir\*.exe | Format-Table Name, Length
Get-FileHash "$dir\probe.exe", "$dir\previous.exe" -Algorithm SHA256 | Format-Table Hash, Path
Get-Process -Name probe, previous -ErrorAction SilentlyContinue | Format-Table Id, Path
Get-Process -Name probe -ErrorAction SilentlyContinue | Stop-Process -Force
Show-Case 'item4 after killing the old process (20 s)' 20
& sc.exe qc $svc

& sc.exe stop $svc | Out-Null
Get-Process -Name probe, previous -ErrorAction SilentlyContinue | Stop-Process -Force
& sc.exe delete $svc | Out-Null
