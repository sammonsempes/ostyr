$ErrorActionPreference = 'Stop'
$action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\rdro\task.ps1'
$principal = New-ScheduledTaskPrincipal -UserId ($env:COMPUTERNAME + '\rdbuild') -LogonType S4U -RunLevel Limited
Register-ScheduledTask -TaskName rdbuild-s4u -Action $action -Principal $principal -Force | Out-Null
Export-ScheduledTask -TaskName rdbuild-s4u | Out-File C:\probe\s4u.xml
Start-ScheduledTask -TaskName rdbuild-s4u
(0..60) | ForEach-Object { if ((Get-ScheduledTask rdbuild-s4u).State -ne 'Ready') { Start-Sleep 2 } }
'last result ' + (Get-ScheduledTaskInfo rdbuild-s4u).LastTaskResult | Out-File C:\probe\s4u.txt
