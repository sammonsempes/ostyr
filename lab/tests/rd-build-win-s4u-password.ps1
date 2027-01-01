$ErrorActionPreference = 'Stop'
$secret = [Guid]::NewGuid().ToString('N') + 'aB1!'
Set-LocalUser rdbuild -Password (ConvertTo-SecureString $secret -AsPlainText -Force)
net user rdbuild /passwordreq:yes | Out-Null
$action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\rdro\task.ps1'
try {
    Register-ScheduledTask -TaskName rdbuild-pw -Action $action -User ($env:COMPUTERNAME + '\rdbuild') -Password $secret -RunLevel Limited -Force | Out-Null
    Export-ScheduledTask -TaskName rdbuild-pw | Out-File C:\probe\pw.xml
    Start-ScheduledTask -TaskName rdbuild-pw
    (0..60) | ForEach-Object { if ((Get-ScheduledTask rdbuild-pw).State -ne 'Ready') { Start-Sleep 2 } }
    'password-type last result ' + (Get-ScheduledTaskInfo rdbuild-pw).LastTaskResult | Out-File C:\probe\pw.txt
} catch {
    'password-type FAIL ' + $_.Exception.Message | Out-File C:\probe\pw.txt
}
