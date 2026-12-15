$ErrorActionPreference = 'Stop'
$result = 'C:\rdb\register.txt'
$secret = [Guid]::NewGuid().ToString('N') + 'aB1!'
$secure = ConvertTo-SecureString $secret -AsPlainText -Force
try {
    if (Get-LocalUser rdbuild -ErrorAction SilentlyContinue) {
        Set-LocalUser rdbuild -Password $secure
    } else {
        New-LocalUser rdbuild -Password $secure -PasswordNeverExpires | Out-Null
    }
    & "$env:SystemRoot\System32\net.exe" user rdbuild /passwordreq:yes | Out-Null
    $sid = (New-Object Security.Principal.NTAccount 'rdbuild').Translate([Security.Principal.SecurityIdentifier]).Value
    $inf = 'C:\rdb\rights.inf'
    & "$env:SystemRoot\System32\secedit.exe" /export /cfg $inf /areas USER_RIGHTS | Out-Null
    $rights = Get-Content $inf
    if (-not ($rights | Select-String -SimpleMatch "*$sid")) {
        $rights = $rights | ForEach-Object { if ($_ -like 'SeBatchLogonRight*') { "$_,*$sid" } else { $_ } }
        $rights | Set-Content $inf -Encoding Unicode
        & "$env:SystemRoot\System32\secedit.exe" /configure /db 'C:\rdb\rights.sdb' /cfg $inf /areas USER_RIGHTS | Out-Null
    }
    $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" `
        -Argument '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\rdctl\run.ps1'
    Register-ScheduledTask -TaskName rdbuild-run -Action $action -User ($env:COMPUTERNAME + '\rdbuild') -Password $secret -RunLevel Limited -Force | Out-Null
    'registered' | Out-File $result
} catch {
    'FAIL ' + $_.Exception.Message | Out-File $result
}
