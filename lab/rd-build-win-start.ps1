$ErrorActionPreference = 'Stop'
$result = 'C:\rdb\start.txt'
try {
    Start-ScheduledTask -TaskName rdbuild-run
    'started' | Out-File $result
} catch {
    'FAIL ' + $_.Exception.Message | Out-File $result
}
