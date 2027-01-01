param([string]$Ws, [int]$Port, [int]$LocalPort, [int]$Seconds, [string]$Tag)
$env:Path = "$env:SystemRoot\System32;$env:SystemRoot"
$log = "C:\proof\dc-client-$Tag.txt"
function Say($text) { Add-Content -Path $log -Value "$(Get-Date -Format o) $text" }
try {
    $local = New-Object Net.IPEndPoint([Net.IPAddress]::Any, $LocalPort)
    $client = New-Object Net.Sockets.TcpClient($local)
    $client.Connect($Ws, $Port)
    Say "connected from $LocalPort"
    $stream = $client.GetStream()
    $steps = [int]($Seconds / 5)
    foreach ($n in 1..$steps) {
        try { $bytes = [Text.Encoding]::ASCII.GetBytes("x$n"); $stream.Write($bytes, 0, $bytes.Length); Say "sent x$n" } catch { Say "send x$n failed $($_.Exception.Message)" }
        Start-Sleep -Seconds 5
    }
    $client.Close()
} catch { Say "client failed $($_.Exception.Message)" }
Say "done"
