param([string]$Side, [string]$Action)
$env:Path = "$env:SystemRoot\System32;$env:SystemRoot"
$name = 'ostyr-ipsec-proof'
if ($Action -eq 'remove') {
    Get-NetIPsecRule -DisplayName $name -ErrorAction SilentlyContinue | Remove-NetIPsecRule
    Get-NetIPsecPhase1AuthSet -DisplayName $name -ErrorAction SilentlyContinue | Remove-NetIPsecPhase1AuthSet
    Get-NetIPsecQuickModeCryptoSet -DisplayName $name -ErrorAction SilentlyContinue | Remove-NetIPsecQuickModeCryptoSet
    'removed'
} else {
    $auth = New-NetIPsecPhase1AuthSet -DisplayName $name -Proposal (New-NetIPsecAuthProposal -Machine -Kerberos)
    $crypto = New-NetIPsecQuickModeCryptoSet -DisplayName $name -Proposal (New-NetIPsecQuickModeCryptoProposal -Encapsulation ESP -Encryption AES128 -ESPHash SHA1)
    if ($Side -eq 'dc') {
        New-NetIPsecRule -DisplayName $name -InboundSecurity Require -OutboundSecurity Require -Protocol TCP -LocalPort 8450 -Phase1AuthSet $auth.Name -QuickModeCryptoSet $crypto.Name | Out-Null
    } else {
        New-NetIPsecRule -DisplayName $name -InboundSecurity Require -OutboundSecurity Require -Protocol TCP -RemotePort 8450 -Phase1AuthSet $auth.Name -QuickModeCryptoSet $crypto.Name | Out-Null
    }
    'created'
}
