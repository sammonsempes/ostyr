param(
    [string]$Stage = '',
    [string]$Enrol = '',
    [string]$BundleDigest = '',
    [string]$StageDigest = '',
    [switch]$Uninstall,
    [string]$ReleaseKeys = '',
    [string]$ReleaseKeysDigest = '',
    [switch]$ReplaceKeys
)
$env:Path = 'C:\Windows\System32;C:\Windows'
$env:PSModulePath = 'C:\Windows\System32\WindowsPowerShell\v1.0\Modules'
$null = $ExecutionContext.SessionState.Path.SetLocation('C:\Windows\System32')
Microsoft.PowerShell.Core\Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'

# Usage: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File <path>\install.ps1
#        -Stage <dir> -Enrol <dir> -BundleDigest <64 hex> -StageDigest <64 hex> [-ReleaseKeys <file> -ReleaseKeysDigest <64 hex>]
#        (elevated; the install path, W14A2; W13C2: the two options also install the owner's public release keys, see README.md)
#        ... install.ps1 -Uninstall      (elevated; W14A3: stops and deletes the service, removes the program and data directories)
#        ... install.ps1 -ReplaceKeys -Enrol <dir> -BundleDigest <64 hex>      (elevated; R02K1A: a newer command-keys.yaml for the installed agent)
# A rerun of the install is refused up front (the binary answers AlreadyInstalled): the recovery of every failed or finished install is -Uninstall.
# The first statements above only assign and call methods: no command name is resolved before PATH, PSModulePath and the location are fixed.
# Every cmdlet below is module-qualified; every native call checks $LASTEXITCODE. Key bytes only pass through .NET calls: never a cmdlet parameter,
# a pipeline or an argument vector. Paths printed come from constants. The script, its directory and every ancestor must be writable by SYSTEM and
# Administrators only.

$SYSTEM_SID = 'S-1-5-18'
$ADMINISTRATORS_SID = 'S-1-5-32-544'
$TRUSTED_INSTALLER_SID = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
$TRUSTED_SIDS = @($SYSTEM_SID, $ADMINISTRATORS_SID, $TRUSTED_INSTALLER_SID)
$OWN_WRITE_MASK = 0x10000000 -bor 0x40000000 -bor 0x80000 -bor 0x40000 -bor 0x10000 -bor 0x100 -bor 0x40 -bor 0x10 -bor 0x4 -bor 0x2
$ANCESTOR_WRITE_MASK = 0x10000000 -bor 0x80000 -bor 0x40000 -bor 0x10000 -bor 0x40
$INHERIT_ONLY = 2
$FILE_SDDL = 'O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)'
$FILE_READBACK = 'O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)'
$SWAPPED_READBACK = 'O:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)'
$DIRECTORY_SDDL = 'O:BAG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
$DIRECTORY_READBACK = 'O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'
$INHERITED_READBACK_SYSTEM = 'O:SYD:(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)'
$INHERITED_READBACK_ADMINISTRATORS = 'O:BAD:(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)'
$PROGRAM_DIRECTORY = 'C:\Program Files\Ostyr'
$PROGRAM_PATH = 'C:\Program Files\Ostyr\ostyr-agent-windows.exe'
$DATA_DIRECTORY = 'C:\ProgramData\Ostyr'
$STATE_DIRECTORY = 'C:\ProgramData\Ostyr\state'
$SPOOL_DIRECTORY = 'C:\ProgramData\Ostyr\spool'
$SPOOL_FILE = 'C:\ProgramData\Ostyr\spool\spool'
$RELEASE_KEYS_PATH = 'C:\ProgramData\Ostyr\state\release-keys.yaml'
$RELEASE_KEYS_COPY_NAME = 'release-keys.yaml'
$RELEASE_KEYS_LABEL = 'the release keys file'
$RELEASE_KEYS_LINE = 'release keys installed'
$KEYS_PATH = 'C:\ProgramData\Ostyr\state\command-keys.yaml'
$KEYS_LOCK_PATH = 'C:\ProgramData\Ostyr\state\command-keys.lock'
$KEYS_PREVIOUS_PATH = 'C:\ProgramData\Ostyr\state\command-keys.previous'
$KEYS_PREVIOUS_NAME = 'command-keys.previous'
$KEYS_NEW_PATH = 'C:\ProgramData\Ostyr\state\command-keys.new'
$KEYS_NEW_NAME = 'command-keys.new'
$AGENT_YAML_PATH = 'C:\ProgramData\Ostyr\state\agent.yaml'
$CHANNEL_AUDIT_PATH = 'C:\ProgramData\Ostyr\state\channel-audit.log'
$AGENT_LOG_PATH = 'C:\ProgramData\Ostyr\state\agent.log'
$UPDATE_PENDING_PATH = 'C:\ProgramData\Ostyr\state\update\pending'
$PROGRAM_RECOVERY = "Microsoft.PowerShell.Management\Rename-Item -LiteralPath 'C:\Program Files\Ostyr' -NewName 'Ostyr.leftover'"
$DATA_RECOVERY = "Microsoft.PowerShell.Management\Rename-Item -LiteralPath 'C:\ProgramData\Ostyr' -NewName 'Ostyr.leftover'"
$PROGRAM_RECOVERY_SECOND = "Microsoft.PowerShell.Management\Rename-Item -LiteralPath 'C:\Program Files\Ostyr' -NewName 'Ostyr.leftover2'"
$DATA_RECOVERY_SECOND = "Microsoft.PowerShell.Management\Rename-Item -LiteralPath 'C:\ProgramData\Ostyr' -NewName 'Ostyr.leftover2'"
$PROGRAM_LEFTOVER = 'C:\Program Files\Ostyr.leftover'
$PROGRAM_LEFTOVER_SECOND = 'C:\Program Files\Ostyr.leftover2'
$DATA_LEFTOVER = 'C:\ProgramData\Ostyr.leftover'
$DATA_LEFTOVER_SECOND = 'C:\ProgramData\Ostyr.leftover2'
$SC_PATH = 'C:\Windows\System32\sc.exe'
$SERVICE_NAME = 'OstyrAgent'
$WEVTUTIL_PATH = 'C:\Windows\System32\wevtutil.exe'
$FSUTIL_PATH = 'C:\Windows\System32\fsutil.exe'
$TAG_RE = '\A\s*[^\n]*\b0x([0-9a-fA-F]{8})\s*(\n|\z)'
$LINK_TAG_BIT = 0x20000000
$DATA_PARENT = 'C:\ProgramData'
$DEFENDER_LOG = 'Microsoft-Windows-Windows Defender/Operational'
$DEFENDER_LOG_BYTES = 67108864
$EXE_NAME = 'ostyr-agent-windows.exe'
$SUMS_NAME = 'SHA256SUMS'
$BUNDLE_NAMES = @('agent.crt', 'agent.key', 'platform-ca.pem', 'enrol.yaml', 'command-keys.yaml')
$KEYS_NAME = 'command-keys.yaml'
$KEY_IDS = @('routine-1', 'update-1', 'policy-1', 'scan-1', 'deploy-1', 'shell-1')
$KEY_CLASSES = @('routine', 'sensitive', 'sensitive', 'sensitive', 'sensitive', 'sensitive')
$KEY_ACTIONS = @('[ping, collect_status]', '[update]', '[change_policy]', '[av_scan]', '[deploy_package]', '[open_shell]')
$KEY_LINES = 6
$KEYS_LINE_COUNTS = @(19, 37)
$LEGACY_KEYS_LINE_COUNT = 7
$KEYS_ALLOWED_CHARACTERS = "abcdefghijklmnopqrstuvwxyz0123456789_ :,`n[]-"
$KEYS_PUBLIC_KEY_RE = '\A    public_key: [0-9a-f]{64}\z'
$KEYS_NOT_BEFORE_RE = '\A    not_before: ([1-9][0-9]{0,18})\z'
$KEYS_NOT_AFTER_RE = '\A    not_after: ([1-9][0-9]{0,18})\z'
$MAX_EXECUTABLE_BYTES = 67108864
$MAX_SUMS_BYTES = 4096
$MAX_ENROL_BYTES = 1024
$MAX_KEYS_BYTES = 2048
$MAX_PEM_BYTES = 65536
$MAX_AGENT_YAML_BYTES = 65536
$AUDIT_TAIL_BYTES = 1048576
$MAX_RELEASE_KEYS_BYTES = 16384
$MAX_DNS_BYTES = 253
$MAX_OCTET = 255
$MAX_PORT = 65535
$CHUNK_BYTES = 65536
$AGENT_YAML_LINES = 13
$START_ATTEMPTS = 30
$START_DELAY_MILLIS = 1000
$STOP_ATTEMPTS = 300
$STOP_DELAY_MILLIS = 2000
$DELETE_ATTEMPTS = 30
$DELETE_DELAY_MILLIS = 1000
$MAX_TREE_ENTRIES = 100000
$SWAP_ATTEMPTS = 10
$SWAP_DELAY_MILLIS = 500
$AUDIT_ATTEMPTS = 60
$AUDIT_DELAY_MILLIS = 2000
$START_KEYS_ATTEMPTS = 10
$START_KEYS_DELAY_MILLIS = 1000
$SHARING_VIOLATION = 0x80070020
$UNABLE_TO_REMOVE = 0x80070497
$HEX_RE = '\A[0-9a-f]{64}\z'
$PATH_RE = '\A[A-Za-z]:\\[A-Za-z0-9 _.()+,;=@~\\-]+\z'
$SUMS_RE = '\A([0-9a-f]{64})  ostyr-agent-windows\.exe\n\z'
$INSTALL_LINE_RE = '\Ainstalled C:\\Program Files\\Ostyr\\ostyr-agent-windows\.exe \((created|reused)\) sha256 ([0-9a-f]{64})\z'
$IPV4_PORT_RE = '\A(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2}):([1-9][0-9]{0,4})\z'
$DNS_RE = '\A[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\z'
$NUMERIC_TAIL_RE = '(\A|\.)[0-9]+\z'
$NAME_RE = '\A[A-Za-z0-9][A-Za-z0-9_-]{0,63}\z'
$LOG_SIZE_RE = '<maxSize>([0-9]{1,19})</maxSize>'
$REPLACE_PARAMETERS = @('ReplaceKeys', 'Enrol', 'BundleDigest')
$NO_KEYS_TEXT = "keys: []`n"
$KEYS_RECORD_RE = '"file_sha256":"([0-9a-f]{64})".*"result":"(applied|refused)"'
$KEYS_REFUSED_RE = '(agent run failed|configuration reload refused)[^\n]*command-keys\.yaml'
$OLD_KEYS_LINE = 'the old keys are in place again and are still obeyed'
$SAME_COMMAND_LINE = 'run the same command again'
$NOT_CONNECTED_LINE = 'this does not say that the PC is connected'
$ENROL_KEYS = @('server', 'server_name', 'tenant', 'agent_id')

$RELEASE_KEYS_GIVEN = $PSBoundParameters.ContainsKey('ReleaseKeys')
$RELEASE_KEYS_DIGEST_GIVEN = $PSBoundParameters.ContainsKey('ReleaseKeysDigest')
$REPLACE_KEYS_GIVEN = $PSBoundParameters.ContainsKey('ReplaceKeys')
$GIVEN_PARAMETERS = @($PSBoundParameters.Keys)
$script:Success = $false
$script:StagingDirectory = ''
$script:Placed = [System.Collections.ArrayList]::new()
$script:Content = @{}
$script:Parsed = @{}


function Stop-Install([string]$Message) {
    throw [System.InvalidOperationException]::new($Message)
}


function Write-Line([string]$Text) {
    [Console]::Out.WriteLine($Text)
}


function Get-HexDigest([byte[]]$Bytes) {
    $hasher = [System.Security.Cryptography.SHA256]::Create()
    try {
        [BitConverter]::ToString($hasher.ComputeHash($Bytes)).Replace('-', '').ToLowerInvariant()
    } finally {
        $hasher.Dispose()
    }
}


function Assert-Elevated {
    $principal = [System.Security.Principal.WindowsPrincipal]::new([System.Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Stop-Install 'not elevated: run from an elevated PowerShell, nothing was changed'
    }
}


function Assert-Argument([string]$Value, [string]$Name, [string]$Pattern) {
    if ($Value -cnotmatch $Pattern) {
        Stop-Install "the $Name argument is missing or malformed, nothing was changed"
    }
}


function Assert-PlainDirectory([string]$Path, [string]$Name) {
    if (-not [System.IO.Directory]::Exists($Path)) {
        Stop-Install "the $Name directory does not exist, nothing was changed"
    }
    if (([System.IO.File]::GetAttributes($Path) -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Stop-Install "the $Name directory is a reparse point, nothing was changed"
    }
}


function Assert-WritableByTrustedOnly([string]$Path, [bool]$IsDirectory, [int]$Mask, [string]$Name) {
    if ($IsDirectory) {
        $security = [System.IO.Directory]::GetAccessControl($Path)
    } else {
        $security = [System.IO.File]::GetAccessControl($Path)
    }
    $owner = $security.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
    if ($TRUSTED_SIDS -cnotcontains $owner) {
        Stop-Install "$Name is owned by a principal outside SYSTEM and Administrators, nothing was changed"
    }
    foreach ($rule in $security.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
        $inheritOnly = $IsDirectory -and (([int]$rule.PropagationFlags -band $INHERIT_ONLY) -ne 0)
        if ($rule.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow -and -not $inheritOnly -and
            $TRUSTED_SIDS -cnotcontains $rule.IdentityReference.Value -and ([int]$rule.FileSystemRights -band $Mask) -ne 0) {
            Stop-Install "$Name grants write access to a principal outside SYSTEM and Administrators, nothing was changed"
        }
    }
}


function Assert-NotReparsePoint([string]$Path, [string]$Name) {
    if (([System.IO.File]::GetAttributes($Path) -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Stop-Install "$Name is a reparse point (a link or junction: access lists are read through it), nothing was changed"
    }
}


function Assert-AncestorNotLink([string]$Path, [string]$Name) {
    if (([System.IO.File]::GetAttributes($Path) -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        $text = (Invoke-Native 'fsutil.exe reparsepoint query' $FSUTIL_PATH @('reparsepoint', 'query', $Path)) -join "`n"
        if (-not ($text -cmatch $TAG_RE)) {
            Stop-Install "$Name carries a mark that fsutil.exe does not name, nothing was changed"
        }
        if (([Convert]::ToUInt32($Matches[1], 16) -band $LINK_TAG_BIT) -ne 0) {
            Stop-Install "$Name is a link, a junction or a mounted volume, nothing was changed"
        }
    }
}


function Assert-OwnLocation {
    $directory = [System.IO.Path]::GetFullPath($PSScriptRoot)
    Assert-NotReparsePoint $PSCommandPath 'the script file'
    Assert-NotReparsePoint $directory 'the script directory'
    Assert-WritableByTrustedOnly $PSCommandPath $false $OWN_WRITE_MASK 'the script file'
    Assert-WritableByTrustedOnly $directory $true $OWN_WRITE_MASK 'the script directory'
    $ancestor = [System.IO.Path]::GetDirectoryName($directory)
    while ($null -ne $ancestor) {
        Assert-AncestorNotLink $ancestor 'an ancestor of the script directory'
        Assert-WritableByTrustedOnly $ancestor $true $ANCESTOR_WRITE_MASK 'an ancestor of the script directory'
        $ancestor = [System.IO.Path]::GetDirectoryName($ancestor)
    }
}


function Read-Capped([string]$Path, [int64]$Cap, [string]$Name = 'an input file') {
    if (([System.IO.File]::GetAttributes($Path) -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Stop-Install "$Name is a reparse point, nothing was changed"
    }
    $reader = [System.IO.FileStream]::new($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
    try {
        $memory = [System.IO.MemoryStream]::new()
        $buffer = [byte[]]::new($CHUNK_BYTES)
        $count = $reader.Read($buffer, 0, $buffer.Length)
        while ($count -gt 0) {
            $memory.Write($buffer, 0, $count)
            if ($memory.Length -gt $Cap) {
                Stop-Install "$Name is larger than $Cap bytes, nothing was changed"
            }
            $count = $reader.Read($buffer, 0, $buffer.Length)
        }
        , $memory.ToArray()
    } finally {
        $reader.Dispose()
    }
}


function Assert-ExactEntries([string]$Directory, [string[]]$Names, [string]$Label) {
    $entries = [System.IO.Directory]::GetFileSystemEntries($Directory)
    $matching = 0
    foreach ($entry in $entries) {
        if ($Names -ccontains [System.IO.Path]::GetFileName($entry)) {
            $matching = $matching + 1
        }
    }
    if ($entries.Length -ne $Names.Length -or $matching -ne $Names.Length) {
        Stop-Install "the $Label directory does not hold exactly its expected files, nothing was changed"
    }
}


function Read-Stage {
    Assert-PlainDirectory $Stage 'stage'
    Assert-ExactEntries $Stage @($EXE_NAME, $SUMS_NAME) 'stage'
    $sums = Read-Capped ([System.IO.Path]::Combine($Stage, $SUMS_NAME)) $MAX_SUMS_BYTES
    if ((Get-HexDigest $sums) -cne $StageDigest) {
        Stop-Install 'SHA256SUMS does not match the -StageDigest given, nothing was changed'
    }
    $text = [System.Text.Encoding]::ASCII.GetString($sums)
    if (-not ($text -cmatch $SUMS_RE)) {
        Stop-Install 'SHA256SUMS does not hold exactly one line for the agent, nothing was changed'
    }
    $script:Parsed['exe_digest'] = $Matches[1]
    $script:Content['sums'] = $sums
    $exe = Read-Capped ([System.IO.Path]::Combine($Stage, $EXE_NAME)) $MAX_EXECUTABLE_BYTES
    if ($exe.Length -lt 2 -or $exe[0] -ne 0x4d -or $exe[1] -ne 0x5a) {
        Stop-Install 'the staged program is not a Windows executable, nothing was changed'
    }
    $script:Content['exe'] = $exe
}


function Test-Server([string]$Value) {
    $good = $Value -cmatch $IPV4_PORT_RE
    if ($good) {
        $octets = @([int]$Matches[1], [int]$Matches[2], [int]$Matches[3], [int]$Matches[4])
        $port = [int]$Matches[5]
        $host4 = $octets -join '.'
        $good = $octets[0] -le $MAX_OCTET -and $octets[1] -le $MAX_OCTET -and $octets[2] -le $MAX_OCTET -and $octets[3] -le $MAX_OCTET
        $good = $good -and $port -le $MAX_PORT -and $host4 -cne '0.0.0.0' -and $host4 -cne '255.255.255.255'
    }
    $good
}


function Test-ServerName([string]$Value) {
    $Value.Length -le $MAX_DNS_BYTES -and $Value -cmatch $DNS_RE -and $Value -cnotmatch $NUMERIC_TAIL_RE
}


function Test-Tenant([string]$Value) {
    $Value -cmatch $NAME_RE -and @('all', 'platform') -cnotcontains $Value.ToLowerInvariant()
}


function Test-NumberBelow([string]$First, [string]$Second) {
    $First.Length -lt $Second.Length -or ($First.Length -eq $Second.Length -and [string]::CompareOrdinal($First, $Second) -lt 0)
}


function Assert-KeysLine([bool]$Good, [int]$Index, [string]$Expected) {
    if (-not $Good) {
        Stop-Install "$KEYS_NAME line $($Index + 1) is not $Expected, nothing was changed"
    }
}


function Get-KeyCount([string[]]$Lines) {
    [int](($Lines.Length - 2) / $KEY_LINES)
}


function Assert-BundleKeys([byte[]]$Bytes) {
    foreach ($byte in $Bytes) {
        if ($KEYS_ALLOWED_CHARACTERS.IndexOf([char]$byte) -lt 0) {
            Stop-Install "$KEYS_NAME holds a byte outside the allowed set, nothing was changed"
        }
    }
    $lines = [System.Text.Encoding]::ASCII.GetString($Bytes).Split([char]0x0a)
    $lineFeeds = $lines.Length - 1
    if ($lineFeeds -eq $LEGACY_KEYS_LINE_COUNT) {
        Stop-Install "$KEYS_NAME holds the routine key only: rerun init.sh on the compose host and reissue the bundle, nothing was changed"
    }
    if ($KEYS_LINE_COUNTS -notcontains $lineFeeds -or $lines[$lineFeeds].Length -ne 0) {
        Stop-Install "$KEYS_NAME is not exactly $($KEYS_LINE_COUNTS -join ' or ') LF-terminated lines, nothing was changed"
    }
    Assert-KeysLine ($lines[0] -ceq 'keys:') 0 'keys:'
    $publicKeys = @()
    foreach ($index in 0..((Get-KeyCount $lines) - 1)) {
        $id = $KEY_IDS[$index]
        $base = 1 + $index * $KEY_LINES
        Assert-KeysLine ($lines[$base] -ceq "  - id: $id") $base "the id $id"
        Assert-KeysLine ($lines[$base + 1] -ceq "    class: $($KEY_CLASSES[$index])") ($base + 1) "the class $($KEY_CLASSES[$index])"
        Assert-KeysLine ($lines[$base + 2] -cmatch $KEYS_PUBLIC_KEY_RE) ($base + 2) 'a 64 hex digit public_key'
        if ($publicKeys -ccontains $lines[$base + 2]) {
            Stop-Install "$KEYS_NAME names one public key twice, nothing was changed"
        }
        $publicKeys += $lines[$base + 2]
        Assert-KeysLine ($lines[$base + 3] -cmatch $KEYS_NOT_BEFORE_RE) ($base + 3) 'a not_before'
        $notBefore = $lines[$base + 3].Substring('    not_before: '.Length)
        Assert-KeysLine ($lines[$base + 4] -cmatch $KEYS_NOT_AFTER_RE) ($base + 4) 'a not_after'
        $notAfter = $lines[$base + 4].Substring('    not_after: '.Length)
        Assert-KeysLine ($lines[$base + 5] -ceq "    actions: $($KEY_ACTIONS[$index])") ($base + 5) "the scope $($KEY_ACTIONS[$index])"
        if (-not (Test-NumberBelow $notBefore $notAfter)) {
            Stop-Install "$KEYS_NAME not_before is not before not_after for $id, nothing was changed"
        }
    }
}


function Read-Bundle {
    Assert-PlainDirectory $Enrol 'enrolment'
    $names = $BUNDLE_NAMES
    if (-not (Test-PathTaken ([System.IO.Path]::Combine($Enrol, $KEYS_NAME)))) {
        $names = @($BUNDLE_NAMES -cne $KEYS_NAME)
    }
    Assert-ExactEntries $Enrol $names 'enrolment'
    $manifest = ''
    foreach ($name in $names) {
        $cap = $MAX_PEM_BYTES
        if ($name -ceq 'enrol.yaml') {
            $cap = $MAX_ENROL_BYTES
        } elseif ($name -ceq $KEYS_NAME) {
            $cap = $MAX_KEYS_BYTES
        }
        $bytes = Read-Capped ([System.IO.Path]::Combine($Enrol, $name)) $cap
        $script:Content[$name] = $bytes
        $manifest += (Get-HexDigest $bytes) + '  ' + $name + "`n"
    }
    $manifestDigest = Get-HexDigest ([System.Text.Encoding]::ASCII.GetBytes($manifest))
    if ($manifestDigest -cne $BundleDigest) {
        Stop-Install 'the enrolment bundle does not match the -BundleDigest given, nothing was changed'
    }
    if ($script:Content.ContainsKey($KEYS_NAME)) {
        Assert-BundleKeys $script:Content[$KEYS_NAME]
    }
    $enrolBytes = $script:Content['enrol.yaml']
    foreach ($byte in $enrolBytes) {
        if (($byte -lt 0x20 -or $byte -gt 0x7e) -and $byte -ne 0x0a) {
            Stop-Install 'enrol.yaml holds a byte that is not printable ASCII or LF, nothing was changed'
        }
    }
    $text = [System.Text.Encoding]::ASCII.GetString($enrolBytes)
    $lines = $text.Split([char]0x0a)
    if ($lines.Length -ne 5 -or $lines[4].Length -ne 0) {
        Stop-Install 'enrol.yaml is not exactly 4 LF-terminated lines, nothing was changed'
    }
    foreach ($index in 0..3) {
        $prefix = $ENROL_KEYS[$index] + ': '
        if (-not $lines[$index].StartsWith($prefix, [System.StringComparison]::Ordinal)) {
            Stop-Install ('enrol.yaml line ' + ($index + 1) + ' is not ' + $ENROL_KEYS[$index] + ': <value>, nothing was changed')
        }
        $script:Parsed[$ENROL_KEYS[$index]] = $lines[$index].Substring($prefix.Length)
    }
    if (-not (Test-Server $script:Parsed['server'])) {
        Stop-Install 'enrol.yaml server is not <IPv4>:<port>, nothing was changed'
    }
    if (-not (Test-ServerName $script:Parsed['server_name'])) {
        Stop-Install 'enrol.yaml server_name is not a DNS name, nothing was changed'
    }
    if (-not (Test-Tenant $script:Parsed['tenant'])) {
        Stop-Install 'enrol.yaml tenant is not a tenant name, nothing was changed'
    }
    if ($script:Parsed['agent_id'] -cnotmatch $NAME_RE) {
        Stop-Install 'enrol.yaml agent_id is not an agent id, nothing was changed'
    }
}


function Assert-ReleaseKeysArguments {
    if ($RELEASE_KEYS_GIVEN -ne $RELEASE_KEYS_DIGEST_GIVEN) {
        Stop-Install '-ReleaseKeys and -ReleaseKeysDigest go together, nothing was changed'
    }
    if ($RELEASE_KEYS_GIVEN) {
        if ($ReleaseKeysDigest -cnotmatch $HEX_RE) {
            Stop-Install 'the release keys digest is not 64 lowercase hex digits, nothing was changed'
        }
        Assert-Argument $ReleaseKeys '-ReleaseKeys' $PATH_RE
        if ([System.IO.Path]::GetFullPath($ReleaseKeys) -cne $ReleaseKeys) {
            Stop-Install 'the -ReleaseKeys path is not in its normal absolute form, nothing was changed'
        }
    }
}


function Read-ReleaseKeys {
    if (-not [System.IO.File]::Exists($ReleaseKeys)) {
        Stop-Install "$RELEASE_KEYS_LABEL is not a regular file, nothing was changed"
    }
    $directory = [System.IO.Path]::GetDirectoryName($ReleaseKeys)
    Assert-NotReparsePoint $ReleaseKeys $RELEASE_KEYS_LABEL
    Assert-NotReparsePoint $directory 'the release keys directory'
    Assert-RootAncestors $directory 'release keys directory'
    Assert-WritableByTrustedOnly $directory $true $OWN_WRITE_MASK 'the release keys directory'
    Assert-WritableByTrustedOnly $ReleaseKeys $false $OWN_WRITE_MASK $RELEASE_KEYS_LABEL
    $bytes = Read-Capped $ReleaseKeys $MAX_RELEASE_KEYS_BYTES $RELEASE_KEYS_LABEL
    if ((Get-HexDigest $bytes) -cne $ReleaseKeysDigest) {
        Stop-Install "$RELEASE_KEYS_LABEL does not match the digest given, nothing was changed"
    }
    $script:Content[$RELEASE_KEYS_COPY_NAME] = $bytes
}


function Build-Rendered {
    $state = $STATE_DIRECTORY
    $parsed = $script:Parsed
    $lines = @(
        "server: '$($parsed['server'])'",
        "server_name: '$($parsed['server_name'])'",
        "certificate: '$state\agent.crt'",
        "key: '$state\agent.key'",
        "platform_ca: '$state\platform-ca.pem'",
        "tenant: '$($parsed['tenant'])'",
        "agent_id: '$($parsed['agent_id'])'",
        "keys_file: '$state\command-keys.yaml'",
        "state_file: '$state\command.state'",
        "audit_file: '$state\channel-audit.log'",
        "spool_file: '$SPOOL_FILE'",
        "sequence_file: '$state\spool.sequence'",
        "executed_file: '$state\executed.log'"
    )
    if ($lines.Count -ne $AGENT_YAML_LINES) {
        Stop-Install 'the rendered agent.yaml does not hold one line per setting, nothing was changed'
    }
    $script:Content['agent.yaml'] = [System.Text.Encoding]::ASCII.GetBytes(($lines -join "`n") + "`n")
    $script:Content['settings.yaml'] = [System.Text.Encoding]::ASCII.GetBytes("audit_file: audit-log`n")
    if (-not $script:Content.ContainsKey($KEYS_NAME)) {
        $script:Content[$KEYS_NAME] = [System.Text.Encoding]::ASCII.GetBytes("keys: []`n")
    }
}


function Get-Readback([string]$Path, [bool]$IsDirectory) {
    if ($IsDirectory) {
        $security = [System.IO.Directory]::GetAccessControl($Path)
    } else {
        $security = [System.IO.File]::GetAccessControl($Path)
    }
    $security.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Owner -bor [System.Security.AccessControl.AccessControlSections]::Access)
}


function Assert-ProtectedDirectory([string]$Path, [string]$Name) {
    Assert-PlainDirectory $Path $Name
    if ((Get-Readback $Path $true) -cne $DIRECTORY_READBACK) {
        Stop-Install "the $Name directory does not carry the protected descriptor of the installer, installation stopped"
    }
}


function Test-PathTaken([string]$Path) {
    $taken = $true
    try {
        $null = [System.IO.File]::GetAttributes($Path)
    } catch [System.IO.FileNotFoundException], [System.IO.DirectoryNotFoundException] {
        $taken = $false
    }
    $taken
}


function New-ProtectedFile([string]$Directory, [string]$Name, [string]$ContentKey) {
    $path = [System.IO.Path]::Combine($Directory, $Name)
    if (Test-PathTaken $path) {
        Stop-Install "a file named $Name already exists (a link included), nothing was written to it"
    }
    $security = [System.Security.AccessControl.FileSecurity]::new()
    $security.SetSecurityDescriptorSddlForm($FILE_SDDL)
    $rights = [System.Security.AccessControl.FileSystemRights]'WriteData, ReadData, ReadAttributes, ReadPermissions, Synchronize'
    $stream = $null
    try {
        $stream = [System.IO.FileStream]::new($path, [System.IO.FileMode]::CreateNew, $rights, [System.IO.FileShare]::None, $CHUNK_BYTES,
            [System.IO.FileOptions]::None, $security)
        $null = $script:Placed.Add($path)
        $handleSddl = $stream.GetAccessControl().GetSecurityDescriptorSddlForm(
            [System.Security.AccessControl.AccessControlSections]::Owner -bor [System.Security.AccessControl.AccessControlSections]::Access)
        if ($handleSddl -cne $FILE_READBACK) {
            Stop-Install "a placed file ($Name) was created with another descriptor, nothing was written to it"
        }
        $stream.Write($script:Content[$ContentKey], 0, $script:Content[$ContentKey].Length)
        $stream.Flush($true)
    } finally {
        if ($null -ne $stream) {
            $stream.Dispose()
        }
    }
    if ((Get-Readback $path $false) -cne $FILE_READBACK) {
        Stop-Install "a placed file ($Name) does not carry the protected descriptor, installation stopped"
    }
    if (([System.IO.File]::GetAttributes($path) -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Stop-Install "a placed file ($Name) is a reparse point, installation stopped"
    }
}


function Copy-StageToProtectedDirectory {
    $security = [System.Security.AccessControl.DirectorySecurity]::new()
    $security.SetSecurityDescriptorSddlForm($DIRECTORY_SDDL)
    $path = [System.IO.Path]::Combine([System.IO.Path]::GetFullPath($PSScriptRoot), '.ostyr-install-' + [guid]::NewGuid().ToString('N'))
    if ([System.IO.Directory]::Exists($path) -or [System.IO.File]::Exists($path)) {
        Stop-Install 'the staging name is taken, nothing was changed'
    }
    $null = [System.IO.Directory]::CreateDirectory($path, $security)
    $script:StagingDirectory = $path
    Assert-ProtectedDirectory $path 'staging'
    New-ProtectedFile $path $SUMS_NAME 'sums'
    New-ProtectedFile $path $EXE_NAME 'exe'
    $pairs = @(@($SUMS_NAME, $StageDigest), @($EXE_NAME, $script:Parsed['exe_digest']))
    if ($RELEASE_KEYS_GIVEN) {
        New-ProtectedFile $path $RELEASE_KEYS_COPY_NAME $RELEASE_KEYS_COPY_NAME
        $pairs += , @($RELEASE_KEYS_COPY_NAME, $ReleaseKeysDigest)
    }
    foreach ($pair in $pairs) {
        $copy = Read-Capped ([System.IO.Path]::Combine($path, $pair[0])) $MAX_EXECUTABLE_BYTES
        if ((Get-HexDigest $copy) -cne $pair[1]) {
            Stop-Install 'a staged copy does not match its digest, nothing was installed'
        }
    }
    $script:Placed.Clear()
    [System.IO.Path]::Combine($path, $EXE_NAME)
}


function Invoke-Native([string]$Label, [string]$Program, [string[]]$Arguments) {
    $output = @(& $Program @Arguments)
    if ($LASTEXITCODE -ne 0) {
        Stop-Install "$Label failed with exit code $LASTEXITCODE (its own message is on stderr)"
    }
    , $output
}


function Invoke-AgentInstall([string]$CopiedExe) {
    $vector = @('install')
    if ($RELEASE_KEYS_GIVEN) {
        $vector = @('install', '--release-keys', [System.IO.Path]::Combine($script:StagingDirectory, $RELEASE_KEYS_COPY_NAME))
    }
    $lines = Invoke-Native 'the installer' $CopiedExe $vector
    $expected = 1 + [int]$RELEASE_KEYS_GIVEN
    if ($lines.Count -ne $expected -or ($RELEASE_KEYS_GIVEN -and ([string]$lines[1]) -cne $RELEASE_KEYS_LINE) -or
        -not (([string]$lines[0]) -cmatch $INSTALL_LINE_RE)) {
        Stop-Install "the installer printed an unexpected line; the service may be registered: recovery is install.ps1 -Uninstall"
    }
    if ($Matches[2] -cne $script:Parsed['exe_digest']) {
        Stop-Install "the installed program digest differs from SHA256SUMS; the service is registered: recovery is install.ps1 -Uninstall"
    }
    Write-Line ([string]$lines[0])
    if ($RELEASE_KEYS_GIVEN) {
        $installedDigest = Get-HexDigest (Read-Capped $RELEASE_KEYS_PATH $MAX_RELEASE_KEYS_BYTES)
        if ($installedDigest -cne $ReleaseKeysDigest) {
            Stop-Install "the installed release keys differ from -ReleaseKeysDigest; the service is registered: recovery is install.ps1 -Uninstall"
        }
        Write-Line "release keys: $RELEASE_KEYS_PATH SHA-256 $installedDigest"
    }
}


function Install-Files {
    Assert-ProtectedDirectory $DATA_DIRECTORY 'data'
    Assert-ProtectedDirectory $STATE_DIRECTORY 'state'
    Assert-ProtectedDirectory $SPOOL_DIRECTORY 'spool'
    New-ProtectedFile $STATE_DIRECTORY 'agent.key' 'agent.key'
    New-ProtectedFile $STATE_DIRECTORY 'agent.crt' 'agent.crt'
    New-ProtectedFile $STATE_DIRECTORY 'platform-ca.pem' 'platform-ca.pem'
    New-ProtectedFile $STATE_DIRECTORY 'agent.yaml' 'agent.yaml'
    New-ProtectedFile $STATE_DIRECTORY 'settings.yaml' 'settings.yaml'
    New-ProtectedFile $STATE_DIRECTORY $KEYS_NAME $KEYS_NAME
}


function Get-ServiceState {
    $found = @(Microsoft.PowerShell.Management\Get-Service -Name $SERVICE_NAME -ErrorAction SilentlyContinue)
    $state = ''
    if ($found.Count -gt 0) {
        $state = [string]$found[0].Status
    }
    $state
}


function Start-AgentService {
    $null = Invoke-Native 'sc.exe start' $SC_PATH @('start', $SERVICE_NAME)
    $status = ''
    $attempt = 0
    while ($status -cne 'Running' -and $status -cne 'Stopped' -and $attempt -lt $START_ATTEMPTS) {
        [System.Threading.Thread]::Sleep($START_DELAY_MILLIS)
        $status = Get-ServiceState
        $attempt = $attempt + 1
    }
    if ($status -cne 'Running') {
        Stop-Install "the service $SERVICE_NAME did not reach Running (last state $status); its files and key were removed, recovery is install.ps1 -Uninstall"
    }
    $script:Success = $true
    Write-Line "service $SERVICE_NAME is running"
}


function Remove-Leftovers {
    if (-not $script:Success) {
        foreach ($path in $script:Placed) {
            [System.IO.File]::Delete($path)
        }
    }
    if ($script:StagingDirectory -cne '' -and [System.IO.Directory]::Exists($script:StagingDirectory)) {
        [System.IO.Directory]::Delete($script:StagingDirectory, $true)
    }
}


function Get-RecoveryChoice([string]$FirstPath, [string]$FirstLine, [string]$SecondPath, [string]$SecondLine) {
    $keep = "the renamed tree stays in place for inspection: an administrator must never delete it recursively (that is the delete-redirect attack), only the standard user who owns it may, from that user's own unelevated session, or it stays"
    $choice = "both Ostyr.leftover and Ostyr.leftover2 already exist beside the tree, so no rename is offered (a standard user can create those names in C:\ProgramData); an administrator who finds them user-owned leaves them alone"
    if (-not (Test-PathTaken $FirstPath)) {
        $choice = "move the tree aside with: $FirstLine ($keep)"
    } elseif (-not (Test-PathTaken $SecondPath)) {
        $choice = "move the tree aside with: $SecondLine ($keep)"
    }
    $choice
}


function Get-ProgramRecovery {
    Get-RecoveryChoice $PROGRAM_LEFTOVER $PROGRAM_RECOVERY $PROGRAM_LEFTOVER_SECOND $PROGRAM_RECOVERY_SECOND
}


function Get-DataRecovery {
    Get-RecoveryChoice $DATA_LEFTOVER $DATA_RECOVERY $DATA_LEFTOVER_SECOND $DATA_RECOVERY_SECOND
}


function Assert-NotInstalled {
    if ((Get-ServiceState) -cne '' -or (Test-PathTaken $PROGRAM_DIRECTORY) -or (Test-PathTaken $DATA_DIRECTORY)) {
        $programRecovery = Get-ProgramRecovery
        $dataRecovery = Get-DataRecovery
        Stop-Install "the service $SERVICE_NAME or one of its directories already exists: a rerun is refused (the installer answers AlreadyInstalled, an update is W13); run install.ps1 -Uninstall first (a leftover that -Uninstall refuses is moved aside by hand, program directory: $programRecovery; data directory: $dataRecovery; then -Uninstall again), nothing was changed"
    }
}


function Assert-DataParentNotEncrypted {
    if (([System.IO.File]::GetAttributes($DATA_PARENT) -band [System.IO.FileAttributes]::Encrypted) -ne 0) {
        Stop-Install "$DATA_PARENT is encrypted, so the service could not read its own files: run C:\Windows\System32\cipher.exe /d $DATA_PARENT on the PC itself (not over ssh), then the same command again, nothing was changed"
    }
}


function Get-RecoveryText([string]$Recovery) {
    "nothing was removed; $Recovery; then run install.ps1 -Uninstall again"
}


function Test-TrustedDirectory([string]$Path) {
    $trusted = $false
    try {
        $text = Get-Readback $Path $true
        $trusted = $text -ceq $DIRECTORY_READBACK -or $text -ceq $INHERITED_READBACK_SYSTEM -or $text -ceq $INHERITED_READBACK_ADMINISTRATORS
    } catch {
        $trusted = $false
    }
    $trusted
}


function Assert-RootAncestors([string]$Root, [string]$Name) {
    $ancestor = [System.IO.Path]::GetDirectoryName($Root)
    while ($null -ne $ancestor) {
        Assert-AncestorNotLink $ancestor "an ancestor of the $Name"
        Assert-WritableByTrustedOnly $ancestor $true $ANCESTOR_WRITE_MASK "an ancestor of the $Name"
        $ancestor = [System.IO.Path]::GetDirectoryName($ancestor)
    }
}


function Assert-TrustedEntries([string]$Root, [string]$Name, [string]$Recovery) {
    $recoveryText = Get-RecoveryText $Recovery
    $pending = [System.Collections.Generic.Queue[string]]::new()
    $pending.Enqueue($Root)
    $seen = 0
    while ($pending.Count -gt 0) {
        $directory = $pending.Dequeue()
        if (([System.IO.File]::GetAttributes($directory) -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            Stop-Install "a directory of the $Name is a reparse point, $recoveryText"
        }
        if (-not (Test-TrustedDirectory $directory)) {
            Stop-Install "a directory of the $Name has an owner or access list other than the installer's (SYSTEM and Administrators only), $recoveryText"
        }
        foreach ($entry in [System.IO.Directory]::GetFileSystemEntries($directory)) {
            $seen = $seen + 1
            if ($seen -gt $MAX_TREE_ENTRIES) {
                Stop-Install "the $Name holds more than $MAX_TREE_ENTRIES entries, $recoveryText"
            }
            $attributes = [System.IO.File]::GetAttributes($entry)
            if (($attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                Stop-Install "an entry of the $Name is a reparse point, $recoveryText"
            }
            if (($attributes -band [System.IO.FileAttributes]::Directory) -ne 0) {
                $pending.Enqueue($entry)
            }
        }
    }
}


function Assert-TrustedTree([string]$Root, [string]$Name, [string]$Recovery) {
    Assert-RootAncestors $Root $Name
    $present = Test-PathTaken $Root
    if ($present) {
        $recoveryText = Get-RecoveryText $Recovery
        if (([System.IO.File]::GetAttributes($Root) -band [System.IO.FileAttributes]::Directory) -eq 0) {
            Stop-Install "the $Name is not a directory, $recoveryText"
        }
        try {
            Assert-TrustedEntries $Root $Name $Recovery
        } catch [System.InvalidOperationException] {
            throw
        } catch {
            Stop-Install "the $Name could not be read to the end, $recoveryText"
        }
    }
    $present
}


function Stop-AgentService {
    $state = Get-ServiceState
    $stopSent = $false
    $attempt = 0
    while ($state -cne '' -and $state -cne 'Stopped' -and $attempt -lt $STOP_ATTEMPTS) {
        if (-not $stopSent -and $state -cne 'StartPending' -and $state -cne 'StopPending') {
            $null = Invoke-Native 'sc.exe stop' $SC_PATH @('stop', $SERVICE_NAME)
            $stopSent = $true
        }
        [System.Threading.Thread]::Sleep($STOP_DELAY_MILLIS)
        $state = Get-ServiceState
        $attempt = $attempt + 1
    }
    if ($state -cne '' -and $state -cne 'Stopped') {
        Stop-Install "the service $SERVICE_NAME did not stop (last state $state); nothing was deleted, run install.ps1 -Uninstall again"
    }
}


function Remove-AgentService {
    $null = Invoke-Native 'sc.exe delete' $SC_PATH @('delete', $SERVICE_NAME)
    $state = Get-ServiceState
    $attempt = 0
    while ($state -cne '' -and $attempt -lt $DELETE_ATTEMPTS) {
        [System.Threading.Thread]::Sleep($DELETE_DELAY_MILLIS)
        $state = Get-ServiceState
        $attempt = $attempt + 1
    }
    if ($state -cne '') {
        Stop-Install "the service $SERVICE_NAME is marked for deletion but still listed (last state $state); the directories were kept, run install.ps1 -Uninstall again"
    }
}


function Remove-Tree([string]$Root, [string]$Name, [bool]$WasPresent, [string]$Recovery) {
    if ($WasPresent) {
        [System.IO.Directory]::Delete($Root, $true)
        Write-Line "removed the $Name"
    } elseif (Test-PathTaken $Root) {
        Stop-Install "the $Name appeared after it was checked and was not touched, $(Get-RecoveryText $Recovery)"
    }
}


function Invoke-Uninstall {
    Assert-Elevated
    if ($Stage -cne '' -or $Enrol -cne '' -or $BundleDigest -cne '' -or $StageDigest -cne '' -or $REPLACE_KEYS_GIVEN -or
        $RELEASE_KEYS_GIVEN -or $RELEASE_KEYS_DIGEST_GIVEN) {
        Stop-Install '-Uninstall takes no other argument, nothing was changed'
    }
    Assert-OwnLocation
    $programRecovery = Get-ProgramRecovery
    $dataRecovery = Get-DataRecovery
    $programPresent = Assert-TrustedTree $PROGRAM_DIRECTORY 'program directory' $programRecovery
    $dataPresent = Assert-TrustedTree $DATA_DIRECTORY 'data directory' $dataRecovery
    if ((Get-ServiceState) -cne '') {
        Stop-AgentService
        Remove-AgentService
        Write-Line "removed the service $SERVICE_NAME"
    }
    Remove-Tree $PROGRAM_DIRECTORY 'program directory' $programPresent $programRecovery
    Remove-Tree $DATA_DIRECTORY 'data directory' $dataPresent $dataRecovery
    if ((Get-ServiceState) -cne '' -or (Test-PathTaken $PROGRAM_DIRECTORY) -or (Test-PathTaken $DATA_DIRECTORY)) {
        Stop-Install 'something of the install is still present after the removal'
    }
    Write-Line 'uninstalled: nothing of the agent is left'
}


function Invoke-Install {
    Assert-Elevated
    Assert-Argument $StageDigest '-StageDigest' $HEX_RE
    Assert-Argument $BundleDigest '-BundleDigest' $HEX_RE
    Assert-Argument $Stage '-Stage' $PATH_RE
    Assert-Argument $Enrol '-Enrol' $PATH_RE
    if ([System.IO.Path]::GetFullPath($Stage) -cne $Stage -or [System.IO.Path]::GetFullPath($Enrol) -cne $Enrol) {
        Stop-Install 'the -Stage or -Enrol path is not in its normal absolute form, nothing was changed'
    }
    Assert-ReleaseKeysArguments
    Assert-OwnLocation
    Assert-NotInstalled
    Assert-DataParentNotEncrypted
    Read-Stage
    Read-Bundle
    if ($RELEASE_KEYS_GIVEN) {
        Read-ReleaseKeys
    }
    Build-Rendered
    $copiedExe = Copy-StageToProtectedDirectory
    Invoke-AgentInstall $copiedExe
    Install-Files
    Start-AgentService
    Confirm-StartedKeys
}


function Assert-KeysArguments {
    foreach ($name in $GIVEN_PARAMETERS) {
        if ($REPLACE_PARAMETERS -cnotcontains $name) {
            Stop-Install '-ReplaceKeys takes -Enrol and -BundleDigest and no other argument, nothing was changed'
        }
    }
    if (-not $ReplaceKeys) {
        Stop-Install '-ReplaceKeys was given as false, nothing was changed'
    }
    Assert-Argument $BundleDigest '-BundleDigest' $HEX_RE
    Assert-Argument $Enrol '-Enrol' $PATH_RE
    if ([System.IO.Path]::GetFullPath($Enrol) -cne $Enrol) {
        Stop-Install 'the -Enrol path is not in its normal absolute form, nothing was changed'
    }
}


function Assert-HealthyAgent {
    $status = Get-ServiceState
    if ($status -cne 'Running') {
        Stop-Install "the service $SERVICE_NAME is not running (state '$status'): only a running agent takes new keys, nothing was changed"
    }
    Assert-ProtectedDirectory $DATA_DIRECTORY 'data'
    Assert-ProtectedDirectory $STATE_DIRECTORY 'state'
    if (Test-PathTaken $UPDATE_PENDING_PATH) {
        Stop-Install "an update of the agent waits for its confirmation: $SAME_COMMAND_LINE later, nothing was changed"
    }
}


function Assert-InstalledValue([string[]]$Lines, [string]$Name) {
    $found = @($Lines -clike "${Name}:*")
    if ($found.Count -ne 1 -or -not [string]::Equals($found[0], "${Name}: '$($script:Parsed[$Name])'", [System.StringComparison]::Ordinal)) {
        Stop-Install "the bundle was made for another agent: its $Name is not the one of the installed agent.yaml, nothing was changed"
    }
}


function Assert-BundleOfThisMachine {
    $lines = [System.Text.Encoding]::ASCII.GetString((Read-Capped $AGENT_YAML_PATH $MAX_AGENT_YAML_BYTES 'the installed agent.yaml')).Split([char]0x0a)
    Assert-InstalledValue $lines 'tenant'
    Assert-InstalledValue $lines 'agent_id'
}


function Get-ErrorCode([Exception]$Thrown) {
    $Thrown.GetBaseException().HResult
}


function Open-KeysLock {
    if (Test-PathTaken $KEYS_LOCK_PATH) {
        Assert-NotReparsePoint $KEYS_LOCK_PATH 'command-keys.lock'
    }
    $security = [System.Security.AccessControl.FileSecurity]::new()
    $security.SetSecurityDescriptorSddlForm($FILE_SDDL)
    $rights = [System.Security.AccessControl.FileSystemRights]'WriteData, Delete, Synchronize'
    try {
        [System.IO.FileStream]::new($KEYS_LOCK_PATH, [System.IO.FileMode]::OpenOrCreate, $rights, [System.IO.FileShare]::None, $CHUNK_BYTES,
            [System.IO.FileOptions]::DeleteOnClose, $security)
    } catch [System.IO.IOException] {
        if ((Get-ErrorCode $_.Exception) -ne $SHARING_VIOLATION) {
            throw
        }
        Stop-Install 'another run of -ReplaceKeys is not finished, nothing was changed'
    }
}


function Test-SameBytes([byte[]]$First, [byte[]]$Second) {
    [string]::Equals([BitConverter]::ToString($First), [BitConverter]::ToString($Second), [System.StringComparison]::Ordinal)
}


function Test-NoKeys([byte[]]$Bytes) {
    Test-SameBytes $Bytes ([System.Text.Encoding]::ASCII.GetBytes($NO_KEYS_TEXT))
}


function Read-KeysFile([string]$Path, [string]$Name) {
    Assert-NotReparsePoint $Path $Name
    if (@($FILE_READBACK, $SWAPPED_READBACK) -cnotcontains (Get-Readback $Path $false)) {
        Stop-Install "$Name does not carry the protected descriptor of the installer, nothing was changed"
    }
    $bytes = Read-Capped $Path $MAX_KEYS_BYTES $Name
    if (-not (Test-NoKeys $bytes)) {
        try {
            Assert-BundleKeys $bytes
        } catch [System.InvalidOperationException] {
            Stop-Install "$Name is neither 'keys: []' nor the table the installer writes ($($_.Exception.Message))"
        }
    }
    , $bytes
}


function Read-InstalledKeys {
    $bytes = Read-KeysFile $KEYS_PATH "the installed $KEYS_NAME"
    , $bytes
}


function Read-PreviousKeys([bool]$KeysPresent) {
    try {
        $script:Content[$KEYS_PREVIOUS_NAME] = Read-KeysFile $KEYS_PREVIOUS_PATH $KEYS_PREVIOUS_NAME
    } catch [System.InvalidOperationException] {
        $way = 'the agent has no keys file: the way out is install.ps1 -Uninstall'
        if ($KeysPresent) {
            $way = "an earlier run was cut: delete that copy with [System.IO.File]::Delete('$KEYS_PREVIOUS_PATH') and $SAME_COMMAND_LINE"
        }
        Stop-Install "$($_.Exception.Message); $way"
    }
}


function Assert-NotOlder([byte[]]$Installed) {
    if (-not (Test-NoKeys $Installed)) {
        $old = [System.Text.Encoding]::ASCII.GetString($Installed).Split([char]0x0a)
        $new = [System.Text.Encoding]::ASCII.GetString($script:Content[$KEYS_NAME]).Split([char]0x0a)
        $count = Get-KeyCount $old
        if ((Get-KeyCount $new) -lt $count) {
            Stop-Install "the bundle holds fewer command keys than the installed file: issue a new bundle with all of them (the way back to fewer keys is install.ps1 -Uninstall), nothing was changed"
        }
        foreach ($index in 0..($count - 1)) {
            $base = 1 + $index * $KEY_LINES
            $oldTime = $old[$base + 3].Substring('    not_before: '.Length)
            $newTime = $new[$base + 3].Substring('    not_before: '.Length)
            $same = $old[$base + 2] -ceq $new[$base + 2] -and $oldTime -ceq $newTime
            if (-not $same -and -not (Test-NumberBelow $oldTime $newTime)) {
                Stop-Install "the key $($KEY_IDS[$index]) of the bundle is not newer than the installed one: issue a new bundle, nothing was changed"
            }
        }
    }
}


function Read-LogTail([string]$Path) {
    $buffer = [byte[]]::new($AUDIT_TAIL_BYTES)
    $reader = [System.IO.FileStream]::new($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    try {
        $null = $reader.Seek([Math]::Max([int64]0, $reader.Length - $AUDIT_TAIL_BYTES), [System.IO.SeekOrigin]::Begin)
        $filled = 0
        $count = 1
        while ($filled -lt $buffer.Length -and $count -gt 0) {
            $count = $reader.Read($buffer, $filled, $buffer.Length - $filled)
            $filled = $filled + $count
        }
    } finally {
        $reader.Dispose()
    }
    [System.Text.Encoding]::UTF8.GetString($buffer, 0, [Array]::LastIndexOf($buffer, [byte]0x0a) + 1)
}


function Get-LastVerdict([string]$Digest) {
    $verdict = 'none'
    try {
        $records = [regex]::Matches((Read-LogTail $CHANNEL_AUDIT_PATH), $KEYS_RECORD_RE)
        if ($records.Count -gt 0 -and $records[$records.Count - 1].Groups[1].Value -ceq $Digest) {
            $verdict = $records[$records.Count - 1].Groups[2].Value
        }
    } catch {
        $verdict = 'none'
    }
    $verdict
}


function Wait-Verdict([byte[]]$Bytes, [int]$Attempts = $AUDIT_ATTEMPTS, [int]$DelayMillis = $AUDIT_DELAY_MILLIS) {
    $digest = Get-HexDigest $Bytes
    $verdict = Get-LastVerdict $digest
    $attempt = 1
    while ($verdict -ceq 'none' -and $attempt -lt $Attempts) {
        [System.Threading.Thread]::Sleep($DelayMillis)
        $verdict = Get-LastVerdict $digest
        $attempt = $attempt + 1
    }
    $verdict
}


function Get-LogAnswer {
    $answer = 'cut'
    try {
        if ((Read-LogTail $AGENT_LOG_PATH) -cmatch $KEYS_REFUSED_RE) {
            $answer = 'refused'
        } elseif ([System.IO.FileInfo]::new($AGENT_LOG_PATH).Length -le $AUDIT_TAIL_BYTES) {
            $answer = 'none'
        }
    } catch {
        $answer = 'cut'
    }
    $answer
}


function Confirm-StartedKeys {
    $verdict = Wait-Verdict $script:Content[$KEYS_NAME] $START_KEYS_ATTEMPTS $START_KEYS_DELAY_MILLIS
    if ($verdict -ceq 'none') {
        $verdict = Get-LogAnswer
    }
    if ($verdict -ceq 'refused') {
        Stop-Install "the agent runs but refuses its command keys and sends nothing (reason in agent.log): its program is older than the keys, or a key is not valid; run install.ps1 -Uninstall, then install again with a stage of the platform's release"
    }
    $text = "the agent took its command keys ($NOT_CONNECTED_LINE)"
    if ($verdict -cne 'applied') {
        $text = "the agent has not said yet that it takes its command keys: look in agent.log for a line that names $KEYS_NAME"
    }
    if ($verdict -ceq 'cut') {
        $text = "$text (the script could not read agent.log to its end)"
    }
    Write-Line $text
}


function Restore-LostKeys {
    try {
        [System.IO.File]::Move($KEYS_PREVIOUS_PATH, $KEYS_PATH)
    } catch {
        Stop-Install "Windows lost $KEYS_NAME while it replaced it and the copy could not be moved back: the agent has NO keys file, $SAME_COMMAND_LINE"
    }
    Stop-Install "Windows lost $KEYS_NAME while it replaced it: $OLD_KEYS_LINE; $SAME_COMMAND_LINE"
}


function Invoke-KeysSwap([string]$Source) {
    $state = 'held'
    $attempt = 0
    while ($state -ceq 'held' -and $attempt -lt $SWAP_ATTEMPTS) {
        try {
            [System.IO.File]::Replace($Source, $KEYS_PATH, [NullString]::Value)
            $state = 'done'
        } catch {
            if (-not (Test-PathTaken $KEYS_PATH)) {
                Restore-LostKeys
            }
            $state = 'refused'
            if (@($UNABLE_TO_REMOVE, $SHARING_VIOLATION) -contains (Get-ErrorCode $_.Exception)) {
                $state = 'held'
                [System.Threading.Thread]::Sleep($SWAP_DELAY_MILLIS)
            }
        }
        $attempt = $attempt + 1
    }
    $state
}


function Get-SwapText([string]$State) {
    $text = 'Windows refused the change'
    if ($State -ceq 'held') {
        $text = "another program held the file open during $SWAP_ATTEMPTS attempts"
    }
    $text
}


function Test-InstalledKeys([byte[]]$Expected) {
    $good = $false
    try {
        $good = Test-SameBytes (Read-InstalledKeys) $Expected
    } catch {
        $good = $false
    }
    $good
}


function Restore-PreviousKeys {
    $state = Invoke-KeysSwap $KEYS_PREVIOUS_PATH
    if ($state -cne 'done') {
        Stop-Install "the old $KEYS_NAME could not be put back ($(Get-SwapText $state)): the NEW file is still in place, $SAME_COMMAND_LINE"
    }
    if (-not (Test-InstalledKeys $script:Content[$KEYS_PREVIOUS_NAME])) {
        Stop-Install "the old $KEYS_NAME was put back but does not read back as it was, $SAME_COMMAND_LINE"
    }
}


function Stop-RefusedSwap([string]$State, [byte[]]$Installed, [bool]$CopyPresent) {
    [System.IO.File]::Delete($KEYS_NEW_PATH)
    if (-not (Test-InstalledKeys $Installed)) {
        Stop-Install "Windows reported an error ($(Get-SwapText $State)) but $KEYS_NAME is no longer the old one: the copy of the old one is kept, $SAME_COMMAND_LINE"
    }
    if (-not $CopyPresent) {
        [System.IO.File]::Delete($KEYS_PREVIOUS_PATH)
    }
    Stop-Install "$KEYS_NAME could not be replaced ($(Get-SwapText $State)), nothing was changed"
}


function Get-VerdictText([string]$Verdict) {
    $text = 'no proof that the agent took the new keys: its program is older than this script (update it first), or it could not read or write its files (see agent.log)'
    if ($Verdict -ceq 'refused') {
        $text = 'the agent refused the new keys (reason in channel-audit.log): issue a new bundle'
    } elseif ($Verdict -ceq 'differs') {
        $text = "the agent took the new keys but the file does not read back as it was placed: $SAME_COMMAND_LINE"
    }
    $text
}


function Complete-Keys {
    $verdict = Wait-Verdict $script:Content[$KEYS_NAME]
    if ($verdict -ceq 'applied' -and -not (Test-InstalledKeys $script:Content[$KEYS_NAME])) {
        $verdict = 'differs'
    }
    if ($verdict -cne 'applied') {
        Restore-PreviousKeys
        Stop-Install "$(Get-VerdictText $verdict); $OLD_KEYS_LINE"
    }
    [System.IO.File]::Delete($KEYS_PREVIOUS_PATH)
    Write-Line "command keys replaced: the agent took the new keys ($NOT_CONNECTED_LINE), $KEYS_PATH SHA-256 $(Get-HexDigest $script:Content[$KEYS_NAME])"
}


function New-KeysFile([string]$Path, [string]$Name, [byte[]]$Bytes) {
    $script:Content[$Name] = $Bytes
    New-ProtectedFile $STATE_DIRECTORY $Name $Name
    if (-not (Test-SameBytes (Read-Capped $Path $MAX_KEYS_BYTES $Name) $Bytes)) {
        Stop-Install "$Name read back differs from what was written, nothing was changed"
    }
}


function Switch-Keys([byte[]]$Installed, [bool]$CopyPresent) {
    if (-not $CopyPresent) {
        New-KeysFile $KEYS_PREVIOUS_PATH $KEYS_PREVIOUS_NAME $Installed
    }
    New-KeysFile $KEYS_NEW_PATH $KEYS_NEW_NAME $script:Content[$KEYS_NAME]
    $script:Placed.Clear()
    $state = Invoke-KeysSwap $KEYS_NEW_PATH
    if ($state -cne 'done') {
        Stop-RefusedSwap $state $Installed $CopyPresent
    }
    Complete-Keys
}


function Confirm-InstalledKeys {
    $verdict = Wait-Verdict $script:Content[$KEYS_NAME]
    if ($verdict -ceq 'refused') {
        Stop-Install 'the agent refuses the installed keys (reason in channel-audit.log): issue a new bundle, nothing was changed'
    }
    if ($verdict -cne 'applied') {
        Stop-Install "the command keys are in place, but the agent has not said that it uses them: restart the service $SERVICE_NAME, then $SAME_COMMAND_LINE, nothing was changed"
    }
    Write-Line "command keys already in place: the agent took them ($NOT_CONNECTED_LINE), nothing was changed"
}


function Restore-AbsentKeys([bool]$CopyPresent) {
    if (-not $CopyPresent) {
        Stop-Install "$KEYS_NAME is missing and no copy of it is left: the way out is install.ps1 -Uninstall, nothing was changed"
    }
    Read-PreviousKeys $false
    [System.IO.File]::Move($KEYS_PREVIOUS_PATH, $KEYS_PATH)
    Write-Line "an earlier run was cut and $KEYS_NAME was missing: $OLD_KEYS_LINE, this run starts again"
}


function Update-Keys {
    [System.IO.File]::Delete($KEYS_NEW_PATH)
    if (-not (Test-PathTaken $KEYS_PATH)) {
        Restore-AbsentKeys (Test-PathTaken $KEYS_PREVIOUS_PATH)
    }
    $copyPresent = Test-PathTaken $KEYS_PREVIOUS_PATH
    if ($copyPresent) {
        Read-PreviousKeys $true
    }
    $installed = Read-InstalledKeys
    $same = Test-SameBytes $installed $script:Content[$KEYS_NAME]
    if ($same -and $copyPresent) {
        Complete-Keys
    } elseif ($same) {
        Confirm-InstalledKeys
    } else {
        Assert-NotOlder $installed
        if ($copyPresent -and (Wait-Verdict $installed) -ceq 'applied') {
            [System.IO.File]::Delete($KEYS_PREVIOUS_PATH)
            $copyPresent = $false
        }
        Switch-Keys $installed $copyPresent
    }
}


function Invoke-ReplaceKeys {
    Assert-Elevated
    Assert-KeysArguments
    Assert-OwnLocation
    Read-Bundle
    if (-not $script:Content.ContainsKey($KEYS_NAME)) {
        Stop-Install "the bundle holds no ${KEYS_NAME}: reissue it with issue-agent.sh, nothing was changed"
    }
    Assert-HealthyAgent
    Assert-BundleOfThisMachine
    $lock = Open-KeysLock
    try {
        Update-Keys
        Write-Line 'the certificate and the private key of the bundle were not installed: delete the bundle, and revoke its serial if it was lost'
    } finally {
        Remove-Leftovers
        $script:Placed.Clear()
        $lock.Dispose()
    }
}


function Read-DefenderLogSize {
    $text = (Invoke-Native 'wevtutil.exe gl' $WEVTUTIL_PATH @('gl', $DEFENDER_LOG, '/f:xml')) -join "`n"
    $sizes = [regex]::Matches($text, $LOG_SIZE_RE)
    if ($sizes.Count -ne 1) {
        Stop-Install 'wevtutil.exe gl did not answer with exactly one maximum size'
    }
    [decimal]$sizes[0].Groups[1].Value
}


function Set-DefenderLogSize {
    try {
        $size = Read-DefenderLogSize
        $outcome = 'kept'
        if ($size -lt $DEFENDER_LOG_BYTES) {
            $null = Invoke-Native 'wevtutil.exe sl' $WEVTUTIL_PATH @('sl', $DEFENDER_LOG, "/ms:$DEFENDER_LOG_BYTES")
            $readBack = Read-DefenderLogSize
            if ($readBack -lt $DEFENDER_LOG_BYTES) {
                Stop-Install 'the size read back is still too small'
            }
            $size = $readBack
            $outcome = 'raised'
        }
        Write-Line "defender event log size is $size bytes ($outcome)"
    } catch [System.InvalidOperationException] {
        Write-Line "defender event log size was NOT raised: $($_.Exception.Message)"
    } catch {
        Write-Line 'defender event log size was NOT raised: wevtutil.exe could not be run'
    }
}


$exitCode = 1
try {
    if ($args.Count -ne 0) {
        Stop-Install 'an argument this script does not know was given, nothing was changed'
    }
    if ($REPLACE_KEYS_GIVEN) {
        Invoke-ReplaceKeys
    } elseif ($Uninstall) {
        Invoke-Uninstall
    } else {
        Invoke-Install
    }
    $exitCode = 0
} catch {
    [Console]::Error.WriteLine('ostyr-install: ' + $_.Exception.Message)
} finally {
    Remove-Leftovers
}
if ($exitCode -eq 0 -and -not $Uninstall -and -not $REPLACE_KEYS_GIVEN) {
    Set-DefenderLogSize
}
exit $exitCode
