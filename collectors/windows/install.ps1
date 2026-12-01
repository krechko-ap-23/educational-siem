param(
    [Parameter(Mandatory=$true)]
    [ValidatePattern('^[a-z0-9][a-z0-9-]{0,40}$')]
    [string]$Instance,

    [Parameter(Mandatory=$true)]
    [string]$IngestUrl,

    [Parameter(Mandatory=$true)]
    [string]$TokenFile,

    [string[]]$Channels = @(
        "Security",
        "System",
        "Application",
        "OpenSSH/Operational",
        "Microsoft-Windows-PowerShell/Operational"
    ),

    [switch]$Check,
    [switch]$PrepareOnly,
    [switch]$Install
)

$ErrorActionPreference = "Stop"

if (
    ($Check -and $PrepareOnly) -or
    ($Check -and $Install) -or
    ($PrepareOnly -and $Install)
) {
    throw "Select only one installation mode"
}

$target = Join-Path $env:LOCALAPPDATA (
    "EducationalSIEM-" + $Instance
)

$collector = Join-Path $PSScriptRoot "collector.ps1"
$register = Join-Path $PSScriptRoot "register_task.ps1"

if ($Install -and -not (
    Test-Path -LiteralPath $register -PathType Leaf
)) {
    throw "Task registration script missing"
}

function Read-Json {
    param([string]$Path)

    try {
        return Get-Content -LiteralPath $Path -Raw |
            ConvertFrom-Json
    }
    catch {
        throw "Cannot read configuration JSON"
    }
}

Write-Host "===== SIEM WINDOWS INSTALLER ====="
Write-Host "Instance: $Instance"
Write-Host "Directory: $target"

if (-not (Test-Path -LiteralPath $collector -PathType Leaf)) {
    throw "Collector source file missing"
}

[uri]$uri = $null

if (
    -not [uri]::TryCreate(
        $IngestUrl,
        [UriKind]::Absolute,
        [ref]$uri
    ) -or
    $uri.Scheme -ne "https" -or
    [string]::IsNullOrWhiteSpace($uri.Host) -or
    $uri.AbsolutePath -ne "/ingest/events" -or
    $uri.UserInfo -or
    $uri.Query -or
    $uri.Fragment
) {
    throw "Invalid HTTPS ingest URL"
}

$supported = @(
    "Security",
    "System",
    "Application",
    "OpenSSH/Operational",
    "Microsoft-Windows-PowerShell/Operational"
)

if ($Channels.Count -eq 0) {
    throw "No event channels selected"
}

foreach ($channel in $Channels) {
    if ($supported -cnotcontains $channel) {
        throw "Unsupported event channel"
    }
}

if (
    @($Channels | Select-Object -Unique).Count `
        -ne $Channels.Count
) {
    throw "Duplicate event channels"
}

$agent = Read-Json -Path $TokenFile
$token = [string]$agent.token

if ($token -cnotmatch '^siem_agent_[A-Za-z0-9_-]{43}$') {
    throw "Invalid agent token"
}

[guid]$agentId = [guid]::Empty

if (
    -not [guid]::TryParse(
        [string]$agent.agent_id,
        [ref]$agentId
    ) -or
    $agentId -eq [guid]::Empty
) {
    throw "Invalid agent ID"
}

Write-Host "Configuration and credentials: OK"

if (Test-Path -LiteralPath $target) {
    $oldConfig = Read-Json -Path (
        Join-Path $target "config.json"
    )

    $oldAgent = Read-Json -Path (
        Join-Path $target "agent-token.json"
    )

    if (
        $oldConfig.ingest_url -cne $uri.AbsoluteUri -or
        ($oldConfig.channels -join ",") -cne
        ($Channels -join ",") -or
        $oldAgent.agent_id -ne $agentId.ToString() -or
        $oldAgent.token -cne $token
    ) {
        throw "Existing installation configuration differs"
    }

    $cursorPath = Join-Path $target "cursor.xml"
    $state = Import-Clixml -LiteralPath $cursorPath

    foreach ($channel in $Channels) {
        if (-not $state.ContainsKey($channel)) {
            throw "Existing cursor state incomplete"
        }
    }

    $acl = Get-Acl -LiteralPath $target

    if (-not $acl.AreAccessRulesProtected) {
        throw "Installation directory is not protected"
    }

    $sourceHash = (Get-FileHash -LiteralPath $collector).Hash
    $installedHash = (Get-FileHash -LiteralPath (
        Join-Path $target "collector.ps1"
    )).Hash

    if ($sourceHash -ne $installedHash) {
        throw "Installed collector differs; upgrade required"
    }

    Write-Host "Existing configuration and cursors preserved"

    if ($Install) {
        & $register -Instance $Instance
    }
    Write-Host "WINDOWS INSTALLATION CHECK: SUCCESS"
    return
}

Write-Host "===== CHANNEL ACCESS CHECK ====="

$state = @{}

foreach ($channel in $Channels) {
    try {
        $event = Get-WinEvent `
            -LogName $channel `
            -MaxEvents 1 `
            -ErrorAction Stop

        $state[$channel] = [long]$event.RecordId
    }
    catch {
        if ($_.FullyQualifiedErrorId -like "NoMatchingEventsFound*") {
            $state[$channel] = [long]0
        }
        else {
            throw "Cannot read event channel: $channel"
        }
    }

    Write-Host "${channel}: OK"
}

if (-not ($PrepareOnly -or $Install)) {
    Write-Host "WINDOWS INSTALLATION PREFLIGHT: SUCCESS"
    return
}

$stage = Join-Path $env:LOCALAPPDATA (
    "EducationalSIEM-stage-" +
    [guid]::NewGuid().ToString("N")
)

New-Item -ItemType Directory -Path $stage | Out-Null

try {
    $acl = Get-Acl -LiteralPath $stage
    $acl.SetAccessRuleProtection($true, $false)

    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $systemSid = [System.Security.Principal.SecurityIdentifier]::new("S-1-5-18")
    $adminSid = [System.Security.Principal.SecurityIdentifier]::new("S-1-5-32-544")

    foreach ($sid in @($identity.User, $systemSid, $adminSid)) {
        $rule = [System.Security.AccessControl.FileSystemAccessRule]::new(
            $sid,
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            (
                [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
                [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
            ),
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow
        )

        $acl.AddAccessRule($rule)
    }

    Set-Acl -LiteralPath $stage -AclObject $acl

    Copy-Item -LiteralPath $collector `
        -Destination (Join-Path $stage "collector.ps1")

    @{
        ingest_url = $uri.AbsoluteUri
        channels = $Channels
    } | ConvertTo-Json -Depth 3 |
        Set-Content -LiteralPath (
            Join-Path $stage "config.json"
        ) -Encoding UTF8

    @{
        token = $token
        agent_id = $agentId.ToString()
    } | ConvertTo-Json |
        Set-Content -LiteralPath (
            Join-Path $stage "agent-token.json"
        ) -Encoding UTF8

    $state | Export-Clixml -LiteralPath (
        Join-Path $stage "cursor.xml"
    )

    [System.IO.Directory]::Move($stage, $target)
}
finally {
    if (Test-Path -LiteralPath $stage) {
        Remove-Item -LiteralPath $stage -Recurse -Force
    }
}

Write-Host "Private installation directory created"
Write-Host "Initial event cursors saved"
if ($Install) {
    & $register -Instance $Instance
}
else {
    Write-Host "No scheduled task registered"
}
Write-Host "WINDOWS INSTALLATION PREPARATION: SUCCESS"
