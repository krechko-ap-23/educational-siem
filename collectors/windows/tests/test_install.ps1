param(
    [string]$Root = (
        Split-Path $PSScriptRoot -Parent
    )
)

$ErrorActionPreference = "Stop"

$Root = (Resolve-Path -LiteralPath $Root).Path

foreach ($name in @(
    "collector.ps1",
    "install.ps1",
    "register_task.ps1",
    "uninstall.ps1"
)) {
    $tokens = $null
    $errors = $null

    [System.Management.Automation.Language.Parser]::ParseFile(
        (Join-Path $Root $name),
        [ref]$tokens,
        [ref]$errors
    ) | Out-Null

    if ($errors.Count -gt 0) {
        throw "Syntax error: $name"
    }

    Write-Host "PASS: syntax $name"
}

$instance = "ci-" + [guid]::NewGuid().ToString("N")

$target = Join-Path $env:LOCALAPPDATA (
    "EducationalSIEM-" + $instance
)

$tokenPath = Join-Path ([System.IO.Path]::GetTempPath()) (
    "siem-" + $instance + ".json"
)

if (Test-Path -LiteralPath $target) {
    throw "Test directory already exists"
}

$installer = Join-Path $Root "install.ps1"
$uninstaller = Join-Path $Root "uninstall.ps1"

try {
    @{
        token = "siem_agent_" + ("A" * 43)
        agent_id = [guid]::NewGuid().ToString()
    } | ConvertTo-Json |
        Set-Content -LiteralPath $tokenPath -Encoding UTF8

    $options = @{
        Instance = $instance
        IngestUrl = "https://127.0.0.1:1/ingest/events"
        TokenFile = $tokenPath
        Channels = @("System", "Application")
    }

    & $installer @options -Check

    if (Test-Path -LiteralPath $target) {
        throw "Preflight created files"
    }

    Write-Host "PASS: read-only preflight"

    & $installer @options -PrepareOnly

    foreach ($name in @(
        "collector.ps1",
        "config.json",
        "agent-token.json",
        "cursor.xml"
    )) {
        if (-not (Test-Path -LiteralPath (
            Join-Path $target $name
        ) -PathType Leaf)) {
            throw "Installation incomplete: $name"
        }
    }

    Write-Host "PASS: installation files"

    $acl = Get-Acl -LiteralPath $target

    if (-not $acl.AreAccessRulesProtected) {
        throw "Directory ACL is not protected"
    }

    Write-Host "PASS: private directory"

    $state = Import-Clixml -LiteralPath (
        Join-Path $target "cursor.xml"
    )

    foreach ($channel in $options.Channels) {
        if (
            -not $state.ContainsKey($channel) -or
            $state[$channel] -lt 0
        ) {
            throw "Invalid initial cursor"
        }
    }

    Write-Host "PASS: initial cursors"

    $before = Get-ChildItem -LiteralPath $target -File |
        Get-FileHash -Algorithm SHA256

    & $installer @options -PrepareOnly

    $after = Get-ChildItem -LiteralPath $target -File |
        Get-FileHash -Algorithm SHA256

    if (Compare-Object $before $after -Property Path, Hash) {
        throw "Reinstallation modified files"
    }

    Write-Host "PASS: reinstallation preserves files"

    $taskName = "EducationalSIEM-WindowsCollector-" + $instance

    if (Get-ScheduledTask -TaskName $taskName `
        -TaskPath "\" -ErrorAction SilentlyContinue) {
        throw "PrepareOnly registered a task"
    }

    Write-Host "PASS: no task registered"

    & $uninstaller -Instance $instance

    if (-not (Test-Path -LiteralPath (
        Join-Path $target "cursor.xml"
    ))) {
        throw "Uninstall removed cursor"
    }

    Write-Host "PASS: uninstall preserves data"
}
finally {
    if (Test-Path -LiteralPath $tokenPath) {
        Remove-Item -LiteralPath $tokenPath -Force
    }

    if (Test-Path -LiteralPath $target) {
        Remove-Item -LiteralPath $target -Recurse -Force
    }
}

Write-Host "WINDOWS INSTALLER VERIFICATION: SUCCESS"
