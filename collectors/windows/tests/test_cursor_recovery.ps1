param(
    [string]$Collector = (
        Join-Path (Split-Path $PSScriptRoot -Parent) "collector.ps1"
    )
)

$ErrorActionPreference = "Stop"
$Collector = (Resolve-Path -LiteralPath $Collector).Path

$root = Join-Path ([System.IO.Path]::GetTempPath()) (
    "siem-cursor-tests-" + [guid]::NewGuid().ToString("N")
)

New-Item -ItemType Directory -Path $root | Out-Null

function New-Case {
    param([string]$Name)

    $path = Join-Path $root $Name
    New-Item -ItemType Directory -Path $path | Out-Null

    @{
        ingest_url = "https://127.0.0.1:1/ingest/events"
        channels = @("Security", "Application")
    } | ConvertTo-Json -Depth 3 |
        Set-Content (Join-Path $path "config.json") -Encoding UTF8

    @{
        token = "invalid-test-token"
    } | ConvertTo-Json |
        Set-Content (Join-Path $path "agent-token.json") -Encoding UTF8

    return $path
}

function Write-ValidState {
    param([string]$Path)

    @{
        Security = [long]100
        Application = [long]200
    } | Export-Clixml -LiteralPath $Path
}

function Write-CorruptedState {
    param([string]$Path)

    [System.IO.File]::WriteAllBytes(
        $Path,
        [byte[]](0, 0, 0, 0)
    )
}

function Assert-True {
    param(
        [bool]$Condition,
        [string]$Message
    )

    if (-not $Condition) {
        throw "FAIL: $Message"
    }
}

function Assert-CollectorStops {
    param(
        [string]$Path,
        [string]$Expected
    )

    try {
        & $Collector -DataDir $Path
    }
    catch {
        if ($_.Exception.Message -ne $Expected) {
            throw
        }

        return
    }

    throw "FAIL: expected rejection: $Expected"
}

function Assert-RestoredState {
    param([string]$Path)

    $state = Import-Clixml (
        Join-Path $Path "cursor.xml"
    )

    Assert-True ($state.Security -eq 100) `
        "Security cursor mismatch"

    Assert-True ($state.Application -eq 200) `
        "Application cursor mismatch"
}

try {
    # 1. Valid primary state takes priority over backup.

    $case = New-Case "valid-primary"

    Write-ValidState "$case\cursor.xml"
    Write-CorruptedState "$case\cursor.xml.bak"

    Assert-CollectorStops $case "Invalid agent token"
    Assert-RestoredState $case

    Write-Host "PASS: valid primary cursor"

    # 2. Corrupted primary state is recovered.

    $case = New-Case "corrupted-primary"

    Write-CorruptedState "$case\cursor.xml"
    Write-ValidState "$case\cursor.xml.bak"

    $backupHash = (Get-FileHash "$case\cursor.xml.bak").Hash
    $corruptHash = (Get-FileHash "$case\cursor.xml").Hash

    Assert-CollectorStops $case "Invalid agent token"
    Assert-RestoredState $case

    Assert-True (
        (Get-FileHash "$case\cursor.xml.bak").Hash -eq $backupHash
    ) "Backup was changed during recovery"

    $quarantine = @(
        Get-ChildItem -LiteralPath $case -Filter "cursor.xml.corrupted-*"
    )

    Assert-True ($quarantine.Count -eq 1) `
        "Corrupted cursor was not preserved"

    Assert-True (
        (Get-FileHash $quarantine[0].FullName).Hash -eq $corruptHash
    ) "Preserved corrupted cursor differs from original"

    Write-Host "PASS: corrupted primary recovery"

    # 3. Missing primary state is restored.

    $case = New-Case "missing-primary"

    Write-ValidState "$case\cursor.xml.bak"

    Assert-CollectorStops $case "Invalid agent token"
    Assert-RestoredState $case

    Write-Host "PASS: missing primary recovery"

    # 4. Both corrupted copies are rejected.

    $case = New-Case "both-corrupted"

    Write-CorruptedState "$case\cursor.xml"
    Write-CorruptedState "$case\cursor.xml.bak"

    $mainHash = (Get-FileHash "$case\cursor.xml").Hash
    $backupHash = (Get-FileHash "$case\cursor.xml.bak").Hash

    Assert-CollectorStops $case `
        "Cursor backup invalid. Refusing to reset event positions."

    Assert-True (
        (Get-FileHash "$case\cursor.xml").Hash -eq $mainHash
    ) "Invalid primary was overwritten"

    Assert-True (
        (Get-FileHash "$case\cursor.xml.bak").Hash -eq $backupHash
    ) "Invalid backup was overwritten"

    Write-Host "PASS: two corrupted copies rejected"

    # 5. Incomplete primary state is recovered.

    $case = New-Case "incomplete-primary"

    @{Security = [long]100} |
        Export-Clixml "$case\cursor.xml"

    Write-ValidState "$case\cursor.xml.bak"

    Assert-CollectorStops $case "Invalid agent token"
    Assert-RestoredState $case

    Write-Host "PASS: incomplete state recovery"

    # 6. Negative cursor without backup is rejected.

    $case = New-Case "negative-cursor"

    @{
        Security = [long]-1
        Application = [long]200
    } | Export-Clixml "$case\cursor.xml"

    Assert-CollectorStops $case `
        "Cursor invalid and backup missing. Refusing to reset event positions."

    Write-Host "PASS: negative cursor rejected"

    # 7. A string cursor in backup is rejected.

    $case = New-Case "invalid-backup-value"

    Write-CorruptedState "$case\cursor.xml"

    @{
        Security = "100"
        Application = [long]200
    } | Export-Clixml "$case\cursor.xml.bak"

    Assert-CollectorStops $case `
        "Cursor backup invalid. Refusing to reset event positions."

    Write-Host "PASS: invalid backup value rejected"

    # 8. Missing state is not silently reinitialized.

    $case = New-Case "missing-both"

    Assert-CollectorStops $case `
        "cursor.xml missing. Refusing to reset event positions."

    Assert-True (
        -not (Test-Path "$case\cursor.xml")
    ) "Missing cursor was silently created"

    Write-Host "PASS: missing state rejected"

    Write-Host "CURSOR RECOVERY VERIFICATION: SUCCESS (8 tests)"
}
finally {
    Remove-Item -LiteralPath $root -Recurse -Force
}
