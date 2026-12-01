param(
    [string]$Collector = (
        Join-Path (Split-Path $PSScriptRoot -Parent) "collector.ps1"
    )
)

$ErrorActionPreference = "Stop"
$Collector = (Resolve-Path -LiteralPath $Collector).Path

$tokens = $null
$errors = $null

[System.Management.Automation.Language.Parser]::ParseFile(
    $Collector,
    [ref]$tokens,
    [ref]$errors
) | Out-Null

if ($errors.Count -gt 0) {
    $errors | Format-List
    throw "PowerShell syntax check failed"
}

Write-Host "PASS: PowerShell syntax"

$testDir = Join-Path ([System.IO.Path]::GetTempPath()) (
    "siem-test-" + [guid]::NewGuid().ToString("N")
)

New-Item -ItemType Directory -Path $testDir | Out-Null

$configFile = Join-Path $testDir "config.json"
$passed = 0

function Assert-ConfigRejected {
    param(
        [string]$Name,
        [string]$Url,
        [string[]]$Channels,
        [string]$Expected
    )

    @{
        ingest_url = $Url
        channels = $Channels
    } | ConvertTo-Json -Depth 3 |
        Set-Content -LiteralPath $configFile -Encoding UTF8

    try {
        & $Collector -DataDir $testDir
    }
    catch {
        if ($_.Exception.Message -ne $Expected) {
            throw
        }

        Write-Host "PASS: $Name"
        $script:passed++
        return
    }

    throw "FAIL: $Name - collector accepted invalid state"
}

try {
    $url = "https://127.0.0.1:1/ingest/events"

    Assert-ConfigRejected `
        -Name "HTTP rejected" `
        -Url "http://127.0.0.1:1/ingest/events" `
        -Channels @("Security") `
        -Expected "Invalid HTTPS ingest URL"

    Assert-ConfigRejected `
        -Name "Invalid endpoint rejected" `
        -Url "https://127.0.0.1:1/invalid" `
        -Channels @("Security") `
        -Expected "Invalid HTTPS ingest URL"

    Assert-ConfigRejected `
        -Name "Query string rejected" `
        -Url "${url}?test=1" `
        -Channels @("Security") `
        -Expected "Invalid HTTPS ingest URL"

    Assert-ConfigRejected `
        -Name "Unsupported channel rejected" `
        -Url $url `
        -Channels @("Unknown") `
        -Expected "Unsupported event channel"

    Assert-ConfigRejected `
        -Name "Duplicate channels rejected" `
        -Url $url `
        -Channels @("Security", "Security") `
        -Expected "Duplicate event channels"

    Assert-ConfigRejected `
        -Name "Missing cursor rejected" `
        -Url $url `
        -Channels @("Security") `
        -Expected "cursor.xml missing. Refusing to reset event positions."

    Write-Host "Configuration tests passed: $passed"
}
finally {
    Remove-Item -LiteralPath $testDir -Recurse -Force
}

Write-Host "WINDOWS COLLECTOR VERIFICATION: SUCCESS"
