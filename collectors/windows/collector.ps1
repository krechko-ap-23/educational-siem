param(
    [string]$DataDir = (
        Join-Path $env:LOCALAPPDATA "EducationalSIEM"
    )
)

$ErrorActionPreference = "Stop"

$dir = (Resolve-Path -LiteralPath $DataDir).Path
$configFile = Join-Path $dir "config.json"
$tokenFile = Join-Path $dir "agent-token.json"
$cursorFile = Join-Path $dir "cursor.xml"
$lockFile = Join-Path $dir "collector.lock"
$logFile = Join-Path $dir ("collector-" + (Get-Date -Format "yyyyMMdd") + ".log")

$supportedChannels = @(
    "Security",
    "System",
    "Application",
    "OpenSSH/Operational",
    "Microsoft-Windows-PowerShell/Operational"
)
$batchSize = 50
$maxPerChannel = 400

function Protect-EventText {
    param([string]$Value)

    $Value = [regex]::Replace(
        $Value,
        'siem_agent_[A-Za-z0-9_-]{43}',
        '[REDACTED]'
    )

    $Value = [regex]::Replace(
        $Value,
        '(?i)(\bBearer\s+)[A-Za-z0-9._~+/\-]+=*',
        '${1}[REDACTED]'
    )

    return $Value
}

function Write-Log {
    param([string]$Message)

    $line = "{0} | {1}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $Message

    Add-Content -LiteralPath $logFile -Value $line -Encoding UTF8
    Write-Host $line
}

function Save-Cursor {
    param([hashtable]$State)

    $tempFile = Join-Path $dir (
        "cursor-" + [guid]::NewGuid().ToString("N") + ".tmp"
    )

    try {
        $State | Export-Clixml -LiteralPath $tempFile

        if (Test-Path -LiteralPath $cursorFile) {
            [System.IO.File]::Replace($tempFile, $cursorFile, "$cursorFile.bak")
        }
        else {
            [System.IO.File]::Move($tempFile, $cursorFile)
        }
    }
    finally {
        if (Test-Path -LiteralPath $tempFile) {
            Remove-Item -LiteralPath $tempFile -Force
        }
    }
}

function Read-ValidatedCursor {
    param(
        [string]$Path,
        [string[]]$Channels
    )

    $state = Import-Clixml -LiteralPath $Path -ErrorAction Stop

    if ($state -isnot [hashtable]) {
        throw "Invalid cursor state type"
    }

    foreach ($channel in $Channels) {
        if (-not $state.ContainsKey($channel)) {
            throw "Missing cursor for $channel"
        }
    }

    foreach ($key in $state.Keys) {
        if (
            $key -isnot [string] -or
            $supportedChannels -cnotcontains $key
        ) {
            throw "Invalid cursor channel"
        }

        $value = $state[$key]

        if (
            ($value -isnot [int] -and
             $value -isnot [long]) -or
            $value -lt 0
        ) {
            throw "Invalid cursor position"
        }
    }

    return $state
}

function Read-CursorWithRecovery {
    param([string[]]$Channels)

    $backupFile = "$cursorFile.bak"

    $primaryExists = Test-Path -LiteralPath $cursorFile -PathType Leaf

    if ($primaryExists) {
        try {
            return (Read-ValidatedCursor `
                -Path $cursorFile `
                -Channels $Channels)
        }
        catch {
            Write-Log "WARNING: Primary cursor is invalid."
        }
    }

    if (-not (Test-Path -LiteralPath $backupFile -PathType Leaf)) {
        if (-not $primaryExists) {
            throw "cursor.xml missing. Refusing to reset event positions."
        }

        throw "Cursor invalid and backup missing. Refusing to reset event positions."
    }

    try {
        $null = Read-ValidatedCursor `
            -Path $backupFile `
            -Channels $Channels
    }
    catch {
        throw "Cursor backup invalid. Refusing to reset event positions."
    }

    $recoveryId = [guid]::NewGuid().ToString("N")

    $tempFile = Join-Path $dir (
        "cursor-recovery-" + $recoveryId + ".tmp"
    )

    try {
        [System.IO.File]::Copy(
            $backupFile,
            $tempFile,
            $false
        )

        $state = Read-ValidatedCursor `
            -Path $tempFile `
            -Channels $Channels

        if ($primaryExists) {
            $corruptedFile = "$cursorFile.corrupted-$recoveryId"

            [System.IO.File]::Replace(
                $tempFile,
                $cursorFile,
                $corruptedFile
            )
        }
        else {
            [System.IO.File]::Move(
                $tempFile,
                $cursorFile
            )
        }

        Write-Log "WARNING: Cursor restored from backup. Previously accepted events may be replayed."

        return $state
    }
    finally {
        if (Test-Path -LiteralPath $tempFile) {
            Remove-Item -LiteralPath $tempFile -Force
        }
    }
}

# Prevent concurrent collector runs.
try {
    $lock = [System.IO.File]::Open(
        $lockFile,
        [System.IO.FileMode]::OpenOrCreate,
        [System.IO.FileAccess]::ReadWrite,
        [System.IO.FileShare]::None
    )
}
catch [System.IO.IOException] {
    Write-Host "Collector lock unavailable. Skipping this run."
    return
}

try {
    Write-Log "Collector started"

    $config = Get-Content -LiteralPath $configFile -Raw |
        ConvertFrom-Json

    [uri]$uri = $null

    if (
        -not [uri]::TryCreate(
            [string]$config.ingest_url,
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

    $channels = @($config.channels)

    if ($channels.Count -eq 0) {
        throw "No event channels configured"
    }

    foreach ($channel in $channels) {
        if ($supportedChannels -cnotcontains $channel) {
            throw "Unsupported event channel"
        }
    }

    if (
        @($channels | Select-Object -Unique).Count `
            -ne $channels.Count
    ) {
        throw "Duplicate event channels"
    }

    $cursor = Read-CursorWithRecovery -Channels $channels

    $agentConfig = Get-Content -LiteralPath $tokenFile -Raw |
        ConvertFrom-Json

    $token = [string]$agentConfig.token

    if ($token -cnotmatch '^siem_agent_[A-Za-z0-9_-]{43}$') {
        throw "Invalid agent token"
    }

    [guid]$expectedAgentId = [guid]::Empty

    if (
        -not [guid]::TryParse(
            [string]$agentConfig.agent_id,
            [ref]$expectedAgentId
        ) -or
        $expectedAgentId -eq [guid]::Empty
    ) {
        throw "Invalid agent ID"
    }

    $headers = @{
        Authorization = "Bearer $token"
    }

    foreach ($channel in $channels) {
        $sent = 0

        while ($sent -lt $maxPerChannel) {
            $limit = [Math]::Min($batchSize, $maxPerChannel - $sent)

            $filter = "*[System[EventRecordID > $($cursor[$channel])]]"

            try {
                $events = @(Get-WinEvent `
                    -LogName $channel `
                    -FilterXPath $filter `
                    -Oldest `
                    -MaxEvents $limit `
                    -ErrorAction Stop)
            }
            catch {
                if ($_.FullyQualifiedErrorId -like "NoMatchingEventsFound*") {
                    break
                }
                throw
            }

            if ($events.Count -eq 0) {
                break
            }

            foreach ($event in $events) {
                $severity = switch ([int]$event.Level) {
                    1 { "critical"; break }
                    2 { "error"; break }
                    3 { "warning"; break }
                    default { "info" }
                }

                $eventFields = @{}

                [xml]$eventXml = $event.ToXml()

                foreach ($field in @($eventXml.Event.EventData.Data)) {
                    if ($null -ne $field -and
                        -not [string]::IsNullOrWhiteSpace([string]$field.Name)) {

                        $eventFields[[string]$field.Name] =
                            [string]$field.'#text'
                    }
                }

               $source = "windows.$($channel.ToLowerInvariant())"
$message = "$channel event $($event.Id) from $($event.ProviderName)"

$payload = @{
    computer = $event.MachineName
    log_name = $channel
    event_id = $event.Id
    record_id = $event.RecordId
    provider = $event.ProviderName
    event_data = $eventFields
}

if ($channel -eq "OpenSSH/Operational") {
    $source = "windows.openssh"
    $message = [string]$eventFields["payload"]

    if ([string]::IsNullOrWhiteSpace($message)) {
        $message = "$channel event $($event.Id)"
    }

    $payload["service"] = "ssh"
    $payload["synthetic"] = $false

    $pattern = '^Failed password for (?:invalid user )?(?<username>.+?) from (?<ip>\S+) port (?<port>\d+) ssh2$'

    if ($message -match $pattern) {
        $payload["event_type"] = "authentication_failure"
        $payload["outcome"] = "failure"
        $payload["username"] = $Matches["username"]
        $payload["src_ip"] = $Matches["ip"]
        $payload["src_port"] = [int]$Matches["port"]

        $severity = "warning"
    }
}

if ($channel -eq "Microsoft-Windows-PowerShell/Operational") {
    $source = "windows.powershell"
    $payload["service"] = "powershell"
    $payload["synthetic"] = $false
}

$message = Protect-EventText -Value $message

foreach ($key in @($eventFields.Keys)) {
    if ($eventFields[$key] -is [string]) {
        $eventFields[$key] = Protect-EventText `
            -Value $eventFields[$key]
    }
}

$body = @{
    occurred_at = $event.TimeCreated.ToUniversalTime().ToString("o")
    severity = $severity
    source = $source
    message = $message
    payload = $payload
} | ConvertTo-Json -Depth 5

                $response = Invoke-RestMethod `
                    -Uri $uri `
                    -Method Post `
                    -Headers $headers `
                    -ContentType "application/json; charset=utf-8" `
                    -Body ([System.Text.Encoding]::UTF8.GetBytes($body)) `
                    -TimeoutSec 30 `
                    -MaximumRedirection 0 `
                    -ErrorAction Stop

                if (-not $response.id) {
                    throw "SIEM response missing event ID"
                }

                if (
                    [string]$response.agent_id -ne
                    $expectedAgentId.ToString()
                ) {
                    throw "SIEM response agent mismatch"
                }

                if (
                    [string]$response.payload.record_id -ne
                    [string]$event.RecordId -or
                    [string]$response.payload.log_name -ne
                    [string]$channel
                ) {
                    throw "SIEM response record mismatch"
                }

                $cursor[$channel] = [long]$event.RecordId

                Save-Cursor -State $cursor

                $sent++
            }

            if ($events.Count -lt $limit) {
                break
            }
        }

        Write-Log ("{0}: {1} events sent, cursor={2}" -f `
            $channel, $sent, $cursor[$channel])
    }

    Write-Log "Collector finished successfully"
}
catch {
    Write-Log ("ERROR: " + $_.Exception.Message)
    throw
}
finally {
    $lock.Dispose()
}
