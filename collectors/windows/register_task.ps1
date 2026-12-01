param(
    [Parameter(Mandatory=$true)]
    [ValidatePattern('^[a-z0-9][a-z0-9-]{0,40}$')]
    [string]$Instance
)

$ErrorActionPreference = "Stop"

$target = Join-Path $env:LOCALAPPDATA (
    "EducationalSIEM-" + $Instance
)

$collector = Join-Path $target "collector.ps1"
$taskName = "EducationalSIEM-WindowsCollector-" + $Instance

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

$acl = Get-Acl -LiteralPath $target

if (-not $acl.AreAccessRulesProtected) {
    throw "Installation directory is not protected"
}

$existing = Get-ScheduledTask `
    -TaskName $taskName `
    -TaskPath "\" `
    -ErrorAction SilentlyContinue

$exe = Join-Path $env:SystemRoot `
    "System32\WindowsPowerShell\v1.0\powershell.exe"

$arguments = (
    '-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned ' +
    '-File "{0}" -DataDir "{1}"'
) -f $collector, $target

$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()

if ($existing) {
    $principalId = [string]$existing.Principal.UserId

    if ($principalId -like "S-1-*") {
        $sid = [System.Security.Principal.SecurityIdentifier]::new(
            $principalId
        )
    }
    else {
        $account = [System.Security.Principal.NTAccount]::new(
            $principalId
        )

        $sid = $account.Translate(
            [System.Security.Principal.SecurityIdentifier]
        )
    }

    if (
        @($existing.Actions).Count -ne 1 -or
        $existing.Actions[0].Execute -ne $exe -or
        $existing.Actions[0].Arguments -cne $arguments -or
        $existing.Actions[0].WorkingDirectory -ne $target -or
        $sid.Value -ne $identity.User.Value -or
        $existing.Principal.RunLevel -ne "Limited" -or
        $existing.Principal.LogonType -ne "Password" -or
        $existing.Settings.MultipleInstances -ne "IgnoreNew" -or
        -not $existing.Settings.StartWhenAvailable -or
        $existing.Settings.ExecutionTimeLimit -ne "PT10M" -or
        @($existing.Triggers).Count -ne 1 -or
        $existing.Triggers[0].Repetition.Interval -ne "PT1M"
    ) {
        throw "Existing scheduled task configuration differs"
    }

    Write-Host "Existing scheduled task preserved"
    Write-Host "WINDOWS TASK REGISTRATION: SUCCESS"
    return
}

$action = New-ScheduledTaskAction `
    -Execute $exe `
    -Argument $arguments `
    -WorkingDirectory $target

$trigger = New-ScheduledTaskTrigger `
    -Once `
    -At (Get-Date).AddMinutes(1) `
    -RepetitionInterval (New-TimeSpan -Minutes 1)

$settings = New-ScheduledTaskSettingsSet `
    -MultipleInstances IgnoreNew `
    -StartWhenAvailable `
    -ExecutionTimeLimit (New-TimeSpan -Minutes 10) `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -Disable

$user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name

Write-Host "===== REGISTER SCHEDULED TASK ====="
Write-Host "Task: $taskName"
Write-Host "Account: $user"
Write-Host "Run level: Limited"
Write-Host "Initial state: Disabled"

$secret = Read-Host "Enter Windows account password" -AsSecureString

try {
    $credential = [System.Management.Automation.PSCredential]::new(
        $user,
        $secret
    )

    $password = $credential.GetNetworkCredential().Password

    Register-ScheduledTask `
        -TaskName $taskName `
        -TaskPath "\" `
        -Action $action `
        -Trigger $trigger `
        -Settings $settings `
        -User $user `
        -Password $password `
        -RunLevel Limited `
        -Description "SIEM LAB Windows event collector" |
        Out-Null
}
finally {
    Remove-Variable password, credential -ErrorAction SilentlyContinue
    $secret.Dispose()
}

$registered = Get-ScheduledTask `
    -TaskName $taskName `
    -TaskPath "\"

if ($registered.Settings.Enabled) {
    Disable-ScheduledTask `
        -TaskName $taskName `
        -TaskPath "\" |
        Out-Null

    throw "Unexpected enabled state"
}

Write-Host "Scheduled task registered"
Write-Host "Collector remains disabled"
Write-Host "WINDOWS TASK REGISTRATION: SUCCESS"
