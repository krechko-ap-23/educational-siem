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

$exe = Join-Path $env:SystemRoot `
    "System32\WindowsPowerShell\v1.0\powershell.exe"

$expectedArguments = (
    '-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned ' +
    '-File "{0}" -DataDir "{1}"'
) -f $collector, $target

$task = Get-ScheduledTask `
    -TaskName $taskName `
    -TaskPath "\" `
    -ErrorAction SilentlyContinue

if ($task) {
    if (
        @($task.Actions).Count -ne 1 -or
        $task.Actions[0].Execute -ne $exe -or
        $task.Actions[0].Arguments -cne $expectedArguments -or
        $task.Actions[0].WorkingDirectory -ne $target
    ) {
        throw "Unexpected task configuration; removal refused"
    }

    Disable-ScheduledTask `
        -TaskName $taskName `
        -TaskPath "\" |
        Out-Null

    Stop-ScheduledTask `
        -TaskName $taskName `
        -TaskPath "\"

    Unregister-ScheduledTask `
        -TaskName $taskName `
        -TaskPath "\" `
        -Confirm:$false

    Write-Host "Scheduled task removed: $taskName"
}
else {
    Write-Host "Scheduled task already absent"
}

Write-Host "Configuration and cursors preserved"
Write-Host "Windows event logs untouched"
Write-Host "WINDOWS COLLECTOR UNINSTALL: SUCCESS"
