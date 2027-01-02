# Register the background worker for the current Windows user. This does not
# require elevation. Re-run after moving the executable to update its path.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string] $ExecutablePath
)

$ErrorActionPreference = 'Stop'
$resolvedExecutable = (Resolve-Path -LiteralPath $ExecutablePath).ProviderPath
if (-not [System.IO.Path]::IsPathRooted($resolvedExecutable) -or
    -not (Test-Path -LiteralPath $resolvedExecutable -PathType Leaf)) {
    throw 'ExecutablePath must identify an existing executable file.'
}
if ([string]::IsNullOrWhiteSpace([Environment]::GetFolderPath('ApplicationData')) -or -not [System.IO.Path]::IsPathRooted([Environment]::GetFolderPath('ApplicationData'))) {
    throw 'APPDATA must contain an absolute path for the current user.'
}
$appDataPath = [System.IO.Path]::GetFullPath((Join-Path ([Environment]::GetFolderPath('ApplicationData')) 'io.timelimit.desktop.observe'))
$userSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$taskName = "TimeLimit Desktop Worker $userSid"

# Paths cannot contain a double quote on Windows. Quote the data path because
# Task Scheduler passes the argument string to the executable verbatim.
$action = New-ScheduledTaskAction -Execute $resolvedExecutable -Argument "--windows-supervised-worker `"$appDataPath`""
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $userSid
$principal = New-ScheduledTaskPrincipal -UserId $userSid -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName $taskName -TaskPath '\' -Action $action -Trigger $trigger `
    -Principal $principal -Settings $settings -Force | Out-Null
Write-Host "Registered scheduled task '$taskName' for the current user."
