# Remove only the background-worker task registered for the current user.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$userSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$taskName = "TimeLimit Desktop Worker $userSid"
$task = Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction SilentlyContinue
if ($null -eq $task) {
    Write-Host "Scheduled task '$taskName' is not installed."
    return
}
Unregister-ScheduledTask -TaskName $taskName -TaskPath '\' -Confirm:$false
Write-Host "Removed scheduled task '$taskName'."
