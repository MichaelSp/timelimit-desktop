$ErrorActionPreference = 'Stop'
if (-not ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run elevated.' }
$service = Get-Service -Name 'TimeLimitDesktop' -ErrorAction SilentlyContinue
if (-not $service) { Write-Host 'Service is not installed.'; return }
if ($service.Status -ne 'Stopped') { Stop-Service -Name 'TimeLimitDesktop'; $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15)) }
& sc.exe delete TimeLimitDesktop
if ($LASTEXITCODE -ne 0) { throw 'Service deletion failed.' }
