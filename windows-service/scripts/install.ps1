param([Parameter(Mandatory=$true)][string]$ExecutablePath)
$ErrorActionPreference = 'Stop'
if (-not ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run elevated.' }
if (Get-Service -Name 'TimeLimitDesktop' -ErrorAction SilentlyContinue) { throw 'Service already exists; no changes made.' }
$exe = (Resolve-Path -LiteralPath $ExecutablePath).ProviderPath
if (-not (Test-Path -LiteralPath $exe -PathType Leaf) -or [IO.Path]::GetExtension($exe) -ine '.exe' -or $exe.Contains('"')) { throw 'Supply an existing executable path.' }
# The operator must provision the executable and every parent directory with administrator-only write access.
Write-Warning 'The executable and its parent directories must be protected from unprivileged modification before installation.'
New-Service -Name 'TimeLimitDesktop' -BinaryPathName ('"' + $exe + '"') -DisplayName 'TimeLimit Desktop Service' -StartupType Automatic | Out-Null
Write-Host 'Service registered as LocalSystem; it has not been started.'
