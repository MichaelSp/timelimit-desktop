# Run in elevated 64-bit PowerShell to configure one Windows user's local behavior.
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$Account,
    [ValidateRange(1, 86400)][int]$IdleSeconds = 300,
    [switch]$BlockUnassigned,
    [switch]$Remove
)
$ErrorActionPreference = 'Stop'
if (-not [Environment]::Is64BitProcess) { throw 'Use 64-bit PowerShell.' }
$sid = ([Security.Principal.NTAccount]::new($Account)).Translate([Security.Principal.SecurityIdentifier])
$bytes = [byte[]]::new($sid.BinaryLength)
$sid.GetBinaryForm($bytes, 0)
$key = 'HKLM:\SOFTWARE\TimeLimitDesktop\Settings\' + [BitConverter]::ToString($bytes).Replace('-', '').ToLowerInvariant()
if ($Remove) {
    if ($PSCmdlet.ShouldProcess($Account, 'Remove local runtime settings')) {
        if (Test-Path -LiteralPath $key) { Remove-Item -LiteralPath $key }
    }
    return
}
if ($PSCmdlet.ShouldProcess($Account, "Set idle threshold to $IdleSeconds seconds and block unassigned to $([bool]$BlockUnassigned)")) {
    if (-not (Test-Path -LiteralPath $key)) { New-Item -Path $key -Force | Out-Null }
    New-ItemProperty -LiteralPath $key -Name IdleSeconds -PropertyType DWord -Value $IdleSeconds -Force | Out-Null
    New-ItemProperty -LiteralPath $key -Name BlockUnassigned -PropertyType DWord -Value ([int][bool]$BlockUnassigned) -Force | Out-Null
}
