# Elevated half of the disposable Windows enforcement test. Never runs the target.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Source,
    [Parameter(Mandatory)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$Sha256,
    [Parameter(Mandatory)][string]$Account,
    [ValidateRange(30,600)][int]$Seconds = 120
)
$ErrorActionPreference = 'Stop'
$name = [IO.Path]::GetFileName($Source)
if ($name -cnotmatch '^tlsmoke[0-9a-f]{32}\.exe$') { throw 'Not a smoke-test executable.' }
$dir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) ('TimeLimitSmoke-' + [guid]::NewGuid().ToString('N'))
$target = Join-Path $dir $name
$approval = Join-Path $PSScriptRoot 'windows-approve-app.ps1'
$sid = ([Security.Principal.NTAccount]::new($Account)).Translate([Security.Principal.SecurityIdentifier])
$bytes = [byte[]]::new($sid.BinaryLength)
$sid.GetBinaryForm($bytes, 0)
$key = 'HKLM:\SOFTWARE\TimeLimitDesktop\Approved\' + [BitConverter]::ToString($bytes).Replace('-', '').ToLowerInvariant()
if ((Test-Path -LiteralPath $key) -and (Get-Item -LiteralPath $key).GetValue($name)) {
    throw 'Refusing to overwrite an existing approval.'
}
[void](New-Item -Path $dir -ItemType Directory)
try {
    [IO.File]::Copy($Source, $target, $false)
    if ((Get-FileHash -LiteralPath $target).Hash -ne $Sha256) { throw 'Smoke binary changed.' }
    & $approval -Account $Account -ExecutablePath $target
    try { Start-Sleep -Seconds $Seconds }
    finally {
        $record = (Get-Item -LiteralPath $key).GetValue($name)
        if ($record -and $record.EndsWith("|$target")) {
            & $approval -Account $Account -ExecutablePath $target -Revoke
        }
    }
} finally {
    if (Test-Path -LiteralPath $target) { Remove-Item -LiteralPath $target }
    [IO.Directory]::Delete($dir)
}
