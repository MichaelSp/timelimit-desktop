# Run in elevated 64-bit PowerShell. Never approve a user-managed installation.
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$Account,
    [Parameter(Mandatory)][string]$ExecutablePath,
    [switch]$Revoke
)
$ErrorActionPreference = 'Stop'
if (-not [Environment]::Is64BitProcess) { throw 'Use 64-bit PowerShell.' }
$sid = ([Security.Principal.NTAccount]::new($Account)).Translate([Security.Principal.SecurityIdentifier])
$bytes = [byte[]]::new($sid.BinaryLength)
$sid.GetBinaryForm($bytes, 0)
$key = 'HKLM:\SOFTWARE\TimeLimitDesktop\Approved\' + [BitConverter]::ToString($bytes).Replace('-', '').ToLowerInvariant()
$name = [IO.Path]::GetFileName($ExecutablePath).ToLowerInvariant()
if ($name -notmatch '^[a-z0-9._-]+\.exe$') { throw 'Unsupported executable name.' }
if ($Revoke) {
    if ($PSCmdlet.ShouldProcess("$Account / $name", 'Remove approval')) {
        Remove-ItemProperty -LiteralPath $key -Name $name
    }
    return
}
$file = Get-Item -LiteralPath $ExecutablePath
$base = [Environment]::GetFolderPath('ProgramFiles')
if ($file.PSIsContainer -or -not $file.FullName.StartsWith($base + '\', [StringComparison]::OrdinalIgnoreCase) -or
    $file.Length -gt 512MB -or $file.Name.ToLowerInvariant() -cne $name) {
    throw 'Only managed executables up to 512 MiB under Program Files are supported.'
}
$trusted = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
# Reject write, delete, ownership or DACL grants to any non-admin principal.
# Do not rely on deny rules to cancel allows. Inherit-only ACEs do not apply here.
$writeMask = 0xD0156 -bor 0x40000000 -bor 0x10000000
$item = $file
while ($null -ne $item) {
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse points are not supported.' }
    $acl = Get-Acl -LiteralPath $item.FullName
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted) {
        throw "Untrusted owner: $($item.FullName)"
    }
    foreach ($rule in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq 'Allow' -and
            -not ($rule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -and
            ($rule.FileSystemRights.value__ -band $writeMask) -and $rule.IdentityReference.Value -notin $trusted) {
            throw "Untrusted write access: $($item.FullName)"
        }
    }
    if ($item.FullName -eq $base) { break }
    if ($item -is [IO.FileInfo]) { $item = $item.Directory } else { $item = $item.Parent }
}
if ($null -eq $item) { throw 'Program Files ancestor was not verified.' }
$hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
if ($PSCmdlet.ShouldProcess("$Account / $($file.FullName) / $hash", 'Approve this exact build for usage and termination')) {
    if (-not (Test-Path -LiteralPath $key)) { New-Item -Path $key -Force | Out-Null }
    $record = '{0}|{1}|{2}' -f [DateTime]::UtcNow.ToFileTimeUtc(), $hash, $file.FullName
    New-ItemProperty -LiteralPath $key -Name $name -PropertyType String -Value $record -Force | Out-Null
    Write-Host 'Approval recorded. Relaunch the app before testing.'
}
