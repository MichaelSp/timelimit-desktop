param(
    [ValidateSet('debug', 'release')]
    [string]$Profile = 'debug',
    [string]$TargetDirectory = (Join-Path $PSScriptRoot '..\src-tauri\target')
)

$ErrorActionPreference = 'Stop'
$profileDir = Join-Path $TargetDirectory $Profile
$exe = Join-Path $profileDir 'timelimit-desktop.exe'
if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) {
    throw "Tray executable not found: $exe. Build it first or specify -TargetDirectory and -Profile."
}
$buildDir = Join-Path $profileDir 'build'
$candidates = @(Get-ChildItem -LiteralPath $buildDir -Directory -Filter 'webview2-com-sys-*' -ErrorAction Stop |
    ForEach-Object { Join-Path $_.FullName 'out\x64\WebView2Loader.dll' } |
    Where-Object { Test-Path -LiteralPath $_ -PathType Leaf })
if ($candidates.Count -eq 0) {
    throw "No x64 WebView2Loader.dll found in $buildDir. Build the Windows GNU tray first."
}
$hashes = @($candidates | ForEach-Object { (Get-FileHash -LiteralPath $_ -Algorithm SHA256).Hash } | Select-Object -Unique)
if ($hashes.Count -ne 1) {
    throw "Multiple different WebView2 loaders found in $buildDir. Clean stale build outputs and rebuild before staging."
}
$destination = Join-Path $profileDir 'WebView2Loader.dll'
Copy-Item -LiteralPath $candidates[0] -Destination $destination -Force
Write-Host "Staged $destination from $($candidates[0])"
