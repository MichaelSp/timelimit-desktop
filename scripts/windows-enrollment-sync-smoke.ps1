[CmdletBinding()]
param([ValidateRange(10,600)][int]$TimeoutSeconds = 120, [switch]$SelfTest, [switch]$LocalBlock,
    [ValidatePattern('^tlsmoke[a-f0-9]{32}\.exe$')][string]$AppName, [switch]$AlreadyConfigured,
    [ValidateRange(0,600)][int]$ObserveSeconds = 0)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ($SelfTest) {
    $tokens = $null; $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($PSCommandPath, [ref]$tokens, [ref]$errors)
    if ($errors.Count) { throw ($errors | Out-String) }
    Write-Host 'PASS: harness PowerShell syntax'
    return
}
if ($env:OS -ne 'Windows_NT') { throw 'Windows is required.' }
$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path -LiteralPath $csc -PathType Leaf)) { throw 'The .NET Framework 4 compiler is required.' }
$root = Join-Path ([System.IO.Path]::GetTempPath()) ('timelimit-smoke-' + [guid]::NewGuid().ToString('N'))
[void][System.IO.Directory]::CreateDirectory($root)
$name = if ($AppName) { $AppName } else { 'tlsmoke' + [guid]::NewGuid().ToString('N') + '.exe' }
$exe = Join-Path $root $name
$source = Join-Path $root 'window.cs'
$child = $null
try {
    @'
using System;
using System.Windows.Forms;
static class SmokeWindow {
    [STAThread] static void Main() {
        Application.EnableVisualStyles();
        var f = new Form { Text = "TimeLimit disposable smoke target", Width = 600, Height = 180, TopMost = true };
        f.Controls.Add(new Label { Dock = DockStyle.Fill, TextAlign = System.Drawing.ContentAlignment.MiddleCenter,
            Text = "Disposable TimeLimit smoke target. Keep this window foreground.\nClosing it manually does not pass the smoke test." });
        Application.Run(f);
    }
}
'@ | Set-Content -LiteralPath $source -Encoding UTF8
    & $csc /nologo /target:winexe /reference:System.Windows.Forms.dll /reference:System.Drawing.dll "/out:$exe" $source
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $exe -PathType Leaf)) { throw 'Compiling disposable target failed.' }
    Write-Host "Disposable app ID: $name"
    if ($LocalBlock) {
        $env:TIMELIMIT_SMOKE_EXE = $exe
        try {
            & cargo test --manifest-path "$PSScriptRoot/../src-tauri/Cargo.toml" --lib windows_disposable_block -- --ignored --nocapture
            if ($LASTEXITCODE -ne 0) { throw 'Local Windows enforcement failed' }
        } finally { Remove-Item Env:TIMELIMIT_SMOKE_EXE }
        return
    }
    $child = Start-Process -FilePath $exe -PassThru
    Write-Host "Target started (PID $($child.Id)). Foreground it briefly for discovery."
    if ($ObserveSeconds -gt 0) {
        if ($child.WaitForExit($ObserveSeconds * 1000)) { throw "FAIL: app exited unexpectedly with code $($child.ExitCode)." }
        Write-Host "PASS: app remained open for $ObserveSeconds seconds; check synced usage independently."
        return
    }
    if (-not $AlreadyConfigured) {
        Write-Host 'Enroll using the desktop UI and verify a successful sync. Assign this exact Windows app ID to a blocked category in the parent UI, then sync again.'
        $answer = Read-Host 'Type READY once enrollment, assignment, and sync are complete (anything else cancels)'
        if ($answer -cne 'READY') { Write-Host 'Cancelled.'; return }
    }
    Write-Host "Bring the target window to the foreground; waiting up to $TimeoutSeconds seconds."
    if (-not $child.WaitForExit($TimeoutSeconds * 1000)) { throw 'FAIL: timed out waiting for enforcement.' }
    if ($child.ExitCode -ne 1) { throw "FAIL: unexpected exit code $($child.ExitCode)." }
    Write-Host 'PASS: disposable target exited with enforcement exit code 1. Enrollment and sync were operator-verified, not independently asserted.'
} finally {
    if ($null -ne $child) {
        if (-not $child.HasExited) {
            [void]$child.CloseMainWindow()
            if (-not $child.WaitForExit(3000)) { $child.Kill(); $child.WaitForExit() }
        }
        $child.Dispose()
    }
    if (Test-Path -LiteralPath $source) { Remove-Item -LiteralPath $source -Force }
    if (Test-Path -LiteralPath $exe) { Remove-Item -LiteralPath $exe -Force }
    if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Force }
}
