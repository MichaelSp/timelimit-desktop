[CmdletBinding()]
param([ValidateRange(10,600)][int]$TimeoutSeconds = 120, [switch]$SelfTest)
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
$name = 'tlsmoke' + [guid]::NewGuid().ToString('N') + '.exe'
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
    $managed = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) "TimeLimitSmoke\$name"
    Write-Host "In an isolated test VM, have an administrator copy $exe to $managed without preserving source ACLs."
    Write-Host "Run windows-approve-app.ps1 for that managed path and account $([Security.Principal.WindowsIdentity]::GetCurrent().Name)."
    Write-Host 'After testing revoke the approval and remove the managed copy as administrator.'
    Write-Host 'Enroll using the desktop UI. The approved target must be observed before assigning it in the parent app.'
    Write-Host 'Use only an isolated test enrollment and parent-managed test policy.'
    $answer = Read-Host 'Type READY once enrollment and local approval are complete (anything else cancels)'
    if ($answer -cne 'READY') { Write-Host 'Cancelled.'; return }
    if ((Get-FileHash -LiteralPath $managed).Hash -ne (Get-FileHash -LiteralPath $exe).Hash) {
        throw 'Managed copy does not match the disposable target.'
    }
    $child = Start-Process -FilePath $managed -PassThru
    Write-Host 'Foreground the target for several seconds. Wait for encrypted inventory in Android, assign it to a blocked category, then use Refresh and quit the tray.'
    $answer = Read-Host 'Type READY after assignment and tray exit (anything else cancels)'
    if ($answer -cne 'READY') { Write-Host 'Cancelled.'; return }
    if ($child.HasExited) { throw 'Target already exited; repeat with the target backgrounded during assignment.' }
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
