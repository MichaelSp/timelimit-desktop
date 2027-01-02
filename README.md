# TimeLimit Desktop

TimeLimit Desktop is an experimental Tauri 2 application with a macOS background
helper and an experimental [Windows worker](#windows-development-setup). The macOS app supports parent-code
enrollment, protected credential storage, bounded policy pulls, trusted-time
checks, encrypted desktop inventory transport, and a same-user helper that
survives closing the window. The Android parent can decrypt and manage typed
desktop app assignments.

This is not an MVP release. The local window shows per-category used and remaining time for registered devices; it is not a health dashboard. The macOS helper connects foreground observations to policy evaluation, usage accounting, durable upload, and system-warning scheduling, but production
eligibility stays closed because the public-API lock state is unknown. Policy-
triggered process termination is not wired: current process-signature evidence
cannot safely exclude same-PID `exec` races or bind identity to termination.
Thus the macOS runtime does not currently account usage, issue production warnings,
or enforce limits. The [full product scope](docs/product-scope.md) defines the
release requirements and acceptance gates; [the MVP inventory](docs/mvp-scope.md)
records the experimental implementation and its gaps.

On macOS, Quartz idle sampling uses the spec's five-minute default. Startup
active-session state comes from CoreGraphics' on-console and login-done facts;
NSWorkspace session and system sleep/wake notifications update it on the AppKit
run loop. The store has a local usage overlay ledger, and the protocol can
atomically queue an explicitly supplied `ADD_USED_TIME_V2` action with a stable
interval ID. Those primitives are now reached by the helper only after strict
session and policy eligibility. Parent configuration of the idle threshold,
macOS unlock detection and verified termination, Windows service and observer,
installer/signing, and end-to-end acceptance remain incomplete.

The macOS helper runs with the logged-in user's permissions; it is not a
tamper-resistant service. The direct-install `.app` is unsigned and
notarization, production installers, automatic updates, and native-platform
integration validation remain release work.

## Windows development setup

Use an isolated Windows 11 x64 test account and a compatible test server and
Android parent. This is **not a qualified parental-control release**. Launching
the tray starts a separate worker for this user; quitting the tray leaves it
running. The worker can terminate approved foreground apps and lose unsaved
work. It is not the LocalSystem service in [windows-service](windows-service/README.md).
The user can stop it or modify its per-user state. Local authenticated loopback
IPC relies on the user's private roaming app-data directory. Do not use shared
profiles or multiple sessions of the same account.

Windows requests a full category snapshot including interval usage. If the
server advertises desktop sync v1 but omits the optional desktop policy, the
worker matches its device to the assigned child in the standard sync response
and samples the same server's `/time` endpoint. It uses the child's time zone,
not the PC clock. Incomplete category groups, unsupported child restrictions
and ambiguous assignments are rejected. Only reserved `windows.app.x` package
identities map to Windows executables; ordinary Android apps are ignored.
Reading these assignments does not publish a plaintext installed-app list.

1. Build the UI and native app as below. From the managed account, optionally
   register login startup with
   `./scripts/windows-worker-install.ps1 -ExecutablePath 'C:\path\to\timelimit-desktop.exe'`.
   The tray starts the scheduled worker when installed; otherwise it launches
   an unsupervised worker. Reinstall older tasks to enable supervision.
   Launch the app and enroll with an Android-issued code.
2. In elevated 64-bit PowerShell, an administrator must approve each managed
   application, for example
   `./scripts/windows-approve-app.ps1 -Account 'PC\Child' -ExecutablePath 'C:\Program Files\Example\study.exe'`.
   Only use trusted, administrator-maintained installations. The script checks
   file and directory permissions through Program Files and rejects reparse
   points. Approval pins the account SID, exact path and SHA-256 in HKLM.
   One build per executable name per account is supported. Relaunch the app
   after approval. Revoke before changing installation permissions or updating
   the binary; approve the new build separately. This local opt-in is not
   Android signer approval or proof against privileged image replacement.
3. Use the approved app in the foreground. On successful background sync, the
   worker attempts to publish its encrypted name and Windows ID. Assign it in
   Android and use **Refresh** or wait for polling. Check the warning at one
   minute or less, then foreground the app again after dismissing the dialog.
   Test tray exit with [the disposable smoke harness](scripts/windows-enrollment-sync-smoke.ps1).
   For an already assigned smoke target, an administrator can instead run
   [the temporary approval helper](scripts/windows-smoke-approval.ps1) with
   `-Source`, an independently verified `-Sha256`, and the managed `-Account`.
   It copies only a `tlsmoke<32 lowercase hex digits>.exe` into a fresh Program Files
   directory. Launch that copy as the managed user, not as administrator.
   The helper revokes approval and removes its copy after 120 seconds by default;
   leave it running until cleanup completes.
   Unapproved apps are never controlled. By default, approved but unassigned
   apps are allowed and the idle threshold is five minutes. To override both
   locally, in elevated 64-bit PowerShell run
   `./scripts/windows-configure-user.ps1 -Account 'PC\Child' -IdleSeconds 300 -BlockUnassigned`.
   Omit the switch to allow unassigned apps; use `-Remove` to restore defaults.
   These settings belong to the OS account, not the Android device. Remove
   them before re-enrollment. Parent health reporting,
   compatibility preflight and the real cross-repository journey remain unverified.
4. To remove an approval repeat step 2 with `-Revoke`. Remove any local settings
   as described above. Run
   `./scripts/windows-worker-remove.ps1` as the managed user to remove login
   startup. Quit the tray and sign out to stop any remaining worker. Removing
   startup does not remove enrollment. Before deleting local data, reconcile
   usage; unsent changes will be lost. Remove the device in the parent app.
   With the worker stopped, remove only this test account's TimeLimit entries
   in Windows Credential Manager (services `io.timelimit.desktop` and
   `io.timelimit.desktop.inventory`) and its
   `%APPDATA%\io.timelimit.desktop.observe` directory. Server retention is separate.

## Development

Use Node.js with bun, Rust/Cargo, and the native [Tauri 2 prerequisites](https://v2.tauri.app/start/prerequisites/).
Intended targets are macOS 15+ Apple Silicon and Windows 11 x64; these targets
are not yet release-qualified. Commands run from this directory:

```sh
bun install --cwd ui
bun run --cwd ui build
cargo install tauri-cli --version '^2' --locked
cargo tauri dev
```

The UI has no runtime bun dependencies. The static UI is built before launch.
`cargo tauri build --no-bundle` builds a local executable; it does not package or
sign a production release.

```sh
cargo test --workspace
cargo test --manifest-path src-tauri/Cargo.toml
cargo fmt --all --check
npm --prefix ui run check
npm --prefix ui run build
cargo check --manifest-path src-tauri/Cargo.toml
```

The pure Rust workspace excludes the native shell. Store tests use bundled
SQLite; a C compiler may be needed. The shell has its own Cargo manifest and
lockfile.

## Repository automation

Pull requests and pushes to `main` run Rust formatting, tests and Clippy, UI
type-check/build, native shell tests on Linux/macOS/Windows, and workflow lint.
CodeQL scans Rust, TypeScript, and Actions workflows. Renovate is configured for
weekly Cargo, npm, Bun, and Actions updates; its GitHub App must be enabled for
the repository. Release Drafter keeps an unreleased draft and derives SemVer
bumps from Conventional Commit messages (`!` breaking change, `feat` minor,
`fix`/`perf` patch). A weekly workflow publishes the draft only when commits
exist since the last release.

Manual native check: launch the app, enroll only with a parent-issued code,
confirm unavailable or unknown values stay explicit, close/reopen through the
tray, and quit from the tray. macOS helper registration is opt-in; see the
commands and lifecycle limitations in [docs/mvp-scope.md](docs/mvp-scope.md).
Compilation alone does not validate AppKit, launchd, or tray behavior.

### Windows GNU tray runtime

After building the x64 Windows GNU tray executable, stage its WebView2 loader
next to the executable before launching it:

```powershell
./scripts/windows-stage-webview2-loader.ps1
# For a release build or a custom Cargo target directory:
./scripts/windows-stage-webview2-loader.ps1 -Profile release -TargetDirectory 'C:\path\to\target'
```

The script uses the x64 loader from the `webview2-com-sys` build output and
fails if no executable or loader exists, or if multiple different loaders are
present. In the latter case, clean stale build outputs and rebuild. This stages
only the loader DLL; the WebView2 runtime is still required on the machine.
For an explicit Cargo target triple, pass its directory (for example,
`src-tauri/target/x86_64-pc-windows-gnu`) as `-TargetDirectory`.
