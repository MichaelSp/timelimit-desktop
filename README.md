# TimeLimit Desktop

TimeLimit Desktop is an experimental Tauri 2 application with a macOS background
helper and an observe-only Windows shell. The macOS app supports parent-code
enrollment, protected credential storage, bounded policy pulls, trusted-time
checks, encrypted desktop inventory transport, and a same-user helper that
survives closing the window. The Android parent can decrypt and manage typed
desktop app assignments.

This is not an MVP release. The local window shows per-category used and remaining time for registered devices; it is not a health dashboard. The macOS helper connects foreground observations to policy evaluation, usage accounting, durable upload, and system-warning scheduling, but production
eligibility stays closed because the public-API lock state is unknown. Policy-
triggered process termination is not wired: current process-signature evidence
cannot safely exclude same-PID `exec` races or bind identity to termination.
Thus the runtime does not currently account usage, issue production warnings,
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

When the server confirms that a device was removed, the client stops using its
enrollment and retries local cleanup if storage is unavailable. Removal made
while offline can only be detected after reconnecting. Unsent usage for a
confirmed removed device is discarded; complete uninstall and local removal
remain unimplemented.

The macOS helper runs with the logged-in user's permissions; it is not a
tamper-resistant service. The direct-install `.app` is unsigned and
notarization, production installers, automatic updates, and native-platform
integration validation remain release work.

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
