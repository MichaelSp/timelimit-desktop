# TimeLimit Desktop MVP scope

This is the historical MVP boundary and experimental implementation inventory.
The [full product scope](product-scope.md) defines the current product
requirements and release gates; the MVP boundary below does not establish
product readiness. Implementation notes in this document describe experimental
slices, not end-to-end acceptance.

## Supported release

- Intended supported release remains Windows 11 x64 and macOS 15+ on Apple
  Silicon. This Mac-hosted implementation run targets macOS 15+ on Apple
  Silicon; Windows-specific implementation and acceptance may remain incomplete
  because they cannot be validated on this host.
- One parent-authorized TimeLimit child/device per standard OS account.
- A Tauri tray application backed by a native service and a per-session
  observer. When registered, the local window shows category time; it is not a
  progress/health dashboard. Closing the tray must not stop observation or
  enforcement.
- Direct, manually installed development/release packages are sufficient for
  MVP validation. Production signing, auto-update, MDM, App Store, Windows
  ARM64, and Intel macOS are follow-up release work.

## Required end-to-end behavior

1. **Client registration:** parent starts a normal add-device-code flow. The
   desktop client binds the approved TimeLimit device to the current supported
   OS account and stores its credential outside child-writable locations.
2. **Server connection:** client proves healthy HTTPS connectivity, obtains a
   trusted time anchor where policy requires it, pulls the assigned server
   status/rules, uploads numbered usage actions, and reconnects using bounded
   retry. Socket.IO may accelerate invalidation; tested HTTP polling remains
   the fallback. A lost reply retries the same sequence and payload.
3. **Rule enforcement:** support only policy features whose Android-compatible
   fixtures pass: assigned application/category limits, selected-weekday or
   daily limits, blocked minutes, temporary exceptions, extra time, configured
   timezone, and explicit unassigned-app behavior. Unsupported policy blocks
   activation and is surfaced to the parent; it is never silently ignored.
4. **Observe apps:** while the bound user session is awake, unlocked, active,
   and below the configured idle threshold, identify the foreground supported
   application, account it once, and publish observer health. Background work
   does not count. Unknown, changed, or unverifiable executables follow the
   configured unassigned-app rule rather than being silently allowed.
5. **Enforce supported apps:** warn before exhaustion, then have the service
   resolve and terminate the verified process instance for a blocked supported
   app. The app may run briefly before termination and unsaved work can be
   lost; setup and actionable system warning must say so. Service/observer/clock/policy
   degradation is reported to the parent. The desktop app may show per-category
   used and remaining time only while the device is registered; it must not show
   observer health, enforcement health, or sync-progress.

## Required server and parent compatibility gate

Desktop enrollment does not ship against a pretend local contract. Before a
desktop device can enroll, the server and compatible Android parent release
must provide: typed desktop identities in encrypted inventory, desktop
capability/health display, policy selection for desktop apps, and a negotiated
sync checkpoint/receipt capability (or a tested equivalent reconciliation
invariant). Existing operator server UI is not the parent-management UI.

## Explicit MVP exclusions

- Resistance to an administrator/root user, kernel compromise, recovery boot,
  or every child same-user bypass.
- Browser-tab/site controls, screenshots, key logging, content inspection,
  whole-session lockout, and global offline allowance coordination.
- Mandatory macOS Endpoint Security, Windows kernel drivers, or enterprise
  application-control deployment.
- Policies not proved compatible with Android fixtures. They fail closed for
  desktop activation instead of receiving best-effort interpretation.

## Acceptance checklist

- A parent can register one macOS device using the actual server flow. Windows
  registration is tracked separately and is not claimed complete from this
  Mac-only validation.
- Each client reports connected/last-sync/observer/enforcement health to the
  parent; tray exit leaves service and observer operating. The local app shows
  category time only for a registered device, and does not show health or
  sync-progress.
- A rule made by the compatible parent reaches the macOS device; an updated rule
  takes effect without reinstalling. Windows parity remains unverified here.
- A supported foreground app accrues only eligible active usage. Lock, sleep,
  idle, foreground switch, restart, and network loss have fixture and
  platform-test coverage.
- Exhausting a supported app's allowance warns then terminates only the
  verified target process. A changed PID is never killed by stale identity.
- Network loss retains cached policy and local accounting; reconnect sends
  durable numbered actions exactly once logically, including after a lost
  response/restart test.
- Unsupported policy, stale/absent observer, untrusted time when required, or
  unavailable protected storage produces explicit degraded/not-active status
  for the parent; the desktop app shows no status text.
- Automated unit/contract tests plus a real macOS integration run cover the
  macOS path. Real Windows integration remains required before claiming the
  original cross-platform release scope complete.

## Milestones

1. **Compatibility contract:** server receipt/checkpoint, encrypted desktop
   inventory, and Android parent-management support; shared Android/Rust
   fixtures establish the supported rule subset.
2. **Native enforcement path:** service, authenticated local IPC, per-session
   observer, stable application identity, protected store, and verified
   process termination on macOS; repeat and validate platform-specific work on
   Windows separately.
3. **Integrated MVP:** enrollment, sync/retry/reconciliation, policy
   evaluation/accounting, parent-reported health, actionable system warnings,
   supported-app enforcement, and macOS end-to-end acceptance. Windows
   end-to-end acceptance remains outstanding.

No milestone is complete on a local-only prototype or a mocked server path.

## Current experimental enrollment slice

The desktop can now use a parent add-device code with the existing
`POST /child/add-device` contract, then manually pull `/sync/pull-status` with
the required empty legacy client status. A strict bounded parser requires the
optional server descriptor `desktopSync: { version: 1 }` before it can regard a
response as a compatible desktop policy snapshot. Missing, malformed, expanded,
or unsupported versions are explicitly `unsupported_policy` and inactive. It
then extracts and atomically persists a bounded allowlist of category IDs and
titles, application assignments, rules, and usage records, bound to the current
server/device/credential identity. User records, credentials, raw responses,
ciphertext, and server app inventory never enter SQLite or the webview. Deltas
without a coherent base and every unknown or unsupported feature are explicitly
non-usable (`unsupported_policy`); they cannot become policy-evaluation input.
The client now parses the category weekly blocked-minute bitmask from the typed
`desktopPolicy` snapshot into canonical Monday-first half-open minute ranges and
records whether the current trusted minute is blocked in the in-memory policy
decision. Malformed/noncanonical ranges keep the whole snapshot unsupported.
The typed lane also retains category `tempBlocked`, `tempBlockTime`, and `dlu`
fields. Temporary blocking clears only when the trusted lower time bound is
strictly later than a nonzero `tempBlockTime`; missing expiry and equality stay
blocked. Category limits are suspended only when the trusted upper bound is
strictly before `dlu`, which suppresses time-rule and blocked-minute decisions.
At equality, or when clock uncertainty reaches the deadline, limits stay active.
The legacy parser continues to classify these nonzero fields as unsupported.
User-level `disableLimitsUntil` is outside the typed contract and remains
unsupported.
Per-rule `e` expiry values are now accepted as positive JavaScript-safe Unix
milliseconds, preserved in the bounded cache, and default to no expiry for older
snapshots. Invalid expiry values keep the snapshot unsupported. The isolated
remaining-time evaluator excludes a rule once the trusted clock lower bound is
at or beyond its expiry, so uncertainty crossing an expiry conservatively keeps
the rule active. This remains calculation-only and does not change status/UI or
enforcement behavior.
This records schedule state only; it does not yet terminate apps. Other
unsupported category features remain gated. The native helper evaluates a
fresh foreground sample against a bound, ready policy using the in-memory
trusted clock. Usage accrual is suppressed when the decision marks the current
minute blocked, a temporary block active, or the normal and extra allowance
exhausted. macOS
samples Quartz's public input-idle API with the five-minute spec default.
Parent configuration is not wired. Startup active-session state comes from the
public CoreGraphics on-console and login-done properties; NSWorkspace active/
resign and system will-sleep/did-wake notifications update active and awake
state on the helper's AppKit run loop. Missing startup properties remain
unknown. The unlocked fact remains unknown: documented Window Server session
properties expose no reliable lock bit, and foreground or active-session state
is not used as proof of unlock. Screen-sleep notifications are not treated as
system sleep or lock. The gate requires every fact to be positive, so
production policy evaluation stays inactive and no usage can be accounted or
uploaded. This guard does not terminate apps or warn before exhaustion; those
behaviors remain missing, and the macOS eligibility gate remains closed.

The macOS background runtime now records foreground bundle IDs and bounded
display names in a separate native Keychain item bound to the enrollment's
server, device, and credential identity, with a 128-unique-app cap. The
cumulative set is restored after restart and sent as a complete format-3
snapshot, so parent inventory replacement retains earlier observations.
SQLite stores no raw app identities or separate inventory snapshot; it stores
only an HMAC-SHA-256 digest keyed by
the enrollment inventory key to suppress unchanged snapshots, atomically with
the existing immutable encrypted outbox action. A failed action retries the
exact outbox bytes; a newer complete snapshot waits until that pending action
is delivered.
This observation path does not verify app signatures or prove session unlock.
Policy evaluation remains inactive while the unlocked-session fact is unknown;
observation and parent assignment do not establish enforcement.

The store crate has a local usage overlay ledger keyed by enrollment, category,
and day. A supplied full-day `ADD_USED_TIME_V2` action, interval tombstone,
effect metadata, and outbox action are committed atomically. A matching receipt
persists its acknowledged-through boundary; only a later complete supported
pull that includes the expected full-day usage can retire ordinary usage
effects. Extra-consuming effects also pin the grant amount and day scope at
queue time; they retire only when that pull reports the exact remaining grant
and scope. A receipt alone, a changed scope, or an independently changed grant
does not retire them. Restart and failed pulls retain the boundary and overlay.
Policy evaluation applies the maximum of authoritative server usage and the
local baseline plus deltas, and subtracts pinned local extra consumption from
the grant. The runtime splits accounting at the normal allowance boundary and
caps extra consumption at the scoped grant. Partial-day slots and session
durations remain unsupported. The observer-to-accounting path still does not
run in production because the macOS unlocked fact remains unknown; the
eligibility gate above stays closed.

## Experimental trusted-time contract

The desktop may opt into desktop-policy version 2 independently of the legacy
desktop-sync capability. The server returns a canonical IANA time-zone name
and server timestamp; old servers receive one bounded retry using the
version-1 request. The Rust protocol validates the typed sample, measures the
v2 pull with a sleep-inclusive macOS monotonic source, and holds a verified
anchor only in `Connection` memory. Version-1 responses remain unchanged. The
anchor resets on process restart or enrollment change and expires after the
verifier freshness window. It is not persisted. Active policy evaluation uses
this anchor and becomes inactive when time is absent, stale, or ambiguous.
Accounting and enforcement remain unwired.

The policy crate now converts a bounded trusted Unix-time interval and canonical
IANA timezone into Android-compatible local calendar coordinates (Monday = 0,
epoch day, minute of day, and Monday week start). Both uncertainty endpoints
must land in the same local date and minute. `EvaluationTime` can derive those
coordinates from the in-memory trusted clock and fails closed for stale or
boundary-straddling anchors. The native helper uses these coordinates during
in-memory policy evaluation. This does not establish session eligibility or
usage permission. No decision is exposed to status UI, and no accounting or
enforcement is active.

The device credential and registration metadata are stored through the native
macOS/Windows credential store, not SQLite or the webview. Closing the window
keeps the native process running; quitting does not discard a valid enrollment.
The server-side device remains managed in the parent app. This is durable
enrollment storage, not the completed MVP.

Server URLs require HTTPS (loopback HTTP is allowed for local development).
Requests have a 15-second timeout, a 2 MiB response limit, and no redirects.
Failed registration replies can leave a device created on the server: check
the parent app before retrying. If registration succeeds but the first status
pull fails, the native process retains the credential so the next background
sync can retry. A successful sync refreshes the in-memory active evaluation;
that evaluation is cleared whenever its policy, enrollment, clock, or observer
inputs are unavailable or stale. It has no accounting or enforcement effect.

## Current macOS package and background-sync slice

The macOS build now emits a direct-install `.app` bundle. It is unsigned and
not notarized; signing and distribution packaging are release follow-up work.
This host cannot produce a DMG because macOS denies the required Finder
automation, so a DMG is deliberately not configured as a build target.

On macOS the same executable's `--background-service` mode runs without Tauri,
windows, webviews, or a tray. The GUI starts a detached helper if needed and
proxies enrollment and manual sync to it. Closing the window or choosing Quit
does not stop that helper. A kernel file lock admits one runtime owner before
storage is opened; the GUI opens no database and starts no observer/sync worker.
The helper refreshes policy and desktop capability every 60 seconds after each
completed background attempt. Invalid or oversized responses invalidate the
cache; transient network failures retain it. The helper evaluates a received
policy in memory against its current native observation and trusted clock.
Eligible same-target samples can accrue bounded one-second usage intervals and
hand them to the worker-owned SQLite/protocol path. The worker commits each
interval and immutable outbox action atomically; retry reuses its process-scoped
interval ID. Segments reset at policy generation, enrollment, category, day,
target, stale-sample, and process boundaries. Uncommitted segments do not resume
after process restart. Production session eligibility still requires a
positively known unlocked state, which public macOS APIs do not provide, so
production currently emits no usage intervals. This path does not enforce
limits.

## Desktop policy compatibility gate

The legacy server status wire still contains Android package-name assignments
in `categoryApp.apps`; those strings are not desktop identities and the desktop
parser deliberately does not reinterpret them. Parent management uses the
separate `desktopManagement: { version: 1 }` capability, a bounded complete
assignment snapshot, and an authenticated typed action; it does not change the
exact `desktopSync` version-1 descriptor or Android's legacy key-serving
behavior. The parent can inspect decrypted desktop inventory and assign,
reassign, or unassign a canonical bundle ID. The UI shows only server-read-back
assignments as confirmed. Desktop inventory normalizes macOS bundle IDs to
lowercase canonical identity while retaining the raw AppKit identity for exact
process revalidation. This parent flow is separate from the remaining desktop
MVP gaps: usage accounting, active-session eligibility, and enforcement are not
complete.

The Android parent ingests `devices2[].desktopInventory`, requests type-3 keys,
accepts a returned key only after the existing authenticated key-response flow
verifies it against the bounded format-3 ciphertext, then decrypts and durably
stores the strictly validated typed desktop inventory. Its device screen offers
category selection through the authenticated parent-action pipeline and
refreshes the server-authoritative assignment snapshot. Empty snapshots clear
stale local rows; oversized or duplicate snapshots are rejected rather than
partially applied. The existing typed policy projection continues leaving
Android package assignments and legacy responses unchanged. Extending
`desktopSync` itself remains incompatible because version-1 clients require
that descriptor to contain only `version`.

Both processes use Tauri's existing app-data location,
`~/Library/Application Support/io.timelimit.desktop.observe`, and the existing
Keychain service `io.timelimit.desktop`. Enrollment is reloaded before helper
requests/background sync; unavailable credential storage clears the in-memory
credential and prevents authenticated sync. GUI requests use bounded Unix-socket
frames in a private directory with both peers authenticated to the same OS UID.
The one-use add-device code crosses that local channel during enrollment. Device
credentials and raw foreground identities never appear in IPC responses, plist
arguments, or logs. Same-user code can impersonate either peer or stop this
user-owned helper; this is not tamper-resistant enforcement.

Login startup is opt-in. After copying the app to `/Applications` or
`~/Applications`, run its stable installed executable explicitly:

```sh
"/Applications/TimeLimit Desktop.app/Contents/MacOS/timelimit-desktop" --install-background-service
"/Applications/TimeLimit Desktop.app/Contents/MacOS/timelimit-desktop" --remove-background-service
```

Installation validates the app bundle/identifier and creates a user LaunchAgent
with only the absolute executable path and `--background-service` argument, then
bootstraps it in the user's GUI session. Removal boots it out and removes that
matching plist; it preserves enrollment and local state. Installation never runs
automatically or from tests. An existing plist causes installation to stop;
remove the existing registration before reinstalling or moving the app. Without
registration the helper survives tray exit but has no login/crash restart
guarantee. With registration launchd restarts it during that user's login
session. Logout ends session observation. Platform integration of this lifecycle
still needs validation; Windows keeps its existing in-process behavior.

## Experimental encrypted inventory transport

Android now has a strict format-3 cryptographic receive primitive with bounded
container size and non-negative generation/counter validation. Its parent sync
path ingests the inventory container, connects type-3 key requests and
authenticated key-response verification/storage, then decrypts format-3
inventory and atomically persists validated typed desktop identities in the
parent database. The Android parent now decrypts and displays desktop inventory
and supports category assignment through its authenticated parent-action flow.
This closes the inventory-management compatibility gap; it does not complete
the desktop MVP.

The desktop durably sends `UPDATE_DEVICE_STATUS` with
`platformType: "desktop"` and `platformLevel: 1` before desktop inventory, so
the server records the capability gate. Format-3 inventory uses an SQLite
counter reservation committed before AES-GCM encryption. The exact canonical
`UPDATE_DESKTOP_INVENTORY` action is then assigned one durable action number.
Requests checkpoint that action number and the SHA-256 of its exact payload; a
lost reply retries identical action bytes/checkpoint, and only a matching
`desktopReceipt` retires the outbox. HTTP success alone never acknowledges it.
The bounded request prefix is pinned per enrollment until that receipt arrives,
so later queued actions and app restarts cannot change a retry. The schema
migration preserves existing outbox rows and usage overlays; batches already
in flight before this migration have no stored checkpoint to recover.
Schema 10 pins the grant amount and day scope on new usage effects. Migrated
usage-only effects keep an unknown grant baseline, which does not affect their
legacy accounting path; any migrated extra consumption remains inactive.

The desktop can encode an explicitly supplied daily `ADD_USED_TIME_V2` usage
delta, including `etts` for only the extra time actually consumed, and a
caller-supplied stable interval ID; it atomically commits them with the local
overlay and schema-10 grant baseline through the same durable outbox. Reusing an interval ID is
reported as a duplicate even if the supplied amounts change, including after
acknowledgement and store reopen; distinct IDs may carry equal amounts. Other
pending actions may coexist, subject to the global outbox cap. Values remain in
milliseconds and are bounded to Android-compatible integers. Delivery retries
resend only persisted outbox bytes.
The runtime calls this transport primitive only after strict local eligibility,
target revalidation, and a complete bounded interval. Queue backpressure pauses
accrual while one interval is pending; storage failures retry the same interval
ID. macOS idle sampling uses public Quartz APIs with a five-minute
default threshold matching spec §6; parent configurability is not wired. The
helper tracks active-session and system awake state from a CoreGraphics startup
snapshot and retained NSWorkspace active/resign and will-sleep/did-wake
notifications. Unknown startup facts fail closed; positive startup active and
awake facts are sampled from the documented public interfaces. The unlocked fact remains
unknown because public session properties do not expose a reliable lock bit.
Screen sleep is not treated as system sleep or proof of locking. Policy
evaluation remains fail-closed.

After a supported full status pull returns one well-formed record for the
enrolled device with no `pk`, the desktop publishes its enrollment-bound
signing public key as `UPLOAD_DEVICE_PUBLIC_KEY` through that same immutable
outbox and checkpoint/receipt contract. A receipt confirms action delivery
only. The next successful full pull must return exactly one own-device record
whose base64 key decodes to the same 32 bytes before the local binding is
considered verified. Missing, malformed, duplicate, unsupported, or conflicting
records never establish trust or trigger key replacement. The desktop now
consumes bounded server `krq` batches only after a later full pull confirms the
enrollment's exact published key.

A focused Rust `crates/keyexchange` library now contains the tested local
XEdDSA/X25519/AES key-exchange primitives, exact Android request/response
signature serialization, and a tested responder primitive for one targeted
type-3 request. The primitive checks request type/device/category, sender
signature, bounded sequences, and contributory X25519 agreement before it
returns signed action fields. The native sync path matches the sender ID to a
unique device record and verifies its published signing key. It binds the
reply action, `kri` server cursor, and authenticated sender replay high-water
mark in one SQLite transaction. Retries resend the immutable action bytes;
unknown sender keys hold the cursor, while invalid signatures and authenticated
unsupported requests advance it without a reply. The signature proves device
possession, not parent/administrator role. A standalone
JVM fixture using Android's
Curve25519-Java 0.5.0 verifies signatures in both directions and matching
X25519 shared secrets; Android parent-side type-3 key acquisition and response
validation are now wired. Enrollment now persists a stable signing key and
random format-3 inventory key in one versioned, enrollment-bound native keyring envelope;
SQLite remains metadata-only except for bounded cursor, replay, and immutable
action state. Keyring-envelope restore round-trip and malformed/binding failure
cases are tested. The desktop publishes its signing key through the durable
action outbox after a supported full pull reports it absent, then requires a
later pull with the matching server record before it replies to requests. This
integrates the desktop's type-3 reply path with Android parent key acquisition
and response validation; parent decryption, inventory display, and assignment
UI are implemented. The minimal encrypted model contains a canonical
app ID and display name only; paths, PIDs, credentials, ciphertext, and raw observer evidence are
not exposed to the tray/webview. This is transport only: it does no accounting
or enforcement. The separate native policy evaluator holds its decision in
memory only.

## Pure enforcement decision slice

The dependency-free `crates/enforcement` core models canonical local app keys,
policy assignments, and exact process-instance matching (app, PID, boot identity,
and non-reusable creation identity). A supported block assignment produces a
termination authorization only when the candidate exactly matches current,
locally verified evidence. Missing, stale, unknown, mismatched, or unsupported
inputs produce an explicit non-active decision with no termination target;
they never imply unrestricted access. The core does not interpret server rules.

Parsing an app key or process claim does not verify it. Verified evidence and
termination authorizations have private fields and no public constructor or
deserializer; only internal unit-test fixtures can currently supply verified
evidence. On macOS, the enforcement crate now has native identity groundwork:
`kern.boottime` supplies the boot epoch and `proc_pidinfo` with
`PROC_PIDTBSDINFO` supplies the PID's start seconds and microseconds. These
values are checked against the complete claimed process coordinates. An exact
coordinate match still returns `UnsupportedApp`, not verified evidence. The
Tauri process adapter now has a separate, explicit Security.framework probe for
a PID: after dynamic signature validation it captures the signed identifier,
optional Team ID, a hash of the binary designated requirement, and the process
UID/start time, with bounded metadata and revalidation. This probe is deferred
off the one-second observer path and is not wired to policy authorization or
eligibility. The private AppKit force-terminate method now also requires
captured signing evidence to revalidate unchanged before it can act; no runtime
caller currently invokes it. The server assignment still contains only a
bundle ID, so local signing evidence cannot establish a parent-approved app
identity. Unsigned, invalid, unavailable, or changed evidence remains
unsupported. Query failures and changed process coordinates fail closed as
unknown, missing, or stale.

The PID-based Security.framework lookup is not sufficient to authorize
termination: checking PID and process start time before and after does not detect
an `exec` that keeps the same process instance but changes its executable during
signature lookup or between revalidation and termination. No supported
audit-token acquisition path has been established for this runtime. The macOS
SDK exposes `TASK_AUDIT_TOKEN` through `task_info`, but that requires a task
port; Apple's debugger entitlement documentation describes target- and
authorization-dependent access, which is not an established MVP deployment
path. `SecCodeCreateWithXPCMessage` is another audit-token-backed identity path,
but requires an XPC message from the target. Until a supported path binds code
identity and termination to one stable process execution, the runtime must not
invoke policy-triggered termination.

A future trusted native verifier must additionally establish app identity,
session eligibility, and freshness independently of child input. A future
termination adapter must re-query and act on the same complete process execution,
including protection against both PID reuse and `exec` races. The app-key syntax
is local and does not establish a server wire contract.

The experimental macOS observer runs on the background helper's main thread
after pumping the AppKit run loop. That thread retains the native
`NSRunningApplication` target and samples bundle identifier, display name, PID,
and monotonic sample time. One serial I/O worker owns the Unix listener,
enrollment, SQLite, Keychain, and HTTP sync. The threads exchange only coarse
observer state, immutable policy inputs, and a bounded bundle-ID/display-name
record on foreground changes; the observation timestamp and AppKit targets
stay on the main thread. App identities cross only to the worker's Keychain
inventory path and never enter logs, IPC, webview, or SQLite. Main-thread policy evaluation continues while
registration or sync is blocked, and clears on stale observation, stale clock,
input invalidation, or worker exit. Foreground IPC returns coarse state only.
The owner lock remains held until the worker has exited and been joined. This
does not account usage or enforce limits. macOS samples input idle and requires
active, awake, unlocked, and below-threshold facts before policy evaluation;
active and unlocked are currently unknown, so the gate stays closed. A pure,
deterministic warning episode machine now emits one transition at 60 seconds
or less and one exhaustion transition, resetting on missing/ineligible input,
positive allowance after exhaustion, or a changed policy/category/app/instance
key. Episode identity fingerprints category assignment, rules, grant-day scope,
blocked ranges, temporary-block and limit-scope fields, plus timezone. It
excludes usage, accounting, version metadata, and grant amount. A separate
tracker observes validated effective allowance after local usage overlays:
consumption, acknowledgement, and equal allowance do not reset an episode;
each observed allowance increase advances the grant generation and allows a
future threshold crossing to warn again.
The tray app requests macOS alert authorization at startup only when its
main bundle identifier is `io.timelimit.desktop.observe`. The helper verifies
that same bundle ID and checks authorization, enabled alert settings, and a
non-none alert style before each warning. A warning is counted as scheduled
only after `addNotificationRequest` completes without error; macOS acceptance
does not guarantee an on-screen alert. Denial, timeout, or schedule failure
leaves the warning eligible for retry after a bounded delay. The helper and tray
use the same executable in the same app bundle; packaged-app authorization and
notification display still require a live macOS smoke run.
`unlocked` remains unknown, so the production eligibility gate stays closed and
no warning can be issued from current session evidence. The exhaustion
transition is not termination authorization. Policy-triggered termination
remains unwired because the production eligibility gate cannot open, and the
existing code identity probe does not establish a parent-approved signer
mapping. The native enforcement milestone is not complete.
The native inventory Keychain read/write and cross-process restore smoke has
passed using a uniquely scoped synthetic item. The regular automated suite
continues to use the in-memory backend and does not mutate the user's Keychain.

Same-enrollment policy retention now covers a classified HTTP send/read failure
during manual or periodic sync. An already-open in-memory policy input is
restored unchanged only when the enrollment binding still matches. Its original
server receipt time and trusted clock remain in force, so the existing 120
second policy age and trusted-clock expiration still close activation during a
long outage. A network failure before the first valid pull retains nothing.
Malformed, oversized, unsupported, invalid-clock, storage/reconciliation,
binding, and other fatal failures close the gate; capability or status success
cannot reopen it without a valid policy pull. This is a local retention
primitive, not the full network-loss acceptance claim: cross-restart offline
retention and end-to-end platform coverage remain outstanding.
