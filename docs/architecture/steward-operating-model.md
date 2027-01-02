# Steward Operating Model

How the steward behaves at runtime. This document governs steward implementation decisions — every steward feature and issue should be consistent with the model described here.

For the system-level operating model, see [operating-model.md](operating-model.md).
For cfg format details, see [steward-configuration.md](steward-configuration.md).

## One Sentence

The steward is a daemon that maintains a device in the state described by its cfg, reports on compliance, and optionally connects to a controller for cfg delivery, reporting, and remote operations.

## Lifecycle

### Startup

The service manager starts the steward, which retries transient dependency and
connection failures as its subsystems become available. This is not a promise
that every failure is recoverable in-process: invalid configuration, protected
identity/trust or required security-profile validation can refuse startup or
hold execution closed. See the actual entry-path guards in `cmd/steward/main.go`.

1. **Early logger** — A stderr logger is active from the first instruction, before any disk or network call. A file-based logger is initialised next; if that fails (e.g. log dir not yet writable at early boot) the process continues with the stderr fallback.
2. **Load cfg** — Find and parse the `hostname.cfg` file (local file, or last-known cfg from controller)
3. **Discover modules** — Scan module paths and register available modules. Modules referenced in the cfg are loaded on-demand during convergence (not validated at startup)
4. **Initial convergence** — Evaluate every resource in the cfg immediately (apply or monitor, depending on `drift_mode` received from the controller)
5. **Start convergence schedule** — Begin the compliance re-check loop at the interval defined by `converge_interval` in the cfg (default: 30 minutes). A connected steward reads its DNA at the end of each convergence run and when it connects, and sends it when a fragment changed (see [the clock of the stored facts](#the-clock-of-the-stored-facts))
6. **Connect to controller** (if configured) — Attempt a gRPC-over-QUIC transport connection. If the network or controller is not yet reachable, the steward marks itself `degraded` and retries in the background with exponential backoff (5 s → 5 min). The process continues running during the retry period. No `depend=` / delayed-start service ordering is required or relied upon.

#### Health states during startup

| State | Meaning |
|-------|---------|
| `degraded` | Process is alive but one or more subsystems (controller, DNA/WMI) are not yet attached |
| `healthy` | All subsystems have attached and the convergence loop is running normally |

The `degraded` state is reported in the controller-facing heartbeat so operators
and the launcher's known-good gating can distinguish "started but waiting on
WMI/network" from "broken". A registered steward that sends no heartbeat for
≥ 90 s (≈ 3× the 20 s base heartbeat interval + jitter per epic #1664) is
treated as alertable by the controller.

**Fail-closed during degraded mode:** integrity checks are never relaxed while
degraded. Config-signature failures remain hard rejections (codes.DataLoss).
Module trust verification with `module_trust.mode: controller` refuses to load
modules when the controller is unreachable — it never falls back to `bypass`.
An unloadable or tampered cert store raises the tamper alarm or the broken-trust
fallback, never a degraded-but-trusted continue; see [Failure Modes](#failure-modes).

#### Windows service-registration self-repair (#2465)

On Windows the launcher supervises the steward as a Service Control Manager
(SCM) service (`CFGMSSteward`). The SCM's install-time recovery actions restart
a *crashed* service, but they cannot help if the service **registration itself**
is deleted out from under the running launcher — the failure mode observed live
when an anti-virus product quarantined the launcher binary and removed its SCM
entry as "remediation", leaving the steward silently and permanently dead until
a manual reinstall.

To close that gap the launcher runs a dedicated self-repair ticker inside its
supervise loop, on its own cadence (≤ the fastest SCM recovery delay, 10 s) and
**independent of the supervised child's lifecycle** — a stable steward may run
for weeks between child restarts, so the check must not be gated on that. Each
tick verifies the `CFGMSSteward` registration still exists and, if it has been
deleted, re-creates it with the same binary path, automatic start type, and
recovery actions as the original install, reusing the currently-running
process's own arguments. The repair is logged loudly at warning level with a
greppable `event=service_registration_repaired` field (visible in
`C:\ProgramData\cfgms\logs`); a repair that itself fails is logged and the
supervise loop continues rather than crashing (the steward child is unaffected
by a missing SCM entry until the next reboot). This behavior is Windows-only —
the launcher's supervise loop no-ops the check on Linux/macOS.

#### Windows data directory ACL (#5119)

On Windows the steward keeps its pinned controller CA, client certificate, device identity key, secret store and provision state under `%ProgramData%\cfgms`. The default `%ProgramData%` ACL lets standard users read the tree and create directories directly under `%ProgramData%`, and machine-scope DPAPI blobs can be decrypted by any local user who can read them, so the tree must be admin-only:

- **Owner:** SYSTEM or BUILTIN\Administrators (a directory owned by the elevated administrator account running the process is also accepted).
- **DACL:** protected (no inherited ACEs), full control for SYSTEM and BUILTIN\Administrators only, inheritable to all child files and directories. The ACL is propagated to existing children.

`pkg/security.EnsureAdminOnlyDir` applies this with in-process Win32 security APIs (no `icacls`/`takeown`). The installer applies it before writing the CA cert; the steward applies it at start-up before reading the pinned CA, cert store or device key; `StewardProvider.CreateSecretStore` applies it to the secrets directory (default or configured `secrets_dir`) and its `blobs` subdirectory. A missing directory is created atomically with this owner and DACL, so it never exists with the inherited `%ProgramData%` ACL. For an existing directory every check and the DACL write happen on one handle opened without following reparse points; a link, junction or other reparse point is refused. Every existing entry below it (including the cert store under `steward\certs`) is walked without following reparse points: an entry that is a reparse point, or that is owned by a principal other than SYSTEM or BUILTIN\Administrators, is refused before anything is changed. After the DACL is applied the tree is walked again and any entry that still grants access to another principal (for example an explicit ACE a standard user added before the upgrade) is refused. An existing install whose tree is admin-owned with inherited DACLs is corrected in place; one containing a user-owned or user-accessible entry is refused, and the steward does not start until an administrator removes that entry.

**The steward refuses a tree owned by a non-admin principal.** If the directory already exists and its owner is neither SYSTEM nor BUILTIN\Administrators, the helper changes nothing and returns an error: the installer fails naming the directory and writes no CA cert, and the steward logs the reason and loads no trust or identity material from it. It never takes ownership of a directory a non-admin created; an administrator must inspect and remove it. On other platforms the helper is a no-op.

**SCM delete-pending window:** `DeleteService` only *marks* a registration
for deletion; the SCM does not purge it until every reference to it — including
the running service instance itself — is gone. Confirmed live: a registration
deleted while its service is still running keeps answering as present (both
`OpenService` and the `EnumServicesStatusEx` enumeration report it unchanged)
for as long as the service keeps running, only clearing once it stops. Since no
read-only Win32 API distinguishes "marked for deletion, still open" from
"healthy," the repair ticker cannot detect or react to this window while the
compromised-but-still-running launcher instance is alive — repair only becomes
possible once that instance stops, whatever the trigger. This mirrors the
original incident's own boundary (the gap this ticker closes is what happens
*after* the process eventually stops, not proactive detection while it is
still up) rather than a defect in the per-tick check: reacting to the missing
state as soon as it is observable is the only sound behavior available at the
Win32 API level.

### Normal Operation

The steward runs three concurrent activities:

```
┌─────────────────────────────────────────────┐
│              Steward Daemon                  │
│                                              │
│  ┌──────────────────────┐                   │
│  │ Convergence Loop     │  cfg-driven       │
│  │ (scheduled + events) │  core activity    │
│  └──────────────────────┘                   │
│                                              │
│  ┌──────────────────────┐                   │
│  │ Self-Awareness       │  DNA, health,     │
│  │ (periodic collection)│  performance      │
│  └──────────────────────┘                   │
│                                              │
│  ┌──────────────────────┐                   │
│  │ Controller Channel   │  optional         │
│  │ (if connected)       │  overlay          │
│  └──────────────────────┘                   │
│                                              │
└─────────────────────────────────────────────┘
```

### Capability Declaration (Issue #6310)

The first message a steward sends on every control-channel stream is a
`StewardCapabilities` control message (`ControlMessage.capabilities`, field 7): the
command type numbers and signing payload versions this build handles, the named
features of the build (`features`, field 4) and its own steward ID. A feature names a
behaviour that no command type or payload version shows; this build declares
`locked_library_run_v1` ([library-script runs](#operator-tools-on-a-locked-steward)
while locked) and `person_run_verified_v1` (an unlocked steward
[verifies a person's run signature](#a-persons-run-of-a-library-script-epic-6900) on a
library script). It is a message of its own rather than a heartbeat field because
heartbeats go through the controller's admission queues and can be dropped, and a
declaration must not be.

- **Derived from the build.** `grpc.LocalCapabilities` lists the wire numbers in
  `protoToCommandType` and the versions `types.CommandSigningBytesVersion`
  accepts (`types.SupportedSigningPayloadVersions`), so the declaration cannot
  drift from what the code does.
- **Every stream.** The provider sends the declaration right after it opens a
  stream, before the stream is used for anything else, on the first connect and on
  every reconnect the provider makes by itself. Each connection starts with the
  controller assuming nothing.
- **No reply, no wait.** The controller sends nothing back and the steward never
  waits for it. A controller that predates the message ignores it (its receive loop
  has no `default` that closes the stream), and treats the steward as it always did.
- **Failure.** A declaration that cannot be sent is logged at debug level and
  does not fail the connect; the controller settles a silent steward on the
  baseline profile after its grace period.

A report-only steward declares as well; the message carries no authority.

**The contract and the floor.** The declaration is one part of the steward command
compatibility contract ([ADR-037](decisions/037-steward-command-compatibility.md)):
the current controller keeps serving the oldest supported steward release, the
**support floor** (v0.10.5, defined in `test/compat/steward-support.yaml`), without
that steward changing. A floor steward predates the declaration and sends none, so
the controller serves it the floor profile (command types 1 to 13, signing payload
version 1) for that connection only. For a floor steward "unsupported" is produced
by the controller, never by the steward: steward action (type 14) and advertise
transport address (type 15) are not sent to it. A current steward refuses a stamped
version 1 command and an unmapped command type, as described under "Version skew"
below. Moving the floor is a support-window change; see ADR-037 §8.

### Shutdown

1. Complete any in-progress resource operations
2. Flush queued reports (to controller if connected, otherwise ensure local logs are written)
3. Disconnect from controller cleanly (gRPC-over-QUIC transport close). The flush over the
   log stream is bounded: see [Convergence Event Emitter](#convergence-event-emitter-adr-012)
4. Exit

### Operator Actions on a Detected Clone (Issue #4951, ADR-034 §5)

The operator decides which machine is the original; each action leaves the steward record in a defined state. See the [identity clone runbook](../runbooks/steward-identity-clone.md).

| Action | Command | Record afterwards |
|--------|---------|-------------------|
| Split | `cfg registration approve <pending-id>` | Original unchanged; the copy is a new steward with its own ID. |
| Removal | `cfg registration deny <pending-id>` (plus `cfg steward rotate-credentials` if the original's credentials may be stolen) | Original unchanged; after rotate it is `archived` and every certificate that is known for the ID is revoked. |
| Move | `cfg steward move-identity <steward-id> --to <pending-id>` | Same ID, `DeviceID`/`IdentityKeyPub`/`KeyProtectionLevel` of the queued machine, provenance baseline cleared; the old certificates that are known are revoked. What a failed step means is in the [runbook](../runbooks/steward-identity-clone.md#move). |

After a rotate the approved machine finds its stored certificate refused, runs the re-admission handshake with its device key (ADR-011 Amendment 1) and waits for `cfg steward refresh approve`. The approval also replaces the steward's signing certificates with the controller's current one (not when a scheduled renewal of an expired certificate collects it), so the same steps recover a steward that missed two or more signing certificate rotations ([Offline Steward Recovery](../security/certificate-rotation.md#offline-steward-recovery)). With a file-backed device key a copy holding the key can also file a request, so approve only after checking the machine; hardware-backed keys remove that case.

### Planned Clones (ADR-034 §6)

A base image captured from an enrolled machine would copy the device key, client
certificate and steward ID into every clone. For planned cloning, run
`cfgms-steward prepare-image` on the source machine before capture: it stops the
service and removes the enrolled identity (device key, identity file,
clone marker, pending/re-admission state and issued credential), keeping the binary, the service
definition with its registration token, and the install-pinned trust anchor. The
first start of each clone finds no stored identity, generates a new device key and
enrolls through the normal registration and approval flow as a distinct device. See
[Preparing a Steward Image for Cloning](../deployment/steward-image-preparation.md).

## Convergence Loop

This is the steward's core activity. It runs on startup, on schedule, and in response to events.

### Trigger Sources

| Trigger | Description |
|---------|-------------|
| **Startup** | Full convergence immediately on start (both standalone and controller-connected) |
| **Schedule** | Periodic run at the `converge_interval` defined in the cfg (default: 30 minutes). A connected steward first [asks the controller for a changed cfg](#scheduled-configuration-check) and applies that one; otherwise the run re-applies the cfg it holds |
| **Cfg change** | New cfg received from controller, or local cfg file modified |
| **Event hook** | Module-defined monitor detects a relevant change (e.g., file modified, service stopped) |
| **Controller command** | Controller sends `sync_config` — immediate convergence trigger, an optimization not a dependency |

### Scheduled Configuration Check

A scheduled run of a connected steward starts with one question to the controller: is the configuration you would serve me now the one I hold? The steward asks with the same `SyncConfig` call as a pull, over the data plane, and names the **content identifier** of the configuration it holds in `current_version`.

The controller computes the identifier from the effective configuration as it delivers it (merged from the tenant chain, clusters, roles and device, without controller-kind resources), before any signature or timestamp, and sends it with each transfer. It is the same on every controller node and after a restart, and it changes when any delivered content changes. The `version` of a transfer counts the changes of the device document only, so it says nothing about the other levels. The identifier also depends on the tenant that delivers the configuration, so it changes when the steward moves to another tenant. The steward keeps the identifier with the configuration, never computes it, and sends it back in `config_id` with the report of each run. The controller keeps the names and reasons of a run only when the identifier is of the steward's present tenant.

| Answer | What the run does |
|--------|-------------------|
| Unchanged: one chunk without data | Applies the configuration it holds, once. Module monitors keep running. |
| A configuration: the content differs | Verifies its signature and applies it as a `sync_config` does. The older configuration is not applied in this run. |
| "No configuration" | Stops enforcing the one it held; see [No Configuration Assigned](#no-configuration-assigned). |
| A lockdown refusal | Enters report-only and applies nothing. |
| No answer, a fault, or a transfer that cannot be verified | Logs a warning and applies the configuration it holds. The next run asks again. |

So a change that sends no `sync_config` (a git sync import, an edit of an inherited level), or whose `sync_config` never arrives, is in force within one `converge_interval`.

- **Bounds.** The call ends after 10 seconds without a connection, after 15 seconds in which the controller sends nothing, and after 60 seconds in all.
- **Clock.** Only the steward's own convergence schedule starts a check. A lost connection that comes back, also after a controller restart, starts none: the steward asks at its next scheduled run. It can fetch its cfg sooner for another reason ([Cfg Delivery](#cfg-delivery)): a `sync_config` waited for it, it came back through an approved re-admission, or an earlier fetch failed signature verification and the `push_signing_cert` it gets when it connects is applied.
- **No check.** A steward without a controller connection, and one whose controller sent no identifier with the configuration it holds, applies that configuration and asks nothing; the checks start with the next configuration that arrives with an identifier. A report-only steward asks nothing and applies none. A connected steward that holds no configuration has no identifier to name, so its run pulls.
- **Authorization.** The controller answers a check only where it would answer a pull: the same certificate, steward ID and lockdown rules apply, and a refused steward learns no identifier. A request that names no identifier gets the whole configuration.

### No Configuration Assigned

The controller answers a config pull with "no configuration" (gRPC `NotFound`) only for a known steward that has no configuration at any level: none was assigned yet, its last config document was deleted (`DELETE /api/v1/stewards/{id}/config`, which also sends the steward a `sync_config`), or a halt removed a launcher declaration that was its only configuration. The steward then stops enforcing the configuration it had and is in the state of a steward that never received one:

- convergence ticks no longer apply the last configuration, and its `desired_version` is no longer converged;
- the monitors that configuration started stop, and the module DNA of its resources is dropped;
- no launcher declaration is in force: a placement waiting for the steward to settle does not run, and the heartbeat reports the placement state `none`;
- `converge_interval` returns to 30 minutes, the drift modes and the required-module installer are cleared, and `allow_downgrade` returns to its `steward.cfg` value.

Nothing already applied on the host is reverted. The removal of a configuration that was in force is logged at warning level; a steward that never had one logs "no configuration assigned" at info level.

While no configuration is in force, each convergence tick of a connected steward pulls the configuration (the same pull as a `sync_config`). So a steward that never had a configuration applies the first one its tenant gets, and a removal caused by a transient controller fault ends, within one convergence interval (30 minutes).

Config applications are serialized: a sync, a removal and a convergence tick's apply never run at the same time, and a later one waits for the one in progress; one that gets its turn after the steward started stopping or became report-only is skipped. The steward version and launcher steps of a sync or a tick run after its application, so a sync or a removal that arrives during a steward binary or launcher download is applied at once, and each step acts only while the configuration it belongs to is still in force. The result of a pull (a configuration or "no configuration") is discarded when a pull that started after it already had its result applied. A fetched configuration's launcher declaration (none for "no configuration") is in force from the moment the steward accepts the fetch (its signature verified, or the "no configuration" answer received), before its apply and before it waits for an application in progress; of two fetches, the later one's declaration wins. A launcher placement checks, right before it places the downloaded launcher, that its version is still the declared one (for a version older than the running launcher, still with its downgrade authorization), and no fetch is accepted between that check and the end of the placement. Once the steward accepted a halt or a removal, it therefore places no launcher of the earlier declaration, also while a download or a settle wait is in progress or the halt's own apply is still running; a placement that ended before the acceptance is a change already placed, which finishes or rolls back.

Every other failed pull (an unknown steward, a cross-tenant refusal, a controller or storage fault, a transport error, a missing session or a signature failure) keeps the last configuration in force; the next pull tries again. The controller answers "no configuration" only from reads that succeeded: a config store, cluster membership or controller tag read that fails is a controller fault, not an absent configuration. A flat-file config store whose root directory is gone is such a fault; an existing but empty root (such as the mount point of a volume that is not mounted) reads as a store without configurations. A steward whose stored DNA the controller could not read gets failed pulls until that DNA can be read again or the steward syncs its DNA.

### Tiered Convergence (ADR-024 Amendment 1)

Each convergence tick is classified as **Tier-1** or **Tier-2**. Both tiers enforce identical drift-detection and resource-enforcement semantics; they differ only in what happens after declared-resource work completes.

**Tier-1 (every cycle):** Declared-resource enforcement — `Get → Compare → Set → Verify` for every resource in the active cfg. Fast and lightweight; runs every convergence tick.

**Tier-2 (every Nth cycle):** All of Tier-1, plus a whole-domain observe sweep. `N` is the `steward.observe_sweep_n` knob in the steward config file. When the key is absent — including when the steward has no local config file at all — `N` defaults to 10, so the sweep runs on every 10th tick. Setting `N = 0` disables the sweep entirely. Setting `N = 1` runs the sweep on every tick. Negative values are rejected at config validation.

**Tier-2 observe sweep sequence:**

1. After it has read the DNA of the run, and has sent it when a fragment changed, the steward reports its current baseline DNA to the controller as an `EventObserveSweepRequest`.
2. The controller resolves which observe modules apply to this device (matching `observe_when` predicates against the reported DNA) and responds with `CommandObserveModules` carrying the resolved `{name, kind}` specs.
3. For each spec, the steward loads the module via the existing signed/trust-verified pull path, invokes its `Get()` read-only, and collects the resulting fragments.
4. Observe-module fragments are merged into the existing DNA fragment set via `Assembler.Assemble`, then committed through `setCurrentDNAFragments` — **the same emission path used by declared-resource convergence** (ADR-024 Amendment 1 §2; no new channel). Module authority always preempts observe-only host-fact fragments for the same kind (ADR-016).

The observe sweep adds endpoint-side CPU proportional to the number and cost of matched observe modules, controllable by tuning `N`.

### Per-Resource Cycle

For each resource in the cfg, the execution engine runs:

```
Get → Compare → Set → Verify
```

1. **Get**: Call `module.Get()` to read current state from the system
2. **Compare**: Engine compares current state against desired state from the cfg (using `StateComparator`)
3. **Set**: If drifted and in `apply` mode, call `module.Set()` to converge. In `monitor` mode, emit `drift.detected.monitor` event upstream and skip Set/Verify.
4. **Verify**: Call `module.Get()` again to confirm the change took effect

**In `apply` mode:**
- If current matches desired: no action, report compliant
- If drifted: Set → Verify → report remediated

**In `monitor` mode:**
- If current matches desired: report compliant
- If drifted: emit `drift.detected.monitor` upstream event; skip Set and Verify; report `StatusNonCompliant`

### Required-Module Pull (Issue #4987)

Before any resource runs, `ApplyConfiguration` checks the applied configuration's `required_modules` (`publisher/name`, exact version) against the installed bundles. A module that is not installed at that exact publisher, name and version is fetched, verified under the configured `module_trust.mode` and installed by the module installer; the resources that use it then load through the normal installed-bundle path in the same apply. A module that is already installed at that version is not fetched. A failed pull fails only the resources whose `module` names that module, with a sanitized error in the `ConfigStatusReport`; sibling resources converge. The report names the module as `ERROR` also when no resource uses it, because a module can serve something else, such as live queries. One fetch and install ends after 15 minutes at the latest. `drift_mode: monitor` does not stop it: the steward needs the module to report. A strict-mode verification refusal is reported as a security failure and is not retried until the next config sync delivers a new configuration. A required module already installed under a different publisher is that module's failure, and a name in the stdlib set is never fetched: its resources fail with "provided by the installer, not by required_modules". A steward with no installer (standalone) or no `required_modules` behaves as before.

### Convergence Event Emitter (ADR-012)

For every resource check that reaches the drift-comparison step, the execution engine emits a correlated detection+outcome event pair over an out-of-band `LogStream` channel to the controller. The emitter runs on its own goroutine, independent of the module-execution goroutine; the convergence loop enqueues events via a non-blocking call and never waits for the send to complete. When the buffer is full, entries are dropped and counted. The emitter reconnects automatically with exponential back-off if the `LogStream` RPC fails.

When a client disconnects, at shutdown or before the steward changes to or from its report-only link, the emitter first sends what is queued over its open stream and waits for the controller to acknowledge it. The wait ends with the time the disconnect was given, at most 15 seconds, and is never shorter than 2 seconds. A controller that is connected but does not acknowledge the stream therefore does not keep a steward from its next connection. The stream is then cancelled, and the entries that were not acknowledged are given up. They and the entries queued while no stream was open are counted as lost and reported with one `WARN` that gives their number.

**Detection event** — enqueued immediately before `module.Get()`, carrying a newly generated `correlation_id`, the `resource_id`, and the active `drift_mode`. A detection event with no matching outcome event signals that convergence hung inside a module (ADR-012 §2 crash-isolation).

**Outcome event** — enqueued after convergence completes, with the same `correlation_id` and an `action` field: `applied` (convergence succeeded), `drift_reported` (monitor mode), `error` (Set or Verify failed), or `did-not-finish(timeout)` (per-call deadline exceeded — see below).

**Per-call module timeout (ADR-012 §7)** — each individual `module.Get`, `module.Set`, and `verifyChanges` call runs under its own `context.WithTimeout` (default 120 s, configurable via `ExecutorConfig.ModuleCallTimeoutSec`; there is no "infinite" option). If a module call exceeds its deadline, the executor emits a `did-not-finish(timeout)` outcome event carrying `timeout_ms` (the configured ceiling) and `duration_ms` (actual elapsed), then returns `StatusTimeout` immediately — converting the former silent wedge into two queryable, correlated events. Errors that return before the deadline continue through the existing `handleResourceError` → `ConfigStatusReport` → `StatusError` path unchanged.

### Error Handling

Controlled by the cfg's `error_handling` settings (three independent fields: `module_load_failure`, `resource_failure`, `configuration_error`):

- **continue**: Log the error, skip the failed resource, process remaining resources
- **warn** (default for `resource_failure`): Log a warning, skip the failed resource, continue with remaining resources
- **fail** (default for `configuration_error`): Stop execution on the first error

The default for `resource_failure` is `warn` (not `continue`). `module_load_failure` defaults to `continue`; `configuration_error` defaults to `fail`.

Failed resources are reported individually — a failure on one resource does not mask the status of others. A resource whose module did not load under any `module_load_failure` setting, and a resource that a cancelled run did not reach, are reported as failed with the reason, and the run reports `ERROR`.

### Idempotency

Every convergence run must be safe to repeat. Modules implement Get/Set such that applying a cfg that is already converged results in zero changes. This is fundamental — the scheduled re-check depends on it.

### Drift Modes

The `drift_mode` field in the controller-delivered cfg selects how the steward responds to drift detected during convergence or scheduled re-checks:

- **`apply` mode** (default — matches current behavior when `drift_mode` is absent): the steward attempts local convergence and reports the outcome. The controller sees the drift and its resolution together.
- **`monitor` mode**: the steward detects drift but does not act. Emits a `drift.detected.monitor` event upstream with `ResourceResult.Status = StatusNonCompliant`; operator action (or a separate `apply` workflow) decides whether to correct.

**Wire path.** `drift_mode` and `module_drift_modes` are fields of `StewardSettings` in `api/proto/controller/config.proto`. Both converters (`features/config/stewardtypes/proto_converter.go` and `features/steward/config/proto_converter.go`) map them in `ToProto` and `FromProto`, so a cfg built on the controller reaches the steward's executor intact. Inheritance merges `drift_mode` like any scalar (child wins) and `module_drift_modes` per key (a child overrides only the modules it names).

**Per-module override.** `module_drift_modes` maps a module bundle name (the part of a module reference before the first `.`, so `hyperv` for `hyperv.vm`) to a mode, e.g. `module_drift_modes: {activedirectory: monitor}`. The executor resolves the mode for each resource, so one steward can report on one module while enforcing the rest. There is no per-resource override.

**Precedence and fail-safe.** `stewardtypes.EffectiveDriftMode(settings, moduleBundle)` is the single resolver (the executor and the controller-side M365 loop both call it): the module override if present, else the steward-wide `drift_mode`, else `apply`. A value that is not `apply` or `monitor` resolves to `monitor`, which reports and never corrects. Validation rejects an unknown mode and a malformed key with an error naming the field.

**Who can change it.** Anyone who can write the cfg can flip a module from `monitor` to `apply`: a config push or a steward config write (both strongly authenticated). For git-synced tenants, git write access carries that power.

**Security invariant**: `drift_mode` and `module_drift_modes` are sourced from the authenticated controller-delivered cfg only. `LoadConfiguration` in `features/steward/config/config.go` clears both after parsing, so a tampered `hostname.cfg` cannot flip a controller-connected steward into monitor mode.

**Distinguishable event type**: for a resource whose effective mode is monitor the executor sets `StateDiff.EventType = "drift.detected.monitor"` before invoking the `DriftEventHandler`. This lets the controller distinguish monitor-mode stewards (which simply haven't drifted) from apply-mode stewards via fleet-wide telemetry. Handler ordering is preserved: `DriftEventHandler` always fires before any mode-specific branch.

Controller-side logging captures both the drift event and convergence result regardless of mode, enabling flapping detection (a future enhancement) without wire-protocol changes.

### Launcher Placement (Epic #6896, ADR-013 Amendment 1)

The launcher (`cfgms-steward-launcher`) is the process the OS service runs; it starts, swaps and rolls back the steward. It is its own signed artifact kind, rolled out apart from the steward binary. The steward places a new launcher itself; nothing is asked of the running launcher.

**Declaration.** `steward.upgrade.desired_launcher_version` names the launcher a steward should run. It is steward config, set only by the launcher rollout actions, which write it on the steward's own document or a tenant's policy document in the controller's config store. The controller resolves it from those documents in its own store, even for a tenant whose other config comes from a git source; the most specific declaring level wins, the steward's own document last. Launcher fields in a git file, a cluster-policies document or a role fragment are ignored. `steward.upgrade.allow_launcher_downgrade` is the launcher's own downgrade authorization and comes from the same config level as the version; the steward binary's `allow_downgrade` does not apply to launchers. Both come from controller-delivered config only: a value in a local config file is cleared on load.

**When the steward acts.** On config arrival (in the background, so the apply neither waits for nor fails because of the launcher) and on each convergence tick, but only once its own process has run past the launcher's startup window (30 s) plus a 15 s margin. Placing starts the guard, which restarts the service, and the launcher rolls back a steward stopped inside the startup window unless its version is already known-good; waiting past the window means the restart never rolls back a steward version that has just started. Config that arrives earlier is acted on as soon as that time has passed; a tick before it does nothing. It does nothing when:

- the declaration is empty or not a semantic version;
- the steward is not launcher-managed (not started by the launcher) or already runs the declared version;
- a steward binary download, swap or restart-after-swap is in progress, or a launcher change is pending (its guard owns it);
- its last change committed the declared version and those bytes are still at the fixed path;
- its last change to the declared version rolled back, until the steward has seen the declaration change (another version or none) and name that version again;
- the declared version is older than the running launcher and `allow_launcher_downgrade` is not set.

A failed download or placement is logged and tried again on the next tick. Steward binary upgrades likewise wait while a launcher placement runs or a change is pending.

**Fetch and verify.** The steward downloads the declared launcher from the steward-authenticated route and verifies the publisher signature over `cfgms-launcher-v1|content_hash|version|platform|arch` with the publisher key built into the steward, before it places anything. A steward whose launcher predates version reporting has no running version to compare, so it takes any approved declared version.

**Placement.** The verified launcher is staged under `launchers/<version>/` in the launcher root, and a copy of the running launcher is kept as `launchers/previous/`. The steward writes `launchers/pending.json`, re-checks the SHA-256, then renames the new launcher onto the fixed launcher path. On Windows the running launcher is first renamed aside, because a running executable cannot be overwritten.

**Guard.** A guard runs outside the service, so it survives the service restart: the steward binary from its versioned path, run as `cfgms-steward launcher-guard`. It restarts the service and waits for a commit marker that the new launcher writes once the steward under it has stayed up past the startup window. If no marker comes in time, it puts `launchers/previous/` back at the fixed path and restarts the service. The mechanism is a fixed, declared OS facility: a systemd unit on Linux, a LaunchDaemon on macOS and a scheduled task running as SYSTEM on Windows. The registration stays while the change is pending, so a reboot does not leave a launcher that cannot start in place, and the guard removes it when the change commits or rolls back. Timeouts, directory trust checks and the per-OS registration are in [How a steward replaces its launcher](../deployment/fleet-upgrades.md#how-a-steward-replaces-its-launcher).

**Older stewards.** A steward built before launcher artifacts decodes the delivered config and copies only the fields it knows, so it ignores the launcher fields and places nothing. It gets a steward upgrade through the existing channel first; the upgraded steward then places the launcher once it has run past the launcher's startup window, on config arrival or a tick (ADR-013 Amendment 1, point 5).

**Reporting.** The steward adds `steward.launcher.version` and `steward.launcher.sha256` to its local DNA attribute map and sends the launcher version, the launcher's SHA-256 and the state (`pending`, `committed` or `rolled_back`) and target version of the most recent change in each heartbeat. A steward that is not launcher-managed reports none of them. No DNA fragment carries them. `cfg steward status` and the web fleet view show them.

See [Fleet Upgrades: Launchers](../deployment/fleet-upgrades.md#launchers) for the operator procedure and [ADR-013 Amendment 1](decisions/013-steward-controller-trust-and-distribution.md#amendment-1-2026-12-11-the-launcher-is-its-own-signed-artifact) for the decision.

## Modules

Modules are the code packages that manage resources. Each resource block in the cfg references a module by name and provides module-specific configuration.

### Stdlib Modules

The ten stdlib modules (`file`, `service`, `package`, `script`, `firewall`, `patch`, `user`, `cert_trust`, `time`, `hostname` — ADR-016's closed set) are compiled into the steward binary today and load through `ModuleFactory`'s built-in path (`features/steward/factory/factory.go`), not through the out-of-process module runtime described below. Stdlib's status is governance (installer payload, ADR-016), not implementation: nothing about the closed set requires the modules to be compiled in, and converting them to publisher-signed out-of-process bundles — so stdlib and third-party modules share one load path — is tracked separately (ADR-019; Issue #4410's Out of Scope) and has not happened yet.

Because they are part of the installer payload, the stdlib modules load at steward startup without any network access to the controller — a steward can converge against locally-cached cfg using the stdlib set even when the controller is unreachable. The `directory` resource is no longer a separate module: it is the `file` module's `type: directory` variant.

Installer bundling:
- **Linux** (tar.gz): binaries at `usr/local/lib/cfgms/modules/cfgms-module-<name>`, copied by `install.sh`
- **macOS** (.pkg): binaries at `/usr/local/lib/cfgms/modules/cfgms-module-<name>`, included in the pkg payload
- **Windows** (MSI): binaries at `C:\Program Files\CFGMS\modules\cfgms-module-<name>.exe`, included via WiX components

### Reboot-Window Gating (Issue #4411, ADR-026 §6)

The `patch` module's auto-reboot path and `maintenance.window`/`maintenance.schedule` checks are gated by a steward-side reboot Gate (`pkg/maintenance/providers/steward`), built at startup from the synced `StewardConfig.Steward.RebootWindow` and installed into the module factory before any module loads. The Gate is built unconditionally, whether or not a window is configured:

- **Reboot window configured**: the patch module's auto-reboot and maintenance-window checks are enforced against the declared schedule — a patch apply outside the window is denied (`ErrMaintenanceWindowNotActive`) rather than rebooting immediately.
- **No reboot window configured**: the device is ungated — auto-reboot and maintenance-window checks always pass, matching the steward's behavior before reboot-window gating existed. A missing configuration is not the same as a denied one.

### Module Trust Modes

The steward verifies module bundle signatures according to the `module_trust.mode` field in `steward.cfg`:

| Mode | Verification | When to use |
|------|-------------|-------------|
| **`controller`** (default) | None — the steward accepts any bundle the controller has approved | Normal deployment; trust is delegated to the controller |
| **`strict`** | Steward independently verifies Ed25519 signatures against its local trust set: the CFGMS publisher identity baked in at build time, plus any publishers listed in `additional_publishers` | High-security environments where a compromised controller must not be able to push arbitrary code to stewards |
| **`bypass`** | None — no verification | Development and testing only; unavailable in a release build (gated by the `cfgms_dev_bypass` build tag — `ValidateModuleTrustConfig` rejects it from pushed configuration otherwise, Issue #4324) |

A local configuration (`hostname.cfg`) that fails parsing or validation stops the connected steward from starting, in every security profile — the decoded-but-rejected value is never used (for example, `module_trust.mode: bypass` in a release build). Only the absence of any configuration file falls back to defaults. The trust enforcement points (`StewardTrustEnforcer.VerifyForLoad` and `RevocationVerifier.VerifyManifest`) also refuse `bypass` in a build without `cfgms_dev_bypass`.

A transition that weakens this setting (`strict` → `controller` or `strict` → `bypass`) is refused
during config cascade resolution unless the level making the change also sets
`module_trust.authorize_downgrade: true`, and the refusal (or the authorized downgrade) is recorded
in the audit log. A descendant level that adds an `additional_publishers` entry its ancestors do not list is refused the same way unless it sets `authorize_downgrade` (an empty ancestor list exempts only the root level); a list that is a subset of the ancestors' list applies freely.

In `strict` mode, the trusted publisher set is:
1. The `cfgms` publisher identity — a 32-byte Ed25519 public key compiled into the steward binary at build time via `-ldflags`. This identity cannot be changed via cfg push, including by a same-named entry in `additional_publishers`.
2. Additional publishers listed in `steward.cfg` under `module_trust.additional_publishers` (by name).

**Threat model invariant**: a compromised controller cannot push arbitrary modules to stewards running in `strict` mode — the steward rejects any bundle whose publisher key is not in its local trust set, regardless of controller approval.

### Module Resolution: Built-in vs. Installed Bundle (Issue #4410)

`ModuleFactory.LoadModule` resolves a module name in two steps, in order:

1. **Built-in.** The compiled-in stdlib and extended modules (`loadBuiltinModule`). A built-in always wins on a name collision with an installed bundle.
2. **Installed bundle.** When no built-in matches, the factory looks for an installed bundle on disk and, if found, starts it through the out-of-process module runtime described below and wraps the resulting gRPC session as an ordinary `modules.Module` (`features/modules/adapter.Client`). The convergence loop cannot tell a bundle module apart from a built-in.

A `ModuleFactory` only attempts the second step once a `ModuleRuntime` has been wired in via `SetModuleRuntime` — every production construction site (standalone startup, the controller-connected executor, the Tier-2 observe sweep) wires one. A factory with no runtime configured, or with no installed-bundle directory present, behaves exactly as it did before this path existed: only built-ins resolve.

**Installed-bundle discovery root**, one per platform, matching where the steward installers stage module payloads:

| Platform | Root |
|----------|------|
| Windows | `C:\Program Files\CFGMS\modules\` |
| Linux / macOS | `/usr/local/lib/cfgms/modules/` |

Each installed bundle lives in its own `<name>/` subdirectory under that root (`module.yaml` plus the `bundle.yaml` sidecar — Issue #4425's on-disk layout). Bundle binary paths are root-relative; the factory resolves the current platform's entry to an absolute path before starting it, on a copy of the bundle, so the original `ContentHash` (which covers binary content and the manifest, never the path string) still verifies.

Today this path is exercised by test fixtures only: the installers stage stdlib binaries flat into the same root (`cfgms-module-<name>`, no `module.yaml`, no `<name>/` subdirectory — see Stdlib Modules above), so no installed bundle exists on a real steward yet. Making the installer produce the `<name>/` layout for third-party and extended modules is separate, unfiled work.

The configured `module_trust.mode` and `module_trust.additional_publishers` are forwarded unmodified to every bundle start — trust enforcement (below) applies identically whether the bundle came to rest on disk via a future installer-staged payload or a test fixture.

### Module Runtime Lifecycle

Out-of-process module binaries — whether started for an installed bundle (above) or, once ADR-019's migration lands, a stdlib module — are managed by the steward module runtime. Each module runs in a separate process connected over a local socket:

**Startup sequence (per module):**

1. `starting` — runtime fork/execs the module binary; passes the socket path via `CFGMS_MODULE_SOCKET` environment variable
2. `ready` — runtime polls the socket until the module process starts listening, then dials gRPC and calls `Handshake`
3. `running` — module is operating normally; the steward holds an active `StewardModuleClient` gRPC session

**Socket paths:**
- Unix: `${runtime_dir}/sockets/cfgms-module-<name>-<id>.sock` — sockets live in a steward-private directory created mode 0700; the mode is re-asserted on each start. Socket file permissions are the module-channel trust boundary: the gRPC channel carries no per-caller credentials, so access is controlled solely by the directory owner bit.
- Windows: `\\.\pipe\cfgms-module-<name>-<id>` — Windows enforces per-user pipe ACLs at the kernel level.

**Shutdown sequence:**

1. `stopping` — runtime sends the `Shutdown` RPC; module should exit cleanly
2. `stopped` — if the module has not exited within **10 seconds** after the `Shutdown` RPC, the runtime kills the process; socket file is removed

Every installed-bundle handle the factory started is tracked and stopped the same way when the steward itself shuts down: `Steward.Stop` calls `ModuleFactory.UnloadAllModules`, which stops each tracked handle before returning, so no bundle module process outlives the steward process that started it.

Trust verification (in `strict` mode) is performed **before** fork/exec. If the bundle fails trust verification, `Start()` returns `ErrPublisherNotTrusted` and no process is started.

### Credential Client (Issue #5555)

A module that creates accounts asks the controller for the initial password
through `modules.CredentialClientInjectable`. The factory injects a
`CredentialClient` beside the `activedirectory` constructor, the same way it
injects the secret store; a module without the interface gets nothing.

The client (`features/steward/client.CredentialClient`) calls the unary
`IssueInitialCredential` RPC on the steward's `StewardTransport` connection (the
control-plane provider's gRPC client, resolved per call so it follows
reconnects), under a 15-second deadline. The password is returned in memory only.

**Why secrets bypass the event queue.** Control-plane events go through
`publishEventWithQueue`, which persists to the offline queue on disk so they
survive a disconnect. A password must never reach disk, so it travels by RPC, and
the client has no queue, no retry file and no cache: on any failure nothing is
written and the caller tries again on its next convergence run. Errors carry a
fixed sentinel (`ErrCredentialUnavailable`, `ErrCredentialRefused`,
`ErrCredentialAlreadyIssued`) and never the server's message text.

### Declared-Set Hook

Before every full configuration pass the executor hands each module that implements `modules.DeclaredResourceAware` its complete declared set (`SetDeclared`; an empty set once its last resource is removed); the steward factory shares one holder between the executor's and the observe sweep's `activedirectory` instances, so the sweep marks declared objects `managed: true`.

### Four Execution Paths

Every byte of code that runs on a steward arrives through exactly one of these paths (see ADR-006 for full details):

| Path | Trust anchor | Notes |
|------|-------------|-------|
| **Modules** | Publisher-signed bundle | gRPC module invoked to enforce cfg |
| **Scripts** | Publisher-signed; cfg-content staged to disk with recorded hash | `<interpreter> -File <path>` against on-disk file |
| **Inline cfg CLI commands** | Admin mTLS-signed payload, end-to-end | Separate epic |
| **Remote shell** | Interactive admin session | Separate epic |

### Module Contract

Every module implements the `Module` interface:

| Method | Purpose |
|--------|---------|
| **Get** | Read the current state of the resource from the system |
| **Set** | Apply changes to reach desired state |

Modules also implement `ConfigState` for their configuration, which provides:
- **Validate** — check that the resource configuration in the cfg is valid
- **AsMap** — return state as a map for field-by-field comparison
- **GetManagedFields** — declare which fields this module manages

Compare and Verify are performed by the execution engine (not the module) — it calls `Get`, uses the `StateComparator` to diff against desired state, calls `Set` if needed, then calls `Get` again to verify.

### Event Hooks

Modules **should, when possible, implement the `Monitor` interface** to watch for real-time changes to their managed resources. The monitor provides a `Changes()` channel that emits `ChangeEvent` values (created, modified, deleted, permissions changed). When a change event fires, it triggers a convergence check for that specific resource rather than waiting for the next scheduled run — near-real-time drift correction for critical resources.

Some resources don't have a feasible event-source (no OS-level watcher, no vendor API hook); those modules fall back to the scheduled re-check interval (`steward.converge_interval`). Event-driven Monitor support is preferred and should be added where the underlying platform permits it.

The convergence runtime now wires `Monitor` automatically: on cfg load it calls `Monitor(ctx, resourceID, desired)` for every module that implements the interface, fans in the `Changes()` channels, and on each `ChangeEvent` runs a targeted `ExecuteResource` for the changed `resourceID` (treating the event as a hint — actual state is re-read via `module.Get()` and desired state comes from the cfg, never from `event.Details`). That run passes the module the same resource configuration, with the same values and types, as a run over the whole cfg. The steward writes a delivered cfg, and the configuration it sends to a module process, with `modules.MarshalConfigYAML`, because `yaml.Marshal` changes some texts of more than one line.

### Monitor Resilience

The Monitor consumer is hardened against event storms, slow modules, and concurrent shutdown:

| Property | Behaviour |
|----------|-----------|
| **Debounce** | Duplicate events for the same `resourceID` within a 1.5 s window are coalesced into a single `ExecuteResource` call. The first event starts a timer; subsequent events within the window are dropped. |
| **Follow-up reads** | An event without details (a `hyperv` virtual machine) only says that the resource changed. A monitored resource is read again 5, 20 and 45 seconds after the last such event, also when the queue shed the event. A read that gives the recorded state does nothing more: a drift that was handled in that state is not reported again, and a change that failed in it is not tried again. Another state leads to a targeted reconcile as after an event, but a failure of it does not count towards the limit of **Bounded reconcile retry** below; a resource that gets no targeted reconcile (declared absent, or failed too often) only has its state recorded. The reads are done one at a time and after the first reads that are due, and reads of one resource that are due together are done as one, so they come later on a host where many machines change at once. After these three there are no more, also for a resource that never comes to rest. A restart of the monitors (a new configuration) keeps them for a resource that is still declared. They are in memory: a restart of the service loses them, and so does a new client in the same process, for example after a new device key. |
| **Bounded queue + shed-to-poll** | The fan-in channel has a fixed capacity of 64 events. When full, incoming events are dropped with a `Warn` log entry (`"Monitor event queue full, event shed to scheduled poll"`). The scheduled `convergenceLoop` continues at its normal interval and will correct any resources whose events were shed; for an event without details a follow-up read normally does so earlier. |
| **DNA after a targeted reconcile** | After a targeted reconcile that calls `Set` (i.e. `ChangesApplied = true`), the module DNA of the resource holds its state as read after `Set` (the read that verifies the change), not the state read before it. Every apply that calls `Set` (a targeted reconcile, a `sync_config` apply or a scheduled convergence pass) records that post-`Set` read as the resource's steady-state module DNA, also when verification finds remaining drift; if the verification read itself fails, the entry keeps the state read before `Set` until the resource is read again. Change-event details reported by a module's monitor overlay the same keys. They do so until a targeted reconcile that they led to has changed the resource with `Set`, or until a later pass over the whole configuration has read the resource: then the state that was read shows, with the keys that only the event has. A targeted reconcile without a successful `Set` leaves the event's values, because a module can still report the state before the change so soon after the event. See [Monitored module resource state](#monitored-module-resource-state--flat-attributes-and-cluster-fragments). A connected steward sends the new state, and puts it in the DNA hash of the heartbeat, normally a few seconds after the event (see [monitor events between two runs](#the-clock-of-the-stored-facts)). A standalone steward collects its DNA again at once. |
| **Clean shutdown** | `Stop()` closes the shutdown channel (stopping all pending debounce timers), waits for fan-in and event-loop goroutines to exit via `WaitGroup`, then calls `Close()` on each active monitor before unloading modules. No `Set` call can run after `Close()`. |
| **Never create for declared-absent** (Issue #3876) | A targeted reconcile never dispatches at all for a resource whose retained desired state is literally `state: absent` — there is nothing to converge toward, and the create path is exactly what must never run for it. Deletion of such a resource is left to the next scheduled convergence pass, which reads current (non-stale) config. |
| **Bounded reconcile retry** (Issue #3876) | A targeted reconcile that fails (`StatusFailed`, `StatusTimeout`, or `StatusRetryExhausted`) five times in a row for the same `resourceID` stops retrying and logs once explaining why — instead of retrying on every subsequent re-signal indefinitely. The count resets whenever `StartMonitors` rebuilds its resource set, so pushing a corrected config is a sufficient recovery; no steward service restart is needed. |
| **No orphaned monitor engine across executor re-init** (Issue #3876) | `InitializeConfigExecutor` (client-side) stops any monitor engine running on the executor instance it is about to replace before installing the new one. Without this, a previously-started engine's goroutines kept running against their own stale, retained resource set — invisible to and unstoppable by any config pushed to the new executor. |

Current adoption:

- **Implemented**: `hyperv` (VM state — power on/off and create/delete, via a single host-level Windows Event Log subscription over the Hyper-V VMMS/Worker channels; Windows only, polling backstop elsewhere)
- **Polling-only (no Monitor yet)**: `activedirectory`, `file`, `script`, `firewall`, `package`, `patch`

Adding `Monitor` support to additional modules is an ongoing enhancement, prioritized by user impact (security-sensitive resources benefit most from event-driven detection).

### Monitor Load Budget and Reaction Latency

Measured end-to-end on a live Hyper-V host (Windows Server 2025) against the `hyperv` VM-state Monitor, validating both a Windows and a Linux guest VM (Issue #2115). The budget is per active host subscription, not per watched VM — the `hyperv` Monitor uses a single host-level `EvtSubscribe` shared across all watched VMs.

| Metric | Budget / target | Measured |
|--------|-----------------|----------|
| Idle goroutines | ≤ 1 reader goroutine per active subscription | +1 (one Event-Log reader pump) |
| Idle heap allocation delta | < 2 MB | ~9 KB |
| CFGMS-owned subscription handles | ≤ 2 (the `EvtSubscribe` handle + the auto-reset signal event) | 2 |
| Total process OS-handle delta around `Monitor()` | observed, not a hard budget | ~16 (the extra ~14 are ALPC/RPC handles the Windows eventing service `wevtsvc` opens beneath `EvtSubscribe`; CFGMS neither owns nor can enumerate them) |
| Per-extra-VM OS-handle growth (single-subscription invariant) | ~0 | +6 for 3 additional watched VMs (benign service-side churn, **not** new subscriptions — a per-VM subscription regression would add ~16 each) |
| Idle CPU | < 0.1% | Not asserted in-process — the reader goroutine is idle-blocked in `WaitForSingleObject`; observed negligible. |
| **Reaction latency — event** | < 2 s (out-of-band change → `ChangeEvent` on `Changes()`) | < 20 ms (sub-poll-granularity) |
| **Reaction latency — correction** | < 5 s (reconcile applies `Start-VM` once the drift is visible) | ~0.9 s |
| Teardown | `Close()` joins the reader goroutine; no goroutine leak (`goleak`) | clean (0 leaked goroutines) |

**A read soon after an event can be behind (`ps-host`).** The Event Log signal arrives within milliseconds of a power-state change of a virtual machine, but `Get-VM` in the persistent PowerShell session can still give the state before the change, for about 5 seconds as observed in Issue #2115, or a state on the way, such as `starting` for a machine whose event says that it has started. Whether the session or the Hyper-V management service is behind is not known. The targeted reconcile runs 1.5 seconds after the *first* event, so after a quick off and on it can read right after the second one. The steward therefore reads the machine again 5, 20 and 45 seconds after its last event (**Follow-up reads** in [Monitor Resilience](#monitor-resilience)). When such a read gives another state than the one recorded, a targeted reconcile follows, so a correction that the first read missed is made then (with `drift_mode: monitor` it is reported), and a connected steward sends the new state within the [send limit](#the-clock-of-the-stored-facts). What is left for the next scheduled pass: a state that first shows more than 45 seconds after the last event, and one that shows before that when every read after it fails.

## Self-Awareness

The steward knows about itself. What it reads after each convergence run, and what it reads at other times, is described below.

### DNA (Digital Native Attributes)

The device's stable, hashable state — a **set of addressable fragments**, not a flat snapshot (ADR-016 / ADR-017). Each fragment has an object-canonical **typed entity id** (`service:sshd`, `host:cpu`), a single resolved **authority** (a managing module, or the gatherer/osquery for observe-only host facts), and a **provenance envelope** (`source`, `observed_at`, `confidence`) carried outside its hash. For the per-attribute audit of the **legacy** flat-map collector this model retires, see [DNA Collection Audit](../../features/steward/dna/README.md).

Fragments are sourced by class:

| Class | Examples | Authority | Drift |
|-------|----------|-----------|-------|
| **Managed** | services, files, users, packages, firewall (from module `Get`) | managing module | enforced (`auto_correct` / `report_only`) |
| **Observe-only** | CPU model, total memory, BIOS, OS build | **interim**: existing per-platform gatherers (ADR-017 Amendment 3); **future**: osquery source swap | report-only |

> **Interim authority note (ADR-017 Amendment 3):** The `host:*` observe-only fragments
> (`host:cpu`, `host:memory`, `host:os`, `host:bios`) are currently sourced by the existing
> per-platform gatherers (`features/steward/dna/{hardware,network,security}_*.go`) via a
> partition step that reads the already-collected flat attribute map. The gatherers are reused
> unmodified. The `commonpb.DNA.attributes` proto field (the legacy flat surface) was retired in
> Issue #3331; all controller consumers now project attributes from `DNA.Fragments` via
> `service.FlattenDNAFragments`.

**Prefix-allowlisted keys.** The partition step admits a `host:*` attribute either by exact key or, where a key family is dynamic, by a declared prefix (`fragmentSpec.prefixes`). Matching keys are selected in sorted order, so a fragment hash changes only when its keys or values change. `host:os` carries the prefix `windows_feature.`: every Windows steward reports each enabled optional feature as `windows_feature.<Name>` = `enabled`, where `<Name>` is the WMI `Name` of `Win32_OptionalFeature` with `InstallState` 1 (for example `windows_feature.Microsoft-Hyper-V`, `windows_feature.DirectoryServices-DomainController`, `windows_feature.DNS-Server-Full-Role`). On Server SKUs, roles such as AD DS, DNS and Hyper-V appear as optional features. The list is not truncated. If the query fails or times out (30 s limit), no `windows_feature.*` key is emitted until the next background read. A role selector matches one with `dna.windows_feature.Microsoft-Hyper-V:enabled`. The features are read in the background software read, not in each collection. They are absent on the osquery source path, which builds `host:os` from osquery state.

**Installed software (`host:software`).** A Windows steward reports the programs installed for the whole machine (name, version, publisher) as one fragment; store apps and programs installed for one user are not included. The fragment holds `programs` (a list of `name`, `version`, `publisher`), `total` and `complete`; the shape is defined in `pkg/dna/software.go`, and every reader decodes it with `DecodeSoftwareInventory`, which refuses a wrong shape. It is read at the first DNA collection and again in each background read (below). The list is de-duplicated and sorted, so the hash changes only when the software changes. It is bounded to 5000 entries, 512 KiB of canonical bytes and 512 bytes per value; a cut list has `complete: false` and `total` gives the number found. An entry that cannot be read counts in `total` and sets `complete: false`. When an uninstall key itself cannot be opened or listed, the last good list is kept with its own `observed_at` (the time the list was read), and no fragment is emitted before the first good read; a device with no programs has a fragment with an empty list. The list is not a flat attribute, so role selectors cannot match on it. It comes from the gatherer on both source paths. The list is sent with every DNA update that carries fragments, because such an update carries all host fragments the steward holds: when any of them changed, and after a fetched configuration was applied without error, also when none changed. A full `sync_dna` sends it too; a partial one only when the controller asks for `host:software`.

**Firewall profiles (`host:firewall`).** A Windows steward reports the state in force of the three Windows firewall profiles as one fragment, on servers and clients alike; Linux and macOS stewards send no such fragment. The fragment holds `profiles`, always `domain`, `private` and `public` in that order, each with a `name` and a `state` of `on`, `off` or `unknown`; the shape is defined in `pkg/dna/firewall.go`, and `DecodeFirewallProfiles` there refuses a wrong shape. The steward reads `MSFT_NetFirewallProfile` of `root\StandardCimv2` in the `ActiveStore` over WMI in process, so a state that group policy sets is included and the language of Windows has no effect. It is read at every DNA collection. The fragment holds no time, so its hash changes only when a state changes. A profile that cannot be read is `unknown`, and a failed read gives `unknown` for all three; no earlier result is kept. A collection waits at most 10 seconds for WMI, and while a read hangs no second one starts. The state is in this fragment only: no attribute holds it, so role selectors cannot match on it. It comes from the gatherer on both source paths.

**When host facts are read.** The operating system version, the kernel, the domain membership, the host name and the Windows firewall profiles are read at each DNA collection. Processor, memory, BIOS and system identity, and the boot time are read at the first collection and again once a day. Disk facts are read once and are in no fragment. Software, security and network facts are read in the background, as the next paragraph says; the first collection reads the network facts and the installed programs itself. A later read of the processor, memory and BIOS facts that fails, or gives no value for a fact, keeps the last value. A failed read of the operating system version or the domain keeps the last values for up to an hour after the last successful read. `boot_time` in `host:os` is the boot instant that the kernel holds, in UTC, cut to the whole minute; while the steward runs, a different value can only come from a clock correction, and the held value stays unless it differs by 5 minutes or more. [The collector's README](../../features/steward/dna/README.md#sources-and-lifecycle) has the details.

**Slow software/security read.** The background read (packages, services, processes, security and network facts, and once a day the processor, memory and BIOS facts) starts on the first DNA collection. After that the end of a convergence run, or a collection for another reason such as a config apply, starts it when the last one started 30 minutes ago (`dna.DefaultSlowCollectionInterval`; overridable in code with `dna.WithSlowCollectionInterval`, not configurable from steward config). A read that would be due within the next minute counts as due, and for a run the 30 minutes count from its tick and not from its end, so runs 30 minutes apart each start one, also when one of them takes long. A read that becomes due while a run is still going starts at the end of that run and counts from there. Only a read that a config apply started between two ticks makes the next run skip its own. Only one read runs at a time per collector. Each full controller connection builds its own collector, so no cached facts pass from one connection or steward identity to the next, and the connection's read is cancelled when that connection is disconnected (`Collector.Stop`): a cancelled read keeps no software or security attributes, and repeated full connects in one process never leave an earlier connection's read going. Report-only links share one collector for the life of the process. A collection never waits for the read: it merges the result of the last completed one. A read that its 5-minute limit ends keeps the previous software and security attributes, and the next one starts one interval after its start. The completion time of the last kept read is available through `Collector.SlowCollectedAt()`; it is not carried in the attributes or fragment payloads, so it does not alter fragment hashes.

#### The clock of the stored facts

What the controller stores about a connected steward follows the convergence run. One goroutine per connection, the fact sender (`features/steward/client/fact_sender.go`), reads the facts and sends all host fragments when one of them changed:

- **After each convergence run**, whatever came of it: changes, no changes, drift only, an error, a contained panic, or no configuration to apply. The sender starts the background read when it is due and waits for its end, at most 5 minutes. Then it reads the facts that a collection reads at once, compares all host fragments with the last ones it sent, and sends one message when one differs. Runs that end in the meantime are covered by that message. The convergence loop does not wait for the sender. Only a run that applies a changed configuration collects and sends by itself.
- **When a background read ends** that a start, a connect or a config apply had started. The first complete snapshot of a connection is sent this way.
- **On a report-only link**, or for a client that became report-only, every 30 minutes. It converges nothing.

**Monitor events between two runs.** When a monitor reported a change event with its new state, or a targeted reconcile has ended whatever its result, the sender waits 5 seconds from the first such signal and then sends the module state. The targeted reconcile starts 1.5 seconds after the event, and the first follow-up read of a virtual machine 5 seconds after it, so one change normally gives one message with its final state. Another state that a later [follow-up read](#monitor-resilience) gives is a signal like these and is sent in the same way, when the send limit allows it. Later signals do not extend the wait. Targeted reconciles and follow-up reads are done one at a time, so when many resources change at once, the new state of some of them is read, and sent, later. This read takes the module fragments from the memory of the executor: it starts no process and reads no host fact. The host facts, the fragments of an observe sweep and the bulk lane stay as they are.

**The send limit.** Sends for monitor events and sends of runs together keep these limits, per steward:

- at least 60 seconds between two sends;
- at most 20 sends in one hour;
- but the send of a run always goes out when the last send of a run is 30 minutes old or older (before the first one, the time the first fact sender of the process started counts), so a storm of events cannot hold back the regular facts.

All connections of one steward process share these counts: a connection that replaces another one, and the report-only link of a locked host, go on with them. A send counts when it has ended: while a connection that is being replaced still sends, the new one does not see that send, so a send more than these limits can go out. The counts are in memory, so a restart of the service starts them again.

Only a message counts, also one that failed, not a read that found no change. A change that the limit holds back is not lost: the facts are read when the limit allows the send, so the message has the newest state. Until then, or until a message outside the limit has it, the held-back change is not in the fragment set, nor in the aggregate root in the heartbeat. The messages after a config apply, after a connect, and at the end of a background read that no run waited for are outside the limit. While the offline queue holds events, monitor events send nothing more: the module state goes out when the queue is empty, or with the next run.

No other timer reads the host facts. `converge_interval` is their clock: a steward that converges every 2 hours reads every 2 hours. Without a configuration the interval is 30 minutes.

| Facts | Read | Longest time from a change on the device to the store, with the default interval of 30 minutes |
|---|---|---|
| Managed state, for a change that a monitor reports | after a monitor event | seconds; about one minute when the 60-second gap holds it back, or when a virtual machine shows its final state late; longer when many resources change at once, because they are read one at a time, or when the 20 sends of the hour are used up; never more than the next row |
| Managed state (the resources of the configuration), host name, domain role, operating system version, kernel, domain membership, Windows firewall profiles | with each convergence run | one interval, plus the run and the reads after it (the background read gets at most 5 minutes) |
| Windows features, installed software | with a convergence run, at most every 30 minutes | the same; one interval more when a config apply had started the last read |
| Processor, memory, BIOS and system identity, boot time | after each start, and once a day | one day plus one interval and the reads; after a restart of the device or the service, when the first background read ends |

With another `converge_interval`, that interval takes the place of the 30 minutes. With a shorter one, Windows features and software can be 30 minutes plus one interval old, because the background read does not start more often, and when the 20 sends of the hour are used up, a run can wait until the last send of a run is 30 minutes old, and its background read starts only then. The times hold while the steward is connected and the reads succeed.

**After a start.** The connection first publishes what is collected by then, without waiting. Until the first background read has ended, `host:os` has no `os` and the controller keeps the record it has: a snapshot that lacks a required field such as `os` is refused for a steward whose record holds facts, and logged as refused. For a steward without such a record, the controller stores the first snapshot with the required fields it does have. The complete snapshot follows when the read ends, without a convergence run. A first read that hits its 5-minute limit is kept with the facts read so far and sent like a finished one. The start, the connection, commands and heartbeats do not wait for a background read.

#### What the DNA hash proves

The heartbeat carries the aggregate root over the steward's current host fragment set. When it differs from the root of the DNA that the controller stored, the controller requests a sync, again every 2 minutes while the difference lasts.

- It proves that the controller has the facts that the steward **last read** and put in its fragment set.
- It does **not** prove that the device did not change since that read. Monitor events and the read after each run close that gap.
- While the send limit holds a change back, it does not cover that change yet.

| Facts | In the hash |
|---|---|
| Host name, operating system, kernel, domain, Windows features, boot time | yes, `host:os` |
| Processor, memory, BIOS and system identity | yes, `host:cpu`, `host:memory`, `host:bios` |
| Installed software (Windows) | yes, `host:software` |
| Windows firewall profiles | yes, `host:firewall` |
| Managed state | yes, one fragment per resource. Above 512 of them the rest is left out, and so is a fragment above 512 KiB, with a log line. The same holds for what does not fit in one message (below the table). What is left out is neither stored nor in the hash. |
| Objects of per-object modules (directory users) | yes, in their own hash, the [bulk root](#bulk-lane-per-object-fragments) |
| Disk and network facts, package and user counts, encryption and antivirus state | no. They are in no fragment, so the controller does not store them. |

**One message.** The steward sends its host fragments in one message, and the controller takes at most 8 MiB in one. The steward therefore keeps its set of host fragments at no more than 7.5 MiB in encoded form, about 5.6 MiB of state. A set is larger than that, for example, when the configuration manages many large files, because the state of a file holds its content. It then loses fragments until it fits: the largest fragments of resources and observe sweeps first, then those of clusters, then host facts, and `host:os` last. Each time other fragments are left out than before, the steward writes how many to its log and sends the controller a log entry with that count. The message, a full sync and the aggregate root cover the same set, so the root still proves what the controller has. A DNA sync also carries drift records: a record above 64 KiB, which the controller does not take, is left out, and so are the oldest ones when not all fit beside the fragments. The request for an observe sweep leaves out the largest attribute values when it does not fit. The steward does not send any control message above 8 MiB, because the controller would end the connection on it: it drops such an event, also one that waited in the offline queue.

Ephemeral runtime values (utilisation, PIDs, per-process metrics, health) are **not DNA** (ADR-017 clause 4) — see [Performance](#performance) below. DNA serves two purposes:
1. **Device identity** — the typed entity ids the controller uses to identify and classify devices, and the shared join key for the topology graph and DEX
2. **Drift baseline** — managed fragments whose state diverges from desired trigger drift correction

#### Monitored module resource state — flat attributes and cluster fragments

The steward's monitor fan-in caches the newest `ChangeEvent` details per
resource (last-write-wins, no history). Two output paths are derived from the
same cache:

**Flat attribute path (non-cluster resources):**  `Executor.CollectModuleDNAAttributes`
merges flattened resource state with the hardware-fact attributes of the same
collection — the same publish path, no separate channel.

Flattening and namespacing convention:

- every key is `<resourceID>.<field>` with the resource ID **verbatim** —
  including its colon, with no module-name prefix
- nested map keys join with `.` — `resource_owner.web-01`
- slice values join with `,`
- any other value stringifies (`true`, `3`)

**Fragment path (cluster:* resources, Issue #2908):**  `Executor.CollectModuleFragments`
produces one `cluster:<Name>` ADR-017 fragment per cached cluster:* resource.
Each fragment's `CanonicalBytes` encode the full `ClusterStatus.AsMap()` payload
(including `resource_owner`, `member_nodes`, `cno_owner_node`, `found`) using the
deterministic `CanonicalizeFragment` binary encoding. The controller cluster
registry (`features/controller/clusterregistry`) reads from `StewardData.DNAFragments`
and decodes the canonical bytes via `DecodeCanonicalFragment` to extract role
ownership.

> **Wire protocol note:** Fragment transmission steward→controller is carried
> by `DNATransfer` and reassembled by `reassembleDNA` (`dna_handler.go`). The
> identity check (`firstChunk.GetStewardId() != peerID` in `dna_handler.go`)
> applies to the full DNA sync and protects all DNA — fragment payloads
> included — from spoofing.

A resource that leaves monitoring (module close, steward shutdown) is evicted
from the cache, so its flat keys disappear from the next collected map and its
fragment disappears from the next `CollectModuleFragments` call — the delta
publish signals the removal. The snapshot is **eventually consistent** by
design: it is normally sent a few seconds after a monitor event, or at the end of a convergence run, and any safety-critical decision
(e.g. cluster ownership gating) always uses live module queries, never this
snapshot.

### DNA Sync Model

DNA is a deterministic, hashable dataset with a **two-level (Merkle-style) hash**: a per-fragment hash over each fragment's canonical bytes, and an **aggregate root** over the sorted `(fragment_id, fragment_hash)` manifest. The steward includes the aggregate root in every heartbeat, keeping the controller aware of DNA currency with near-zero bandwidth.

- **Heartbeats** carry the aggregate root (control plane, every heartbeat interval)
- **Convergence run**: at the end of each run the steward reads its facts and publishes its host fragments in one message when a fragment differs from the last publish. It does the same after it connects, when a background read ends and, within a send limit, after a monitor event, for which it reads the module fragments only (see [the clock of the stored facts](#the-clock-of-the-stored-facts))
- **Config apply**: after a successful `sync_config` apply the steward re-collects its host and module fragments, stores them as its current fragment set (which updates the aggregate root), and publishes that set at once, so the controller's stored DNA shows the post-apply state and the next heartbeat carries the new root. When the connection is closed before that collection ends, the set is neither stored nor published
- **Partial sync**: on a root mismatch the controller diffs manifests and requests only the changed/added/removed fragments' bytes (data plane), then recomputes the root to prove its copy is fully in sync — no whole-DNA re-transfer
- **Full sync** is required only on initial registration. Its fragments are the stored host fragment set that the current heartbeat aggregate root covers, not a fresh collection, so the root the controller computes over a full sync equals the heartbeat root until the steward stores a new set

#### Bulk lane (per-object fragments)

Modules whose owned kind has one fragment per managed object (for example directory objects) set `per_object: true` on the `owns` entry in `module.yaml`. The controller copies that flag into the `per_object` field of each `ObserveModuleSpec` it sends in `CommandObserveModules`. Per-object fragments are reconciled in a separate bulk lane, so thousands of objects never inflate the host-fragment manifest.

Wire format:

- **Heartbeat**: `dna_bulk_root` is a second key in the heartbeat Metrics side-channel, next to `dna_aggregate_root`. Absent means the steward has no bulk fragments; older stewards never send it.
- **Buckets**: a fragment's bucket is the first byte of the SHA-256 of its fragment id (256 buckets). A bucket root is the aggregate root over that bucket's `(fragment_id, fragment_hash)` entries; an empty bucket has the fixed empty root (SHA-256 of the empty string). The bulk root is the hash over the 256 bucket roots in bucket order. A change touches exactly one bucket root, and one bucket manifest holds about 200 entries per 50,000 objects.
- **`SYNC_DNA` modes**: three mutually exclusive parameter sets, constants in `pkg/controlplane/types`:

| Params | Reply |
|--------|-------|
| `bulk=buckets` | `DNATransfer` with `Bulk=true` and `BucketRoots` (exactly 256 entries) |
| `bulk=manifest`, `buckets=<json list>` | `DNATransfer` with `Bulk=true` and `Manifest` entries for those buckets |
| `bulk=fragments`, `fragment_ids=<json list>` | Those fragments as a delta |

Steward side of the bulk lane:

- **Membership**: a fragment is a bulk fragment when its id starts with `<kind>:` for a kind that appeared with `per_object` in the latest sweep's specs. Membership is held in memory and rebuilt by the next sweep; nothing is persisted. A module that owns several kinds keeps all of them.
- **Exclusions**: bulk fragments are held apart from the host fragments. They do not enter the host aggregate root (byte-identical to a steward without bulk fragments), the `Details["dna"]` payload of the control-plane DNA event, the event's skip-when-unchanged gate, or the full-sync snapshot. The read of the host facts does not clear them.
- **Replies**: `bulk=buckets` answers with the 256 bucket roots; `bulk=manifest` answers with entries only for the requested buckets; `bulk=fragments` answers with `Delta=true, Bulk=true` carrying exactly the requested ids. An unknown id is skipped, never a fallback to full sync. A `bulk=fragments` reply over 8 MiB of canonical bytes is split into several transfers on object boundaries, each a valid delta.
- **Bounds**: at most 256 buckets and at most 10,000 fragment ids per request. An over-bound or malformed request is rejected with a logged error and no reply. Logs carry counts, never fragment ids or contents.
- **Retirement**: a sweep whose specs omit a per-object kind held from an earlier sweep retires that kind's fragments (the module is no longer active here, for example the PDC emulator role moved). A sweep with no specs omits every held kind. A module that fails to load or whose `Get` fails keeps its previous fragments; only omission retires.

**Sweep cadence for per-object modules**: the convergence loop counts its ticks (`countObserveSweepTick`), and on every Nth one the steward raises `EventObserveSweepRequest` after it has read the DNA of that run, and has sent it when a fragment changed (tier-2 cadence). A report-only client raises none. The controller answers with `CommandObserveModules` for every approved manifest whose `observe_when` matches the baseline DNA, so a per-object module such as AD is observed every Nth convergence cycle on the matching domain controller.

The controller stores DNA **versioned and append-only** (ADR-017 Amendment A1.3), not last-write-wins: each accepted delta produces a new fragment version, so per-entity state stays queryable over time. Because unchanged fragments dedupe by hash, history cost tracks change volume, not fleet-size × time.

### Health

The steward monitors its own operational health:

| Signal | Healthy | Degraded | Unhealthy |
|--------|---------|----------|-----------|
| Config errors | 0 | Threshold exceeded | — |
| Certificate validity | Valid, > 7 days | < 7 days to expiry | Expired/invalid |
| Controller connection | Connected | — | Disconnected (if configured) |
| Task latency | Within bounds | Threshold exceeded | — |

Health status is included in heartbeats and available locally.

### Performance

The steward collects and retains time-series performance metrics for the host system:

- **System metrics**: CPU, memory, disk I/O, network I/O (collected on interval)
- **Process metrics**: per-process CPU/memory for watched processes
- **Local retention**: metrics are stored locally with a configurable retention period (e.g., 30 days) for historical analysis even when offline
- **Threshold alerting**: evaluated locally — the steward reports threshold breach events immediately, not raw metric streams
- **Controller reporting**: three modes of metric delivery:
  - **Periodic upload**: steward pushes collected metrics to the controller on a regular interval (e.g., hourly)
  - **On-demand**: controller requests current metrics or a historical range from the steward
  - **Real-time streaming**: controller initiates a live metrics stream for a single endpoint (e.g., admin troubleshooting a specific device)

This data is the collection foundation for **Digital Employee Experience (DEX)** — a layered track (collection → attribution → baselines → root-cause → prediction → experience-driven remediation), not a single future capability. Building collection and local retention now means DEX's later layers become an analytics + workflow-engine remediation loop on top, not a rebuild. DEX signals attach to the same typed entity ids as DNA (ADR-017 Amendment A1.4), so baselines and root-cause join against DNA and the topology graph rather than forming a separate data island.

## Reporting

The steward always reports. Where reports go depends on the deployment.

### Local (Always)

Every steward writes structured logs locally, regardless of deployment mode. This is the baseline — it works offline, standalone, and connected.

Log locations:
- Linux: `/var/log/cfgms/` or systemd journal
- Windows: Windows Event Log and `C:\ProgramData\CFGMS\logs\`
- macOS: System log and `/usr/local/var/log/cfgms/`

### Controller (When Connected)

When connected to a controller, the steward also reports upstream:

| Report | Timing | Content |
|--------|--------|---------|
| **Heartbeat** | Periodic (20 s base ± up to 10 s uniform jitter per tick; effective interval always in [20 s, 30 s)) | Health status, uptime |
| **Launcher identity** | With each heartbeat, when launcher-managed | Launcher version, launcher SHA-256, state and target version of the most recent launcher change (see [Launcher Placement](#launcher-placement-epic-6896-adr-013-amendment-1)) |
| **Convergence result** | After each convergence run | Per-resource compliance status, changes made, errors |
| **DNA hash** | With each heartbeat | Hash of current DNA (control plane) |
| **DNA update** | After a convergence run, a monitor event or a background read, when a fragment changed; always after a successful `sync_config` apply | All host fragments (control plane) |
| **DNA full sync** | On hash mismatch or initial registration | Complete DNA snapshot (data plane) |
| **Performance metrics** | Periodic (e.g., hourly), on-demand, or real-time stream | CPU, memory, disk, network, process metrics |
| **Events** | As they occur | Drift detected, module errors, threshold breaches |

### Heartbeat Timing

Stewards send heartbeats at a base interval of **20 seconds**, with **uniform per-tick jitter in [0, 10 s)**. The effective per-tick interval is always in **[20 s, 30 s)**.

**Why 20 s base with jitter (epic #1664):**

- **NGFW UDP idle timeout survival**: Most Next-Generation Firewalls and NAT devices expire UDP pinholes after 30 s of silence. With a maximum effective interval of 30 s (exclusive), and QUIC keepalives at 20 s, at least one keepalive or heartbeat always fires before the 30 s timeout — keeping the QUIC connection alive through NGFW/NAT devices without requiring shorter (more expensive) keepalives.
- **Herd prevention**: Jitter prevents 50 k stewards from synchronising their heartbeats, which would create CPU spikes on the controller. Uniform jitter distributes heartbeat load evenly across the 10 s window.
- **Controller offline threshold**: The controller marks a steward offline (`lost`) after **60 s of silence** (3 missed heartbeats at 20 s base). The steward's durable record decides: it holds the heartbeats and connects that any controller node received, so a steward that moves to another node within that time stays online, and one that was already silent when a controller node started or stopped is still marked. A steward that goes silent while its node runs is detected within 60–90 s. A controller that has just started first gives the stewards 6 minutes to reconnect. See [who writes `lost`](controller-operating-model.md#who-writes-lost).

The QUIC `KeepAlivePeriod` is set to **20 s** (aligned with the heartbeat base) so the QUIC layer and application layer cooperate — a QUIC PING fires at 20 s regardless of jitter, ensuring the UDP pinhole never reaches 30 s idle even when the heartbeat fires at its maximum interval.

### Offline Queueing

When the controller connection is lost:

1. Steward continues all normal operations (convergence, DNA, health)
2. Reports that would go to the controller are queued locally
3. When connection is restored, queued reports are delivered in order
4. Controller rebuilds its view of this steward from the resynced reports

## Controller Channel

The controller channel is an **additive overlay** on top of the convergence loop, not a replacement for it. A controller-connected steward behaves identically to a standalone steward for all convergence operations — the connection adds:

1. **Cfg delivery** — the steward fetches its cfg over the gRPC data plane: on a `sync_config`, on a scheduled run when the controller's cfg [differs from the one it holds](#scheduled-configuration-check), when it starts, after an approved re-admission, and after a signing certificate push when a cfg had failed verification (see [Cfg Delivery](#cfg-delivery))
2. **Near-real-time reporting** — convergence results, events, and heartbeats are forwarded upstream
3. **Out-of-band `sync_config` trigger** — the controller can request immediate convergence (optimization only; the loop continues on schedule regardless, and each scheduled run asks for a changed cfg)

If the controller connection is lost, the steward continues converging on schedule against its last-received cfg, without asking for a newer one, and queues reports locally until reconnection.

The `--regtoken-file` flag establishes the controller channel — it does not change the steward's fundamental convergence behaviour.

### Trust Source and First-Registration CA Check (Issue #5730)

The steward's trust source is compile-baked (controller URL built in), install-pinned (URL and CA supplied at install) or trust-on-first-use (TOFU: URL supplied, CA recorded at first registration). A build that carries a baked controller root fingerprint list (`main.ControllerRootFingerprints`, see Issue #5721) checks the CA the controller presents at first registration against that list for the TOFU and compile-baked sources. The CA's SHA-256 fingerprint must be in the list; otherwise registration fails with an error naming the fingerprint mismatch and no identity file is written. A malformed baked list, or a controller that presents no CA, also fails registration. A build without a baked list keeps plain TOFU pinning. An enrolled steward follows [its pinned root](#controller-root-pin).

#### Controller root pin

An enrolled steward stays with the controller root it is pinned to. Every controller response that names a CA is compared with it by the SHA-256 fingerprint of the certificate, so PEM white space makes no difference:

| Trust mode at enrollment | Accepted controller root |
|---|---|
| Compile-baked, `ControllerRootFingerprints` set | Any listed root (1 to 4 entries) |
| Compile-baked, no root list | The CA in the identity file |
| Install-pinned | The CA in the identity file |
| TOFU | The CA in the identity file |
| Identity without a mode | The CA in the identity file |

- **Re-admission and certificate renewal** accept a response that names exactly the stored CA, or no CA. The stored CA stays as it is, also in a build with a baked list that holds other roots. The answer that completes a repair follows the same rule. The response must carry a client certificate that verifies against the stored CA; intermediates in `issuer_chain` count. An identity without a stored CA uses the installed CA file for that. With neither, a response that names no CA is accepted only when the identity records no pin and the build has no baked list.
- **A registration by an enrolled steward** accepts a response that names a root the table allows. The `ca_cert` field must hold the root itself, not an intermediate, and the new client certificate must verify against it, with the intermediates of `issuer_chain`. A rebuilt controller under a root the table allows is therefore accepted, also with a fresh intermediate CA. When the response is compared with the baked list, a malformed list allows no root. When the identity has no CA and no pin, the response is compared with the installed CA file for an install-pinned steward, and otherwise with the baked list or, in a build without one, the installed CA file (the `--controller-ca` file, or the one `CFGMS_HTTP_CA_CERT_PATH` names); with neither, the rules of a first registration apply.
- **A steward that re-keys** (refused as a copy, or [broken trust](#broken-trust-new-identity)) keeps the fingerprint and the trust mode in its clone marker until its new identity is stored, so the same comparison holds after a restart.
- **A refused response** changes no stored identity, client certificate or term fence. A claimed approval is used up, so the next request needs a new one. The steward starts again with its stored identity, at the normal pace. It writes the reason to the local system log and reports `trust.controller_root_refused` (see [Failure Modes](#failure-modes-table)).

To use another root, a person enrolls the steward again at the device; see [Moving a steward to another controller root](../deployment/steward-refresh-management.md#moving-a-steward-to-another-controller-root). The controller cannot start it: the signed trust-update directive that ADR-013 section 4 describes is not built yet.

### Host Attributes (Issue #4949, ADR-034 §2)

On every ControlChannel connect the steward reports host attributes in the `x-cfgms-host-attrs` metadata header (base64 JSON, at most 4 KiB), collected by `identity.CollectHostAttributes`:

- `machine_id` — the per-OS machine identifier the secrets encryptor also uses (`/etc/machine-id`, `IOPlatformUUID`, Windows `MachineGuid`).
- `nic_macs` — hardware addresses of physical network interfaces, sorted and comma-joined (loopback and container/hypervisor virtual interfaces excluded).
- `disk_serials` — block-device serial numbers, sorted and comma-joined; best effort (read on Linux, omitted on macOS and Windows).
- `install_date` — the calendar date the device identity file was first created.

An attribute that cannot be read is omitted, never fabricated. DNA fields are never included. The controller compares these with the baseline it recorded (see the controller operating model). The same attributes accompany `/refresh/complete` and `/refresh/claim`, so the `auto_accept` demotion can compare them and an operator-approved refresh re-baselines them.

### Duplicate Identity Detection (Issue #4948)

If a second endpoint presents the same steward identity (certificate and key) while another endpoint already holds a control stream, the controller detects the change of peer host and records a high-severity audit event naming both addresses and certificate serials. Detection does not refuse either endpoint; a steward reconnecting from the same host is not treated as a duplicate. Detection is per controller node.

### Device Key Backends (ADR-034 §7)

`identity.Open` chooses the device key backend once, at first enrollment, and reports it as `key_protection_level`. Order: TPM (Linux, and Windows through the Platform Crypto Provider), Secure Enclave (macOS), then the encrypted file. A steward with an existing `device_identity.enc` stays on `file`; a steward whose stored identity records a hardware level reloads only that backend and returns `ErrHardwareKeyUnavailable` rather than minting a file key.

#### macOS Secure Enclave (Issue #4978)

The backend calls the Security framework through `purego`, so the darwin steward stays `CGO_ENABLED=0`. It creates a P-256 key with `kSecAttrTokenIDSecureEnclave` and `kSecAttrIsPermanent` under the stable application tag `io.cfgms.steward.device-identity`, reloads it by that tag on every start, and signs the 32-byte PoP digest with `kSecKeyAlgorithmECDSASignatureDigestX962SHA256` (no second hash). The public key is the X9.63 point from `SecKeyCopyExternalRepresentation`, converted to PKIX DER; `DeviceID` is its SHA-256.

At first enrollment a self-test must pass before the key is adopted: create the persistent key, reload it by tag (same public key), sign a digest, verify the signature. Any failure deletes the key just created, returns the error with its `OSStatus`, and `Open` falls back to `file` with the reason logged. A non-persistent key is never created, because it could not be reloaded and would change `DeviceID` on every start. An existing key that cannot be loaded is an error, never replaced. `Regenerate` creates and self-tests the replacement under a pending tag, deletes the old key, then moves the replacement to the stable tag.

##### Evidence

Whether a launchd daemon can obtain a persistent Secure Enclave key depends on its signing state; this is measured on real hardware and is not yet available.

| Item | Result |
|------|--------|
| macOS version | not yet measured: no Mac available to the pipeline |
| Hardware | not yet measured |
| Daemon signing (unsigned / ad-hoc / Developer ID) | not yet measured |
| Create persistent Secure Enclave key (result, OSStatus) | not yet measured |
| Reload after restart (result, OSStatus) | not yet measured |
| Reported level | not yet measured |

What CI established instead (macOS runners are virtual and expose no Secure Enclave): the Security and CoreFoundation bindings resolve; a Keychain software P-256 key through the same create/export/sign code verifies over the digest and yields the expected PKIX DER and `DeviceID`; on the runner `Open` falls back to `file` and logs the `OSStatus`; an injected self-test failure leaves no key. When a Mac is available, run the probe unsigned and ad-hoc signed as a root launchd daemon and fill in this table. If entitlements or signing turn out to be required, the steward reports `file` on macOS until the founder decides on a signing change.

### Fencing-Token Command Fence (ADR-029 Decision 6; substrate updated by ADR-031 Decision 5 / Issue #3760)

Every inbound `Command` carries a fencing token stamped by the controller that published it (`Command.Term`, #3390). The field name and wire type are unchanged since #3390 — a `uint64` — only its source has moved: originally the Raft term the controller cluster was at (ADR-029 Decision 5), it is now the S3 database lease's monotonic fencing token (ADR-031 Decision 5, Issue #3760). Every controller node stamps it, not only the lease holder (`ha.Manager.CommandTerm()`): the holder uses its local authority, any other node reads the lease's current token from the lease store (cached for 2 s). An unreadable lease stamps 0, which a steward with a set ratchet rejects — it fails closed. Only a cluster deployment (`ha.mode: cluster`) holds that lease and therefore stamps a non-zero token; single-server and blue-green deployments have no lease to draw one from and publish unstamped commands, which the ratchet's first column already covers. The steward tracks the highest value it has observed and enforces a three-state ratchet on the receive path, ahead of command dispatch — this mechanism did not change when the source did:

| Steward state | Unstamped command (`term` missing or 0) | Stamped command (`term > 0`) |
|---|---|---|
| Never seen a stamped command | **Accept** — genuine bootstrap, or mid-rollout behind a controller predating #3390 | **Accept**, record the value as the new high-water mark, set the ratchet |
| Ratchet set | **Reject — downgrade attempt**, not legacy traffic | Accept iff `term >= highest_seen`; reject and leave the high-water mark unchanged otherwise |

**The ratchet advances only for authenticated commands (Issue #5090).** `Command.Term` is covered by the command signature only under signing-payload v2 (Issue #5174). The controller signs a command over v2 unless the steward's connection resolves to the floor profile, in which case it signs over v1 for a steward build that predates v2; the steward refuses every stamped (`Term > 0`) v1 command as unauthenticated from first start, before signature verification, with no state consulted (Issue #5285; see the controller operating model's Outbound Command Contract), so the receive path splits the fence into two steps: a compare step before dispatch (`checkTermFence`, which never changes state) and a commit step (`commitTermFence`) that runs only after `commands.Handler.HandleCommand` returns nil — that is, after signature, steward ID, timestamp, replay, params-size and script pre-flight checks pass. A command that fails any of those checks leaves the in-memory high-water mark, the ratchet-set flag and the persisted `fence_ratchet.json` untouched, so an unauthenticated command carrying a very large term cannot fence out later legitimate commands.

A rejected command is a refusal, not a transport error — it never reaches the command dispatch pipeline, and it does not disconnect the control channel or trigger a convergence-loop retry. Rejections are logged at `WARN` (every value derived from the rejected command passes through `logging.SanitizeLogValue()`, including the claimed fencing token).

#### Ratchet Persistence (#3437)

Both ratchet fields — the ratchet-set flag and the high-water fencing token — are persisted to `fence_ratchet.json` in the steward's cert store directory (`CertStoreDir`). The file is written atomically (write-to-tmp then rename) every time the ratchet advances. On startup, `NewTransportClient` loads the file; a missing or unreadable file is treated as "never seen a stamped command" (the same as first boot). This means a routine steward restart no longer resets the fence: a stale leader's old command cannot exploit a restart to look like "never seen a fencing token before" and be accepted inside the dual-authority window the epic exists to close.

#### Enrollment-Path Reset (#3437)

A legitimate controller-cluster rebuild restarts the fencing-token source from its low-water value (Raft terms restarted at 1; the database lease's token starts fresh at 1 for a newly created lease row). Without a reset mechanism, a steward holding a persisted high-water value above that would permanently reject the new cluster — total loss of fleet control. The reset is `registration.resetFenceRatchetOnEnrollment`, which calls `FenceRatchet.ClearRatchet()` and removes the persisted state so the fence starts fresh on the next startup.

**Where it fires.** The registration client (`features/steward/registration/client_http.go`) invokes the reset at its two enrollment-completion points, and nowhere else: `Register`'s HTTP 200 branch (immediate approval) and `PollStatus`'s `claimed` branch (approval by an operator). `cmd/steward/main.go`'s `registerAndConnect` supplies `HTTPConfig.CertStoreDir`, which is what gives the client a durable ratchet to clear; the certificate-refresh path (`refreshAndConnect`) leaves it unset, because re-issuing a certificate for the same cluster is not a cluster rebuild.

**What is verified before it fires.** The reset is conditional, not a rename of `ClearRatchet`. `verifyEnrollmentCertSet` requires the enrollment response to carry a complete certificate set (client certificate, client key, CA certificate); that the certificate and key are a usable pair; and that the leaf chains to the CA delivered in the same response, is inside its validity window, and carries the client-auth EKU. Any failure leaves the persisted fence exactly as it was and logs at `WARN` — fail-closed, since a cleared fence re-opens the dual-authority window. A pending (HTTP 202) registration and an already-claimed (HTTP 410) poll carry no certificate set and so are not enrollment completions.

**Physical isolation.** `resetFenceRatchetOnEnrollment` is unexported and lives in the steward-side enrollment client, and it is the only production caller of `ClearRatchet` in the codebase. `features/steward/client` (the command-receive package) therefore cannot name it — the Go compiler, not a convention, is the primary enforcement. The AST-walk test `TestNoRatchetClearCallerOutsideRegistration` (`features/steward/registration/architecture_test.go`) covers `ClearRatchet`, the reset function, and its exported spelling, so neither a direct call nor a re-exported wrapper can reintroduce a path from the command-receive package. An attacker who controls the command channel cannot trigger the reset.

**Enrollment trust boundary.** The enrollment exchange is TLS-authenticated in the server direction only: the steward verifies the controller against its pinned or installed CA and presents a registration token. The certificate-set verification above therefore proves that the material came from the CA that exchange presented. An enrolled steward first requires that CA to match its [controller root pin](#controller-root-pin) (`HTTPConfig.CheckRoot`), so a refused response leaves the fence as it is. The reset is safe for a routine steward restart and a legitimate controller-cluster rebuild. See `features/steward/registration/client_http.go` `resetFenceRatchetOnEnrollment`.

Whether a given steward is capable of enforcing the fence at all is determinable from the controller via the existing `GET /api/v1/stewards` `StewardInfo.Version` field — no separate capability flag was introduced. A steward at a fence-capable version that has not yet seen a stamped command is in the accept-unstamped bootstrap state, not actively rejecting anything; that is expected for a freshly enrolled or freshly upgraded steward, not itself a sign of compromise.

**Rejection report (Issue #4569).** A command refused on the receive path — by the fence or by `commands.Handler.HandleCommand` — is reported to the controller rather than dropped: `TransportClient.receiveCommand` sends a `types.Response` (`Success=false`, `CommandID`, `StewardID`, `Message` and `Details["reason"]` set to a reason code, `Details["retryable"]` a bool) when the command ID is non-empty, then returns the original error unchanged. A send failure is logged and does not change the outcome; an accepted command produces no response. The message carries the reason code only, never the error text (the fence error includes the steward's highest seen term). Mapping, first match wins: `ErrCommandTermFenced` → `term_fenced` (retryable), `ErrUnauthenticatedCommand` → `unauthenticated`, `ErrWrongSteward` → `wrong_steward`, `ErrCommandStale` → `stale_timestamp`, `ErrCommandDuplicate` → `duplicate_id`, `ErrParamsTooLarge` → `params_too_large`, anything else → `invalid_command`. Two version-skew refusals fall into that default row on purpose: `ErrUnsupportedCommandType` and an error matching `ErrUnknownSigningPayloadVersion`. Neither is reported as `unauthenticated`, neither is retryable, and neither moves the term fence (the reservation is released and the ratchet stays untouched).

**Version skew: unsupported command type and unknown signing-payload version (Issue #6263).** The steward verifies a command by rebuilding its canonical signing bytes from the decoded command, and those bytes include `Command.Type`. A wire command type this build has no mapping for (a controller newer than the steward, or `COMMAND_TYPE_UNSPECIFIED`) decodes to an empty `Type`, so the rebuilt bytes can never equal the signed bytes and verification would fail as `signature does not match data`, a tampering claim for what is version skew. The gRPC decode (`SignedCommandFromProto`) therefore records the raw enum number on `SignedCommand.UnmappedWireType` (never serialised), and `HandleCommand` returns `commands.ErrUnsupportedCommandType` ("unsupported command type") for it. The order is fixed: the stamped-v1 refusal stays first and unchanged, the unsupported-type refusal comes next, and signing bytes and signature verification follow. The refusal is not a signature failure and does not wrap `ErrUnauthenticatedCommand`. It executes nothing: no dispatch, no command record, no replay-cache entry and no term-ratchet movement. Verification is not relaxed, because a command that is refused is never executed. Commands of a type the build knows are verified against exactly the bytes the controller signed, whatever extra params the controller adds, and a tampered one still fails as `ErrUnauthenticatedCommand` wrapping `signature.ErrSignatureMismatch`. A command naming a signing-payload version this build does not know is refused with an error wrapping `cpTypes.ErrUnknownSigningPayloadVersion` and not `ErrUnauthenticatedCommand`, so it is reported as `invalid_command`, not `unauthenticated`. A locked steward already refuses an unmapped type in its type step, before its signature step. The controller records the outcome on the delivery record as `rejected`; see the controller operating model, "Cluster Command Delivery".

### Operator-Signed Envelope (Issue #4622)

Privileged steward commands carry an operator-signed envelope in addition to the controller's command signature. The operator signs `operatorpayload.CanonicalBytes` of an envelope holding the SHA-256 of the content, the shell, the resolved target steward IDs, a single-use nonce and an expiry. For an ad-hoc `execute_script` the content is the script and the shell is its interpreter. For a steward action the content is `operatorpayload.ActionContent` (the verb, target kind, target name and sorted parameters as canonical JSON) and the shell is `operatorpayload.ActionShell` (`steward-action`), which is not a script shell. The shell is part of the signed bytes, so a signature for an action never authorizes a script or the reverse, and the controller cannot alter the verb, target or parameters in transit. One routine, `verifyOperatorEnvelope`, verifies the X.509 or WebAuthn credential and then enforces that this steward is in the signed targets, that the envelope has not expired, and that its nonce has not been used before. `preflightScriptSignature` additionally rejects `shell = steward-action` outright.

From the `cfg` CLI, `cfg steward service` and `cfg steward process` sign with the operator's X.509 payload-signing credential: one envelope per matched steward, whose signed targets are that single steward id, signed immediately before its own submit with a fresh nonce and the 5-minute expiry. If the step-up ceremony outlasts the envelope and the controller refuses it as `ENVELOPE_EXPIRED`, the CLI signs a new envelope and submits it as a new request once; it never resends a stale one.

## Entry Paths

The steward binary supports these entry paths:

| Invocation | Mode | Description |
|------------|------|-------------|
| `cfgms-steward --regtoken-file PATH` | Controller-connected (foreground) | Registers with the controller via HTTP REST API, receives mTLS certificates, then establishes a gRPC-over-QUIC transport connection. With a stored identity the steward connects on it, and the token is needed only to enrol or re-register. The token is read at start from the file at `PATH`. On Linux and macOS the file must be a regular file owned by the running user with no group or other permission bits (mode 0600); a missing, unreadable or empty file is a start-up error that never prints the token. The token is held in memory only. On Windows the file must be owned by SYSTEM or `BUILTIN\\Administrators` and grant access to those two principals only; the installed Windows service carries `--regtoken-file <path>` to `%ProgramData%\\cfgms\\registration-token` (the data directory is locked down to SYSTEM and Administrators before the file is written, with or without a staged CA certificate), never the token itself. |
| `cfgms-steward --config path.cfg` | Standalone (foreground) | Loads cfg from the specified local file. No controller connection is established. All convergence, DNA, health, and local logging operate as normal. |
| `cfgms-steward install --regtoken-file PATH` | Controller-connected (service) | Installs the steward as a native OS service (systemd on Linux, SCM on Windows, launchd on macOS) and starts it. |
| `cfgms-steward` (no arguments) | Interactive | Prompts for a registration token, then presents a menu: [1] Install as service, [2] Run once in foreground, [3] Exit. |

The registration token file is kept after a successful registration so clones made from an image can register again, and a plain `cfgms-steward uninstall` keeps it so an uninstall and reinstall cycle still has it. `cfgms-steward uninstall --purge` removes it along with the installed binary. `cfgms-steward uninstall --purge --all` removes the agent completely, with the device identity (see [Remove the agent from a device by hand](../administration/steward-management.md#remove-the-agent-from-a-device-by-hand), which also lists what stays).

When both `--regtoken-file` and `--config` are supplied, the `--regtoken-file` path takes precedence and `--config` is ignored. The token is never accepted as a command-line value, because a value on the command line is visible to other local users in the process list; `--regtoken` is rejected with an error naming `--regtoken-file`, with one exception for service definitions installed by release v0.10.5 (below).

The steward a current launcher starts never enters interactive mode: started without `--regtoken-file`, `--config` or `--regtoken` it runs as a service steward from its stored identity, or waits for enrollment when it has none. The launcher marks that process with `CFGMS_STEWARD_LAUNCHER_CHILD=1` beside `CFGMS_STEWARD_LAUNCHER_MANAGED=1`; the steward reads the child marker once at start and removes it from its own environment, so the scripts and installers it runs inherit only `CFGMS_STEWARD_LAUNCHER_MANAGED`. A `cfgms-steward` started without flags and without the child marker (for example by a script) enters interactive mode and never starts a second steward.

### Floor-installed service definitions

Release v0.10.5 (the compatibility floor) installed the service to run the launcher as `cfgms-steward-launcher run --root R --child-args "--regtoken TOKEN [--controller-url U]"`, with the token value in the systemd unit, the launchd plist (`/Library/LaunchDaemons/com.cfgms.steward.plist`, written mode 0644) or the Windows SCM binary path. Current builds accept such a definition:

- The launcher always drops the `--regtoken` pair (`--regtoken VALUE` or `--regtoken=VALUE`) from the arguments it passes to the steward and logs only that it dropped one, never the value. The field after a bare `--regtoken` is its value unless it starts with `--`; the launcher and the definition rewrite below share that rule. Because the pair is always dropped, a floor-installed host that never enrolled cannot enroll from that token under a current launcher: with no `--regtoken-file` in its arguments the steward waits for enrollment, logging that it has no token, until it is reinstalled with `cfgms-steward install --regtoken-file PATH`. This does not arise in a rollout: a current launcher only reaches such a host as a launcher update placed by its registered steward.
- When the Windows service-registration repair re-creates a deleted registration from the running launcher's own arguments, it keeps `--regtoken` and replaces the value with the placeholder `legacy-token-removed`, the same rewrite as below, so a repaired floor-installed service still starts the v0.10.5 steward after a fallback. A `--regtoken` in a form that rewrite does not handle is dropped instead; the token value is never written to the repaired registration.
- The steward root command accepts a hidden `--regtoken`. With a stored identity it ignores the value (logged without it); without one it refuses it with the error naming `--regtoken-file`. `install` never accepts `--regtoken`.
- A registered, launcher-managed steward rewrites the installed definition at start, in the background once the data directory check has passed, so the token value becomes the fixed placeholder `legacy-token-removed`. The flag stays, because a host that falls back to the v0.10.5 steward under the v0.10.5 launcher needs `--regtoken` with some value or it enters interactive mode; v0.10.5 then reconnects from its stored identity. Linux replaces the unit file atomically (same mode and owner) and runs `systemctl daemon-reload`, each `systemctl` call bounded by a 30-second timeout; Windows updates the SCM binary path. Neither restarts the service, so the running launcher keeps its old arguments until its next start. A Linux unit that already holds the placeholder is not written, but when systemd reports `NeedDaemonReload=yes` for `cfgms-steward.service` (an earlier reload failed or was interrupted) the steward reloads then. Linux and macOS remove temp files (`.<name>.*.tmp`, regular files only) that an interrupted earlier rewrite left beside the definition before they rewrite it. macOS replaces the plist atomically with its mode and owner kept and does not reload the job: the loaded launchd job keeps the arguments, token included, until launchd next loads the plist (normally at reboot). A definition without the pair, or already holding the placeholder, is not written; one that holds `--regtoken` in any other form is left unchanged and logged. The token value is never logged or written anywhere else.

## Logging

The steward writes structured logs using the file logging provider. This is the only supported logging provider for the steward binary — the timescale (database) provider is a controller-only feature.

Log level is controlled by the `CFGMS_LOG_LEVEL` environment variable (default `INFO`). Accepted values are `debug`, `info`, `warn`, and `error` (case-insensitive). Invalid or empty values fall back to `INFO`.

Log directory is controlled by `CFGMS_LOG_DIR`. The three native installers set it automatically to the platform-conventional paths listed under *Log locations* above (Linux `/var/log/cfgms/` via the systemd unit's `Environment=` line, Windows `C:\ProgramData\CFGMS\logs\` via the service's registry `Environment` value, macOS `/usr/local/var/log/cfgms/` via the launchd plist's `EnvironmentVariables` dict) — an installed steward never falls back silently. A steward run bare (no installer — dev/manual/e2e) keeps the `/tmp/cfgms`-with-a-warning fallback.

## Controller-Connected Capabilities

These behaviors require an active controller connection and are not available in standalone mode.

### Cfg Delivery

The steward receives new cfgs in five ways, all over the gRPC data plane service:

- **Controller-initiated sync** — after a save-IS-deploy ConfigStore write on the controller, the controller fans out a `CommandSyncConfig` to the steward, prompting it to fetch the new cfg immediately.
- **Scheduled check** — each scheduled convergence run [asks the controller](#scheduled-configuration-check) whether the cfg differs from the one the steward holds, and fetches it only when it does.
- **Start** — the steward pulls its cfg when its process connects for the first time.
- **Re-admission** — the steward pulls its cfg when its control connection is up again after an approved re-admission.
- **Signing certificate push** — when the signature of a fetched cfg does not verify against the signing certificates the steward trusts, it fetches the cfg again once a `push_signing_cert` has been applied. A push without such a failure before it starts no fetch.

Each lands the same outcome: the steward fetches the new cfg, verifies the controller's signature, stores it locally, and triggers a convergence run. Cfgs are signed by the controller's signing certificate — the steward verifies the signature before applying, ensuring cfgs cannot be tampered with in transit or injected by a rogue source.

The steward's signing trust set is de-duplicated by certificate fingerprint. A certificate pushed to it by `push_signing_cert` is applied only if the command is signed by an already-trusted key **and** the certificate chains to the controller CA the steward pins (CodeSigning usage, intermediates taken from the pushed bundle); the command can also name serials to remove with `retire_serials`, never the pushed certificate and never leaving the set empty. See [Certificate Rotation](../security/certificate-rotation.md#steward-trust-set-rules).

The steward handles commands concurrently, but it keeps the order of its control stream where the signing trust set depends on it. The control plane gives every received command its position among the `push_signing_cert` commands before it starts to handle it, also for commands held until the steward subscribes and across a reconnect of the stream.

- **Pushes** are checked and applied one after another, in stream order. A push is checked only when every push before it has ended: applied, failed or refused. Two or three rotations directly after each other are therefore all applied, also when their pushes arrive at the same moment. A refused push gives its place free at once.
- **Any other command** is checked at once and runs without a wait when it verifies. When its signature check fails, it waits until the pushes that came before it have ended. If one of them changed the trust set, the command is checked one more time, including the term fence; otherwise it is refused as `unauthenticated`. A failed script or operator signature check never waits.
- **Limits**: one command waits at most 10 seconds, and at most 8 commands, pushes included, wait at the same time. A push that reaches either limit is checked once at that moment, and that result is final. Another command that reaches either limit is checked again only if a push has changed the trust set since its first check. The stream order is guaranteed within these limits only. Commands held until the steward subscribes are handed over one at a time, so a held command that waits also delays the ones behind it.
- The term fence is checked when a push's turn comes. A waiting command does not raise the term that other commands are fenced against, and a push that waited while a newer leader's command was accepted is refused as `term_fenced`. A steward that enters report-only mode or stops refuses every command that it has received and not yet accepted.

In a controller cluster any node can sign what the steward verifies, because every node signs with the same shared certificate; a steward enrolled through one node keeps working when it reconnects through another. Three things reach the steward as `push_signing_cert` commands, each signed by a key the steward already trusts: a rotation (the new certificate, added to the trust set), the move of an existing cluster to the shared certificate (a legacy node key is replaced by the shared certificate once the steward confirms it, and the controller records the confirmation), and a retirement or emergency revoke (`retire_serials` names the serials to remove). A steward that was offline for any of these receives them in the single push it gets when it reconnects, so the order of connections never matters. While a cluster is moving to the shared certificate, a steward that has not yet confirmed and trusts only a legacy node key rejects commands signed by the shared key until its confirmation completes; see [Cluster Signing Identity Migration](../operations/cluster-signing-migration.md#transition-window).

If the controller connection is later lost, the steward continues using the last-received cfg.

### Ad-Hoc Script Execution

The controller can push a one-off script for immediate execution, outside the cfg. Use cases:
- Emergency remediation
- Diagnostics and data collection
- One-time operations that don't belong in desired state

Results are reported back to the controller. Ad-hoc scripts do not modify the cfg.
An `execute_script` whose executor fails reports `command_failed`; when the script's process
had started (for example a script killed at its timeout), its details carry `script_started`,
the string `"true"`.

#### Script API Relay

A library script run whose version has a non-empty permission list reaches the cfg API through the steward's
relay (`features/steward/script_relay`), never with an API key. The steward opens a
unix socket (a named pipe on Windows) for the one execution and points
`CFGMS_API_SOCKET` at it. It never changes the script text: the shell runs exactly the
bytes the command carried, so a signed or constrained-language script still verifies.
The helper reaches the script through its environment only. For the one execution the
steward writes it into a new private directory and removes the directory when the relay
stops. On Linux and macOS that directory is created in a steward-owned base,
`/var/lib/cfgms-script-helpers` (macOS: `/Library/Application Support/cfgms-script-helpers`),
never in the temporary directory, which is often mounted `noexec`, and outside the
steward's 0700 data directory, so a `logged_in_user` script can reach it through
standard system directories. The steward creates the base when it is missing (never its
parent), keeps it at mode 0711 (anyone may pass through it, only the steward user may
list or change it) and refuses it when it is a symlink, not a directory or not owned by
the steward user; the helper directory has an unpredictable name, mode 0700 and files
0700/0600 (a `logged_in_user` run shares it with the user, see below). On Windows it is
created in the admin-only `%ProgramData%\cfgms\script-staging`, or for a `logged_in_user`
run in the user staging base `%ProgramData%\cfgms\script-user-staging` (see below). A
staging call in the admin-only base checks the base itself (a plain directory owned by
SYSTEM or Administrators with the protected admin-only DACL; a missing or unsound base
is secured, and walked entry by entry, as `security.EnsureAdminOnlyDir` does) and then
the script or directory it created, never the entries of other runs, so a run that ends
in another process cannot fail the next one's start:
- bash, sh and zsh get the `/bin/sh` command `cfgms_api METHOD PATH [curl args...]`,
  with its directory first on `PATH`. It prints the body and exits 0 below HTTP 400,
  22 from 400, 2 for a missing, empty or space/CR/LF-carrying METHOD or PATH, and with
  curl's own code when no HTTP answer arrived. It runs in its own process, so the exit
  code is the only status it reports.
- powershell and pwsh get the module `CfgmsApi`, with its directory first on
  `PSModulePath`, so command auto-loading finds `Invoke-CfgApi -Method -Path [-Body]`
  without an import line. It returns the body, throws from 400, and
  `$global:CfgApiStatus` holds the last status. PowerShell may put its own user,
  shared and system module paths ahead of the helper directory when it starts. The
  module files are not signed: where policy requires signed PowerShell code
  (execution policy `AllSigned`, or application control that runs unsigned code in
  ConstrainedLanguage mode) the helper is not usable.
- cmd and python get no helper.
Each call is sent as a `relay_request` event; the controller answers with a signed,
term-stamped `relay_response` command, and the relay writes it to the script. A call
the controller does not answer within 30 seconds returns 504. The controller serves
the call only while the run's grant lasts, only in the run's tenant and only for the
permissions the grant holds, and serves none for a locked steward; see
[Script API relay](controller-operating-model.md#script-api-relay).

**Only the run's process tree is served.** The executor reports the script's root
process to the relay the moment it has started (`script.Executor.SetOnStart`, called
after the process is assigned to its Job Object on Windows). Before a request on a
connection is read, the relay identifies the connecting process from the socket itself,
never from the request:
- Linux (`SO_PEERCRED`) and macOS (`LOCAL_PEERPID`, `LOCAL_PEERCRED`): the process must
  run as the run's account (the steward user for a system run, the session user for
  `logged_in_user`) and must be the root or a descendant of it, found by walking parent
  process ids (`/proc/<pid>/stat`; `kern.proc.pid`). Process ids are reused, so start
  times are compared at every step: the connecting process must have started no later
  than the connection was accepted, each parent no later than its child, and the process
  holding the root's id must have the root's recorded start time. Start times have the
  platform's clock resolution (10 ms ticks on Linux), so "no later" includes the same
  tick. A descendant whose parent exited (reparented to init) is not served.
- Windows (`GetNamedPipeClientProcessId`): the process must be a member of the run's Job
  Object (`IsProcessInJob` on the relay's own duplicate of the job handle) and must have
  been created no later than the connection was accepted. A run with no job is not
  served.

A connection that arrives before the root is reported is held, for at most the 30-second
request read deadline, and then judged. Any other connection is closed unread: no
request reaches the controller. The first refusal of a run is logged as a warning
carrying only the execution ID, later ones at debug level, and the number of refusals
is logged when the relay stops.

**The peer rule is not a boundary against the logged-in user's own processes.** It keeps
other accounts and the user's unrelated processes from using a run's grant, but a
process of the same account can make itself look like part of the tree or act through
it: on Windows a process can create a child with a spoofed parent and the user's own
processes can open the script's processes; on Linux with `kernel.yama.ptrace_scope=0`
(and on any platform a debugger the user may run) the user can attach to the script
process and act through it. For a `logged_in_user` run the session user is therefore
trusted with the run's grant for as long as the run lasts, and it owns its read-only
script and helper files (below), which it could make writable. Choose `logged_in_user`
only for scripts whose API scope the session user may hold.

**logged_in_user.** The session user is resolved once, by the handler, and the same
account is handed to the relay and to the executor (`ScriptConfig.RunAs`); a run whose
user cannot be resolved fails before a relay is opened. On Windows the executor also
refuses when the session token's user is no longer that account.
- Linux and macOS: the interpreter runs directly with the user's UID, primary GID and
  supplementary groups (no `sudo` wrapper). A console account with UID 0 is refused. Its
  environment is not the steward's: it is `PATH`, `LANG`, `LC_*`, `TZ` and `TERM` from the
  steward, `HOME`, `USER`, `LOGNAME` and (when known) `SHELL` for the user, and the
  script's own entries (parameters, `CFGMS_API_SOCKET`, the helper search path).
- The rule for files shared with the user: every directory stays owned by the steward
  user, so the user can never add, rename or replace an entry, and every file is created
  and written by the steward and only then given to the user's UID, read-only. The
  staged script is in a new directory of the staging base (0755) as a 0500 (shell) or
  0400 file; the helper directory and its `CfgmsApi` folder are 0755 (PowerShell lists
  `PSModulePath` entries to find a module), `cfgms_api` is 0500 and the module files
  0400; the socket is the user's 0600 in a steward-owned 0711 directory. No other
  account can read a file or connect to the socket, and the group of a file carries no
  permission bits. The helper base stays 0711 in every context (the same mode for every
  run, so concurrent runs never change it under each other): the user passes through it
  to the per-run directory named in its `PATH` or `PSModulePath` but cannot list it.
  Before anything is shared the steward checks that the user may search every directory
  above the staging base, the helper base and the socket directory; when it may not (for
  example a `ScriptHelperDir` override below a 0700 directory), the run fails before the
  script starts.
- Windows: the pipe DACL adds an ACE for the session user's SID granting read and write,
  not `FILE_CREATE_PIPE_INSTANCE`. The staged script and the helper directory are each
  created in their own new directory of the user staging base
  `%ProgramData%\cfgms\script-user-staging` (never the admin-only staging base), under
  the staging lock, and written there by the steward. Only then does the directory get
  a protected DACL that Windows passes on to everything in it: full control for SYSTEM
  and Administrators and `FILE_GENERIC_READ | FILE_GENERIC_EXECUTE` for the session
  user's SID (`security.GrantUserReadExecute`). The user can read and run the script and
  load the module through `PSModulePath`, and cannot create, change, rename or delete an
  entry or change its owner or DACL; the owner stays SYSTEM or Administrators, and no
  other non-administrator account gets access. Before granting, the steward refuses a
  reparse point or an entry with an untrusted owner below the directory, and checks the
  result afterwards.
  - The user staging base is in the steward data directory `%ProgramData%\cfgms`, which
    only SYSTEM and Administrators can write, so no other user can create anything at
    its path. The steward creates it at start, after the data-directory check, and every
    `logged_in_user` staging call ensures it again (`security.EnsureUserReadableBase`),
    with an admin-only descriptor (owner Administrators, protected DACL for SYSTEM and
    Administrators, inherited by files and directories); the steward never deletes the
    base itself. The subtree has three levels, each holding directories only (a file or
    a reparse point at any of them is refused), each owned by SYSTEM or the
    Administrators group itself (never an administrator's own account: creation and the
    grant set that owner explicitly): the base, whose DACL is protected, grants nobody
    else access and is inherited by files and directories; the process subdirectories
    in it, admin-only; and the run directories in those, which may carry at most one
    other allow ACE, read and execute only, for a user account. When the account cannot
    be looked up (an offline laptop and a domain user), a SID of the form
    `S-1-5-21-<a>-<b>-<c>-<RID>` with RID 1000 or above, or of an Entra ID account
    `S-1-12-1-<a>-<b>-<c>-<d>`, is accepted in an existing run
    directory and logged at debug level, so the start check never latches over it; a
    definite group or well-known answer still refuses, and a new grant at staging time
    requires a resolvable user account. An entry being deleted is skipped. No directory on the way to the base may let anyone but an administrator
    replace it (`security.VerifyAdminOnlyPath`).
  - The data-directory check (`security.AdoptStewardDataDir`, run by the installer, at
    every start and by a repair) keeps the admin-only rule for everything under
    `%ProgramData%\cfgms` except exactly this one subtree (`security.UserStagingDirName`,
    matched by its exact name; another spelling keeps the admin-only rule), which it still
    checks by the rules above. Files in run directories are not opened, and a run
    directory being deleted (the user kept it open across a restart) is skipped, so a run
    the user still holds never trips the check. Nothing in the subtree is adopted. A user
    ACE anywhere else, or a write right inside the subtree, still refuses the directory.
    When the data directory's own DACL already is the protected admin-only DACL (the
    normal case) it is not rewritten, so nothing is propagated below it; when it must be
    reset while the subtree exists, it is written to the directory alone, and an entry
    that still inherits a non-admin ACE refuses the directory until a repair.
  - A repair (`security.TakeOverForRepair`) resets the subtree on the same terms: the
    base, the process subdirectories and the run directories each get owner
    Administrators and the admin-only DACL as objects alone; a link is removed as a link,
    a run directory being deleted is skipped, and nothing inside a run directory is
    opened, so a file the user holds or locks, or one with a second hard link, never
    fails or stalls the repair. The reset run directories are left for the staging
    sweep.
  - Each process that stages (the steward, and the out-of-process script module binary)
    works in its own subdirectory of the base, `p<pid>-<creation time>`, created
    admin-only. It creates run directories only there and removes only that
    subdirectory's entries and the subdirectory of a process that provably no longer
    runs (no process has the pid, the process with the pid started at another time, or
    it has exited); a process that cannot be queried counts as running.
  - A run directory is removed when the run ends without the staging lock, by a
    background worker the run waits for at most 5 seconds; a directory whose sharing
    failed after access was granted goes to the same workers. At most 4 removals run at
    once and never two for one directory; a removal that fails, times out or cannot
    start is logged and left. The session user can delay the removal of its own staged
    directories by keeping a file open or holding an opportunistic lock on it (a removal
    stuck that way keeps its worker until the user lets go); meanwhile the directory
    stays owned by SYSTEM or Administrators and readable only by that user. Every later
    `logged_in_user` staging call starts removing each directory of its process
    subdirectory that no current run uses and that no removal is working on, so no
    directory is forgotten: it goes once the user releases it and a worker is free.

No interpreter reads code from the user's home before the script, in any context: zsh
runs with `-f`, python and python3 with `-I` (also on Windows), PowerShell with
`-NoProfile`, and `cfgms_api` calls `curl -q`, so no `~/.curlrc` is read.

#### Operator Payload Signature Verification (Issues #3694/#3696/#3697)

An inline ad-hoc command is verified in `preflightScriptSignature`
(`features/steward/commands/execute_script.go`) before the executor ever runs. The
signature covers `operatorpayload.CanonicalBytes` of the reconstructed envelope
(content, shell, resolved target list, nonce, expiry) — never content alone — and the
envelope must name this steward's own ID, must not be expired, and its nonce must not
have been seen before, regardless of which credential type signed it.

Two credential types are accepted, dispatched on which proof fields are present in the
command:

- **X.509 / CSR-issued payload-signing credential.** The operator signs with the
  zero-custody credential `cfg credential request-signing-cert` issues (Issue #3696);
  the certificate must chain to the steward's configured controller CA and carry the
  payload-signing marker (`cert.HasPayloadSigningMarker`) — an admin mTLS bundle no
  longer qualifies. The certificate must also carry the account-binding extension
  (`cert.AccountBindingOID`, the owning account's ID) and be listed in the verified
  X.509 signer roster described below; a payload-signing certificate with no binding
  is refused, with no unbound fallback.
- **WebAuthn assertion (Issue #3697).** A browser-only operator with no mTLS bundle
  signs via the controller's `/api/v1/operator-payload/sign/begin`/`finish` ceremony
  (Issue #3695): the assertion's `clientDataJSON.challenge` must equal
  `operatorpayload.ChallengeHash(envelope)` — SHA-256 over a **domain-separated**
  preimage, never over bare `CanonicalBytes`, so an assertion collected during any other
  ceremony at the same relying party (a routine passkey login, say) cannot be replayed as
  an operator authorization — and the assertion signature must verify, as
  `authenticatorData || SHA-256(clientDataJSON)`, against the credential's public key.

  The steward applies the mandatory W3C WebAuthn §7.2 assertion checks in full rather
  than treating `authenticatorData` as opaque signature input: `clientDataJSON.type` must
  be `webauthn.get`, its `origin` must be one the relying-party binding names,
  `authenticatorData`'s `rpIdHash` must equal `SHA-256(rpID)`, and both the **User
  Present** and **User Verified** flags must be set. Requiring UV matches the
  controller's own `protocol.VerificationRequired` ceremony — the steward exists to check
  the controller independently, so it applies no weaker verification than the party it
  checks.

  The credential's public key has no certificate chain of its own, so it is resolved from
  the CA-signed revocation manifest (`GET /api/v1/certificates/revocation-manifest`,
  `features/controller/api/handlers_revocation_manifest.go`), extended with a
  Kind-discriminated `authorized_webauthn_credentials` roster alongside the existing
  revoked-serials list — never from an unsigned, live controller claim. The manifest's
  own signature is chain-verified against the steward's controller CA via its embedded
  `signer_certificate_pem` before any entry in it is trusted, and it also carries the
  relying-party binding (`webauthn_relying_party`) the origin and `rpIdHash` checks are
  made against, since a steward has no other trustworthy source for it.

  Roster membership is not authorization. Each entry states the authority its owning
  account actually holds, and the steward re-checks both predicates:

  - **Grant.** The entry must carry `operator-payload:sign` — the same permission the
    controller gates the signing ceremony on. The controller builds the roster from
    accounts holding that permission (root-scope administrators hold every permission),
    and excludes disabled accounts, whose credentials survive the disable by design
    (Issue #3126). A separate grant, `rbac:open-risky-table`, counts only for the
    [openings of risky tables](#live-query-stream): neither grant allows what the other does.
  - **Tenant.** The entry names its owning account's tenant path, or is marked root
    scope. A steward accepts a root-scope entry fleet-wide, and a tenant-scoped entry
    only when its own tenant path is that tenant or a descendant of it. Without this the
    roster's fleet-wide reach would let a credential registered in one tenant authorize
    execution in another.

  The manifest is also freshness-bound, because it travels inside the command and is
  otherwise a bearer artifact: it carries an `issued_at` instant, the steward refuses one
  older than 15 minutes or dated in its own future, and it keeps a high-water mark of the
  newest instant accepted so a captured older manifest — the copy that still lists a
  since-removed credential — cannot roll it back. Without that, de-registering a
  compromised passkey or disabling its account would never take effect on a steward,
  since `version` counts revoked certificate serials and does not move when the roster
  changes. The high-water mark is process-scoped; after a restart the age bound alone
  applies until the first manifest is accepted.

  Unlike the X.509 path, WebAuthn verification has no "no CA roots configured"
  relaxation: the public key has no other source, so it fails closed rather than silently
  skipping verification.

#### A Person's Run of a Library Script (Epic #6900)

A person who runs a library script now signs that exact run. The signed content
(`operatorpayload.LibraryRunContent`) holds the script id, the SHA-256 of the exact
script bytes, the interpreter (`shell`), the parameter values the person gave and,
when there are any, the names of the parameters whose values the controller fills at
dispatch (DNA-bound parameters), as a sorted `controller_parameters` list. A name is
either a signed value or a controller-filled name, never both. A run with no
controller-filled names encodes byte for byte as it did before the list existed, so a
steward that predates it verifies the same bytes. The envelope around the content
binds the signed target stewards, a single-use nonce, an expiry and the execution
context, and its shell is the reserved value `library-script-run`. The proof travels
under `run_signature_algorithm`, `run_signature_value` and `run_signature_public_key`
(X.509) or the `webauthn_*` params, never under the publisher signature params.

The signature covers the script id, the exact script bytes, the interpreter, the
parameter values, the controller-filled parameter names, the target stewards, the
nonce, the expiry and the execution context. It does not cover the run timeout or an
API scope (`required_api_scope`); the controller sets both outside the signed run.

A steward of this build verifies a person's signature over the run, before the script
starts, whenever a command carries one: a locked steward
[requires one](#operator-tools-on-a-locked-steward), and an unlocked steward verifies
one when the command carries it (`verifyLibraryScript`,
`features/steward/commands/execute_script.go`):

- The publisher signature over the script bytes must still verify against the
  trusted keys, as for every library script; a person's run does not replace it.
- When any `run_signature_*` or `webauthn_*` param is present, the proof must verify
  in full: through the same routine and the same trust as an inline script on an
  unlocked steward (the controller CA roots, the signer roster and the revocation
  manifest), with the envelope shell `library-script-run` over the content the steward
  rebuilds from the script bytes, interpreter, `script_id` and parameters it is about
  to run. The steward must be a signed target, the envelope must not be expired or
  valid for more than five minutes, and its nonce must be unused. A proof that is
  present but incomplete or fails any check refuses the command.
- Without a proof (a schedule, an event or a grant run) the publisher signature alone
  decides, as before.

**Controller-filled parameters.** The command's `parameters` param holds every value
the script is given: the person's signed values plus one value for each
controller-filled name. The `controller_parameters` param lists those names (a list
of strings). The steward takes the listed values out of the delivered set, rebuilds
the content from the rest and the listed names, and verifies it, so the signature
binds the names: a value under any name that is neither signed nor listed, a listed
name the person did not sign, a signed value relabelled as controller-filled, or a
dropped list all fail verification. A listed name with no delivered value runs
without it: the person signed the names the controller may fill, and a device that
resolves no value for one (an optional DNA-bound parameter it lacks) is given none, as
a run no person signed would be. The script receives every delivered value. A locked steward refuses any run that lists controller-filled names
(`library_run_controller_param`): while locked it runs only values the person signed.

An unlocked steward of this build declares `person_run_verified_v1` in its
[capability declaration](#capability-declaration-issue-6310). An unlocked steward
without it checks only the publisher signature and ignores a person's proof. The
controller sends a person's run proof with every person's run now, locked or not; it
sends a person's run to an unlocked steward only when the steward declares this
feature (otherwise the job ends `run_unsupported` and nothing is sent).

**What this does not protect.** On an unlocked steward the controller decides whether
a proof is attached: a library command without one is checked against the publisher
signature only, so a compromised controller can send a publisher-signed library
script with parameters, targets and an API scope of its choosing and no person's
proof, and the unlocked steward runs it. A person's signature therefore does not
protect an unlocked steward against a compromised controller; it binds only a run
that carries it. A locked steward refuses any library script without a person's
signature and any library run with an API scope.

Residual-risk profile (Issue #3695's own note, restated here for the verifying side): a
WebAuthn private key is hardware-bound and never exists server-side at all, so the
"controller durably retains an extractable private key indefinitely" problem the
credential cutover (#3696) closes for the mTLS path is structurally impossible on the
WebAuthn path. What remains is the shallower risk that a compromised controller mints a
bogus WebAuthn registration — bounded by `webauthn:register`'s existing `AssuranceStrong`
gate — not the deeper risk of silently stealing a years-old credential.

#### Operator Certificate Revocation Consumption (Issue #3699)

Delivery (Issue #4400): `features/steward/client/client_transport.go`'s
`setupCommandHandler` fetches the manifest on startup and refreshes it every 5 minutes
for the life of the connection, from `GET /api/v1/public/steward-revocation-manifest` on
the controller's HTTPS base. That base is the one the `desired_version` self-fetch uses:
by default the controller URL the steward is configured to register with (the install
`--controller-url`, else the compiled `ControllerURL`) normalized to
`scheme://host[:port]` when it is an `https` URL with a host, with
`CFGMS_CONTROLLER_HTTPS_URL` as an optional override. An override that is not a valid
`https` URL, or a configured URL that is not `https`, leaves the steward with no base and
no manifest. The report-only link of a locked steward fetches from the same base. The route
(`features/controller/api/handlers_revocation_manifest.go`'s
`handleGetStewardRevocationManifest`) is separate from the fleet-wide,
`certificate:list`-gated `GET /api/v1/certificates/revocation-manifest` above, because a
steward's mTLS certificate carries no CFGMS admin marker and cannot authenticate against
`certificate:list` at all. The steward route instead authorizes the caller from its own
peer certificate: the controller resolves the certificate's CommonName to a registered
steward via the fleet registry, and refuses any certificate — admin-marked or not — that
does not resolve to one, or to one in a terminal status. This holds on any controller node
of a cluster: a steward in the node's own live registry is judged by its
[fleet status](controller-operating-model.md#fleet-status), and one that is not there (it
registered or is connected through a peer node) by its record in the shared durable
steward store. A steward whose record cannot be read is refused in both cases.

The response is filtered per requesting steward, unlike the fleet-wide manifest:
`revoked_serials` is served in full (a narrower list could only reduce coverage, and
`VerifyManifest` only ever unions serials into what it already believed revoked, never
replaces them, so full-list-per-steward is the safe default), while
`authorized_webauthn_credentials` is narrowed to operators whose tenant scope covers the
requesting steward's tenant path — the same rule the WebAuthn path above documents for
how a steward applies `tenant_id`/`root_scope` once it has verified a manifest, applied
here server-side so a compromised steward never receives another tenant's operator
credentials in the first place. `webauthn_relying_party` is unchanged. Each filtered
response is signed fresh with the controller's current signing certificate, so
per-steward filtering never requires an unsigned or re-signed-by-a-relay payload.

A fetch failure only logs and leaves the verifier holding whatever manifest, if any, it
last verified — script execution availability never depends on this round trip
succeeding. X.509 operator payloads do depend on a recent success: they are refused once
the last verified manifest is older than the freshness bound (see below).

A command with an X.509 operator proof can arrive while the steward holds no fresh
manifest, for example on a new connection whose first fetch still runs. When the
controller's signature on it verifies and it is for this steward and recent, the steward
waits for a fetch before it checks the certificate
(`TransportClient.awaitRevocationManifest`). Commands that wait at the same
time share one fetch, and none waits longer than 10 seconds after the start of that fetch.
The steward starts one when none runs, except in the 2 seconds after the last one ended;
one fetch may take a minute. At most 32 commands wait; one more is checked at once. A
waiting command holds up no other command. The check after the wait is the same as without
it: with no fresh manifest the command is refused. A command whose client was locked or
disconnected during the wait does not run. A steward with a fresh manifest makes no extra
fetch. The refresh ends when the client disconnects.

Epic #3571,
previously cited here as the tracker for this gap, is closed with all sub-issues
complete and did not add this delivery path; #4400 is the issue that did.

The X.509 path above verifies an operator certificate's chain, EKU, expiry, and
payload-signing marker — none of which change the moment a certificate is revoked, since
revocation is deliberately independent of the certificate's own claims about itself.
`features/steward/operatorroster.RevocationVerifier` is the component that closes that
gap: it verifies the signed revocation manifest fetched as described above (the same
manifest shape the WebAuthn path's embedded-manifest roster is drawn from, just a
different, steward-initiated delivery route) against the steward's own pinned CA roots,
and `verifyOperatorCert` adds `CheckRevocation(serial, now)` as a final check after the
marker check succeeds — so that once a manifest reaches the steward, a certificate that is
otherwise perfectly valid is rejected when its serial appears in it.

The check **fails closed**. An X.509 operator signature is accepted only while the steward
holds a revocation manifest it verified for itself whose signed issuance instant
(`NewestIssuedAt()`) is no more than `operatorroster.ManifestMaxAge` (15 minutes, the same
bound the WebAuthn credential roster and the X.509 signer roster use) old. With no verified
manifest — a failed first fetch, nil CA roots, a strict-mode verification failure — or only
an older one, the steward refuses the payload with "revocation state unknown"
(`operatorroster.ErrRevocationStateUnknown`) and publishes a status event
(`error`, `details.reason: operator_revocation_state_unknown`) so the condition is visible
fleet-side. Recovery is automatic: the next manifest that verifies refreshes the age, and
the periodic refresh (5 minutes) keeps a healthy steward well inside the bound. A serial
listed in the manifest is refused as revoked whatever the manifest's age. A handler
configured with controller CA roots but no revocation verifier is a construction error
(`commands.New` fails); the check is never silently skipped. Publisher-signed library
scripts and module signatures do not consult the revocation manifest and are unaffected by
its state.

The same manifest carries the X.509 signer roster, `authorized_x509_signers`: one
Kind-discriminated entry (`x509-signing-certificate`) per live payload-signing
certificate whose owning account currently holds `operator-payload:sign`, naming the
certificate serial, the owning account ID, the account's tenant or root scope, its grants
and the descendant tenants it covers. It is built from current account authority, the
same way the WebAuthn roster is, and narrowed per steward to the signers whose tenant
covers the steward's own. `RevocationVerifier` keeps it only from a manifest whose signer
chain-verified against the pinned roots (in `controller` trust mode a manifest is still
applied for revocation, but its roster is dropped unless the same check succeeds), and a
newer roster replaces the held one wholesale, so a signer the controller dropped stops
being accepted; an older manifest cannot roll it back. `authorizeX509Signer` then accepts
an X.509 operator signature only when the certificate carries the account binding, the
roster is no older than the 15-minute freshness bound the WebAuthn roster uses, and an
entry for the certificate's serial names the same account, grants `operator-payload:sign`
and covers this steward's tenant. A steward with no verified roster, or an expired one,
refuses X.509 operator signatures. The steward does not claim to verify the principal
that dispatched the command; binding the signature to that principal is the
controller's check.

Deliberately, this is never a live controller assertion made at verification time: the
steward checks the last manifest it independently verified for itself, using the same
`controllerCARoots` chain-of-trust `verifyOperatorCert` already uses for the certificate
itself. Checking revocation live against the controller on every command would make
execution availability depend on a controller round trip for exactly the case (a
leaked/stolen operator credential) most likely to coincide with an attacker also
controlling or blocking that connection.

`VerifyManifest` mirrors `pkg/modules/trust.StewardTrustEnforcer.VerifyForLoad`'s mode dispatch
(`module_trust.mode`, `pkg/modules/trust/trust_enforcer.go`):

- **strict.** The manifest's `signer_certificate_pem` must chain to the steward's pinned
  CA roots with a CodeSigning EKU, and its signature must verify against that certificate
  — a manifest signed by a key that does not chain to the pinned root is rejected even if
  the controller serving it claims validity. A steward holding no usable CA bundle rejects
  every strict-mode manifest instead of verifying it: the pinned pool is the only
  acceptable trust anchor here, and `crypto/x509` reads an absent pool as "use the host's
  system roots", which would let any platform-trusted CA with a CodeSigning EKU issue a
  manifest this steward would honour.
- **controller** (default). The manifest is applied without independently verifying its
  signature — the steward has already decided to trust the controller's own judgment for
  other artifacts under this mode, so it does the same here.
- **bypass.** A genuine no-op (development use only): the manifest is never applied, so
  X.509 operator payloads stay refused as "revocation state unknown".

In strict and controller mode, anti-rollback is enforced on `version` (the manifest's own
revoked-serial count, which `Manager.Revoke` only ever grows): a manifest older than the
last one this steward accepted is rejected, so a captured, still-validly-signed older
manifest — one missing revocations the steward has already learned about — cannot roll it
back. `IsRevoked` is a pure membership test over the last verified manifest (false before
the first one verifies) and does not gate authorization; `CheckRevocation` is the
fail-closed check described above.

### Remote Terminal

The controller can establish an interactive terminal session through the steward for live troubleshooting. The steward provides a secure, authenticated shell session back to the administrator.

**Operator-signed envelope (Issue #5137):** the steward requires an operator-signed envelope for every `open_terminal` command (see [Operator-Signed Envelope](#operator-signed-envelope-issue-4622)); a controller alone cannot open a shell. `handleOpenTerminal` (`features/steward/commands/open_terminal.go`) runs this check before the shell allowlist, before logging session details and before the dialer. It rejects an empty or omitted `shell`, rebuilds the signed content with `operatorpayload.TerminalContent`, rejects an envelope valid for longer than `operatorpayload.TerminalEnvelopeMaxTTL`, then verifies with exactly `operatorpayload.TerminalShell`. The signed content binds the verb, the steward ID and the shell; it does not bind the session ID, which does not exist when the operator signs. The single-use nonce cache bounds a captured proof to one terminal. `TerminalShell` is refused as the shell of an `execute_script` command, like `ActionShell`. Every failure wraps `ErrUnauthenticatedCommand` and the PTY bridge is never started. A steward on this version refuses terminals from a controller that does not send the proof. The shell allowlist still applies after the envelope.

**Admin session lifetime (Issue #5140):** a terminal session ends when the admin session that opened it is revoked or expires. While the relay runs, the controller re-checks that session (web cookie or cfg Bearer) against the shared session store at least once per ping interval (54 seconds), so a revocation made on another controller node is detected. On failure it sends the browser an error frame, closes the WebSocket with a policy-violation close, and ends the steward's Terminal gRPC stream so the steward tears its PTY down. The `terminal.session.end` audit event records the reason `admin session revoked or expired` and the recording is flushed as for any other close. Principals with no session (mTLS admin certificate, API key) are not re-checked.

**Local disable (Issue #5146):** `steward.cfg` accepts `steward.remote_terminal.enabled: false` to make an endpoint refuse remote terminal entirely. The value is read only from the local `steward.cfg` at start-up and passed to the transport client through `TransportConfig.RemoteTerminalDisabled`; the controller-delivered config path (`FromProto`, convergence) never reads or changes it, so the controller cannot turn it back on. When absent, remote terminal stays enabled. When disabled, the `open_terminal` handler stays registered but rejects every command as its first step — before the envelope check, shell lookup or dialer — with the error `remote terminal disabled by local policy`, so the controller reports a failed command rather than "no handler for command type". Each refusal is logged at Info with the command ID and sanitized session ID. The `file` module refuses any resource that targets a boot-config file (`steward.cfg`, `<hostname>.cfg`) or its directory, so a pushed `steward.cfg` or a delivered resource aimed at the boot-config directory is refused (see the scope statement below); a boot-config file that exists but is shadowed by a higher-priority one is logged at Warn at start-up. The guard also protects the boot config the running steward loaded (recorded process-locally at start-up) and `<hostname>.cfg` for the hostname in force at that time, so a later host rename does not make either writable; the `hostname` module refuses to rename the host to a name whose `<name>.cfg` already exists in a boot-config directory (`ErrHostnameBootConfigConflict`), so a delivered resource cannot choose the next boot config. There is no runtime toggle; changing it needs a steward restart.

**Scope of the switch (Issue #5262):** the local disable is a local privilege boundary. It stops any account that cannot deliver code to the steward from turning remote terminal on: no controller API path outside the permissions listed below can change the setting, because the value is read only from the local boot config and the `file` module refuses boot-config paths. It does not stop a party that can deliver code to the steward, or one that controls the controller. A delivered `file` resource runs as root/SYSTEM and takes its allowed base path from the resource itself, so an account holding a code-delivery permission can write a root-run job that rewrites `steward.cfg`; such an account is at code-delivery level, the same as an account that runs scripts, and is not what this switch is meant to stop. Those cases are bounded by the script-signing and module-trust controls ([Operator-Signed Envelope](#operator-signed-envelope-issue-4622), `module_trust.mode: strict`, ADR-006), not by this switch.

Code-delivery permissions (every `requirePermission` route in `features/controller/api/routes*.go` whose handler delivers config, scripts, modules, installers or a terminal session to a steward). A test checks each ID against `knownPermissions` and the named route file:

<!-- code-delivery-permissions:begin -->
| Permission ID | Route file | Delivers |
|---|---|---|
| `config:push` | `routes_config_push.go` | config push |
| `steward:write-config` | `routes_stewards.go` | steward config update |
| `steward:delete-config` | `routes_stewards.go` | steward config removal |
| `jobs:write` | `routes_jobs.go` | rolling config rollout (`CommandSyncConfig` batches) |
| `steward:execute-scripts` | `routes_runs.go` | inline commands and run cancel; a library script runs only as a workflow step |
| `script:admin` | `routes_scripts.go` | script library privilege |
| `script:publish` | `routes_scripts.go` | script library versions |
| `module:approve` | `routes_module_approvals.go` | module bundles |
| `terminal:create` | `routes_terminal.go` | terminal session |
| `installer:upload` | `routes_installer_artifacts.go` | installer artifacts |
| `installer:delete` | `routes_installer_artifacts.go` | installer artifacts |
| `installer:publish:steward` | `routes_steward_binaries.go` | steward binaries |
| `installer:dispatch:steward` | `routes_rollout.go`, `routes_steward_upgrade.go` | steward upgrades and rollouts |
<!-- code-delivery-permissions:end -->

### Steward Actions (`steward_action`, Issue #4623)

`steward_action` is a structured command with no script text: its params are `execution_id`, `verb`, `target` (`{kind, name}`) and `parameters`, plus the operator envelope proof (see [Operator-Signed Envelope](#operator-signed-envelope-issue-4622)). The handler (`features/steward/commands/steward_action.go`) rebuilds the signed content with `operatorpayload.ActionContent` and verifies it with exactly `operatorpayload.ActionShell` before anything else, rejects an envelope valid for longer than `operatorpayload.ActionEnvelopeMaxTTL`, then decodes the params strictly. An unknown verb, a target name outside `^[A-Za-z0-9_.@:-]{1,256}$`, a wrong target kind or any unexpected param key rejects the whole command before any OS call.

Verb allowlist (closed):

| Verb | Target kind | Effect |
|------|-------------|--------|
| `service.start` | `service` | Start the service |
| `service.stop` | `service` | Stop the service |
| `service.restart` | `service` | Stop, then start the service |
| `process.end` | `process` | End the process: SIGTERM, then SIGKILL after a bounded wait (Linux); `TerminateProcess` (Windows) |
| `process.suspend` | `process` | Suspend the process: SIGSTOP (Linux); `NtSuspendProcess` (Windows) |
| `process.resume` | `process` | Resume a suspended process: SIGCONT (Linux); `NtResumeProcess` (Windows) |

Service control uses in-process OS APIs only: systemd D-Bus (`StartUnit`, `StopUnit`, `RestartUnit`) on Linux and the Service Control Manager (`svc/mgr`) on Windows. macOS returns the typed `unsupported` result. Nothing shells out.

**Self-protect:** stop and restart of the steward's own service are refused with result code `self_protect`, and nothing is changed. On Linux a unit is the steward's own when its `MainPID` is the steward's PID or the steward's cgroup names it; on Windows when the service is `CFGMSSteward` or its `ServiceStatusProcess.ProcessId` is the steward or its launcher parent. If the steward cannot determine this, the action fails closed (`failed`).

**Process verbs (Issue #4624):** the target name is the decimal PID and the single parameter `image` is the process image name the operator saw (restart is deliberately absent: it would need the original command line; a service's main process restarts through `service.restart`). Process control uses `syscall.Kill` signals on Linux and `OpenProcess`/`TerminateProcess`/`NtSuspendProcess`/`NtResumeProcess` on Windows; macOS returns `unsupported`. Nothing shells out (no `taskkill`, no `kill`). The steward refuses the PID of itself, of its parent (service host or supervisor), PID 0, PID 4 on Windows and PID 1 on Linux with `self_protect`. PID-reuse guard: the live image name of the PID (executable base name, or the kernel comm name on Linux; case-insensitive on Windows) must equal `image`, otherwise nothing is touched and the result is `process_changed`. On Windows the check and the action use one process handle; on Linux `end` re-verifies the image before escalating to SIGKILL.

**Result:** the outcome is reported through the existing `EventScriptCompleted` event, with `Details` of `execution_id`, `exit_code` (0 for `ok`, 1 otherwise) and `result_code`: `ok`, `self_protect`, `unsupported`, `not_found`, `permission_denied`, `process_changed` (process verbs) or `failed`.

### Live Telemetry Stream

The controller can subscribe to a live feed of the steward's process and service
telemetry via the `TelemetryStream` bidi RPC. While subscribed, the steward
periodically calls `Snapshot()` (from `features/steward/telemetry`) and streams
the result. No collection happens between subscriptions — see
[Live Telemetry Snapshots](#live-telemetry-snapshots-2763--2764--epic-2738)
above for the full specification.

### Orchestrated Operations

The steward participates in multi-node operations coordinated by the controller (rolling updates, coordinated reboots, cluster-aware operations). The steward applies its own cfg — the controller determines sequencing and timing across devices. See the [controller operating model](controller-operating-model.md) for orchestration details.

#### Cluster-Role Quorum (`dna.cluster_role`)

When multiple stewards form a redundancy cluster (Hyper-V cluster, SQL Availability Group, domain controller site, etc.), rolling updates must never take down all cluster members simultaneously. The controller enforces this via the `dna.cluster_role` DNA attribute and the `DnaRoleQuorumChecker`.

**Setting the attribute:**

Add `cluster_role` to the steward's DNA configuration:

```yaml
dna:
  cluster_role: hyperv-cluster
```

The value is a free-form string — pick a name that identifies the redundancy domain. All stewards that share a value form one group; stewards with no `cluster_role` are treated as independent.

**Example role values:**

| Value | Typical members |
|-------|----------------|
| `hyperv-cluster` | Hyper-V failover cluster nodes |
| `sql-ag-primary` | SQL Server Availability Group members |
| `dc-site-a` | Domain controllers in site A |

**Quorum guarantee:**

When a rolling batch job runs, the `DnaRoleQuorumChecker` partitions the fleet such that **no two stewards with the same non-empty `cluster_role` appear in the same batch wave**. A cluster with four Hyper-V nodes gets one node per wave regardless of the requested batch size — ensuring at least three nodes remain operational during any wave.

A steward whose DNA the controller cannot read can be in any cluster, so it gets a wave of its own.

Stewards without a `cluster_role` are placed freely into available slots alongside role-bearing stewards, filling up to the requested batch size.

### Live Query Stream

In normal mode the steward opens the `OsqueryQuery` stream after the control plane is connected
and keeps it open (`features/steward/client/osquery_stream.go`). The controller sends queries on
it. The steward checks each one itself, runs it with the installed osquery bundle and, while the
stream lives, sends exactly one answer. One query runs at a time; a second one gets `BUSY` at once,
and so does a query after 30 in one minute. A request has 9 seconds from its receipt to its answer.

- **Risky tables:** a query that reads a risky table needs an opening for it, the passkey
  signature of a person over the table, the query set and the tenant that owns the set. The request
  has a field for the openings (at most 4, one for each table) and one for the signed roster of
  credentials. Before the query check the steward verifies each opening
  (`Handler.VerifyTableOpening`): the assertion as for a
  [passkey-signed script](#operator-payload-signature-verification-issues-369436963697), a roster that
  chains to its controller CA, is signed with a certificate the steward trusts for commands now and is
  at most 15 minutes old, and an entry with
  `rbac:open-risky-table` that covers the steward's tenant and the tenant that owns the set. One
  opening that does not verify refuses the whole query; the controller learns only the table, and the
  cause is in the local log. The controller sends no opening, so every query over a risky table is
  refused today. The roster of a query neither meets nor moves the high-water mark that
  protects scripts, so a query cannot make the steward refuse a script that waits in the queue. A
  locked steward accepts no opening. The roster is signed by the controller, so a thief who runs the
  controller or has its signing key can open a risky table; a closed table is refused in every case.
  [The osquery module](modules/osquery.md#the-opening-of-a-risky-table) lists what is refused and what
  the steward cannot check.
- **Start:** before the first stream the steward removes the work folders that a crashed run left.

- **Reconnect:** a stream that ends is opened again with the back-off of the other client loops
  (1 second, doubled, at most 60 seconds). The count starts again after a stream that stayed up. A
  controller that does not know the stream is asked again at the slowest pace.
- **Flood:** more than 120 requests in one minute, refused ones included, end the stream with one
  warning in the log. The steward opens it again at the slowest pace.
- **End:** `Disconnect` and the change to report-only mode stop a running query and close the
  stream. A steward in report-only mode never opens it. The change to report-only cancels the query
  first and waits for its process only after every other step is done, so a query that hangs
  cannot delay a lockdown. `Disconnect` waits for it at most until its own time limit.
- **Panic:** a panic in a query becomes one `FAILED` answer and a health reason of the component
  `osquery_stream`. The next query without a panic clears the reason.

[The osquery module](modules/osquery.md) describes the check, the limits and the outcomes.

### Live Telemetry Snapshots (#2763 / #2764 / epic #2738)

For the Web UI live-operations ("task manager") view, the steward exposes an
on-demand, point-in-time snapshot of its **running processes** (per-process CPU%,
memory, disk I/O; network counters are reserved — see below) and **installed
services** (name, run state). This is `features/steward/telemetry` — distinct from
`features/steward/dex` (the DEX experience-signal ETW/PSI spike) and from the
convergence loop.

Key properties:

- **On-demand, subscription-scoped.** The collector is a callable snapshot
  function that does **no work unless invoked** — no background goroutine, no
  event stream. It runs only while a controller subscriber is attached; between
  calls it costs nothing.
- **Usermode, in-process, no shell-out.** Linux reads `/proc` (process table) and
  the systemd D-Bus `Manager.ListUnits` (services); Windows uses the
  `NtQuerySystemInformation` process table and the Service Control Manager
  (`svc/mgr`). No kernel driver, no eBPF, no ETW, and no `ps`/`tasklist`/
  `systemctl`/`wmic` — matching the steward execution-path posture.
- **Sub-1% sustained CPU budget.** Measured at a 1 Hz poll cadence: ~0.6% (Windows)
  / ~0.8% (Linux) of a single core. `NtQuerySystemInformation` is used on Windows
  in preference to the WMI perf-object query specifically because the latter
  measured ~20× over budget.
- **Read-only.** State observation only — no service start/stop/restart (that
  overlaps the `service` stdlib module's desired-state enforcement, a separate
  boundary).
- **Join-able entities.** Each process/service carries an ADR-017 object-canonical
  `fragment_id` (`process:<name>`, `service:<name>`) so a controller can join the
  telemetry to DNA + the topology graph. Nothing here writes DNA.

Per-process **network** byte accounting is structurally present in the wire format
but not populated by this usermode collector — it requires kernel-assisted tracing
(eBPF / the Windows Kernel-Network ETW provider), reserved for a future story.

Each snapshot also carries **host-level totals** (`host`, proto `HostTotals`):
whole-host CPU percent, memory used/total, disk read/write bytes per second,
disk used/total, and network rx/tx bytes per second (non-loopback interfaces).
Rates are deltas between consecutive snapshots — 0 on the first snapshot and 0
(never negative or NaN) when a counter wraps or resets. Linux reads
`/proc/stat`, `/proc/meminfo`, `/proc/diskstats`, `/proc/net/dev`; Windows uses
`GetSystemTimes`, `GlobalMemoryStatusEx`, `NtQuerySystemInformation`
(`SystemPerformanceInformation`) and `GetIfTable2Ex`. Host totals are telemetry,
not DNA, and are not persisted. An older steward sends no `host`; the controller
WebSocket JSON then omits it.

#### TelemetryStream RPC (#2764)

The steward exposes live telemetry over the data-plane `TelemetryStream` bidi RPC
(`rpc TelemetryStream(stream TelemetrySnapshot) returns (stream TelemetryRequest)`).
The steward dials out and is the *sending* side — it emits `TelemetrySnapshot`
frames and receives `TelemetryRequest` control messages from the controller.

Subscription lifecycle (steward-side):

1. The steward opens the stream and enters an idle receive loop.
2. On an inbound `TelemetryRequest{subscribe: true, interval_ms: N}`, the steward
   starts a ticker at `max(N, 1000)` ms and calls `Snapshot()` on each tick,
   streaming the result to the controller.
3. On an inbound `TelemetryRequest{subscribe: false}` or stream teardown, the
   ticker is stopped. No further `Snapshot()` calls occur until the next
   subscribe=true.

The 1 s floor on `interval_ms` is enforced steward-side as defense in depth —
the actual untrusted-input boundary is the controller-facing web API (story #2765).
The stream reconnects with exponential back-off on failure (same pattern as
`EventEmitter`/`LogStream`).

## Registration

How a steward joins a controller.

### Controller Anchor (Build Time)

The steward binary is built with the controller's URL compiled in at link time (`-ldflags="-X main.ControllerURL=..."`). A given steward binary will only ever talk to its compile-time controller. Scope: per controller (or controller cluster), not per tenant — one steward binary serves all tenants the controller manages.

A steward binary connects to exactly one controller URL.

**Behaviour in a controller cluster (story #3096).** Measured against the real
3-node cluster, a single controller URL survives a *leader* failover. A steward
attached to a surviving node keeps its gRPC-over-QUIC ControlChannel open across
a Raft re-election and misses no heartbeats — the leader changing is invisible
to it, because every node serves steward traffic directly against the shared
backend and no request is forwarded to the leader. Measured: leader SIGKILLed,
re-election 12.02s, steward's next heartbeat landed 6s after the kill, zero
reconnects (`test/e2e/ha/steward_continuity_real_test.go`).

When the steward's **own** node fails, the steward retries that URL until the
node returns. To keep stewards attached through a node outage, place an LB/VIP
in front of the cluster and point `--controller-url` at it; see runbook §6 and
the [controller cluster walkthrough](../deployment/controller-cluster/walkthrough.md).

**Controller URL in a cluster.** In a cluster, the steward's controller URL
(`--controller-url` or the compiled `ControllerURL`) must name a shared address
(VIP or load balancer), not a single node. The controller advertises its transport
address after the steward connects and the steward reconnects to the learned
address from then on, but a steward whose stored transport address (and previous
address) is unreachable recovers only through re-admission via the controller URL
(`registerAndConnect` → `readmitWithDeviceKey`), so that URL must still answer when
a node is down. See [Reconnecting with a Stored Identity](#reconnecting-with-a-stored-identity).

### Registration Credentials

Two credential flavors, both flow through the same registration API:

1. **Perennial registration tokens** — generated on the controller via `cfg token create --expires=<duration>`. Suitable for manual onboarding, small fleets, or time-bounded provisioning windows. Tokens survive multiple registrations (never consumed on use); rotate with `cfg token rotate --tenant-id <id>` to atomically invalidate all prior tokens and issue a new one. Expiry enforces time bounds.
2. **Long-lived tenant/group registration codes** — durable random opaque strings stored as a join field on the controller's tenant/group record. Suitable for RMM/GPO mass deployment where the same code is baked into a deployment script and reused by many devices. On registration the controller looks up the code in its records and assigns the steward to the matching tenant/group; the code itself carries no meaning, so renames of the tenant/group don't break previously issued codes.

The administrator chooses which flavor fits the deployment workflow. Both arrive at the steward as a plain string in a root/admin-only file passed via `--regtoken-file <path>` (or `cfgms-steward install --regtoken-file <path>` for the OS-service install).

### Registration Flow

1. Administrator creates a registration token or code on the controller.
2. Steward is started with `--regtoken-file <path>` naming a root/admin-only file that holds the token.
3. Steward contacts its compile-time controller URL (HTTPS), submits the token.
4. The steward generates its mTLS keypair locally and submits the registration request with a `csr_pem` — a PEM-encoded certificate signing request over that keypair's public half; the private key never crosses the wire (Issue #3780). Controller validates the token (perennial token: check expiry and revocation; long-lived code: look up the matching tenant/group record), validates the CSR (rejects a request with no `csr_pem` or one carrying embedded private-key material), and asks its registration approval hook (see [Approval Workflow](#approval-workflow)):
   - **Approved** (HTTP 200): controller signs the submitted CSR into an mTLS certificate scoped to the steward's tenant/group identity and returns the full `RegistrationResponse` with `client_cert` and `ca_cert`. When the controller's cert manager is backed by an imported regional intermediate rather than a root CA, the response also carries `issuer_chain` — the PEM-concatenated chain from `client_cert`'s direct issuer up to (but not including) `ca_cert` (Issue #3778). Self-hosted, root-only controllers omit the field; `ca_cert` is always the ultimate trust root, never an intermediate.
   - **Quarantined** (HTTP 202): controller returns a `RegistrationPendingResponse` with a `pending_id` and `status: "pending"`. No certificates are issued. The steward enters a **Phase 2 poll loop** (see below).
   - **Rejected** (HTTP 403): registration is denied; steward exits.
5. **Phase 2 — Poll loop (quarantine path):** The steward polls `GET /api/v1/registration/status/{pending_id}` using `Authorization: Bearer <regToken>`. Poll interval = `baseInterval + rand(jitter)` (default 90 s base, 30 s jitter). Possible outcomes:
   - `{"status":"pending"}` (HTTP 200): operator has not yet acted — continue polling.
   - `{"status":"claimed", "client_cert":..., "issuer_chain":..., ...}` (HTTP 200): operator approved; the controller signs the same CSR submitted in step 4 and returns the resulting cert bundle exactly once, with the same `issuer_chain` behavior described above. The steward combines the returned `client_cert` with the private key it generated in step 4 to complete its credential set, and proceeds to step 6.
   - HTTP 410 Gone: steward already collected the cert (duplicate poll) — stop polling.
   - `{"status":"denied"}` or `{"status":"expired"}` (HTTP 200): registration was rejected — steward exits or re-registers.
   The cert is signed on first approved poll (sign-on-claim); the controller never generates or sees a private key for this credential.
   Registration-refresh follows the same CSR-based shape (Issue #3781): the steward
   generates a **fresh** local keypair for the renewed credential and submits its
   public half as `csr_pem` alongside the refresh proof-of-possession signature;
   `RefreshCompleteResponse` carries the same `client_cert`/`ca_cert`/`issuer_chain`
   shape as registration, with no `client_key` field, for the same reason.
6. On approval: steward imports the issued cert into its local `cert.Manager` (stored under the platform cert dir) for use in TLS handshakes, records the node ID, and establishes a gRPC-over-QUIC transport connection.
6. Steward checks for a cfg from the controller.
7. Normal operation begins.

#### Device key algorithm on the wire (ADR-011 Amendment 3)

The registration request and the `/refresh/complete` and `/refresh/claim` requests carry an optional `key_algorithm` field: `ed25519` or `ecdsa-p256`. An absent or empty value means `ed25519`, so stewards that predate the field keep working unchanged. Beside it, `identity_key_pub` is the base64 raw 32-byte key for `ed25519`, or the base64 PKIX (SubjectPublicKeyInfo) DER encoding for `ecdsa-p256`; `device_id` is the lowercase hex SHA-256 of those bytes. The `pop` signature is over the same 32-byte digest for both algorithms; for `ecdsa-p256` it is an ASN.1 DER ECDSA signature with the digest as the hash input. The controller refuses a request whose algorithm differs from the one stored for the `device_id`. Controller behavior is in the [Controller operating model](controller-operating-model.md). Stewards send `key_algorithm` and `key_protection_level` on every registration request.

**Device key store.** The steward's device key sits behind the `identity.KeyStore` interface (`pkg/registration/identity`), which is algorithm-neutral and backend-neutral: `GenerateOrLoad` returns a `crypto.PublicKey` and an algorithm (`ed25519` or `ecdsa-p256`); `Algorithm()`, `ProtectionLevel()` (`file`, `tpm` or `secure-enclave`), `DeviceID()`, `Sign`, `Regenerate` (clone re-key) and `RemoveKey` (prepare-image) complete it. `Sign` signs wherever the key lives and never exposes private key material. `identity.Open` selects the backend:

- If `device_identity.enc` exists, the file backend is used and no hardware backend is probed.
- If the stored identity (`steward-identity.json`) records a hardware `key_protection_level`, only that backend is used. If it cannot load, `Open` returns an error, the steward retries with backoff and logs the reason, and no file key is created, because a new key would mint a new DeviceID.
- Otherwise (first enrollment) registered hardware backends are tried in order, and an absent or failing backend falls back to the file backend with the reason logged. Fallback is decided once, at first enrollment.

The file backend keeps the AES-256-GCM / DPAPI encrypted `device_identity.enc`, uses `ed25519`, and reports `key_protection_level: file`. Hardware backends register through a per-platform hook.

**Linux TPM 2.0 backend.** On Linux, `Open` first tries the TPM through the kernel's resource-managed device `/dev/tpmrm0`. The device key is a NIST P-256 signing key created inside the TPM (`fixedTPM`, `fixedParent`, `sensitiveDataOrigin`, sign-only) under a storage primary derived from the owner hierarchy. The private key never exists outside the TPM. `Sign` passes the 32-byte digest to `TPM2_Sign` (ECDSA/SHA-256) and returns an ASN.1 DER signature. The steward reports `key_algorithm: ecdsa-p256` and `key_protection_level: tpm`. Only one file is written to the identity directory, `device_identity_tpm.blob` (mode 0600): the key's public area and its private blob, which is wrapped by that TPM's storage seed. Copied to another machine, or to a TPM that has been cleared, the blob does not load. The primary is re-derived and every transient handle is flushed on each operation, so the steward holds no TPM object slots between signatures, and it uses a file rather than a persistent handle so that prepare-image can remove the key without TPM owner authorization. `Regenerate` writes the new blob to a temporary file and renames it over the old one; `RemoveKey` and prepare-image delete it.

The steward falls back to the file backend, with the reason logged and enrollment unaffected, when there is no `/dev/tpmrm0` (no TPM, or a TPM 1.2 device), the service account cannot open it, or any TPM command fails during first enrollment. A `device_identity_tpm.blob` that exists but cannot be loaded is never replaced by a new key: the load error is surfaced, so the steward does not mint a new DeviceID and orphan its enrollment. An existing `device_identity.enc` is never migrated into the TPM.

**Windows TPM 2.0 backend (Platform Crypto Provider).** On Windows, `Open` first tries the TPM through the CNG Platform Crypto Provider (`Microsoft Platform Crypto Provider`, reached through `ncrypt.dll`). The device key is a persisted NIST P-256 (`ECDSA_P256`) key with export policy none and key usage signing only, created in the machine key store (`NCRYPT_MACHINE_KEY_FLAG`), which LocalSystem and an elevated prepare-image can both reach. The key name is `cfgms-steward-device-identity-` followed by 16 hex characters of the SHA-256 of the identity directory's absolute, lower-cased path, so each identity directory owns exactly one key and removing one directory's key never touches another's. Moving the identity directory therefore changes the key name; a steward whose stored identity records `tpm` then reports the key unavailable rather than minting a new one. Nothing is written to the identity directory: the provider holds the TPM-wrapped key, and no private key material is on disk in a usable form. The public key is exported as a `BCRYPT_ECCPUBLIC_BLOB` and converted to PKIX DER; `Sign` passes the 32-byte digest to `NCryptSignHash` unchanged (no second hash) and converts its raw `r||s` signature to ASN.1 DER. The steward reports `key_algorithm: ecdsa-p256` and `key_protection_level: tpm`. Provider and key handles are opened per operation and freed before it returns.

At first enrollment a self-test must pass before the key is adopted: create and finalize the key, reopen it by name (same public key), sign a digest, verify the signature. Any failure deletes the key just created and `Open` falls back to `file` with the CNG `SECURITY_STATUS` in the log. That covers a host with no TPM or a TPM 1.2, a disabled TPM Base Services, a process that may not use the machine key store, and any CNG step that fails. Enrollment is unaffected. A key that exists but cannot be opened or used is an error and is never replaced, because a replacement would change the DeviceID. CNG cannot rename a key, so `Regenerate` creates and self-tests the replacement in a second slot (the same name with `-alt` appended) and then deletes the old key. An interruption leaves the old key or the new one, never neither. `RemoveKey` and prepare-image delete both slots. An existing `device_identity.enc` is never migrated into the TPM.

Tests run the same CNG code against the `Microsoft Software Key Storage Provider` on every native Windows CI leg: create, reload, public export, refused private export, sign, regenerate and delete. On a runner without a TPM they also check that `Open` with the Platform Crypto Provider falls back to `file`. `TestPCP_RealTPM`, selected with `CFGMS_TEST_PCP_TPM=1`, runs the backend against the host's TPM.

### Reconnecting with a Stored Identity

**A healthy, online steward is never left unable to get back in.** When its identity cannot be trusted it goes back through the controller's approval process — trusted by default or queued for an operator, per tenant policy — but it never ends up stuck (#4532).

On every subsequent startup the steward first reconnects with its stored identity — the identity record (`steward-identity.json`) and the client certificate in its `cert.Manager` store — skipping HTTP registration (#1719). When that fails, it walks this sequence each connect cycle:

1. **Stored identity.** Dial the controller's control plane with the stored identity for up to a **5-minute connect budget** (the budget is checked between dial attempts, so one cycle can run up to about 20 s past it). The controller refusing the control channel with `PermissionDenied` or `Unauthenticated` — which it does only after authenticating the TLS peer and looking the steward up (unknown, deregistered or revoked steward) — ends this step at once. A refusal that carries the `IDENTITY_IN_USE` reason (`ErrIdentityInUse`) does not go to step 2; see [Refused as a copy](#refused-as-a-copy-identity_in_use).

   The address dialed is the stored `transport_address`. The controller advertises its configured transport address with an `advertise_transport_address` command on every connect; the steward validates it as `host:port` (syntax only — it is not resolved or dialed) and, when it differs from the stored one, rewrites the identity record atomically with the new `transport_address` and the replaced one as `previous_transport_address`. The learned address takes effect the next time the steward reconnects with its stored identity; the running connection keeps the address it was built with. The stored address is refreshed on every controller connect, so a connect through the previous address does not revert the pair. If the connect to the stored address fails as unreachable, the steward tries `previous_transport_address` once, with its own 5-minute budget, before going to step 2 — a wrong advertised address (for example a name the controller's transport certificate does not cover) therefore never strands the steward. A refusal (`ErrIdentityRejected`) is not retried on the previous address. Worst case with a previous address on record: both addresses unreachable for a full budget each, about 10 minutes (plus the same up-to-20 s overrun per address) before step 2. Identities written by registration or re-admission start with no previous address.
2. **Re-admission with the device key.** If the stored identity was refused, is locally unusable (e.g. an expired client certificate), or stayed unreachable for the whole budget, the steward asks to be re-admitted through the registration-refresh handshake (ADR-011), proving its identity with the device key. It ties back to the same steward record, so it never creates a duplicate. Tenant policy decides:
   - **Issued:** a new certificate; the steward reconnects with it. The response also carries the controller's current signing certificate; the steward stores it as its only one after the check a pushed certificate gets (unexpired, CodeSigning usage, chain to the pinned controller CA). A certificate that fails the check is not stored, and a certificate-only response (a tampered steward's) changes nothing: the stored signing certificates stay.
   - **Queued for approval:** the steward keeps the pending ID and the private key of the CSR it submitted (`steward-refresh-pending.json`, 0600), and each later cycle collects the outcome through `POST /api/v1/stewards/{device_id}/refresh/claim` instead of filing a new request. Approval delivers the certificate signed from that CSR.
   - **Refused** (revoked, deregistered, tenant policy `reject`, or an operator rejected it): the refusal holds, but the steward keeps running and asks again every hour, so a later approval needs no one at the device. For a revoked or deregistered steward the refusal does not depend on the tenant policy and no approval can follow; the device of a deregistered steward has to enroll again, with its [stored identity removed](../deployment/steward-refresh-management.md#decommissioned-stewards).
   - **Lost delivery:** an approved certificate is delivered once; if that response is lost, the claim answers "not available" and the steward files a new request — one more approval under `require_approval`.
   - **Another controller root:** the response names a CA other than the stored one. The steward refuses it, keeps its stored identity and does not go to step 3; the next cycle starts at step 1 (see [Controller root pin](#controller-root-pin)).
   - **Unknown device** (the controller has no record of it): go to step 3.
   - **No answer** (the controller's HTTPS side is unreachable too): retry the stored identity next cycle.

   A new re-admission request caused by an unreachable control plane (rather than a refusal) is paced: the first waits a random delay of up to 30 minutes, later ones an hour plus up to 30 minutes, so a fleet-wide control-plane outage does not re-admit in lockstep. The pace is persisted (`steward-readmit-pace.json`), so restarts do not reset it. A single steward whose controller is gone therefore waits the 5-minute budget plus up to 30 minutes before its first request. A refusal re-admits at once, and collecting a request already filed is never paced. On the controller, a device's new request supersedes its open one, so the approval queue normally holds one request per device (the supersede is a tenant-wide list-then-update, so two simultaneous requests from one device can briefly leave two open).
3. **Registration with the configured token**, through the normal registration approval. Tokens are reusable, so this spends nothing. A revoked or expired token is refused and the steward keeps retrying with it — reinstall it with a valid token. The response must match [the controller root pin](#controller-root-pin), for an immediate approval and for one that an operator gives later. A `409` — the controller already holds this device's record, typically because the stored identity record was lost — routes back to step 2, and the identity is rebuilt from the steward ID, tenant and transport address the re-admission response carries.

The stored identity is never deleted until a replacement is issued, and each cycle tries it again first, so a controller that comes back is used as soon as it answers. TLS handshake failures are not treated as refusals: they have transient causes (a controller with a skewed clock rejects a valid client certificate; a TLS-intercepting proxy presents an untrusted server certificate), so they fall under the connect budget and end, at worst, in a visible re-admission request on the controller.

#### Refused as a copy (`IDENTITY_IN_USE`)

When the controller decides the connection is a copy of an already-approved identity (ADR-034 §2/§4) it refuses the control channel with `PermissionDenied` carrying an `ErrorInfo` detail, reason `IDENTITY_IN_USE`, domain `cfgms.io`. The steward surfaces it as `ErrIdentityInUse`, which still satisfies `errors.Is(err, ErrIdentityRejected)`. It differs from every other refusal because the **device key itself was copied**: re-admission with that key (step 2) would only re-present the copy to the refresh path. So the steward does not re-admit. Once per refusal it:

1. writes the clone marker `steward-clone-of.json` (0600) holding the original steward ID, the [controller root pin](#controller-root-pin) and the trust mode from the stored identity;
2. generates a new device key (`FileKeyStore.Regenerate`: the new encrypted key replaces the old one atomically, and the old key is never reused);
3. discards the stored identity and any re-admission or registration-pending state, which belong to the original;
4. registers with the configured token, sending the new `device_id` and `identity_key_pub` and `clone_of` set to the original steward ID, then waits in the normal device approval queue and claims its certificate like any new device.

The marker is cleared once the new identity is connected. A steward that stops after step 2 starts again, finds the marker, skips the stored identity and re-admission entirely and registers with the new key — it never falls back to the copied one. The original device is unaffected.

The controller sends nothing when it admits a control channel; a refusal arrives on the first receive. The stored-identity connect therefore waits up to a fixed **10-second admission window** after the stream opens: a refusal inside the window is a refusal, and silence for the full window counts as admitted. Every admitted stored-identity reconnect pays that 10 s before the connect completes (heartbeats do not end the wait). Connects right after a fresh registration use no window and no budget.

A refusal that arrives mid-session (for example, a steward deregistered while connected) is answered in process: the steward reports `identity.refused` and asks for re-admission with its device key without a restart (see [Failure Modes](#failure-modes-table)). For a deregistered or revoked steward the controller refuses that too. When the controller answers that it has no record of the device, a running steward takes the [broken trust](#broken-trust-new-identity) path when its rules allow it: it re-keys and registers as a new device. A certificate renewal that gets this answer does the same. Step 3, the registration with the present device key, is for a steward that has not connected since it started.

The only state that needs someone at the device is a steward whose controller now runs under a different root: the steward refuses a root it is not [pinned to](#controller-root-pin) by design, in every trust mode, until a person [enrolls it again](../deployment/steward-refresh-management.md#moving-a-steward-to-another-controller-root).

### Registered but Never Connected

Registration is HTTPS; everything after it uses the control connection on the
transport port (gRPC over QUIC, UDP). When the first works and the second does
not, the controller holds a record with status `registered` and no heartbeat.
It shows such a steward as never connected, with the time it registered and how
long it has waited, in `cfg steward list`, `cfg steward status`, the web console
and the API ([fields](../api/rest-api.md#never-connected)).

The controller derives the state on every read: the shown status and the status
of the durable record are both `registered`, and the record holds no heartbeat.
An admitted control connection records a heartbeat, so the state ends by itself
on every controller node. A re-admission keeps the recorded heartbeat, so it
does not bring the state back. The first connection of a
[tampered](#tamper-alarm-and-the-latch) steward is recorded too, so a restore
does not bring it back either.

**The reason.** When an attempt to open the control connection fails, the
steward derives one `connection.*` code
([list](../api/rest-api.md#never-connected)) and sends it, with the address it
dialled, to `POST /api/v1/public/steward-connection-report` on the controller's
HTTPS API. A stream that ends before anything was received counts as a failed
attempt. The steward cannot tell whether the controller refused such a stream or
admitted it and had nothing to send, so a connected steward can send a report
too; once the controller has recorded a connection, it drops such a report. The
error text itself is not sent. The report uses the steward's client certificate,
does not follow a redirect and never delays an attempt. Each connection client
starts at most one report every 15 seconds, and when several failures wait only
the latest is sent. After a `403` it waits an hour and after a `404` ten
minutes. When the client disconnects, a report that is due gets up to 2 seconds
to be sent. An unanswered port gives its first report after about 20 seconds,
the time limit of one attempt. A steward without an `https` controller URL logs
once that it cannot report.

The controller takes the steward from the certificate, never from the body, and
refuses a revoked certificate, an operator's certificate and an unknown,
deregistered, revoked, archived or dormant steward with `403`. When a
fault of its own keeps it from checking or recording a report, it answers with a
`5xx` status, and the 15 second interval holds. It stores the code with its
own time and its own sentence for that code; an unknown code becomes
`connection.failed`, and an address that is longer than 128 bytes or has other
characters than those of a host and port is left out. A report that follows the
stored one within 10 seconds gets `429`. The reason is one entry in the
steward's health reasons, so the REASONS column, `cfg steward status`, the web
console and the API show it, with `connection.unknown` as long as none was
reported. It is stored only while the steward has never connected: for any other
steward whose report it accepts the controller answers `"recorded": false`, and
that connection client waits an hour before it reports again. The reason is
hidden as soon as the connection is recorded, and the steward's next heartbeat
replaces it in the record.

### Approval Workflow

A `RegistrationApprovalHook` in the controller decides each registration. `registration.workflow` in `controller.cfg` selects it:

- **`ip-trust`** (default): approves the registration when its source IP is trusted for the tenant and quarantines it otherwise.
- **`manual-review`** (production): quarantines every registration until an operator acts via `cfg registration approve <id>` or `cfg registration deny <id>`.
- **`auto-approve`** (deprecated, development and test only): accepts any valid token immediately.

The hooks are controller code. The workflow engine does not decide a registration, and a stored workflow named `steward-registration-approval` is not run for one.

### Bootstrap TLS Trust

The initial registration call is an HTTPS request to a controller whose TLS certificate is issued by the controller CA, which the steward has never seen. Without a CA file the steward validates against the system root CAs, which do not hold the controller CA. Set:

```
CFGMS_HTTP_CA_CERT_PATH=/path/to/controller-ca.crt
```

The steward loads the PEM-encoded CA certificate at startup and uses it exclusively to verify the controller's TLS certificate during registration. Once registration succeeds, all subsequent communication uses the mTLS certificates issued by the controller — the CA cert file is not needed again.

The controller writes its CA certificate to `<CFGMS_CERT_PATH>/ca/ca.crt` on first boot. In Docker or containerised deployments, mount the controller's cert volume read-only into each steward container and point `CFGMS_HTTP_CA_CERT_PATH` at the mounted path.

TLS verification is always enforced. There is no environment variable to disable it.

**Chain-aware verification (Issue #3778).** The steward's trust pool for a freshly issued certificate set is built from leaf + `issuer_chain` + `ca_cert`, not leaf + `ca_cert` alone: `ca_cert` is verified as the root, and any delivered `issuer_chain` is supplied as intermediates so the leaf can bridge to it. This matters for SaaS cells backed by an imported regional intermediate (ADR-032), where the leaf's direct issuer is the intermediate rather than the pinned root. Self-hosted deployments carry no `issuer_chain` and this reduces to today's leaf + root verification unchanged.

## Failure Modes

A steward that cannot trust something it found does not stop and does not guess.
It keeps the part of itself that tells the controller what is wrong running,
refuses to enforce from the suspect material, and waits for an operator. A
steward that merely lost a convenience (a token file, a controller URL, a valid
local config) keeps running normally and reports the condition. Every reason code
below is defined in `pkg/controlplane/types/messages.go` or at the call site named
in the section that describes it. Reasons ride the heartbeat as
`HealthReason{component, code, message}`, at most 16 per heartbeat, each field
length-capped; the controller stores them durably and shows them in the REST
steward record and in `cfg`. Messages are fixed strings and never carry a path,
file content or token.

### Failure Modes Table

| Fault | Steward behavior | Controller-visible reason code | Operator action |
|-------|------------------|--------------------------------|-----------------|
| The Windows data directory is not secure (owned by a non-admin principal, holds a link or a foreign write grant), or the tamper latch file is unreadable, corrupt or of an unknown version | Latches. Reads no config, module cache or token from the directory and drops the registration token. Opens the [report-only link](#locked-mode-the-report-only-link) on the stored identity; if no identity loads, the reason goes to the local system log only and the link is retried every 30 s. The fault is re-checked at start, hourly, before each retry of the link, after a repair request and before a release; once it has cleared **and** the controller has acknowledged the lock, the steward reports `tamper.locked` until restored. Until the acknowledgement it keeps reporting the fault code, also when the fault is already gone | `tamper.data_dir` | Inspect and remove the foreign entry; `cfg steward tamper restore` succeeds once the fault has cleared; or `cfg steward tamper repair` (resets rights on the declared paths) when the controller still shows the fault; or `cfg steward tamper ban`. For a steward that holds the latch while the controller shows it `active`, see [Latched but Shown Active on an Older Build](#latched-but-shown-active-on-an-older-build) |
| The configured trust source is weaker than the one the steward enrolled with (`trust downgrade rejected`) | Latches; same alarm behavior as above | `tamper.trust_downgrade` | Reinstall with the trust source the steward enrolled with, which restarts it; wait until it reports `tamper.locked`; then restore. To change the anchor deliberately, wipe the identity instead, then restore. The code stays when the steward [cannot prove its trust source](#clearing-a-trust-downgrade); a restore is then accepted only after more than 5 minutes without a heartbeat. Repair is refused with `repair.anchor_untrusted` on a host with no usable baked root (see [Repair](#repair)); or ban |
| The pinned controller CA is unreadable, or does not re-derive to its pin (including a same-level re-enroll against a different CA) | Latches. With a registration token and a compile-baked or install-pinned trust source, and when this is the only latched code, it re-keys and registers as a new device naming the old one ([Broken Trust](#broken-trust-new-identity)). Otherwise stays latched with the reason kept locally | `tamper.ca_mismatch`; then `identity.broken_trust` after the re-key | Restore the installer CA file and restore; or link or ban the locked new identity |
| The security profile is invalid, or the environment profile downgrades a compiled `public-beta` profile | Latches; the alarm path runs with the strictest (`public-beta`) settings | `tamper.security_profile` | Correct the profile, then restore; or ban |
| The controller reports the host locked (`TamperState{locked: true}`) or refuses a pull with the typed `controller.locked_down` error | Enters report-only on the same connection. A `TamperState` lock is also persisted in the latch, so a restart stays locked and the steward holds until the controller restores it; after a pull refusal alone there is no latch: the steward stops pulling, and when the controller then sends `TamperState{locked: false}` it waits 5 to 10 s, ends its connections and connects again in the same process | `tamper.locked` (under component `report_only`; `controller.locked_down` when a pull refusal caused it) | Investigate with [locked-mode tools](#operator-tools-on-a-locked-steward); then restore, repair and restore, or ban |
| The local steward config is rejected (parse or validation failure, a value the security profile forbids, or a file that may exist but cannot be reached, such as a link whose target is missing) | Connects with the strictest settings: `module_trust.mode: strict`, signed ad-hoc commands required, remote terminal off. The file is re-read on every connect attempt, so fixing it clears the fault on the next reconnect | `config.invalid` (component `config`; status `degraded`) | Fix the config file |
| A registration token file is missing, empty, unsafe to read or unusable, and a stored identity exists | Starts on the stored identity with an empty token; the unsafe file's content is never used | `token_file.missing`, `token_file.empty`, `token_file.permissions` or `token_file.invalid` (component `registration_token`) | Repair the token file before the next enrollment or re-registration |
| No controller URL is configured and a stored identity exists | Uses the address recorded in the stored identity with the stored trust mode, never a weaker one | `controller_url.missing` (component `trust`) | Configure the controller URL |
| No stored identity, no usable identity and no registration token | Keeps running without connecting. Retries with a backoff of 5 s doubling to a 5 min cap (up to 10% jitter), writes the reason to the local system log, rewrites an unchanged reason once an hour, and enrolls through the normal path as soon as a valid token file appears. It never creates an identity itself | None (not connected). Local system log keys: `no_registration_token`, `identity_unreadable`, `token_file.<kind>` | Supply a valid registration token file |
| The stored identity or clone marker cannot be read, the device key becomes unusable, or the controller answers a running steward that it has no record of the device key | With a registration token and a compile-baked or install-pinned trust source, re-keys and registers as a new device naming the old one. Without a token, or while the trust source is TOFU, it logs, retries and keeps what is stored | `identity.broken_trust` after the re-key; `client_cert.device_key_unusable` for an unusable or unknown key | Link or ban the locked new identity, or restore it when the controller has no record of the old one; approve or deny a registration that waits; or supply a token and restart the service |
| A re-admission, renewal, repair or registration response does not match the [controller root pin](#controller-root-pin) | Refuses the response and changes nothing on disk. Keeps running, keeps its present certificate and connection when it has one, and retries at the normal pace. The reason is written once to the local system log, under the same key, and the first heartbeat after the next connection carries it; it clears after a successful connection. A repair keeps its link closed until it completes, so its refusal shows only on the device | `trust.controller_root_refused` (component `controller_root`) | Bring the controller back under the pinned root; or [enroll the steward again](../deployment/steward-refresh-management.md#moving-a-steward-to-another-controller-root) on the device |
| The client certificate renewal fails | Renews when less than the greater of 25% of its lifetime or 7 days remains, or when no valid client certificate is left; the check runs every 10 min plus up to 1 min jitter, and after a wake from sleep. Failure retries with a backoff of 1 min doubling to a 10 min cap, never from a weaker credential, and re-dials on the same connection after success | `client_cert.renewal_failed` | Check controller reachability and the tenant refresh policy |
| The controller refuses the identity mid-session | Re-admits in process with the device key. When the controller has no record of the device, the steward takes the [broken trust](#broken-trust-new-identity) path when its rules allow it. A refusal is retried every hour and a request queued for an operator is polled every 15 s; an approved credential is stored, the steward's signing certificates are replaced with the one in the response when it carries one (same check as a pushed certificate), and the same client re-dials its control and data connections with the new certificate and fetches its configuration (a report-only steward re-dials the control connection only). The control connection re-dial after an approval does not wait for the end of a reconnect wait that was already running: it starts after the first, short backoff interval. A fetch that gets no answer ends and is repeated, three attempts in all; a data connection that was not established is dialed again for that. A failed replacement is logged, keeps the previous signing certificates and does not stop the reconnect. The stored CA, server certificate, transport address and identity stay as they are | `identity.refused` | Approve the queued refresh (`cfg steward refresh approve`) or leave the refusal in place. For a revoked or decommissioned steward nothing is queued; to use the device again, [enroll it again](../deployment/steward-refresh-management.md#decommissioned-stewards) |
| A long-running component panics | The panic is contained and logged with a sanitized value and stack; the loop continues. The next clean iteration clears the reason | `panic` under the component name (`heartbeat`, `convergence`, `dna_refresh`, `config_refetch`, `on_connect_sync`, `command_handler`, `event_emitter`, `telemetry_stream`, `osquery_stream`) with the message `<component> recovered from a panic` | Report the recurring component; the panic value never leaves the host |
| The steward runs under a non-default account that lacks rights the default account has | Runs, reports the missing rights and never claims compliance it cannot establish | `account.insufficient_rights` (component `run_account`; status `degraded`) | Run the steward as SYSTEM or root, or grant the listed rights |
| The Windows service exits with a failure | The service manager restarts it; see [Windows Service Recovery](#windows-service-recovery-and-launcher-backoff) | None; the controller sees a heartbeat gap | None |
| The launcher cannot start or keep the steward running | It never exits on a fault: it logs to stderr, backs off and retries | None; the controller sees a heartbeat gap | Fix the named fault (missing binary, unreadable version state) |
| A newly placed launcher does not start or does not commit within the guard's wait | The guard puts `launchers/previous/` back at the fixed path and restarts the service; the steward does not place that version again until the declaration changes. See [Launcher Placement](#launcher-placement-epic-6896-adr-013-amendment-1) | The heartbeat reports launcher change state `rolled_back` and the target version | Fix or replace the launcher, then declare it again (halt the rollout, then roll it out again) |

### Tamper Alarm and the Latch

Four refusals raise the alarm: `tamper.data_dir`, `tamper.trust_downgrade`,
`tamper.ca_mismatch` and `tamper.security_profile` (the four codes
`IsTamperCode` accepts; `tamper.locked` is not one of them, so it never starts an
alarm by itself). None ends the process or retries silently.

The alarm **latches**. The latch is `tamper_latch.json` in the steward cert store,
written atomically. It holds the codes raised and whether the controller locked
the host. A latch file that is present but unreadable, not a regular file,
corrupt or of an unknown version counts as latched under `tamper.data_dir`; a
missing file is recovered when the controller sends `TamperState{locked: true}`
on connect. While the fault is present the heartbeat reports the first local fault
code raised, also when the controller had locked the host before the fault was
found; a latch that only records the controller's lock reports `tamper.locked`.

The alarm re-checks the local fault at the start of each run, at the hourly
interval, before each retry of a link that could not be opened, after it has handled
a repair request and before a release. A changed result is reported at once. What the
heartbeat reports once a re-check finds nothing depends on whether the controller has
acknowledged the lock with `TamperState{locked: true}`:

- **Not acknowledged:** the heartbeat keeps reporting the latched fault code, with
  the message "the local fault has cleared; waiting for the controller to record
  the lock". Only a fault code moves the steward to `tampered` on the controller,
  so a fault that is gone before the controller has heard of it (for example a
  corrupt latch file in a sound data directory) still raises the alarm and can be
  restored.
- **Acknowledged:** the heartbeat reports `tamper.locked` (a code `IsTamperCode`
  does not accept) with the message "the local fault has cleared; awaiting operator
  restore", so the controller accepts a restore and this report does not undo it.

The acknowledgement is persisted in the latch file, so it survives a restart (when
the file cannot be written it holds until the process ends), and the controller
sends it again on every connect while the steward is `tampered`. If it never reached
the steward and an operator restores the host while it is offline, the next report
makes it `tampered` once more; the second restore releases it.

If the controller has restored a host whose fault has cleared but the latch file
cannot be removed, the steward stays latched. The heartbeat keeps `tamper.locked`,
with the message "the controller restored this host, but its tamper latch could not
be removed; nothing is enforced", and the removal is retried at every hourly
re-check.

A fault that reappears is reported under its own code again at the next
re-check; when that re-check is the one before a release, the restored steward
returns to `tampered`. For `tamper.trust_downgrade` a re-check that finds no fault is
not enough; see [Clearing a Trust Downgrade](#clearing-a-trust-downgrade). Nothing is
enforced either way until the controller restores the host.

The latch releases only when **both** hold:

1. a re-check finds no local fault (at a one-hour interval and again just
   before release; a fault still present is latched again under its own code), and
2. the controller has sent `TamperState{locked: false}` **after** it had
   acknowledged the lock with `TamperState{locked: true}` for this latch.

A controller that sends its current state on connect therefore cannot release a
host it had not yet been told is tampered. On release the steward drops the
reasons, clears transient module staging directories (installed bundles are
verified against publisher signatures when they load and the stdlib ships in the
installer payload, so nothing else is reset) and reconnects normally; config is
pulled again on that connect.

`TamperState{locked: true}` is always honored because it only lowers trust.
`TamperState{locked: false}` and `RepairRequest` are honored only on a session
whose server certificate verified against the steward's recorded trust anchor.

#### Clearing a Trust Downgrade

`tamper.trust_downgrade` can also be raised by a connect attempt, whose reason a
re-check cannot see. A latch that holds it therefore counts as cleared only when the
steward has **started again** since the code was raised and its re-check proves the
trust source. The proof needs all of these:

- the re-check finds no local fault of any kind;
- the stored identity loads and records `install-pinned` or `compile-baked`;
- a controller URL is compiled in or installed, so the current trust source does not
  come from the stored identity itself;
- the current trust source is at least as strict as the recorded one;
- when both are `install-pinned`, the identity records a CA pin and the installed CA
  matches it.

With the proof the steward reports `tamper.locked` once the controller has
acknowledged the lock, as for any other cleared fault, and one restore releases it.
The proof changes only what is reported: the start never releases the latch. Without
it, and in the process that raised the code, the heartbeat keeps
`tamper.trust_downgrade`. The controller then accepts a restore only when the
steward's last heartbeat is more than 5 minutes old. After the release, a connect
attempt that refuses with a trust downgrade latches again.

An older steward build reports `tamper.trust_downgrade` for as long as the latch holds
it, also after it was reinstalled with the enrolled trust source. A latched steward
refuses pushed upgrades: install a build that clears the code on the host itself, and
keep the steward's data directory.

#### Latched but Shown Active on an Older Build

Some older steward builds report `tamper.locked` as soon as a fault other than
`tamper.trust_downgrade` has cleared, acknowledged or not. If the controller never
received the fault code, it shows the steward `active` with the reason
`tamper.locked`, `cfg steward tamper restore` answers `409` "Steward is active, not
tampered", and the steward refuses pushed commands, so the controller cannot upgrade
it. The way out is on the host:

1. Install a steward build that reports the fault code until the acknowledgement on
   the host itself, and keep the steward's data directory: it holds the identity
   and the latch.
2. Restart the steward service. The steward reports the latched fault code and the
   controller shows it `tampered`.
3. Run `cfg steward tamper restore <steward-id>`.

### Locked Mode: the Report-Only Link

A latched or locked steward holds a **report-only link**: the mTLS identity it
already has, opened to the transport address recorded in the stored identity. The
link trusts the controller only through the anchor named in the identity: the
install-pinned CA for an install-pinned steward, otherwise the CA recorded in the
identity, which must re-derive to the pin recorded with it. The baked controller
root fingerprint plays no part in connecting or reporting, so a controller root
replacement does not strand a locked host.

| Runs | Stopped or refused |
|------|--------------------|
| Heartbeat (status `error` plus the reasons) | Convergence loop, config executor and monitors |
| DNA inventory, **host facts only** (no module DNA, no osquery source, nothing from the module cache) | Every pull: config, module bundles, bulk transfer and the initial credential |
| Log and event emitter, so local log output leaves the host; its queue is memory-only and nothing is written to disk | Command subscription, on-connect sync, data plane session, live query stream, offline-queue drain |
| Revocation-manifest refresh for operator tools | Every inbound payload other than `TamperState`, `RepairRequest` and `Command` (dropped and counted) |
| Operator commands, inline scripts, library-script runs a person signed for that exact run, and the remote shell, verified [only against the baked root](#operator-tools-on-a-locked-steward) | Library scripts without a person's signature over the run (a schedule, an event or a grant run) |

Module DNA, config and anything read from the module cache never leave a locked
host. An unresolved fault that stops the link from opening (no identity, no valid
client certificate, a CA that does not verify against its anchor with no way to
rebuild a pin-verified one) is written to the local system log: the Windows Event
Log on Windows, the local syslog socket on Linux and macOS.

### Baked Controller Root

A steward binary can carry up to four controller root CA fingerprints. They are
the only trust a locked steward uses for operator tools and the repair signature.

- **Value:** each entry is the lowercase hex SHA-256 of the **root** certificate
  DER (64 characters, the root and not an intermediate). A list lets a planned
  root replacement be staged before cut-over.
- **Export one:**
  `openssl x509 -in root.crt -noout -fingerprint -sha256 | cut -d= -f2 | tr -d : | tr A-F a-f`
- **Build-time only:** `-X main.ControllerRootFingerprints=<fp>[,<fp>...]`. There
  is no environment variable, flag, config or file override, so nothing on the
  host can change it. The inputs are `STEWARD_CONTROLLER_ROOT_FP` for
  `make build-steward` and the steward Dockerfiles, `-ControllerRootFingerprints`
  for `build/windows/build-msi.ps1` and `CONTROLLER_ROOT_FPS` (or
  `--controller-root-fps`) for `build/darwin/build-pkg.sh`. The Makefile and the
  installer scripts refuse a malformed list; the binary treats a malformed or
  absent value as no baked root.
- **Visible:** `cfgms-steward status` prints the list on the `Root CA:` line, or
  `none`.
- **Also used** to check the CA presented at first registration for the TOFU and
  compile-baked trust sources (see [Trust Source](#trust-source-and-first-registration-ca-check-issue-5730)).
- **Cost:** a controller whose root is replaced by one not in the baked list
  cannot sign operator tools or repair requests for that steward that it will
  accept while locked. Regaining hands-on tools on a locked host needs a rebuilt
  steward carrying the new root. Connecting and reporting are unaffected.

### Operator Tools on a Locked Steward

A locked steward still runs four kinds of operator-signed action, verified
**only** against the baked root: an inline script, a library script a person signed
for that exact run, a steward action and a remote shell. Nothing from the data
folder (the persisted CA, cached signing certificates) is consulted, and the locked
handler has no verifier or fallback of its own.

| Command type | Locked steward |
|--------------|----------------|
| `execute_script` (inline, operator-signed) | Accepted |
| `execute_script` with `script_id` set (library script) | Accepted only with a person's signature over that exact run (below) |
| `steward_action` (operator-signed envelope) | Accepted |
| `open_terminal` (remote shell) | Accepted unless the local config disables the remote terminal; config can only restrict, and a config that cannot be read counts as disabling it |
| Every other type (`sync_config`, `push_signing_cert`, `push_steward_binary`, `observe_modules`, `sync_dna`, `reconnect`, `relay_response` and any unknown type) | Refused (`type_not_allowed:<type>`) |
| `steward_action` or `open_terminal` with `script_id` set, or any command other than a library run with a non-empty `required_api_scope` | Refused, not dropped and run |

**Library-script runs.** A locked steward runs a library script only when the
command carries a person's signature over that exact run. The signed content
(`operatorpayload.LibraryRunContent`, described under
[A Person's Run of a Library Script](#a-persons-run-of-a-library-script-epic-6900))
holds the script id, the SHA-256 of the exact script bytes, the interpreter (`shell`)
and the parameter values (at most 64, each a string). The envelope around it binds the signed target stewards, a single-use
nonce, an expiry of at most five minutes and the execution context, and its shell
is the reserved value `library-script-run`. The proof is an X.509 signature under
`run_signature_algorithm`, `run_signature_value` and `run_signature_public_key`, or a
WebAuthn assertion under the `webauthn_*` params. It is verified exactly like an
inline script's operator envelope: only against the baked controller root, with the
signer roster and the revocation manifest verified under that root. The steward
rebuilds the signed content from the script, interpreter and parameters it is about
to run, so any change to them, to the targets or to the execution context breaks the
signature.

The publisher signature a library command carries (`signature_algorithm`,
`signature_value`, `signature_public_key`) is not what authorizes the run: it is
allowed and never read while locked, and a valid person signature sent under those
keys is refused. The `environment` param is never read. A library run is refused
when it asks for an API scope (a non-empty `required_api_scope`; a locked steward
starts no API relay), carries a param outside its allowlist, lists parameters the
controller fills (a non-empty or malformed `controller_parameters`; a locked steward
runs only values the person signed), has a non-string `script_id`, names a reserved envelope shell (`library-script-run`, `steward-action`,
`terminal-open`, `workflow-version`) as its interpreter, or carries no person
signature. A schedule, an event or a grant run carries none, so it is refused. An
inline script whose shell is `library-script-run` is refused too, so a person's
library-run signature never authorizes an inline script.

These runs need a controller that sends a person-signed run. A steward whose build
runs them declares the `locked_library_run_v1` feature in its
[capability declaration](#capability-declaration-issue-6310); a steward without it
refuses every library script while locked. The controller does not send it one.
It decides only from a settled connection: one that declared, or one the end of
its grace period settled at the floor profile. A connection still pending is
waited on until its start plus 7 s, a little past the 5 s grace period. A person's
library run for a locked steward whose settled connection does not declare the
feature (the floor profile included) ends `failed` with result code
`locked_run_unsupported`, and any relay grant an earlier send of it left live is
ended. When the capabilities cannot be read (this node holds no
connection for the steward, or the connection is still pending after the wait)
nothing is sent, the job is not ended and the queue entry stays dispatched. The
queue's maintenance sweep, every 5 minutes, re-queues a dispatched entry that has
had no completion for the dispatch timeout (1 hour by default), so the run is
tried again after about an hour.

The controller sends a person-signed run only for a person's run now whose execute
request carried a verified `run_signature` naming the steward
([Run Now of a Library Script](controller-operating-model.md#run-now-of-a-library-script));
it forwards the proof intact with exactly the signed parameter values. Any other
library run for a locked steward (a schedule, event or grant run, a trigger's run now
or an API key run) is refused by the lockdown gate, and a job it tracks ends `failed`
with result code `refused`. A person's run whose queue entry carries no readable
signature naming that steward (or a passkey signature with no roster manifest) ends
`locked_run_unsigned`, a signed run whose signature expired before the controller
could send it ends `expired`, with the text that the person's signature for this run
expired and the run must be started again, and a signed run of a script with a
DNA-bound parameter ends `locked_run_dna_parameter`; in each case nothing is sent. A
person's run is never retried: the person signed one attempt. The retry of an
idempotent run no person signed is refused for a locked steward like its first attempt.

Each command passes these steps in order; the first failure refuses it:

1. the baked list is usable;
2. the signer chain the controller attached ends in a self-signed CA whose
   fingerprint is baked (the root is selected by fingerprint, never by position);
3. the server certificate of the stream the command arrived on chains, with
   server-auth usage, to that same root, otherwise the command is dropped as
   `locked_tools.link_not_anchored`;
4. the command type is one of the three above;
5. the controller's outer signature verifies through the chain leaf (code-signing
   usage);
6. steward ID, timestamp window, replay and size rules, then an allowlist of
   parameters and an operator envelope (X.509 or WebAuthn proof; for a library
   run, the X.509 proof is under `run_signature_*`) are required;
7. an inline script's or a library run's envelope validity does not exceed the
   five-minute action ceiling;
8. a **fresh revocation manifest** verified against that root exists, then the
   operator envelope is verified under the same root.

**Revocation freshness:** the newest manifest verified against the baked root must
have been issued within twice the refresh interval (5 min, so 10 min). The steward
refreshes it periodically over the link's mTLS HTTP client and, when it is stale,
tries one fetch (10 s bound) before refusing with `locked_tools.revocation_stale`.
The locked revocation verifier is always strict.

**A host with no usable baked root** refuses every operator command. It reports
`locked_tools.no_baked_root` (nothing baked) or
`locked_tools.baked_root_malformed` (the baked value is not a valid list) at
connect, before any command arrives. It accepts only the unlock signal
(`TamperState{locked: false}`) and the repair signal, each on a session anchored
as described above; a repair request on such a host is refused with
`repair.anchor_untrusted` when the latch holds a CA-class fault.

Reason codes a locked steward reports under component `locked_tools`:

| Code | Meaning | Reported when |
|------|---------|-----------------------|
| `locked_tools.no_baked_root` | The binary has no baked root | Always while locked |
| `locked_tools.baked_root_malformed` | The baked value is not a valid fingerprint list | Always while locked |
| `locked_tools.root_mismatch` | A presented chain is missing, malformed, too large (8 certificates or 64 KiB), does not end in a baked root, or its leaf does not chain to it | A command was refused |
| `locked_tools.link_not_anchored` | The stream's server certificate does not chain to the command's baked root | A command was refused |
| `locked_tools.revocation_stale` | No fresh verified revocation manifest | A command was refused |

The reason clears when a later action is accepted. Every other refusal is counted
and logged without a reason code. The library-run refusals are counted under these
keys:

| Key | Refused command |
|-----|-----------------|
| `library_script` | A library run with no person signature (no proof, or only the publisher signature), one whose signature does not verify for this exact run (changed script, interpreter, parameters, targets or execution context; replayed nonce; expired; signer not trusted, not in the roster or revoked), more than 64 parameters, a non-string `script_id`, or a reserved envelope shell other than `library-script-run` as its interpreter; also a `script_id` or non-empty `required_api_scope` on a command that is not a library run |
| `library_run_api_scope` | A library run with a non-empty `required_api_scope` |
| `library_run_param` | A library run carrying a param outside its allowlist |
| `library_run_controller_param` | A library run whose `controller_parameters` lists any name, or is not a list of strings |
| `library_run_shell` | An `execute_script` whose `shell` is `library-script-run` |
| `envelope_ttl` | An inline script or library run whose expiry is more than five minutes ahead |

The controller side of these tools is in the
[controller operating model](controller-operating-model.md#tampered-state-epic-5621).

### Repair

`cfg steward tamper repair <steward-id>` (REST: `POST /api/v1/stewards/{id}/tamper/repair`)
asks a locked steward that still reports a fault to repair itself. One request is one
transaction:

1. **Verify.** On a host with a baked root the signature over (steward ID, repair
   ID, loss digest, expiry) must verify through a chain whose root is baked, the
   approved list must agree with the signed digest, and the request must not be
   expired: otherwise `repair.signature_invalid`. A steward that is not latched
   reports `repair.not_locked` and changes nothing. A host with no baked root honors
   the request on any anchored session (an expired request is `repair.not_locked`), except that a CA-class fault
   (`tamper.ca_mismatch`, `tamper.trust_downgrade`) refuses a request that does not
   verify to a baked fingerprint with `repair.anchor_untrusted`.
2. **Assess loss** and compare it with the approval (below).
3. **Close the link** so no dial presents the credential about to be retired, and keep
   it closed until the completion finishes.
4. **Reset rights** on the declared steward directories (data, cert store and, when
   set, the log directory) without following links, quarantining planted links
   (the link is removed, its target is never touched; the controller is told once on
   the new link), then delete only the approved items and reset and verify rights
   again.
5. **Discard** trust material written while the folder was exposed.
6. **Rotate keys inside the verified directory:** stage a new identity key and a new
   mTLS key, and complete the rotation with the controller by proving possession of
   **both** the old and the new identity key.
7. **Persist** the new certificate, keys and identity record, and only then drop the
   old keys.
8. **Re-run** the local checks and report the outcome on the new credential.

**Kept:** steward ID, tenant, local logs and action history (except approved loss).
**Replaced:** rights on its own files, the mTLS key, the identity key; every old
client certificate serial is revoked at completion.

**Explicit data-loss approval.** The repair would lose local data only when a log
file or the action history is unreadable or corrupt, or an entry the rights reset
could not take over. The steward publishes the loss set before any request arrives
as `repair.loss.local_logs` and `repair.loss.action_history`. Readable data of those
kinds is flushed to the controller before anything is deleted.

- *Controller side:* the request is refused with `409 loss_approval_required`
  unless `approved_loss_codes` equals the loss the steward last reported
  (`--approve-loss <code,code>` in `cfg`; `cfg` prints the loss first and sends
  nothing without an exact match).
- *Steward side:* the controller signs a digest of the sorted approved codes into the
  request. Loss with nothing approved is `repair.refused_data_loss` and nothing is
  deleted. A recomputed digest that differs from the approved one, including after
  the pre-delete re-assessment, is `repair.loss_set_changed`.

**Asynchronous delivery.** The request is signed with the command signer, valid for
seven days, sent at once to a connected steward and otherwise on its next connect. A
new request supersedes an unresolved one. The steward reports `repair.running`, then
`repair.completed` or a failure code (`repair.failed`, `repair.refused_data_loss`,
`repair.loss_set_changed`, `repair.not_locked`, `repair.fault_persists`,
`repair.signature_invalid`, `repair.anchor_untrusted`), each carrying the repair ID in
its message. A completion whose request or response was lost is retried with the same
repair ID and the same new keys, backing off from 30 s to 5 min, and resumes after a
restart. A failure keeps the old keys and the steward stays tampered; nothing retries
with a weaker credential. `cfg steward tamper repair-status <steward-id>` (REST:
`GET /api/v1/stewards/{id}/tamper/repair`) reports `waiting`, `running`,
`completed`, `restored`, `failed`, `refused_data_loss`, `cancelled` or `contested`
with the outcome codes. `repair.fault_persists` means the fault remained after the
rotation; the latch is raised again under its own code.

**Quiet window and return to trusted.** A completed repair does not return the steward
to trusted by itself. The controller returns it to `active` on a heartbeat that reports
`repair.completed` for the latest repair, carries no tamper code and arrives on a
stream authenticated by the **new** certificate serial, once **10 minutes** have passed
since the completion with no contested signal. It then sends `TamperState{locked: false}`
and the steward releases its latch.

**Contested repair (`repair.contested`).** When two parties hold identical keys (a
copy of the data folder) no protocol can tell them apart: the first valid completion
wins. The loser is loud. For **24 hours** after the completion, any use of a retired
credential contests the repair: a connection on a revoked serial, a refresh that proves
possession of the retired key, a registration naming the steward as `clone_of`, or an
identity conflict. The controller marks the steward tampered again with
`repair.contested`, cancels any pending repair, audits the source and emails the
tenant's administrators. A later healthy heartbeat does not clear it. The operator
bans the identity if the other party is not theirs, or links the possible duplicate
(see [Broken Trust](#broken-trust-new-identity)) when it is the real endpoint.

### Broken Trust: New Identity

When the steward's own secrets or trust material cannot be trusted and a registration
token is available, it re-keys and registers as a new device naming the old one
(`clone_of`), declaring `clone_reason: broken_trust`. When the controller approves this
registration at once, it admits the new device **locked**; one that waits for an approval
is decided by the operator in the queue. The triggers are an unreadable or unparseable
identity file, a corrupt clone marker, a pinned CA that does not verify, and a device key
that is unusable or, for a running steward, unknown to the controller. The controller
gives that last answer to a certificate renewal or a re-admission request, on the HTTPS
channel. No control stream message starts this path.

State path when admitted locked: **new identity → locked → link | restore | ban**.

Rules, all enforced in `cmd/steward/broken_trust.go` and the controller's
registration handler:

- **Token only.** The registration token authenticates the new registration, never the
  old or an expired certificate. The token is sent only when the trust source is
  compile-baked or install-pinned (a **trusted CA anchor**); a TOFU source never
  receives it. A data-directory tamper keeps the alarm's case.
- **No token means retry.** Without a usable token the steward logs the reason and
  retries; nothing is sent and the stored identity is not discarded.
- **Marker first.** The clone marker is written before the old identity is discarded,
  so an interrupted re-key resumes the same fallback instead of starting another.
- **Same controller root.** The marker carries the controller root that is still
  readable, and the new registration must name it. With no readable root the
  baked list or the installed CA file applies; a build without a list on a device
  without that file accepts the CA as at a first registration
  ([Controller root pin](#controller-root-pin)).
- **Tenant from the token.** The controller keeps the claimed `clone_of` only when it
  names an existing steward of the token's tenant; otherwise the registration is
  admitted without an old ID and the response is identical.
- **One pending identity per old ID.** A second locked admission naming an old ID that
  already has a pending locked identity is admitted without the old ID.

The new identity reports `identity.broken_trust`. While it is locked it receives no
config, automated commands or bundles; an operator links it to its previous identity,
restores it when it names none, or bans it. A link makes
the endpoint's refused credential go through re-admission with its device key; the
response names the old steward ID and the steward adopts it only because its clone
marker records that same ID. Any other ID is refused and reported as
`identity.link_mismatch`. The marker and `identity.broken_trust` clear once the stored
identity carries the old ID.

### Windows Service Recovery and Launcher Backoff

These are the behaviors the tests assert.

**Service recovery.** The launcher reports a non-zero service-specific exit code when
it fails. The service is registered with three restart actions at 10 s, 30 s and 60 s,
a 1-day failure-count reset, and the flag that applies the actions to non-crash
failures as well, so a launcher that exited with an error is restarted. Install and
the launcher's self-repair of a deleted registration set the same values; the tests
read all of them back from throwaway services in the real service manager
(`cmd/cfgms-steward-launcher/service_check_windows_test.go`,
`cmd/steward/service/manager_windows_test.go`).

**Launcher backoff.** `Supervise` returns only when its context is cancelled. Every
fault (unreadable current or previous version state, no current version recorded, an
unresolvable or missing steward binary, no previous version to roll back to, a failed
rollback, a child that keeps failing) is written to stderr and retried after a delay of 1 s that doubles to a 5 min cap; the default sleeper adds up to
10% jitter. The delay resets to 1 s after a child outlives the startup window (30 s by
default), after a rollback and after an upgrade self-exit. A binary already marked
known-good is restarted in place when it fails and is never rolled back. The launcher
marks a version known-good as soon as it has stayed running for the startup window,
while it is still running, so a later failure of that version restarts it in place
(`TestSupervise_LateCrashAfterCommitWhileRunning_RestartsInPlace`). The same commit
resets the failure counter, prunes old version directories and writes the
`upgrade-committed` flag; the steward publishes `steward.upgrade.committed` from that
flag at its next start. A commit applies only to the version that is still current: a
version staged during the run is committed on its own run
(`TestSupervise_CommitSkipsWhenCurrentChanged`). The tests
assert the seven former give-up points keep retrying with non-decreasing, capped delays
(`TestSupervise_NeverGivesUp`) and the sequence 1 s, 2 s, 4 s, 1 s, 2 s across a
healthy run (`TestSupervise_BackoffResetsAfterHealthyRun`).

## Cfg Fields Governing Convergence

The [config schema](../reference/config-schema.md) owns field names/defaults and
[authoring guide](steward-configuration.md) distinguishes startup from delivered
resources. This runtime model owns how convergence, drift mode, observation and
controller connectivity interact. Do not keep a second field/default inventory
here or treat standalone startup flags as managed reconnect requirements.

## Deployment-Independent Behavior

The steward binary is the same in every deployment. The table below shows which behaviors are active in each mode:

| Behavior | Standalone | Controller-Connected |
|----------|------------|---------------------|
| Load and parse cfg | Local file | Pushed by controller, stored locally |
| Convergence loop (apply/monitor) | Yes | Yes |
| Scheduled re-check (`converge_interval`) | Yes | Yes (default 30m until cfg received) |
| Event hooks | Yes | Yes |
| Module Monitor engine (fan-in, debounce, targeted reconcile) | Yes | Yes — started by `syncConfigNow` after each cfg fetch; stopped by `Disconnect` |
| DNA collection | Yes | Yes |
| Health monitoring | Yes | Yes |
| Performance monitoring | Yes | Yes |
| Local logging | Yes | Yes |
| Controller reporting | — | Yes (with offline queueing) |
| Heartbeats | — | Yes |
| Cfg delivery from controller | — | Yes |
| Ad-hoc script execution | — | Yes |
| Remote terminal | — | Yes |
| Multi-node orchestration | — | Yes |
